package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// LogPattern is a group of equal log lines of one tunnel.
type LogPattern struct {
	TunnelID    string    `json:"-"`
	Fingerprint string    `json:"fingerprint"`
	Category    string    `json:"category"`
	Level       string    `json:"level"`
	Event       string    `json:"event"`
	Template    string    `json:"template"`
	Hostname    string    `json:"hostname,omitempty"`
	Service     string    `json:"service,omitempty"`
	Count       int       `json:"count"`
	FirstSeen   time.Time `json:"firstSeen"`
	LastSeen    time.Time `json:"lastSeen"`
	// Recent counts the lines since the time asked for, to the hour.
	Recent int `json:"recent"`
}

// LogSession is a time span in which a connector's log was recorded. EndedAt is
// the last moment the stream was known to be alive.
type LogSession struct {
	ID          int64
	TunnelID    string
	ConnectorID string
	StartedAt   time.Time
	EndedAt     time.Time
	// ConfirmedAt is until when cloudflared itself was known to be there. Later on
	// the stream was open, but it may have ended nowhere.
	ConfirmedAt time.Time
	Lines       int
	// Bursts counts seconds in which cloudflared probably dropped lines.
	Bursts    int
	EndReason string
}

// LogOverflow is the pattern that collects lines once a tunnel has reached its
// limit, so they are at least counted.
const LogOverflow = "overflow"

// AddLogPatterns adds counted lines. Beyond maxPatterns per tunnel, new patterns
// are only counted in a common one.
func (s *Store) AddLogPatterns(ctx context.Context, tunnelID string, patterns []LogPattern, maxPatterns int) error {
	if len(patterns) == 0 {
		return nil
	}
	return s.withTx(ctx, func(tx *sql.Tx) error {
		var total int
		if err := tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM log_patterns WHERE tunnel_id = ? AND fingerprint <> ?`, tunnelID, LogOverflow,
		).Scan(&total); err != nil {
			return fmt.Errorf("store: count log patterns: %w", err)
		}
		for _, p := range patterns {
			var exists int
			if err := tx.QueryRowContext(ctx,
				`SELECT COUNT(*) FROM log_patterns WHERE tunnel_id = ? AND fingerprint = ?`, tunnelID, p.Fingerprint,
			).Scan(&exists); err != nil {
				return fmt.Errorf("store: find log pattern: %w", err)
			}
			if exists == 0 && p.Fingerprint != LogOverflow {
				if total >= maxPatterns {
					evicted, err := evictLogPattern(ctx, tx, tunnelID, p.LastSeen.Add(-24*time.Hour))
					if err != nil {
						return err
					}
					total -= evicted
				}
				if total >= maxPatterns {
					p = LogPattern{Fingerprint: LogOverflow, Category: LogOverflow, Level: p.Level, Event: p.Event,
						Template: "Further messages that were only counted, because the pattern limit was reached",
						Count:    p.Count, FirstSeen: p.FirstSeen, LastSeen: p.LastSeen}
				} else {
					total++
				}
			}
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO log_patterns (tunnel_id, fingerprint, category, level, event, template,
					hostname, service, count, first_seen, last_seen)
				 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
				 ON CONFLICT(tunnel_id, fingerprint) DO UPDATE SET
					count = count + excluded.count,
					first_seen = MIN(first_seen, excluded.first_seen),
					last_seen = MAX(last_seen, excluded.last_seen)`,
				tunnelID, p.Fingerprint, p.Category, p.Level, p.Event, p.Template,
				p.Hostname, p.Service, p.Count, toUnix(p.FirstSeen), toUnix(p.LastSeen)); err != nil {
				return fmt.Errorf("store: write log pattern: %w", err)
			}
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO log_pattern_hours (tunnel_id, fingerprint, hour, count) VALUES (?, ?, ?, ?)
				 ON CONFLICT(tunnel_id, fingerprint, hour) DO UPDATE SET count = count + excluded.count`,
				tunnelID, p.Fingerprint, toUnix(p.LastSeen.Truncate(time.Hour)), p.Count); err != nil {
				return fmt.Errorf("store: write log pattern count: %w", err)
			}
		}
		return nil
	})
}

// evictLogPattern makes room by dropping the pattern that has been quiet the
// longest, if it has been quiet since the given time.
func evictLogPattern(ctx context.Context, tx *sql.Tx, tunnelID string, quietSince time.Time) (int, error) {
	var fingerprint string
	err := tx.QueryRowContext(ctx,
		`SELECT fingerprint FROM log_patterns WHERE tunnel_id = ? AND fingerprint <> ? AND last_seen < ?
		 ORDER BY last_seen, fingerprint LIMIT 1`, tunnelID, LogOverflow, toUnix(quietSince)).Scan(&fingerprint)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("store: find quiet log pattern: %w", err)
	}
	for _, stmt := range []string{
		`DELETE FROM log_patterns WHERE tunnel_id = ? AND fingerprint = ?`,
		`DELETE FROM log_pattern_hours WHERE tunnel_id = ? AND fingerprint = ?`,
	} {
		if _, err := tx.ExecContext(ctx, stmt, tunnelID, fingerprint); err != nil {
			return 0, fmt.Errorf("store: evict log pattern: %w", err)
		}
	}
	return 1, nil
}

// LogPatterns returns the patterns of a tunnel, errors and frequent ones first.
// An empty tunnel ID returns those of all tunnels.
func (s *Store) LogPatterns(ctx context.Context, tunnelID string, recentSince time.Time) ([]LogPattern, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT p.tunnel_id, p.fingerprint, p.category, p.level, p.event, p.template, p.hostname, p.service,
			p.count, p.first_seen, p.last_seen,
			COALESCE((SELECT SUM(h.count) FROM log_pattern_hours h
				WHERE h.tunnel_id = p.tunnel_id AND h.fingerprint = p.fingerprint AND h.hour >= ?), 0) AS recent
		 FROM log_patterns p
		 WHERE ? = '' OR p.tunnel_id = ?
		 ORDER BY recent DESC, p.count DESC, p.fingerprint`,
		toUnix(recentSince.Truncate(time.Hour)), tunnelID, tunnelID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []LogPattern
	for rows.Next() {
		var (
			p           LogPattern
			first, last int64
		)
		if err := rows.Scan(&p.TunnelID, &p.Fingerprint, &p.Category, &p.Level, &p.Event, &p.Template, &p.Hostname, &p.Service,
			&p.Count, &first, &last, &p.Recent); err != nil {
			return nil, err
		}
		p.FirstSeen, p.LastSeen = fromUnix(first), fromUnix(last)
		out = append(out, p)
	}
	return out, rows.Err()
}

// LogPatternHours returns how often each pattern of a tunnel occurred per hour
// since the given time, by fingerprint and the start of the hour in Unix time.
func (s *Store) LogPatternHours(ctx context.Context, tunnelID string, since time.Time) (map[string]map[int64]int, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT fingerprint, hour, count FROM log_pattern_hours WHERE tunnel_id = ? AND hour >= ?`,
		tunnelID, toUnix(since.Truncate(time.Hour)))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := map[string]map[int64]int{}
	for rows.Next() {
		var (
			fingerprint string
			hour        int64
			count       int
		)
		if err := rows.Scan(&fingerprint, &hour, &count); err != nil {
			return nil, err
		}
		if out[fingerprint] == nil {
			out[fingerprint] = map[int64]int{}
		}
		out[fingerprint][hour] = count
	}
	return out, rows.Err()
}

// LogRecording says since when the logs of a tunnel are known.
type LogRecording struct {
	// Tried is when the first attempt was made, Began when the first session began.
	Tried, Began time.Time
	// Completed is when enough had been recorded for the first time.
	Completed time.Time
}

// LogRecording looks at all sessions that are still stored. Any time it cannot
// find is zero.
func (s *Store) LogRecording(ctx context.Context, tunnelID string, enough time.Duration) (LogRecording, error) {
	var tried, began, completed int64
	err := s.db.QueryRowContext(ctx,
		`SELECT COALESCE(MIN(started_at), 0), COALESCE(MIN(CASE WHEN ended_at > started_at THEN started_at END), 0),
			COALESCE((SELECT MIN(ended_at) FROM
				(SELECT ended_at, SUM(ended_at - started_at) OVER (ORDER BY ended_at, id) AS total
				 FROM log_sessions WHERE tunnel_id = ? AND end_reason <> '') WHERE total >= ?), 0)
		 FROM log_sessions WHERE tunnel_id = ?`, tunnelID, max(int64(enough.Seconds()), 1), tunnelID).Scan(&tried, &began, &completed)
	return LogRecording{fromUnix(tried), fromUnix(began), fromUnix(completed)}, err
}

// StartLogSession records that a stream was opened.
func (s *Store) StartLogSession(ctx context.Context, session LogSession) (int64, error) {
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO log_sessions (tunnel_id, connector_id, started_at, ended_at, confirmed_at, lines, bursts, end_reason)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		session.TunnelID, session.ConnectorID, toUnix(session.StartedAt), toUnix(session.EndedAt),
		toUnix(session.ConfirmedAt), session.Lines, session.Bursts, session.EndReason)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UpdateLogSession extends a session, and ends it if a reason is given.
func (s *Store) UpdateLogSession(ctx context.Context, session LogSession) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE log_sessions SET ended_at = ?, confirmed_at = ?, lines = ?, bursts = ?, end_reason = ? WHERE id = ?`,
		toUnix(session.EndedAt), toUnix(session.ConfirmedAt), session.Lines, session.Bursts, session.EndReason, session.ID)
	return err
}

// SetLogRest notes until when a connector is left alone.
func (s *Store) SetLogRest(ctx context.Context, connectorID string, until time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO log_rest (connector_id, until) VALUES (?, ?)
		 ON CONFLICT(connector_id) DO UPDATE SET until = excluded.until`,
		connectorID, toUnix(until.Add(time.Second)))
	return err
}

// LogRest returns until when a connector is left alone, rounded up to a second.
func (s *Store) LogRest(ctx context.Context, connectorID string) (time.Time, error) {
	var until int64
	err := s.db.QueryRowContext(ctx, `SELECT until FROM log_rest WHERE connector_id = ?`, connectorID).Scan(&until)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, nil
	}
	return fromUnix(until), err
}

// CloseOpenLogSessions ends the sessions a previous process left open.
func (s *Store) CloseOpenLogSessions(ctx context.Context, reason string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE log_sessions SET end_reason = ? WHERE end_reason = ''`, reason)
	return err
}

// LogSessions returns the sessions of a tunnel that reach into the time since,
// oldest first.
func (s *Store) LogSessions(ctx context.Context, tunnelID string, since time.Time) ([]LogSession, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, tunnel_id, connector_id, started_at, ended_at, confirmed_at, lines, bursts, end_reason
		 FROM log_sessions WHERE tunnel_id = ? AND ended_at >= ? ORDER BY started_at, id`,
		tunnelID, toUnix(since))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []LogSession
	for rows.Next() {
		var (
			l                         LogSession
			started, ended, confirmed int64
		)
		if err := rows.Scan(&l.ID, &l.TunnelID, &l.ConnectorID, &started, &ended, &confirmed, &l.Lines, &l.Bursts, &l.EndReason); err != nil {
			return nil, err
		}
		l.StartedAt, l.EndedAt, l.ConfirmedAt = fromUnix(started), fromUnix(ended), fromUnix(confirmed)
		out = append(out, l)
	}
	return out, rows.Err()
}

// PruneLogs deletes log data that has not been seen since the cutoff.
func (s *Store) PruneLogs(ctx context.Context, cutoff time.Time) error {
	return s.withTx(ctx, func(tx *sql.Tx) error {
		for _, stmt := range []string{
			`DELETE FROM log_pattern_hours WHERE hour < ?`,
			`DELETE FROM log_patterns WHERE last_seen < ?`,
			`DELETE FROM log_sessions WHERE ended_at < ?`,
			`DELETE FROM log_rest WHERE until < ?`,
		} {
			if _, err := tx.ExecContext(ctx, stmt, toUnix(cutoff)); err != nil {
				return fmt.Errorf("store: prune logs: %w", err)
			}
		}
		return nil
	})
}
