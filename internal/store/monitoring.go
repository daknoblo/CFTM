package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Monitoring states of a hostname.
const (
	MonitoringActive = "active"
	// MonitoringChecksOff sends no probes. Everything else goes on.
	MonitoringChecksOff = "checks_off"
	// MonitoringDisabled is for a service that is off on purpose.
	MonitoringDisabled = "disabled"
)

// MonitoringPeriod is a stretch of time in which a hostname was not checked.
type MonitoringPeriod struct {
	Hostname  string
	State     string
	Note      string
	StartedAt time.Time
	// ResumeAt is when the period ends by itself, zero for never.
	ResumeAt time.Time
	EndedAt  time.Time
	// MissingSince is set while no tunnel publishes the hostname.
	MissingSince time.Time
}

// End returns when the period ended as of now, and whether it has.
func (p MonitoringPeriod) End(now time.Time) (time.Time, bool) {
	switch {
	case !p.EndedAt.IsZero():
		return p.EndedAt, true
	case !p.ResumeAt.IsZero() && !p.ResumeAt.After(now):
		return p.ResumeAt, true
	}
	return time.Time{}, false
}

// Monitoring holds the periods of every hostname, keyed lowercase, oldest first.
type Monitoring map[string][]MonitoringPeriod

// Of returns all periods of a hostname.
func (m Monitoring) Of(hostname string) []MonitoringPeriod { return m[strings.ToLower(hostname)] }

// Current returns the period a hostname is in, if it is in one.
func (m Monitoring) Current(hostname string, now time.Time) (MonitoringPeriod, bool) {
	periods := m.Of(hostname)
	if len(periods) == 0 {
		return MonitoringPeriod{}, false
	}
	last := periods[len(periods)-1]
	_, ended := last.End(now)
	return last, !ended
}

// State returns the monitoring state of a hostname.
func (m Monitoring) State(hostname string, now time.Time) string {
	if p, ok := m.Current(hostname, now); ok {
		return p.State
	}
	return MonitoringActive
}

// Disabled reports whether the service behind a hostname is off on purpose.
func (m Monitoring) Disabled(hostname string, now time.Time) bool {
	return m.State(hostname, now) == MonitoringDisabled
}

// ValidSince returns the time from which on probe results describe the present:
// the end of the last period, or never while the hostname is in one.
func (m Monitoring) ValidSince(hostname string, now time.Time) (time.Time, bool) {
	periods := m.Of(hostname)
	if len(periods) == 0 {
		return time.Time{}, true
	}
	return periods[len(periods)-1].End(now)
}

// ForgetBreaks takes the messages out of the recent count that did not occur since
// their hostname was enabled again. They were expected while the service was off.
func (m Monitoring) ForgetBreaks(patterns []LogPattern, now time.Time) {
	for i, p := range patterns {
		for _, period := range m.Of(p.Hostname) {
			if end, ended := period.End(now); ended && period.State == MonitoringDisabled && !p.LastSeen.After(end) && p.LastSeen.After(period.StartedAt) {
				patterns[i].Recent = 0
			}
		}
	}
}

// Monitoring returns every known period.
func (s *Store) Monitoring(ctx context.Context) (Monitoring, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT hostname, state, note, started_at, resume_at, ended_at, missing_since
		 FROM hostname_monitoring ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := Monitoring{}
	for rows.Next() {
		var (
			p                               MonitoringPeriod
			started, resume, ended, missing int64
		)
		if err := rows.Scan(&p.Hostname, &p.State, &p.Note, &started, &resume, &ended, &missing); err != nil {
			return nil, err
		}
		p.StartedAt, p.ResumeAt = fromUnix(started), fromUnix(resume)
		p.EndedAt, p.MissingSince = fromUnix(ended), fromUnix(missing)
		out[p.Hostname] = append(out[p.Hostname], p)
	}
	return out, rows.Err()
}

// SetMonitoring changes the state of a hostname and records an event if it did
// change. Saving the same state again only updates the note and the end. An empty
// tunnel ID means that no tunnel publishes the hostname.
func (s *Store) SetMonitoring(ctx context.Context, tunnelID string, p MonitoringPeriod, now time.Time) error {
	host := strings.ToLower(p.Hostname)
	return s.withTx(ctx, func(tx *sql.Tx) error {
		if err := resumeDue(ctx, tx, now); err != nil {
			return err
		}
		current := MonitoringActive
		err := tx.QueryRowContext(ctx,
			`SELECT state FROM hostname_monitoring WHERE hostname = ? AND ended_at = 0`, host).Scan(&current)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("store: read monitoring state: %w", err)
		}

		if current == p.State {
			_, err := tx.ExecContext(ctx,
				`UPDATE hostname_monitoring SET note = ?, resume_at = ? WHERE hostname = ? AND ended_at = 0`,
				p.Note, toUnix(p.ResumeAt), host)
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE hostname_monitoring SET ended_at = ? WHERE hostname = ? AND ended_at = 0`, toUnix(now), host); err != nil {
			return fmt.Errorf("store: end monitoring period: %w", err)
		}
		message := "Checks and findings are on again"
		if tunnelID == "" {
			message = "The setting was removed. No tunnel publishes this hostname"
		}
		if p.State != MonitoringActive {
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO hostname_monitoring (hostname, state, note, started_at, resume_at) VALUES (?, ?, ?, ?, ?)`,
				host, p.State, p.Note, toUnix(now), toUnix(p.ResumeAt)); err != nil {
				return fmt.Errorf("store: start monitoring period: %w", err)
			}
			message = "Checks switched off"
			if p.State == MonitoringDisabled {
				message = "Service marked as disabled: no checks, findings or notifications"
			}
			if !p.ResumeAt.IsZero() {
				message += ", until " + p.ResumeAt.Format("2006-01-02")
			}
			if p.Note != "" {
				message += " (" + p.Note + ")"
			}
		}
		return insertEvents(ctx, tx, []Event{{
			Timestamp: now, Kind: EventMonitoring, TunnelID: tunnelID, Hostname: host,
			FromState: current, ToState: p.State, Message: message,
		}})
	})
}

// ResumeDueMonitoring ends the periods whose end date has come.
func (s *Store) ResumeDueMonitoring(ctx context.Context, now time.Time) error {
	return s.withTx(ctx, func(tx *sql.Tx) error { return resumeDue(ctx, tx, now) })
}

func resumeDue(ctx context.Context, tx *sql.Tx, now time.Time) error {
	open, published, err := openMonitoring(ctx, tx)
	if err != nil {
		return err
	}
	for _, p := range open {
		end, ended := p.End(now)
		if !ended {
			continue
		}
		tunnelID, err := monitoredIn(ctx, tx, p.Hostname, published[p.Hostname])
		if err != nil {
			return err
		}
		if err := endMonitoring(ctx, tx, p, tunnelID, end, now, "The end date was reached, checks and findings are on again"); err != nil {
			return err
		}
	}
	return nil
}

// monitoredIn picks the tunnel an event about a hostname belongs to: the one it
// was switched off in, if that still publishes it.
func monitoredIn(ctx context.Context, tx *sql.Tx, hostname string, tunnels []string) (string, error) {
	if len(tunnels) == 0 {
		return "", nil
	}
	var last string
	err := tx.QueryRowContext(ctx,
		`SELECT tunnel_id FROM events WHERE kind = ? AND hostname = ? ORDER BY id DESC LIMIT 1`, EventMonitoring, hostname).Scan(&last)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("store: find the last monitoring event: %w", err)
	}
	if slices.Contains(tunnels, last) {
		return last, nil
	}
	return tunnels[0], nil
}

// openMonitoring returns the running periods and the tunnels of every published
// hostname, both in lower case.
func openMonitoring(ctx context.Context, tx *sql.Tx) (open []MonitoringPeriod, published map[string][]string, err error) {
	rows, err := tx.QueryContext(ctx,
		`SELECT hostname, state, resume_at, missing_since FROM hostname_monitoring WHERE ended_at = 0`)
	if err != nil {
		return nil, nil, fmt.Errorf("store: read open monitoring periods: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			p               MonitoringPeriod
			resume, missing int64
		)
		if err := rows.Scan(&p.Hostname, &p.State, &resume, &missing); err != nil {
			return nil, nil, err
		}
		p.ResumeAt, p.MissingSince = fromUnix(resume), fromUnix(missing)
		open = append(open, p)
	}
	if err := rows.Err(); err != nil || len(open) == 0 {
		return nil, nil, err
	}

	hosts, err := tx.QueryContext(ctx, `SELECT hostname, tunnel_id FROM ingress WHERE hostname <> ''`)
	if err != nil {
		return nil, nil, fmt.Errorf("store: read published hostnames: %w", err)
	}
	defer hosts.Close()
	published = map[string][]string{}
	for hosts.Next() {
		var host, tunnelID string
		if err := hosts.Scan(&host, &tunnelID); err != nil {
			return nil, nil, err
		}
		host = strings.ToLower(host)
		published[host] = append(published[host], tunnelID)
	}
	return open, published, hosts.Err()
}

func endMonitoring(ctx context.Context, tx *sql.Tx, p MonitoringPeriod, tunnelID string, end, now time.Time, message string) error {
	if _, err := tx.ExecContext(ctx,
		`UPDATE hostname_monitoring SET ended_at = ? WHERE hostname = ? AND ended_at = 0`, toUnix(end), p.Hostname); err != nil {
		return fmt.Errorf("store: end monitoring period: %w", err)
	}
	return insertEvents(ctx, tx, []Event{{
		Timestamp: now, Kind: EventMonitoring, TunnelID: tunnelID, Hostname: p.Hostname,
		FromState: p.State, ToState: MonitoringActive, Message: message,
	}})
}

const (
	metaMonitoringSeen = "monitoring_reconciled_at"
	// maxUnobserved is the longest pause between two complete polls after which
	// an absence still counts as one.
	maxUnobserved = 24 * time.Hour
)

// ReconcileMonitoring compares the open periods with the stored ingress rules. A
// hostname that is gone keeps its state for the grace period, because a faulty
// answer or a botched deployment looks the same as a removal. Only a complete
// poll may count a hostname as gone, but any poll shows that it is back.
func (s *Store) ReconcileMonitoring(ctx context.Context, complete bool, grace time.Duration, now time.Time) error {
	_, last, err := s.GetMeta(ctx, metaMonitoringSeen)
	if err != nil {
		return fmt.Errorf("store: read last reconciliation: %w", err)
	}
	if complete {
		if err := s.SetMeta(ctx, metaMonitoringSeen, "", now); err != nil {
			return fmt.Errorf("store: note reconciliation: %w", err)
		}
	}
	return s.withTx(ctx, func(tx *sql.Tx) error {
		open, published, err := openMonitoring(ctx, tx)
		if err != nil {
			return err
		}
		for _, p := range open {
			_, there := published[p.Hostname]
			missing := p.MissingSince
			switch {
			case there:
				missing = time.Time{}
			case !complete:
				continue
			case missing.IsZero() || now.Sub(last) > maxUnobserved:
				// Two absences far apart are not one long absence.
				missing = now
			case now.Sub(missing) >= grace:
				if err := endMonitoring(ctx, tx, p, "", missing, now,
					"The hostname is no longer in any tunnel configuration, its monitoring setting was removed"); err != nil {
					return err
				}
				continue
			}
			if missing.Equal(p.MissingSince) {
				continue
			}
			if _, err := tx.ExecContext(ctx,
				`UPDATE hostname_monitoring SET missing_since = ? WHERE hostname = ? AND ended_at = 0`, toUnix(missing), p.Hostname); err != nil {
				return fmt.Errorf("store: note missing hostname: %w", err)
			}
		}
		return nil
	})
}
