package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// Outcomes of an assessment.
const (
	InsightOK     = "ok"
	InsightFailed = "failed"
)

// InsightRun is one AI assessment of a tunnel.
type InsightRun struct {
	ID         int64
	TunnelID   string
	CreatedAt  time.Time
	Trigger    string
	Model      string
	Status     string
	Error      string
	Assessment string
	// Recommendations is JSON written by the insights package.
	Recommendations string
	// Discarded counts recommendations that did not pass the checks.
	Discarded int
	// Payload is exactly what was sent, Digest identifies its content.
	Payload      string
	Digest       string
	LogLines     int
	LogPatterns  int
	DataSince    time.Time
	Coverage     float64
	InputTokens  int
	OutputTokens int
	CostMicros   int64
}

// maxInsightRuns is how many assessments of a tunnel stay readable.
const maxInsightRuns = 30

// AddInsightRun stores an assessment and drops the oldest beyond the limit.
func (s *Store) AddInsightRun(ctx context.Context, r InsightRun) error {
	return s.withTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO insight_runs (tunnel_id, created_at, trigger, model, status, error, assessment,
				recommendations, discarded, payload, digest, log_lines, log_patterns, data_since, coverage,
				input_tokens, output_tokens, cost_micros)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			r.TunnelID, toUnix(r.CreatedAt), r.Trigger, r.Model, r.Status, r.Error, r.Assessment,
			r.Recommendations, r.Discarded, r.Payload, r.Digest, r.LogLines, r.LogPatterns, toUnix(r.DataSince), r.Coverage,
			r.InputTokens, r.OutputTokens, r.CostMicros); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx,
			`DELETE FROM insight_runs WHERE tunnel_id = ? AND id NOT IN
				(SELECT id FROM insight_runs WHERE tunnel_id = ? ORDER BY id DESC LIMIT ?)`,
			r.TunnelID, r.TunnelID, maxInsightRuns)
		return err
	})
}

// InsightRuns returns the assessments of a tunnel, newest first.
func (s *Store) InsightRuns(ctx context.Context, tunnelID string, limit int) ([]InsightRun, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, tunnel_id, created_at, trigger, model, status, error, assessment, recommendations,
			discarded, payload, digest, log_lines, log_patterns, data_since, coverage, input_tokens, output_tokens, cost_micros
		 FROM insight_runs WHERE tunnel_id = ? ORDER BY id DESC LIMIT ?`, tunnelID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []InsightRun
	for rows.Next() {
		var (
			r              InsightRun
			created, since int64
		)
		if err := rows.Scan(&r.ID, &r.TunnelID, &created, &r.Trigger, &r.Model, &r.Status, &r.Error, &r.Assessment,
			&r.Recommendations, &r.Discarded, &r.Payload, &r.Digest, &r.LogLines, &r.LogPatterns, &since, &r.Coverage,
			&r.InputTokens, &r.OutputTokens, &r.CostMicros); err != nil {
			return nil, err
		}
		r.CreatedAt, r.DataSince = fromUnix(created), fromUnix(since)
		out = append(out, r)
	}
	return out, rows.Err()
}

// LatestInsightID returns the newest assessment of a tunnel, 0 without one.
func (s *Store) LatestInsightID(ctx context.Context, tunnelID string) (int64, error) {
	var id int64
	err := s.db.QueryRowContext(ctx,
		`SELECT COALESCE(MAX(id), 0) FROM insight_runs WHERE tunnel_id = ?`, tunnelID).Scan(&id)
	return id, err
}

// ReserveSpending books an amount for the month unless that would exceed the
// limit. Booking before the request keeps the limit even if the process dies in
// between.
func (s *Store) ReserveSpending(ctx context.Context, month string, micros, limit int64) (bool, error) {
	ok := false
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO insight_spending (month) VALUES (?) ON CONFLICT(month) DO NOTHING`, month); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx,
			`UPDATE insight_spending SET runs = runs + 1, cost_micros = cost_micros + ?
			 WHERE month = ? AND cost_micros + ? <= ?`, micros, month, micros, limit)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		ok = n == 1
		return err
	})
	return ok, err
}

// AdjustSpending corrects a reservation once the real amount is known.
func (s *Store) AdjustSpending(ctx context.Context, month string, delta int64) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE insight_spending SET cost_micros = MAX(cost_micros + ?, 0) WHERE month = ?`, delta, month)
	return err
}

// Spending returns what was booked in a month.
func (s *Store) Spending(ctx context.Context, month string) (micros int64, runs int, err error) {
	err = s.db.QueryRowContext(ctx,
		`SELECT cost_micros, runs FROM insight_spending WHERE month = ?`, month).Scan(&micros, &runs)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, 0, nil
	}
	return micros, runs, err
}
