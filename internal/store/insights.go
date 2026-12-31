package store

import (
	"context"
	"database/sql"
	"strings"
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
	Payload string
	Digest  string
	// Judged are the fingerprints of the current log messages that were sent.
	Judged       []string
	LogLines     int
	LogPatterns  int
	DataSince    time.Time
	Coverage     float64
	InputTokens  int
	OutputTokens int
}

// maxInsightRuns is how many assessments of a tunnel stay readable.
const maxInsightRuns = 30

// lastGoodRun selects the assessment the page shows. A series of failures must
// not push it out.
const lastGoodRun = `COALESCE((SELECT MAX(id) FROM insight_runs WHERE tunnel_id = ? AND status = 'ok'), 0)`

// AddInsightRun stores an assessment and drops the oldest beyond the limit.
func (s *Store) AddInsightRun(ctx context.Context, r InsightRun) error {
	return s.withTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO insight_runs (tunnel_id, created_at, trigger, model, status, error, assessment,
				recommendations, discarded, payload, digest, log_lines, log_patterns, data_since, coverage,
				input_tokens, output_tokens, judged)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			r.TunnelID, toUnix(r.CreatedAt), r.Trigger, r.Model, r.Status, r.Error, r.Assessment,
			r.Recommendations, r.Discarded, r.Payload, r.Digest, r.LogLines, r.LogPatterns, toUnix(r.DataSince), r.Coverage,
			r.InputTokens, r.OutputTokens, strings.Join(r.Judged, " ")); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx,
			`DELETE FROM insight_runs WHERE tunnel_id = ? AND id NOT IN
				(SELECT id FROM insight_runs WHERE tunnel_id = ? ORDER BY id DESC LIMIT ?)
				AND id <> `+lastGoodRun,
			r.TunnelID, r.TunnelID, maxInsightRuns, r.TunnelID)
		return err
	})
}

// InsightRuns returns the newest assessments of a tunnel, newest first. The last
// one that worked is always among them, even beyond the limit.
func (s *Store) InsightRuns(ctx context.Context, tunnelID string, limit int) ([]InsightRun, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, tunnel_id, created_at, trigger, model, status, error, assessment, recommendations,
			discarded, payload, digest, log_lines, log_patterns, data_since, coverage, input_tokens, output_tokens, judged
		 FROM insight_runs WHERE tunnel_id = ? AND (id IN
			(SELECT id FROM insight_runs WHERE tunnel_id = ? ORDER BY id DESC LIMIT ?) OR id = `+lastGoodRun+`)
		 ORDER BY id DESC`, tunnelID, tunnelID, limit, tunnelID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []InsightRun
	for rows.Next() {
		var (
			r              InsightRun
			created, since int64
			judged         string
		)
		if err := rows.Scan(&r.ID, &r.TunnelID, &created, &r.Trigger, &r.Model, &r.Status, &r.Error, &r.Assessment,
			&r.Recommendations, &r.Discarded, &r.Payload, &r.Digest, &r.LogLines, &r.LogPatterns, &since, &r.Coverage,
			&r.InputTokens, &r.OutputTokens, &judged); err != nil {
			return nil, err
		}
		r.Judged = strings.Fields(judged)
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

// ReserveInsightRun counts a request to the model unless the day already has as
// many as allowed. Counting before the request keeps the limit even if the
// process dies in between.
func (s *Store) ReserveInsightRun(ctx context.Context, day string, limit int) (bool, error) {
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO insight_days (day, runs) VALUES (?, 1)
		 ON CONFLICT(day) DO UPDATE SET runs = runs + 1 WHERE runs < ?`, day, limit)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// InsightRunsOn returns how many requests were counted for a day.
func (s *Store) InsightRunsOn(ctx context.Context, day string) (int, error) {
	var runs int
	err := s.db.QueryRowContext(ctx,
		`SELECT COALESCE((SELECT runs FROM insight_days WHERE day = ?), 0)`, day).Scan(&runs)
	return runs, err
}
