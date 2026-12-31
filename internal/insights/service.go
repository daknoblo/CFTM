package insights

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/daknoblo/CFTM/internal/ai"
	"github.com/daknoblo/CFTM/internal/collector"
	"github.com/daknoblo/CFTM/internal/store"
	"github.com/daknoblo/CFTM/internal/tunnellog"
)

const scheduleCheck = 5 * time.Minute

// Triggers of an assessment.
const (
	TriggerManual   = "manual"
	TriggerSchedule = "schedule"
)

// Reasons nothing was sent.
var (
	ErrNotReady    = errors.New("no AI service is configured")
	ErrRunning     = errors.New("an assessment of this tunnel is already running")
	ErrNothing     = errors.New("there is nothing to assess: no log messages, findings or failed checks")
	ErrNothingNew  = errors.New("nothing has changed since the last assessment")
	ErrBudget      = errors.New("the monthly cost limit does not allow another assessment")
	ErrUnknown     = errors.New("unknown tunnel")
	errUnavailable = errors.New("not running")
)

// Config controls assessments.
type Config struct {
	// Interval between scheduled assessments, 0 for none.
	Interval time.Duration
	// MonthlyBudget and the prices per million tokens share one currency.
	MonthlyBudget, PriceInput, PriceOutput float64
	SendHostnames                          bool
	// LogRetention is the age beyond which log patterns are ignored.
	LogRetention time.Duration
}

// Source supplies what the web server derives anyway.
type Source interface {
	// OpenFindings returns the findings of a tunnel that are not muted.
	OpenFindings(ctx context.Context, tunnelID string) ([]collector.Finding, error)
	LatestRelease(ctx context.Context) string
}

// Service assesses tunnels, one after the other.
type Service struct {
	ai    *ai.Client
	store *store.Store
	cfg   Config
	log   *slog.Logger
	// logs is nil when recording is off.
	logs *tunnellog.Recorder

	jobs chan job

	mu      sync.Mutex
	source  Source
	running map[string]bool
	notes   map[string]Note
}

type job struct{ tunnelID, trigger string }

// Note is why the last attempt for a tunnel sent nothing.
type Note struct {
	Text string
	At   time.Time
}

// New returns a Service. logs may be nil.
func New(client *ai.Client, st *store.Store, logs *tunnellog.Recorder, cfg Config, log *slog.Logger) *Service {
	return &Service{ai: client, store: st, logs: logs, cfg: cfg, log: log,
		jobs: make(chan job, 64), running: map[string]bool{}, notes: map[string]Note{}}
}

// SetSource connects the service to the findings. It must be called before use.
func (s *Service) SetSource(source Source) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.source = source
}

// AI returns the client, for what the page says about it.
func (s *Service) AI() *ai.Client { return s.ai }

// Config returns the settings in effect.
func (s *Service) Config() Config { return s.cfg }

// Running reports whether an assessment of the tunnel is queued or running.
func (s *Service) Running(tunnelID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.running[tunnelID]
}

// LastNote returns why the last attempt sent nothing.
func (s *Service) LastNote(tunnelID string) Note {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.notes[tunnelID]
}

// Start queues an assessment and returns at once.
func (s *Service) Start(tunnelID, trigger string) error {
	if !s.ai.Ready() {
		return ErrNotReady
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running[tunnelID] {
		return ErrRunning
	}
	select {
	case s.jobs <- job{tunnelID, trigger}:
		s.running[tunnelID] = true
		delete(s.notes, tunnelID)
		return nil
	default:
		return errUnavailable
	}
}

// Run works through the queue until the context is canceled.
func (s *Service) Run(ctx context.Context) {
	var tick <-chan time.Time
	if s.cfg.Interval > 0 && s.ai.Ready() {
		// Looking often and comparing with the last run lets the schedule survive
		// restarts. Looking costs nothing.
		ticker := time.NewTicker(min(s.cfg.Interval, scheduleCheck))
		defer ticker.Stop()
		tick = ticker.C
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick:
			s.schedule(ctx)
		case j := <-s.jobs:
			err := s.Assess(ctx, j.tunnelID, j.trigger, time.Now())
			s.mu.Lock()
			delete(s.running, j.tunnelID)
			if err != nil && (j.trigger == TriggerManual || errors.Is(err, ErrBudget)) {
				s.notes[j.tunnelID] = Note{Text: err.Error(), At: time.Now()}
			}
			s.mu.Unlock()
			if err != nil {
				s.log.Debug("assessment not made", "tunnel", j.tunnelID, "trigger", j.trigger, "reason", err)
			}
		}
	}
}

// schedule queues the tunnels whose last assessment is older than the interval.
func (s *Service) schedule(ctx context.Context) {
	tunnels, err := s.store.Tunnels(ctx)
	if err != nil {
		s.log.Warn("reading tunnels for the assessment failed", "err", err)
		return
	}
	for _, t := range tunnels {
		runs, err := s.store.InsightRuns(ctx, t.ID, 1)
		if err != nil {
			s.log.Warn("reading the last assessment failed", "tunnel", t.ID, "err", err)
			continue
		}
		if len(runs) == 1 && time.Since(runs[0].CreatedAt) < s.cfg.Interval {
			continue
		}
		if err := s.Start(t.ID, TriggerSchedule); err != nil {
			s.log.Debug("scheduled assessment skipped", "tunnel", t.ID, "reason", err)
		}
	}
}

// Facts gathers what would be sent for a tunnel right now.
func (s *Service) Facts(ctx context.Context, tunnelID string) (Facts, error) {
	in, err := s.gather(ctx, tunnelID, time.Now())
	if err != nil {
		return Facts{}, err
	}
	return Build(in), nil
}

func (s *Service) gather(ctx context.Context, tunnelID string, now time.Time) (Input, error) {
	in := Input{Now: now, SendHostnames: s.cfg.SendHostnames, LogsEnabled: s.logs != nil}
	var found bool
	var err error
	if in.Tunnel, found, err = s.store.Tunnel(ctx, tunnelID); err != nil {
		return in, err
	}
	if !found {
		return in, ErrUnknown
	}
	if in.Connectors, err = s.store.Connectors(ctx, tunnelID); err != nil {
		return in, err
	}
	if in.Ingress, err = s.store.Ingress(ctx, tunnelID); err != nil {
		return in, err
	}
	since := now.Add(-Window)
	if in.Uptime, err = s.store.UptimeFor(ctx, tunnelID, Window, now); err != nil {
		return in, err
	}
	if in.Patterns, err = s.store.LogPatterns(ctx, tunnelID, since); err != nil {
		return in, err
	}
	in.Patterns = slices.DeleteFunc(in.Patterns, func(p store.LogPattern) bool {
		return s.cfg.LogRetention > 0 && now.Sub(p.LastSeen) > s.cfg.LogRetention
	})
	sessions, err := s.store.LogSessions(ctx, tunnelID, since)
	if err != nil {
		return in, err
	}
	in.Coverage = tunnellog.CoverageOf(sessions, in.Connectors, since, now)

	seen := map[string]bool{}
	for _, r := range in.Ingress {
		if r.Hostname == "" || seen[r.Hostname] {
			continue
		}
		seen[r.Hostname] = true
		history, err := s.store.ProbeHistory(ctx, r.Hostname, since, now)
		if err != nil {
			return in, err
		}
		if summary, ok := SummarizeProbes(r.Hostname, history); ok {
			in.Probes = append(in.Probes, summary)
		}
	}

	s.mu.Lock()
	source := s.source
	s.mu.Unlock()
	if source != nil {
		in.LatestRelease = source.LatestRelease(ctx)
		if in.Findings, err = source.OpenFindings(ctx, tunnelID); err != nil {
			return in, err
		}
	}
	return in, nil
}

// Assess sends one request and stores the outcome. An error means that nothing
// was sent; a request that failed is stored as a failed assessment.
func (s *Service) Assess(ctx context.Context, tunnelID, trigger string, now time.Time) error {
	in, err := s.gather(ctx, tunnelID, now)
	if err != nil {
		return err
	}
	facts := Build(in)
	if facts.Empty() {
		return ErrNothing
	}
	digest := facts.Digest + "/" + s.ai.Configured()
	previous, err := s.store.InsightRuns(ctx, tunnelID, 1)
	if err != nil {
		return err
	}
	// After a failure the same data may be sent again by hand, but not on
	// schedule: a permanent error must not cost money every time.
	if len(previous) == 1 && previous[0].Digest == digest &&
		(previous[0].Status == store.InsightOK || trigger == TriggerSchedule) {
		return ErrNothingNew
	}

	month := in.Now.UTC().Format("2006-01")
	reserved := s.worstCase(facts)
	ok, err := s.store.ReserveSpending(ctx, month, reserved, micros(s.cfg.MonthlyBudget))
	if err != nil {
		return err
	}
	if !ok {
		return ErrBudget
	}

	answer, askErr := s.ai.Ask(ctx, ai.Question{System: systemPrompt, User: facts.Payload, Schema: answerSchema()})

	// What was spent is spent, even if CFTM is being stopped.
	ctx = context.WithoutCancel(ctx)
	cost := reserved
	switch {
	case answer.Metered:
		cost = s.cost(answer.InputTokens, answer.OutputTokens)
	case askErr != nil && !errors.Is(askErr, ai.ErrMaybeBilled):
		cost = 0
	}
	if err := s.store.AdjustSpending(ctx, month, cost-reserved); err != nil {
		s.log.Error("booking the cost of an assessment failed", "err", err)
	}

	run := store.InsightRun{
		TunnelID: tunnelID, CreatedAt: in.Now, Trigger: trigger, Model: answer.Model, Status: store.InsightOK,
		Payload: facts.Payload, Digest: digest, LogLines: facts.Lines, LogPatterns: facts.Patterns,
		DataSince: facts.Since, Coverage: in.Coverage.Share,
		InputTokens: answer.InputTokens, OutputTokens: answer.OutputTokens, CostMicros: cost,
	}
	if askErr != nil {
		run.Status, run.Error = store.InsightFailed, describe(askErr)
		s.log.Warn("assessment failed", "tunnel", tunnelID, "model", answer.Model, "reason", run.Error)
		return s.store.AddInsightRun(ctx, run)
	}
	result, err := Check(answer.Text, facts)
	if err != nil {
		// The answer itself is not logged: it is as untrusted as the logs.
		run.Status, run.Error = store.InsightFailed, err.Error()
		return s.store.AddInsightRun(ctx, run)
	}
	encoded, err := json.Marshal(result.Recommendations)
	if err != nil {
		return err
	}
	run.Assessment, run.Recommendations, run.Discarded = result.Assessment, string(encoded), result.Discarded
	return s.store.AddInsightRun(ctx, run)
}

// describe drops the marker that is only meant for the accounting.
func describe(err error) string {
	return strings.ReplaceAll(strings.ReplaceAll(err.Error(), "\n"+ai.ErrMaybeBilled.Error(), ""), "\n", "; ")
}

// Decode reads the recommendations of a stored assessment.
func Decode(run store.InsightRun) []Recommendation {
	var out []Recommendation
	if run.Recommendations == "" || json.Unmarshal([]byte(run.Recommendations), &out) != nil {
		return nil
	}
	return out
}

// Estimate returns the largest amount one assessment of the facts can cost.
func (s *Service) Estimate(facts Facts) float64 { return float64(s.worstCase(facts)) / 1e6 }

// worstCase assumes two bytes per input token, which JSON does not reach, and an
// answer that uses the whole limit.
func (s *Service) worstCase(facts Facts) int64 {
	schema, _ := json.Marshal(answerSchema())
	return s.cost((len(systemPrompt)+len(schema)+len(facts.Payload))/2, s.ai.MaxOutputTokens())
}

// cost is in millionths of the currency, which prices per million tokens make
// the number of tokens times the price.
func (s *Service) cost(input, output int) int64 {
	return int64(math.Ceil(float64(input)*s.cfg.PriceInput + float64(output)*s.cfg.PriceOutput))
}

func micros(amount float64) int64 { return int64(math.Round(amount * 1e6)) }

// Budget is what was spent this month.
type Budget struct {
	Spent, Limit float64
	Runs         int
}

// Budget returns the spending of the current month.
func (s *Service) Budget(ctx context.Context) (Budget, error) {
	spent, runs, err := s.store.Spending(ctx, time.Now().UTC().Format("2006-01"))
	if err != nil {
		return Budget{}, fmt.Errorf("reading the spending: %w", err)
	}
	return Budget{Spent: float64(spent) / 1e6, Limit: s.cfg.MonthlyBudget, Runs: runs}, nil
}
