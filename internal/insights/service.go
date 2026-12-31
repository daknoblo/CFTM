package insights

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/daknoblo/CFTM/internal/ai"
	"github.com/daknoblo/CFTM/internal/collector"
	"github.com/daknoblo/CFTM/internal/store"
	"github.com/daknoblo/CFTM/internal/tunnellog"
)

const (
	scheduleCheck = 5 * time.Minute
	// After a failure the next attempt waits this long, then twice as long each
	// time up to the longest.
	firstRetry   = 15 * time.Minute
	longestRetry = 24 * time.Hour
	// repeatByHand is how long the button refuses to send the same data again.
	repeatByHand = time.Hour
	// countedFailures is how many failures in a row it takes to get there.
	countedFailures = 8
)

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
	ErrDailyLimit  = errors.New("the limit of assessments per day is reached (CFTM_AI_MAX_PER_DAY), more are possible after midnight UTC")
	ErrNoSchedule  = errors.New("assessments only start by hand")
	ErrNotCovered  = errors.New("the logs of this tunnel are not recorded")
	ErrNotRecorded = errors.New("nothing was recorded yet")
	ErrUnknown     = errors.New("unknown tunnel")
	errUnavailable = errors.New("not running")
)

// Config controls assessments.
type Config struct {
	// Interval between two assessments, 0 for none on schedule.
	Interval time.Duration
	// MaxPerDay stops a loop that nobody notices.
	MaxPerDay     int
	SendHostnames bool
	// LogRetention is the age beyond which log patterns are ignored.
	LogRetention time.Duration
}

// Source supplies what the web server derives anyway.
type Source interface {
	// OpenFindings returns the findings of a tunnel that are not muted and do not
	// belong to a disabled hostname.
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
	// lastQueued is only used by schedule.
	lastQueued string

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
			if err != nil && (j.trigger == TriggerManual || errors.Is(err, ErrDailyLimit)) {
				s.notes[j.tunnelID] = Note{Text: err.Error(), At: time.Now()}
			}
			s.mu.Unlock()
			if err != nil {
				s.log.Debug("assessment not made", "tunnel", j.tunnelID, "trigger", j.trigger, "reason", err)
			}
		}
	}
}

// schedule queues the tunnels that are due.
func (s *Service) schedule(ctx context.Context) {
	tunnels, err := s.store.Tunnels(ctx)
	if err != nil {
		s.log.Warn("reading tunnels for the assessment failed", "err", err)
		return
	}
	// Go on where the last round stopped, or the first tunnels would fill the queue
	// every time.
	if i := slices.IndexFunc(tunnels, func(t store.Tunnel) bool { return t.ID == s.lastQueued }); i >= 0 {
		tunnels = slices.Concat(tunnels[i+1:], tunnels[:i+1])
	}
	for _, t := range tunnels {
		at, err := s.Next(ctx, t)
		if err != nil {
			s.log.Debug("no assessment scheduled", "tunnel", t.ID, "reason", err)
			continue
		}
		if at.After(time.Now()) {
			continue
		}
		if err := s.Start(t.ID, TriggerSchedule); err != nil {
			s.log.Debug("scheduled assessment skipped", "tunnel", t.ID, "reason", err)
			if errors.Is(err, errUnavailable) {
				return
			}
			continue
		}
		s.lastQueued = t.ID
	}
}

// Next returns from when on a tunnel is assessed again, if there is something new
// by then. It only looks at what is stored, so a restart changes nothing. The
// error says why there is no such time.
func (s *Service) Next(ctx context.Context, t store.Tunnel) (time.Time, error) {
	if s.cfg.Interval == 0 {
		return time.Time{}, ErrNoSchedule
	}
	if s.logs != nil && !s.logs.Covers(t.Name) {
		return time.Time{}, ErrNotCovered
	}
	runs, err := s.store.InsightRuns(ctx, t.ID, countedFailures)
	if err != nil {
		return time.Time{}, err
	}
	if len(runs) == 0 {
		if s.logs == nil {
			return time.Time{}, nil
		}
		recording, err := s.store.LogRecording(ctx, t.ID, s.logs.Config().Session/2)
		if err == nil && recording.Completed.IsZero() {
			err = ErrNotRecorded
		}
		return recording.Completed, err
	}
	if runs[0].CreatedAt.After(time.Now().Add(time.Hour)) {
		// The clock was wrong. Waiting for that time could take years.
		return time.Time{}, nil
	}
	failures := 0
	for _, run := range runs {
		if run.Status == store.InsightOK {
			break
		}
		failures++
	}
	if failures == 0 {
		return runs[0].CreatedAt.Add(s.cfg.Interval), nil
	}
	return runs[0].CreatedAt.Add(min(firstRetry<<(failures-1), longestRetry)), nil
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
	if s.logs != nil {
		in.PlannedShare = s.logs.Config().PlannedShare()
	}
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
	monitoring, err := s.store.Monitoring(ctx)
	if err != nil {
		return in, err
	}
	monitoring.ForgetBreaks(in.Patterns, now)
	disabled := func(hostname string) bool { return monitoring.Disabled(hostname, now) }
	in.Patterns = slices.DeleteFunc(in.Patterns, func(p store.LogPattern) bool {
		return tunnellog.OnlyDisabled(p, in.Ingress, disabled)
	})
	in.Ingress = slices.DeleteFunc(in.Ingress, func(r store.IngressRule) bool {
		if disabled(r.Hostname) {
			in.Disabled = append(in.Disabled, r)
			return true
		}
		return false
	})
	reach := since
	if s.logs != nil {
		reach = since.Add(-s.logs.Config().LongestPause())
	}
	sessions, err := s.store.LogSessions(ctx, tunnelID, reach)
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
		// Results from before a break say nothing about now.
		valid, active := monitoring.ValidSince(r.Hostname, now)
		if !active {
			continue
		}
		resumed := valid.After(since)
		if !resumed {
			valid = since
		}
		history, err := s.store.ProbeHistory(ctx, r.Hostname, valid, now)
		if err != nil {
			return in, err
		}
		if summary, ok := SummarizeProbes(r.Hostname, history); ok {
			summary.Resumed = resumed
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
	digest := facts.Digest + "/" + s.ai.Configured()
	previous, err := s.store.InsightRuns(ctx, tunnelID, 1)
	if err != nil {
		return err
	}
	if facts.Empty() {
		// Without this the last assessment, or a failure, would stay up for good.
		if len(previous) == 0 || previous[0].Status == store.InsightOK && previous[0].Model == "" {
			return ErrNothing
		}
		return s.store.AddInsightRun(ctx, store.InsightRun{
			TunnelID: tunnelID, CreatedAt: in.Now, Trigger: trigger, Status: store.InsightOK, Digest: digest,
			DataSince: facts.Since, Coverage: in.Coverage.Share,
			Assessment: "Nothing stands out: no log messages, findings or failed checks are left.",
		})
	}
	// After a failure the same data may be sent again. By hand it also may after a
	// while: that a message did not come back is worth asking about.
	if len(previous) > 0 && previous[0].Digest == digest && previous[0].Status == store.InsightOK &&
		(trigger != TriggerManual || now.Sub(previous[0].CreatedAt) < repeatByHand) {
		return ErrNothingNew
	}

	ok, err := s.store.ReserveInsightRun(ctx, today(in.Now), s.cfg.MaxPerDay)
	if err != nil {
		return err
	}
	if !ok {
		return ErrDailyLimit
	}

	answer, askErr := s.ai.Ask(ctx, ai.Question{System: systemPrompt, User: facts.Payload, Schema: answerSchema()})

	// The outcome is worth keeping even if CFTM is being stopped.
	ctx = context.WithoutCancel(ctx)

	run := store.InsightRun{
		TunnelID: tunnelID, CreatedAt: in.Now, Trigger: trigger, Model: answer.Model, Status: store.InsightOK,
		Payload: facts.Payload, Digest: digest, Judged: facts.Judged, LogLines: facts.Lines, LogPatterns: facts.Patterns,
		DataSince: facts.Since, Coverage: in.Coverage.Share,
		InputTokens: answer.InputTokens, OutputTokens: answer.OutputTokens,
	}
	if askErr != nil {
		run.Status, run.Error = store.InsightFailed, askErr.Error()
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

// Decode reads the recommendations of a stored assessment.
func Decode(run store.InsightRun) []Recommendation {
	var out []Recommendation
	if run.Recommendations == "" || json.Unmarshal([]byte(run.Recommendations), &out) != nil {
		return nil
	}
	return out
}

func today(now time.Time) string { return now.UTC().Format(time.DateOnly) }

// LimitReached reports whether today's assessments are used up.
func (s *Service) LimitReached(ctx context.Context) (bool, error) {
	runs, err := s.store.InsightRunsOn(ctx, today(time.Now()))
	return runs >= s.cfg.MaxPerDay, err
}
