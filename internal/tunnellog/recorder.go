package tunnellog

import (
	"context"
	"errors"
	"hash/fnv"
	"log/slog"
	"math/rand/v2"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/daknoblo/CFTM/internal/cloudflare"
	"github.com/daknoblo/CFTM/internal/store"
)

// metaAlive says when recording was last known to run.
const metaAlive = "log_recorder_alive"

// errGone ends the work for a connector that is no longer registered.
var errGone = errors.New("connector disappeared")

// MaxSession stays below the hour after which Cloudflare ends a log session.
const MaxSession = 55 * time.Minute

const (
	// maxStreams bounds the sessions open at the same time.
	maxStreams = 10
	// maxOpens is the share of the common API quota recording may use: one token
	// request per session.
	maxOpens       = 20
	maxOpensWindow = 5 * time.Minute
)

// Reasons a session ended or could not start, as shown to the operator.
const (
	reasonPlanned    = "planned pause between two sessions"
	reasonNotRunning = "CFTM was not running or not recording"
	reasonStarting   = "recording was about to start"
	reasonGone       = "the connector disappeared"
	reasonTaken      = "another log viewer took over the session"
	reasonBusy       = "another log viewer is using the only session cloudflared offers"
	reasonLost       = "the connection was lost"
	reasonNoneOnline = "no cloudflared could be reached"
	reasonForbidden  = "the API token may not stream logs"
	reasonBudget     = "the Cloudflare API budget is used up"
	reasonFailed     = "the log stream could not be opened"
)

// States of a connector's recording.
const (
	StateStarting  = "starting"
	StateRecording = "recording"
	StatePaused    = "paused"
	StateWaiting   = "waiting"
	StateForbidden = "forbidden"
)

// Config controls recording.
type Config struct {
	Level string
	// Session is how long one session lasts, Pause the time between two. While
	// a session is open, cloudflared keeps a processor core busy (see
	// docs/tunnel-insights.md), which is why recording pauses by default.
	Session, Pause time.Duration
	// Tunnels limits recording to these tunnel names, lowercase. Empty means all.
	Tunnels []string
	// RetentionDays is shown on the page. The collector does the pruning.
	RetentionDays int
	MaxPatterns   int
}

// Status is the state of recording one connector.
type Status struct {
	TunnelID    string
	ConnectorID string
	State       string
	Detail      string
	Since       time.Time
	NextAt      time.Time
}

type target struct{ tunnelID, connectorID string }

// Recorder keeps a log session open for every connector and stores what it says
// as patterns.
type Recorder struct {
	cf    *cloudflare.Client
	store *store.Store
	cfg   Config
	log   *slog.Logger
	// observe reports whether the token was allowed to open a stream.
	observe func(ctx context.Context, err error)

	timing timing
	slots  chan struct{}

	mu     sync.Mutex
	status map[target]Status
	opens  []time.Time
}

type timing struct {
	reconcile, flush       time.Duration
	backoffMin, backoffMax time.Duration
	forbidden, yield       time.Duration
	budget, stable         time.Duration
}

var defaultTiming = timing{
	reconcile: 30 * time.Second, flush: 10 * time.Second,
	backoffMin: 30 * time.Second, backoffMax: 15 * time.Minute,
	// A permission does not appear by itself; the check is for a token that was
	// changed in place.
	forbidden: time.Hour,
	// Somebody is watching the log by hand. Leave them alone for a while.
	yield:  5 * time.Minute,
	budget: 5 * time.Minute, stable: time.Minute,
}

// NewRecorder returns a Recorder. The client must have been created with log
// streaming enabled. observe may be nil.
func NewRecorder(cf *cloudflare.Client, st *store.Store, cfg Config, observe func(context.Context, error), log *slog.Logger) *Recorder {
	if observe == nil {
		observe = func(context.Context, error) {}
	}
	cfg.Session = min(cfg.Session, MaxSession)
	return &Recorder{
		cf: cf, store: st, cfg: cfg, log: log, observe: observe, timing: defaultTiming,
		slots: make(chan struct{}, maxStreams), status: map[target]Status{},
	}
}

// Config returns the settings in effect.
func (r *Recorder) Config() Config { return r.cfg }

// Covers reports whether a tunnel is recorded at all.
func (r *Recorder) Covers(tunnelName string) bool {
	return len(r.cfg.Tunnels) == 0 || slices.Contains(r.cfg.Tunnels, strings.ToLower(tunnelName))
}

// Status returns the recording state of the connectors of a tunnel.
func (r *Recorder) Status(tunnelID string) []Status {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []Status
	for t, s := range r.status {
		if t.tunnelID == tunnelID {
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ConnectorID < out[j].ConnectorID })
	return out
}

// Forbidden reports whether the token was refused on the last attempt.
func (r *Recorder) Forbidden() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range r.status {
		if s.State == StateForbidden {
			return true
		}
	}
	return false
}

func (r *Recorder) setStatus(t target, state, detail string, next time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.status[t] = Status{TunnelID: t.tunnelID, ConnectorID: t.connectorID, State: state, Detail: detail, Since: time.Now(), NextAt: next}
}

// Run records until the context is canceled.
func (r *Recorder) Run(ctx context.Context) {
	r.markDowntime(ctx)

	var wg sync.WaitGroup
	defer wg.Wait()
	workers := map[target]context.CancelCauseFunc{}

	ticker := time.NewTicker(r.timing.reconcile)
	defer ticker.Stop()
	for {
		if err := r.store.SetMeta(ctx, metaAlive, "", time.Now()); err != nil && ctx.Err() == nil {
			r.log.Warn("noting that logs are recorded failed", "err", err)
		}

		wanted, err := r.targets(ctx)
		if err != nil {
			r.log.Warn("reading connectors for log recording failed", "err", err)
		} else {
			for t, cancel := range workers {
				if !wanted[t] {
					cancel(errGone)
					delete(workers, t)
				}
			}
			for t := range wanted {
				if _, running := workers[t]; running {
					continue
				}
				workerCtx, cancel := context.WithCancelCause(ctx)
				workers[t] = cancel
				r.setStatus(t, StateStarting, "", time.Time{})
				wg.Add(1)
				go func() {
					defer wg.Done()
					r.work(workerCtx, t)
					if errors.Is(context.Cause(workerCtx), errGone) {
						r.mark(ctx, t, time.Now(), reasonGone)
					}
					r.mu.Lock()
					delete(r.status, t)
					r.mu.Unlock()
				}()
			}
		}

		select {
		case <-ctx.Done():
			for _, cancel := range workers {
				cancel(nil)
			}
			return
		case <-ticker.C:
		}
	}
}

// markDowntime notes when a previous process stopped recording, so the time since
// is not taken for a planned pause.
func (r *Recorder) markDowntime(ctx context.Context) {
	if err := r.store.CloseOpenLogSessions(ctx, reasonNotRunning); err != nil {
		r.log.Warn("closing old log sessions failed", "err", err)
	}
	_, alive, err := r.store.GetMeta(ctx, metaAlive)
	if err != nil || alive.IsZero() {
		return
	}
	targets, err := r.targets(ctx)
	if err != nil {
		return
	}
	for t := range targets {
		r.mark(ctx, t, alive, reasonNotRunning)
	}
}

// mark notes why a connector is not recorded from a moment on.
func (r *Recorder) mark(ctx context.Context, t target, at time.Time, reason string) {
	if _, err := r.store.StartLogSession(context.WithoutCancel(ctx), store.LogSession{
		TunnelID: t.tunnelID, ConnectorID: t.connectorID, StartedAt: at, EndedAt: at, EndReason: reason,
	}); err != nil {
		r.log.Warn("noting a gap in the tunnel log failed", "tunnel", t.tunnelID, "err", err)
	}
}

func (r *Recorder) targets(ctx context.Context) (map[target]bool, error) {
	tunnels, err := r.store.Tunnels(ctx)
	if err != nil {
		return nil, err
	}
	covered := map[string]bool{}
	for _, t := range tunnels {
		covered[t.ID] = r.Covers(t.Name)
	}
	connectors, err := r.store.Connectors(ctx, "")
	if err != nil {
		return nil, err
	}
	out := map[target]bool{}
	for _, c := range connectors {
		if covered[c.TunnelID] {
			out[target{c.TunnelID, c.ID}] = true
		}
	}
	return out, nil
}

// work runs session after session for one connector.
func (r *Recorder) work(ctx context.Context, t target) {
	failures := 0
	// From here on the connector is known to run, even if no slot is free for it.
	r.mark(ctx, t, time.Now(), reasonStarting)
	for {
		select {
		case r.slots <- struct{}{}:
		case <-ctx.Done():
			return
		}
		started := time.Now()
		reason, err := r.session(ctx, t)
		<-r.slots
		if ctx.Err() != nil {
			return
		}
		if err == nil || time.Since(started) >= r.timing.stable {
			failures = 0
		}

		state, wait := r.next(err, failures)
		if err == nil {
			wait = r.untilWindow(t.tunnelID, time.Now(), wait)
		}
		if state == StateWaiting {
			failures++
			r.log.Info("tunnel log recording interrupted", "tunnel", t.tunnelID, "reason", reason, "retryIn", wait.String())
		}
		r.setStatus(t, state, reason, time.Now().Add(wait))
		if !sleep(ctx, wait) {
			return
		}
	}
}

// window returns the recording window of a tunnel around a moment. All connectors
// of a tunnel share it: only what is recorded at the same time is complete.
// Tunnels take turns, so the load is spread.
func (r *Recorder) window(tunnelID string, at time.Time) (from, next time.Time) {
	cycle := r.cfg.Session + r.cfg.Pause
	h := fnv.New32a()
	_, _ = h.Write([]byte(tunnelID))
	offset := time.Duration(h.Sum32()) * time.Millisecond % cycle
	from = at.Add(-offset).Truncate(cycle).Add(offset)
	return from, from.Add(cycle)
}

// untilWindow turns a planned pause into the time until the next window.
func (r *Recorder) untilWindow(tunnelID string, now time.Time, pause time.Duration) time.Duration {
	if r.cfg.Pause <= 0 {
		return pause
	}
	_, next := r.window(tunnelID, now)
	return next.Sub(now)
}

// length is how long a session started now lasts. Inside a window it ends with
// the window, outside of one it is a full session that makes up for a lost one.
func (r *Recorder) length(tunnelID string, now time.Time) time.Duration {
	if r.cfg.Pause > 0 {
		from, _ := r.window(tunnelID, now)
		if left := from.Add(r.cfg.Session).Sub(now); left > r.cfg.Session/4 {
			return left
		}
	}
	return r.cfg.Session
}

// next decides how long to wait after a session.
func (r *Recorder) next(err error, failures int) (state string, wait time.Duration) {
	var apiErr *cloudflare.APIError
	var streamErr *cloudflare.StreamError
	switch {
	case err == nil:
		// A second keeps two sessions apart even without a pause.
		return StatePaused, max(r.cfg.Pause, min(time.Second, r.timing.backoffMin))
	case errors.As(err, &apiErr) && apiErr.IsAuth():
		return StateForbidden, r.timing.forbidden
	case errors.Is(err, cloudflare.ErrBudgetGuard), errors.Is(err, errOpens),
		errors.As(err, &apiErr) && apiErr.IsRateLimited():
		return StateWaiting, r.timing.budget
	case errors.As(err, &streamErr) && (streamErr.Busy() || streamErr.EndedNormally()):
		return StateWaiting, r.timing.yield
	}
	wait = min(r.timing.backoffMin<<min(failures, 10), r.timing.backoffMax)
	return StateWaiting, wait + time.Duration(rand.Int64N(int64(wait)/4+1)) //nolint:gosec // G404: retry jitter needs no cryptographic randomness
}

var errOpens = errors.New("too many log sessions were opened")

// mayOpen keeps recording from using more than its share of the API quota.
func (r *Recorder) mayOpen(now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.opens = slices.DeleteFunc(r.opens, func(at time.Time) bool { return now.Sub(at) > maxOpensWindow })
	if len(r.opens) >= maxOpens {
		return false
	}
	r.opens = append(r.opens, now)
	return true
}

func describe(err error) string {
	var apiErr *cloudflare.APIError
	var streamErr *cloudflare.StreamError
	switch {
	case errors.As(err, &apiErr) && apiErr.IsAuth():
		return reasonForbidden
	case errors.Is(err, cloudflare.ErrBudgetGuard), errors.Is(err, errOpens),
		errors.As(err, &apiErr) && apiErr.IsRateLimited():
		return reasonBudget
	case errors.As(err, &streamErr) && streamErr.Busy():
		return reasonBusy
	case errors.As(err, &streamErr) && streamErr.EndedNormally():
		return reasonTaken
	case errors.As(err, &streamErr) && streamErr.NoConnector():
		return reasonNoneOnline
	}
	return reasonFailed
}

// session records one session. It returns nil if the session lasted as planned.
func (r *Recorder) session(ctx context.Context, t target) (reason string, err error) {
	if !r.mayOpen(time.Now()) {
		r.mark(ctx, t, time.Now(), reasonBudget)
		return reasonBudget, errOpens
	}
	stream, err := r.cf.OpenLogStream(ctx, t.tunnelID, t.connectorID, r.cfg.Level)
	if ctx.Err() == nil {
		var refused *cloudflare.StreamError
		if errors.As(err, &refused) {
			// The token was accepted, only the stream was not.
			r.observe(ctx, nil)
		} else {
			r.observe(ctx, err)
		}
	}
	if err != nil {
		r.log.Debug("opening tunnel log failed", "tunnel", t.tunnelID, "err", err)
		if ctx.Err() == nil {
			r.mark(ctx, t, time.Now(), describe(err))
		}
		return describe(err), err
	}
	defer stream.Close()

	// Writing what was received must survive the shutdown.
	saveCtx := context.WithoutCancel(ctx)
	now := time.Now()
	record := store.LogSession{TunnelID: t.tunnelID, ConnectorID: t.connectorID, StartedAt: now, EndedAt: now}
	if record.ID, err = r.store.StartLogSession(saveCtx, record); err != nil {
		return reasonFailed, err
	}
	length := r.length(t.tunnelID, now)
	r.setStatus(t, StateRecording, "", now.Add(length))

	batch := NewBatch(r.rules(ctx, t.tunnelID), r.cfg.MaxPatterns)
	var mu sync.Mutex
	ended := make(chan error, 1)
	go func() {
		for {
			lines, err := stream.Next()
			if err != nil {
				ended <- err
				return
			}
			mu.Lock()
			for _, line := range lines {
				batch.Add(line, time.Now())
			}
			mu.Unlock()
		}
	}()

	save := func(endReason string) {
		rules := r.rules(saveCtx, t.tunnelID)
		mu.Lock()
		patterns := batch.Take()
		record.Lines, record.Bursts = batch.Counts()
		if rules != nil {
			batch.SetRules(rules)
		}
		mu.Unlock()
		record.EndedAt, record.EndReason = time.Now(), endReason
		if endReason == reasonLost {
			record.EndedAt = stream.LastHeard()
		}
		if err := r.store.AddLogPatterns(saveCtx, t.tunnelID, patterns, r.cfg.MaxPatterns); err != nil {
			r.log.Error("writing log patterns failed", "tunnel", t.tunnelID, "err", err)
		}
		if err := r.store.UpdateLogSession(saveCtx, record); err != nil {
			r.log.Error("writing log session failed", "tunnel", t.tunnelID, "err", err)
		}
	}

	finish := func() {
		stream.Close()
		if err := <-ended; err != nil {
			r.log.Debug("tunnel log closed", "tunnel", t.tunnelID, "err", err)
		}
	}

	flush := time.NewTicker(r.timing.flush)
	defer flush.Stop()
	planned := time.NewTimer(length)
	defer planned.Stop()
	for {
		select {
		case <-flush.C:
			save("")
		case <-planned.C:
			finish()
			save(reasonPlanned)
			return reasonPlanned, nil
		case <-ctx.Done():
			finish()
			reason := reasonNotRunning
			if errors.Is(context.Cause(ctx), errGone) {
				reason = reasonGone
			}
			save(reason)
			return reason, ctx.Err()
		case err := <-ended:
			reason := describe(err)
			if reason == reasonFailed || reason == reasonNoneOnline {
				reason = reasonLost
			}
			save(reason)
			return reason, err
		}
	}
}

func (r *Recorder) rules(ctx context.Context, tunnelID string) []store.IngressRule {
	rules, err := r.store.Ingress(ctx, tunnelID)
	if err != nil {
		r.log.Warn("reading ingress for log recording failed", "tunnel", tunnelID, "err", err)
		return nil
	}
	return rules
}

func sleep(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
