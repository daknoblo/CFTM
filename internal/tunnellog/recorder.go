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
	// docs/tunnel-insights.md). Together they limit that load: the time in which
	// a connector is or may be busy never exceeds this ratio, whatever happens.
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
	// answer is how long cloudflared has to confirm the end of a session, and
	// hurry the same while CFTM is being stopped.
	answer, hurry time.Duration
	// lost is how long cloudflared is assumed to stay busy after a session whose
	// end it did not confirm. Nothing in cloudflared limits that time; it ends when
	// Cloudflare's edge drops the request. unanswered is the same for a session
	// that may never have started.
	lost, unanswered time.Duration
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
	answer: 5 * time.Second, hurry: 2 * time.Second,
	lost: 2 * time.Minute, unanswered: 15 * time.Second,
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
	// A restart does not reset what cloudflared has already been burdened with.
	rest, err := r.store.LogRest(ctx, t.connectorID)
	if err != nil {
		r.log.Warn("reading the pause of a connector failed", "tunnel", t.tunnelID, "err", err)
	}
	// From here on the connector is known to run, even if no slot is free for it.
	wait, reason := time.Until(rest), reasonStarting
	if wait > 0 {
		reason = reasonPlanned
	}
	r.mark(ctx, t, time.Now(), reason)
	if wait > 0 {
		wait = time.Until(r.start(t.tunnelID, rest))
		r.setStatus(t, StatePaused, reasonPlanned, time.Now().Add(wait))
		if !sleep(ctx, wait) {
			return
		}
	}

	for {
		select {
		case r.slots <- struct{}{}:
		case <-ctx.Done():
			return
		}
		began := time.Now()
		// Booked in full before anything is sent, in case CFTM dies meanwhile.
		r.rest(ctx, t, r.restAfter(began, began.Add(r.cfg.Session+r.timing.answer+r.timing.lost)))
		out := r.session(ctx, t)
		ended := time.Now()
		<-r.slots
		rest := r.restAfter(began, ended.Add(out.lingers))
		r.rest(ctx, t, rest)
		if ctx.Err() != nil {
			return
		}
		if out.err == nil || ended.Sub(began) >= r.timing.stable {
			failures = 0
		}

		state, wait := r.next(out.err, failures)
		at := ended.Add(wait)
		if rest.After(at) {
			at = rest
		}
		at = r.start(t.tunnelID, at)
		if state == StateWaiting {
			failures++
			r.log.Info("tunnel log recording interrupted", "tunnel", t.tunnelID, "reason", out.reason, "retryIn", time.Until(at).String())
		}
		r.setStatus(t, state, out.reason, at)
		if !sleep(ctx, time.Until(at)) {
			return
		}
	}
}

// restAfter returns when a connector may be recorded again after it was, or may
// have been, busy for a while. Failed attempts count like any other time.
func (r *Recorder) restAfter(began, busyUntil time.Time) time.Time {
	if r.cfg.Pause <= 0 {
		return time.Time{}
	}
	return busyUntil.Add(time.Duration(float64(busyUntil.Sub(began)) * float64(r.cfg.Pause) / float64(r.cfg.Session)))
}

func (r *Recorder) rest(ctx context.Context, t target, until time.Time) {
	if until.IsZero() {
		return
	}
	if err := r.store.SetLogRest(context.WithoutCancel(ctx), t.connectorID, until); err != nil {
		r.log.Warn("noting the pause of a connector failed", "tunnel", t.tunnelID, "err", err)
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

// start returns when the next session begins, given the earliest moment allowed:
// then, if enough of a window is left, or else with the next window.
func (r *Recorder) start(tunnelID string, earliest time.Time) time.Time {
	if r.cfg.Pause <= 0 {
		return earliest
	}
	from, next := r.window(tunnelID, earliest)
	if from.Add(r.cfg.Session).Sub(earliest) > r.cfg.Session/4 {
		return earliest
	}
	return next
}

// length is how long a session started now lasts. Inside a window it ends with
// the window. Outside of one, which happens after a start or while waiting for a
// free slot, it is a full session.
func (r *Recorder) length(tunnelID string, now time.Time) time.Duration {
	if r.cfg.Pause > 0 {
		from, _ := r.window(tunnelID, now)
		if left := from.Add(r.cfg.Session).Sub(now); left > r.cfg.Session/4 {
			return left
		}
	}
	return r.cfg.Session
}

// next decides how long to wait after a session at least. The pause that limits
// the load comes on top.
func (r *Recorder) next(err error, failures int) (state string, wait time.Duration) {
	var apiErr *cloudflare.APIError
	var streamErr *cloudflare.StreamError
	switch {
	case err == nil:
		// A second keeps two sessions apart even without a pause.
		return StatePaused, min(time.Second, r.timing.backoffMin)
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

// PlannedGap reports whether a gap is only the pause the settings ask for. If
// CFTM stops during a pause, the gap keeps that reason but gets longer.
func (c Config) PlannedGap(g Gap) bool {
	return (g.Reason == reasonPlanned || g.Reason == reasonStarting) && g.To.Sub(g.From) <= c.LongestPause()
}

// LongestPause is how long nothing is recorded at most if all goes well. After a
// session that cloudflared did not confirm, one turn is left out.
func (c Config) LongestPause() time.Duration {
	const opening = 2 * time.Minute
	if c.Pause == 0 {
		return opening
	}
	return c.Session + 2*c.Pause + opening
}

// PlannedShare is the part of the time the settings record at best.
func (c Config) PlannedShare() float64 {
	return float64(c.Session) / float64(c.Session+c.Pause)
}

// outcome is how a session ended. err is nil if it lasted as planned.
type outcome struct {
	reason string
	err    error
	// lingers is how long cloudflared may stay busy although the session is over.
	lingers time.Duration
}

// session records one session.
func (r *Recorder) session(ctx context.Context, t target) outcome {
	if !r.mayOpen(time.Now()) {
		r.mark(ctx, t, time.Now(), reasonBudget)
		return outcome{reason: reasonBudget, err: errOpens}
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
		out := outcome{reason: describe(err), err: err}
		var broken *cloudflare.StreamError
		if errors.As(err, &broken) && broken.Status == 0 {
			// The request to start may have arrived all the same.
			out.lingers = r.timing.unanswered
		}
		return out
	}
	defer stream.Close()

	// Writing what was received must survive the shutdown.
	saveCtx := context.WithoutCancel(ctx)
	now := time.Now()
	record := store.LogSession{TunnelID: t.tunnelID, ConnectorID: t.connectorID, StartedAt: now, EndedAt: now, ConfirmedAt: now}
	if record.ID, err = r.store.StartLogSession(saveCtx, record); err != nil {
		return outcome{reason: reasonFailed, err: err, lingers: r.timing.lost}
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

	// save writes down what is known. Until cloudflared says something, only the
	// time up to its last message is confirmed.
	save := func(endReason string, endedAt time.Time, confirmed bool) {
		rules := r.rules(saveCtx, t.tunnelID)
		mu.Lock()
		patterns := batch.Take()
		record.Lines, record.Bursts = batch.Counts()
		if rules != nil {
			batch.SetRules(rules)
		}
		mu.Unlock()
		record.EndedAt, record.EndReason, record.ConfirmedAt = endedAt, endReason, stream.LastSpoken()
		if confirmed {
			record.ConfirmedAt = endedAt
		}
		if err := r.store.AddLogPatterns(saveCtx, t.tunnelID, patterns, r.cfg.MaxPatterns); err != nil {
			r.log.Error("writing log patterns failed", "tunnel", t.tunnelID, "err", err)
		}
		if err := r.store.UpdateLogSession(saveCtx, record); err != nil {
			r.log.Error("writing log session failed", "tunnel", t.tunnelID, "err", err)
		}
	}

	// finish ends the session from this side and reports whether cloudflared
	// answered. The answer comes over the very connection that was recorded, so it
	// proves that nothing was missed in between.
	finish := func(patience time.Duration) (confirmed bool, lingers time.Duration) {
		answer := stream.AskToEnd()
		if answer == nil {
			patient := time.AfterFunc(patience, stream.Close)
			defer patient.Stop()
		} else {
			stream.Close()
		}
		answer = <-ended
		confirmed = fromConnector(answer)
		r.log.Debug("tunnel log closed", "tunnel", t.tunnelID, "connector", t.connectorID, "confirmed", confirmed, "answer", answer)
		if !confirmed {
			// The request to stop may have been lost with the connection.
			lingers = r.timing.lost
		}
		return confirmed, lingers
	}

	flush := time.NewTicker(r.timing.flush)
	defer flush.Stop()
	planned := time.NewTimer(length)
	defer planned.Stop()
	for {
		select {
		case <-flush.C:
			save("", time.Now(), false)
		case <-planned.C:
			at := time.Now()
			confirmed, lingers := finish(r.timing.answer)
			save(reasonPlanned, at, confirmed)
			return outcome{reason: reasonPlanned, lingers: lingers}
		case <-ctx.Done():
			at := time.Now()
			confirmed, lingers := finish(r.timing.hurry)
			reason := reasonNotRunning
			if errors.Is(context.Cause(ctx), errGone) {
				reason = reasonGone
			}
			save(reason, at, confirmed)
			return outcome{reason: reason, err: ctx.Err(), lingers: lingers}
		case err := <-ended:
			out := outcome{reason: describe(err), err: err}
			confirmed, at := fromConnector(err), time.Now()
			if out.reason == reasonFailed || out.reason == reasonNoneOnline {
				out.reason = reasonLost
			}
			if !confirmed {
				// Nobody told cloudflared, and nobody listened since the last frame.
				at, out.lingers = stream.LastHeard(), r.timing.lost
			}
			save(out.reason, at, confirmed)
			return out
		}
	}
}

// fromConnector reports whether cloudflared itself announced the end.
func fromConnector(err error) bool {
	var streamErr *cloudflare.StreamError
	return errors.As(err, &streamErr) && streamErr.FromConnector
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
