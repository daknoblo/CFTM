package tunnellog

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/daknoblo/CFTM/internal/cloudflare"
	"github.com/daknoblo/CFTM/internal/fakeedge"
	"github.com/daknoblo/CFTM/internal/store"
)

const (
	testTunnel    = "f70ff985-a4ef-4643-bbbc-4a0ed4fc8415"
	testConnector = "1bedc50d-42b3-473c-b108-ff3d10c0d925"
	refusedText   = unreachable + "dial tcp 127.0.0.1:8096: connect: connection refused"
)

type fixture struct {
	rec  *Recorder
	st   *store.Store
	edge *fakeedge.Edge
	seen chan error
}

func newFixture(t *testing.T, edge *fakeedge.Edge, cfg Config) *fixture {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	now := time.Now()
	if _, err := st.SaveTunnels(t.Context(), []store.Tunnel{{ID: testTunnel, Name: "Home", Status: "healthy"}}, now); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ReplaceConnectors(t.Context(), testTunnel, []store.Connector{{ID: testConnector, TunnelID: testTunnel}}, now); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ReplaceIngress(t.Context(), testTunnel, testRules, now); err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	edge.Register(mux, "acct")
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	cf := cloudflare.New("acct", "token", cloudflare.WithBaseURL(srv.URL), cloudflare.WithHTTPClient(srv.Client()),
		cloudflare.WithManagementURL(srv.URL+"/logs"), cloudflare.WithLogStreaming())

	f := &fixture{st: st, edge: edge, seen: make(chan error, 100)}
	if cfg.Level == "" {
		cfg.Level = "warn"
	}
	cfg.MaxPatterns, cfg.RetentionDays = 50, 14
	f.rec = NewRecorder(cf, st, cfg, func(_ context.Context, err error) { f.seen <- err }, slog.New(slog.DiscardHandler))
	f.rec.timing = timing{
		reconcile: 10 * time.Millisecond, flush: 10 * time.Millisecond,
		backoffMin: 5 * time.Millisecond, backoffMax: 20 * time.Millisecond,
		forbidden: time.Hour, yield: time.Hour, budget: time.Hour, stable: time.Hour,
	}
	return f
}

// start runs the recorder until the test ends or stop is called.
func (f *fixture) start(t *testing.T) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); f.rec.Run(ctx) }()
	stop = func() { cancel(); <-done }
	t.Cleanup(stop)
	return stop
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for range 500 {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func (f *fixture) patterns(t *testing.T) []store.LogPattern {
	t.Helper()
	got, err := f.st.LogPatterns(context.Background(), testTunnel, time.Now().Add(-24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func (f *fixture) sessions(t *testing.T) []store.LogSession {
	t.Helper()
	got, err := f.st.LogSessions(context.Background(), testTunnel, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	return slices.DeleteFunc(got, func(s store.LogSession) bool { return s.EndReason == reasonStarting })
}

func (f *fixture) state() string {
	if s := f.rec.Status(testTunnel); len(s) == 1 {
		return s[0].State + ": " + s[0].Detail
	}
	return ""
}

func TestRecorderReconnectsAfterALoss(t *testing.T) {
	edge := &fakeedge.Edge{Serve: func(s *fakeedge.Session) {
		s.Send(fakeedge.OriginError(0, "http://127.0.0.1:8096", refusedText))
		if s.Number >= 3 {
			s.Wait()
		}
	}}
	f := newFixture(t, edge, Config{Session: time.Hour})
	stop := f.start(t)
	eventually(t, "three sessions with one line each", func() bool {
		p := f.patterns(t)
		return len(p) == 1 && p[0].Count == 3
	})
	if got := f.state(); got != "recording: " {
		t.Errorf("state = %q, want recording", got)
	}
	stop()

	sessions := f.sessions(t)
	if len(sessions) != 3 {
		t.Fatalf("sessions = %+v, want 3", sessions)
	}
	if sessions[0].EndReason != reasonLost || sessions[2].EndReason != reasonNotRunning {
		t.Errorf("reasons = %q, %q, want lost and not running", sessions[0].EndReason, sessions[2].EndReason)
	}
}

func TestRecorderPausesBetweenSessions(t *testing.T) {
	edge := &fakeedge.Edge{Serve: func(s *fakeedge.Session) { s.Wait() }}
	f := newFixture(t, edge, Config{Session: 30 * time.Millisecond, Pause: time.Hour})
	f.start(t)
	eventually(t, "the planned pause", func() bool { return f.state() == "paused: "+reasonPlanned })
	if got := f.sessions(t); len(got) != 1 || got[0].EndReason != reasonPlanned {
		t.Errorf("sessions = %+v, want one that ended as planned", got)
	}
}

func TestRecorderReportsMissingPermission(t *testing.T) {
	edge := &fakeedge.Edge{TokenStatus: http.StatusForbidden}
	f := newFixture(t, edge, Config{Session: time.Hour})
	f.start(t)
	eventually(t, "the missing permission", f.rec.Forbidden)
	time.Sleep(50 * time.Millisecond)
	if got := edge.TokenRequests(); got != 1 {
		t.Errorf("token requests = %d, want 1: asking again does not help", got)
	}
	if err := <-f.seen; err == nil {
		t.Error("observed error = nil, want the refusal")
	}
	if got := f.sessions(t); len(got) != 1 || got[0].EndReason != reasonForbidden || !got[0].EndedAt.Equal(got[0].StartedAt) {
		t.Errorf("sessions = %+v, want a mark with the reason", got)
	}
}

func TestRecorderNotesDowntimeAndLostConnectors(t *testing.T) {
	edge := &fakeedge.Edge{Serve: func(s *fakeedge.Session) { s.Wait() }}
	f := newFixture(t, edge, Config{Session: time.Hour})
	stopped := time.Now().Add(-5 * time.Hour)
	if err := f.st.SetMeta(t.Context(), metaAlive, "", stopped); err != nil {
		t.Fatal(err)
	}
	f.start(t)
	eventually(t, "the recording", func() bool { return f.state() == "recording: " })
	if got := f.sessions(t)[0]; got.EndReason != reasonNotRunning || got.EndedAt.Unix() != stopped.Unix() {
		t.Errorf("first row = %+v, want a mark at the time recording stopped", got)
	}
	if _, err := f.st.ReplaceConnectors(t.Context(), testTunnel, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the lost connector", func() bool {
		s := f.sessions(t)
		return len(s) == 3 && s[1].EndReason == reasonGone && s[2].EndReason == reasonGone
	})
}

// Two connectors that started at different times have to end up in step.
func TestRecorderKeepsConnectorsInStep(t *testing.T) {
	r := &Recorder{cfg: Config{Session: 5 * time.Minute, Pause: 15 * time.Minute}}
	start := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	for minute := range 60 {
		now := start.Add(time.Duration(minute) * time.Minute)
		length := r.length(testTunnel, now)
		if length <= 0 || length > r.cfg.Session {
			t.Errorf("length at minute %d = %s, want at most a session", minute, length)
		}
		end := now.Add(length)
		next := end.Add(r.untilWindow(testTunnel, end, 0))
		if from, _ := r.window(testTunnel, next); !from.Equal(next) {
			t.Errorf("session at minute %d is followed by one at %s, want the start of a window", minute, next)
		}
	}
}

// cloudflared serves one log session at a time. Whoever looks by hand wins.
func TestRecorderYieldsToOtherViewers(t *testing.T) {
	for reason, code := range map[string]int{reasonTaken: 1000, reasonBusy: 4002} {
		t.Run(reason, func(t *testing.T) {
			edge := &fakeedge.Edge{Serve: func(s *fakeedge.Session) { s.Close(code, "") }}
			f := newFixture(t, edge, Config{Session: time.Hour})
			f.start(t)
			eventually(t, "the recorder to wait", func() bool { return f.state() == "waiting: "+reason })
			time.Sleep(50 * time.Millisecond)
			if got := edge.Sessions(); got != 1 {
				t.Errorf("sessions = %d, want 1", got)
			}
		})
	}
}

func TestRecorderLimitsAPIRequests(t *testing.T) {
	edge := &fakeedge.Edge{TokenStatus: http.StatusBadGateway}
	f := newFixture(t, edge, Config{Session: time.Hour})
	f.start(t)
	eventually(t, "the recorder to stop asking", func() bool { return f.state() == "waiting: "+reasonBudget })
	if got := edge.TokenRequests(); got != maxOpens {
		t.Errorf("token requests = %d, want %d", got, maxOpens)
	}
}

func TestRecorderRespectsTunnelList(t *testing.T) {
	edge := &fakeedge.Edge{}
	f := newFixture(t, edge, Config{Session: time.Hour, Tunnels: []string{"other"}})
	f.start(t)
	time.Sleep(50 * time.Millisecond)
	if got := edge.TokenRequests(); got != 0 || f.rec.Covers("Home") {
		t.Errorf("token requests = %d, covers = %v, want none", got, f.rec.Covers("Home"))
	}
}

func TestRecorderNextBacksOff(t *testing.T) {
	r := &Recorder{timing: defaultTiming}
	last := time.Duration(0)
	for failures := range 12 {
		_, wait := r.next(&cloudflare.StreamError{Err: context.Canceled}, failures)
		if wait < defaultTiming.backoffMin || wait > defaultTiming.backoffMax*5/4 {
			t.Errorf("wait after %d failures = %s, want between %s and %s", failures, wait, defaultTiming.backoffMin, defaultTiming.backoffMax*5/4)
		}
		if failures == 11 && last < defaultTiming.backoffMax {
			t.Errorf("last wait = %s, want at least %s", last, defaultTiming.backoffMax)
		}
		last = wait
	}
}
