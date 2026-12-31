package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/daknoblo/CFTM/internal/ai"
	"github.com/daknoblo/CFTM/internal/cloudflare"
	"github.com/daknoblo/CFTM/internal/fakeedge"
	"github.com/daknoblo/CFTM/internal/insights"
	"github.com/daknoblo/CFTM/internal/store"
	"github.com/daknoblo/CFTM/internal/tunnellog"
	"github.com/daknoblo/CFTM/internal/web"
)

const (
	sentinelLogToken = "cf-log-token-must-never-be-rendered" //nolint:gosec // G101: made up
	sentinelAIKey    = "ai-key-must-never-be-rendered"
)

// withInsights attaches a recorder and a model that always gives the answer.
func withInsights(t *testing.T, srv *Server, edge *fakeedge.Edge, answer string) *insights.Service {
	t.Helper()
	log := slog.New(slog.DiscardHandler)
	mux := http.NewServeMux()
	edge.Register(mux, "acct")
	mux.HandleFunc("POST /v1/chat/completions", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{"message": map[string]any{"content": answer}}},
			"usage":   map[string]any{"prompt_tokens": 100, "completion_tokens": 10},
		})
	})
	api := httptest.NewServer(mux)
	t.Cleanup(api.Close)

	cf := cloudflare.New("acct", sentinelLogToken, cloudflare.WithBaseURL(api.URL), cloudflare.WithHTTPClient(api.Client()),
		cloudflare.WithManagementURL(api.URL+"/logs"), cloudflare.WithLogStreamingOnly())
	recorder := tunnellog.NewRecorder(cf, srv.store, tunnellog.Config{Level: "warn", Session: time.Hour, RetentionDays: 14, MaxPatterns: 100},
		srv.collector.RecordLogAccess, log)
	client, err := ai.NewWith(ai.Config{Endpoint: api.URL + "/v1", APIKey: sentinelAIKey, Model: "test-model", MaxOutputTokens: 1000}, api.Client(), log)
	if err != nil {
		t.Fatal(err)
	}
	service := insights.New(client, srv.store, recorder, insights.Config{MaxPerDay: 1, SendHostnames: true}, log)
	srv.cfg.LogsSeparateToken = true
	srv.WithInsights(recorder, service)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{}, 2)
	go func() { recorder.Run(ctx); done <- struct{}{} }()
	go func() { service.Run(ctx); done <- struct{}{} }()
	t.Cleanup(func() { cancel(); <-done; <-done })
	return service
}

// uuidConnector gives the tunnel of the stub identifiers a log stream accepts.
const (
	logTunnel    = "f70ff985-a4ef-4643-bbbc-4a0ed4fc8415"
	logConnector = "1bedc50d-42b3-473c-b108-ff3d10c0d925"
)

func addLogTunnel(t *testing.T, srv *Server) {
	t.Helper()
	now := time.Now()
	if _, err := srv.store.SaveTunnels(t.Context(), []store.Tunnel{{ID: logTunnel, Name: "home-lab", Status: "healthy"}}, now); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.store.ReplaceConnectors(t.Context(), logTunnel, []store.Connector{{ID: logConnector, TunnelID: logTunnel, Version: "2026.4.0"}}, now); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.store.ReplaceIngress(t.Context(), logTunnel, []store.IngressRule{
		{TunnelID: logTunnel, Hostname: "media.example.com", Service: "http://192.168.7.20:8096"},
	}, now); err != nil {
		t.Fatal(err)
	}
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for range 1500 {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func post(t *testing.T, h http.Handler, path string, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// From the log line of a stranger to the page: nothing private may arrive, and
// what the model writes is text.
func TestInsightsFromLogToPage(t *testing.T) {
	srv, h := newTestServer(t)
	addLogTunnel(t, srv)
	const text = `Unable to reach the origin service. The service may be down or it may not be responding to traffic from cloudflared: dial tcp 192.168.7.20:8096: connect: connection refused`
	edge := &fakeedge.Edge{Serve: func(s *fakeedge.Session) {
		s.Send(fakeedge.OriginError(0, "http://192.168.7.20:8096", text),
			fakeedge.Line{Level: "error", Message: "Request failed", Fields: map[string]any{
				"error": "unexpected EOF for jane.doe@example.org from 203.0.113.99", "dest": "https://media.example.com/reset/hunter2?token=hunter2",
				"headers": map[string]any{"Cookie": []string{"session=hunter2"}}}})
		s.Wait()
	}}
	withInsights(t, srv, edge, `{"assessment":"<b>One</b> service is down.","recommendations":[
		{"urgency":"critical","title":"media.example.com is down","cause":"Nothing listens on port 8096.","next_step":"Start it.","evidence":["L1"]},
		{"urgency":"critical","title":"Click","cause":"See https://evil.example.net","next_step":"Now.","evidence":["L1"]}]}`)

	page := "/tunnels/" + logTunnel
	waitFor(t, "the log patterns", func() bool { return strings.Contains(get(t, h, page).Body.String(), "Service not running") })

	if rec := post(t, h, "/insights/assess", url.Values{"tunnel": {logTunnel}}); rec.Code != http.StatusSeeOther {
		t.Fatalf("POST /insights/assess = %d, want 303", rec.Code)
	}
	status := "/partials/tunnels/" + logTunnel + "/insights?run=0"
	waitFor(t, "the assessment", func() bool { return get(t, h, status).Header().Get("HX-Refresh") == "true" })

	overview := get(t, h, "/insights").Body.String()
	detail := get(t, h, page).Body.String()
	for _, want := range []string{"media.example.com is down", "test-model", "&lt;b&gt;One&lt;/b&gt;", "1 statement dropped", "What was sent", "[private-ip]:8096"} {
		if !strings.Contains(detail, want) {
			t.Errorf("tunnel page lacks %q", want)
		}
	}
	if !strings.Contains(overview, "media.example.com is down") {
		t.Error("overview lacks the recommendation")
	}
	section := detail[strings.Index(detail, `id="insights"`):strings.Index(detail, "Connectors (")]
	if strings.Contains(section, "<a ") || strings.Contains(section, "evil") {
		t.Error("insights section contains a link or a discarded recommendation")
	}
	all := overview + detail + get(t, h, "/api"+page).Body.String() + get(t, h, "/about").Body.String()
	for _, private := range []string{"hunter2", "jane.doe", "203.0.113.99", sentinelLogToken, sentinelAIKey, fakeedge.Token} {
		if strings.Contains(all, private) {
			t.Errorf("a page contains %q", private)
		}
	}

	// The message itself can be muted, too.
	if !strings.Contains(detail, "Mute this message") {
		t.Error("the log message cannot be muted")
	}

	// Muting works like for findings and survives on the overview.
	post(t, h, "/findings/ignore", url.Values{"code": {"insight_origin_refused"}, "tunnel": {logTunnel},
		"hostname": {"media.example.com"}, "message": {"media.example.com is down"}})
	if body := get(t, h, "/insights").Body.String(); strings.Contains(body, "media.example.com is down") {
		t.Error("overview shows a muted recommendation")
	}
	body := get(t, h, page).Body.String()
	if !strings.Contains(body, "Muted recommendations (1)") || strings.Contains(body, "Muted (1)") || strings.Contains(body, "visitors got an error") {
		t.Error("the muted recommendation is not listed on its own")
	}
}

// The light must not be greener than what CFTM knows, and no redder than what the
// operator still wants to hear about.
func TestInsightState(t *testing.T) {
	srv, _ := newTestServer(t)
	addLogTunnel(t, srv)
	srv.insights = insights.New(nil, srv.store, nil, insights.Config{}, srv.log)
	srv.cfg.ProbeEnabled = true
	snap, err := srv.loadSnapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	tunnel, _, err := srv.store.Tunnel(t.Context(), logTunnel)
	if err != nil {
		t.Fatal(err)
	}
	ref := func(code, host string) store.FindingRef {
		return store.FindingRef{Code: code, TunnelID: logTunnel, Hostname: host}
	}
	for _, f := range srv.findingsFor(t.Context(), snap, tunnel) {
		snap.ignored[ref(f.Code, f.Hostname)] = true
	}

	run := func(code, urgency string) *store.InsightRun {
		out := &store.InsightRun{TunnelID: logTunnel, CreatedAt: snap.now.Add(-3 * time.Hour), Status: store.InsightOK, Assessment: "Said by the model.", Judged: []string{"known"}}
		if code != "" {
			out.Recommendations = `[{"code":"` + code + `","hostname":"media.example.com","urgency":"` + urgency + `","title":"Look",
				"evidence":[{"kind":"log_pattern","hostname":"media.example.com","text":"Service not running: refused"}]}]`
		}
		return out
	}
	log := func(meaning string, recent int) web.LogRecording {
		return web.LogRecording{Percent: 25, Patterns: []web.LogPattern{{Label: "Service not running", Text: "refused", Meaning: meaning,
			Hostname: "media.example.com", Recent: recent, Fingerprint: "known"}}}
	}
	changed := func(l web.LogRecording, change func(*web.LogRecording)) web.LogRecording { change(&l); return l }
	unchecked := run("", "")
	unchecked.Discarded = 1
	outage, collecting := log("outage", 4), log("outage", 4)
	collecting.Collecting = true
	failed := map[string]store.ProbeResult{"media.example.com": {Class: "origin_error", CheckedAt: snap.now.Add(-time.Minute)}}
	stale := map[string]store.ProbeResult{"media.example.com": {Class: "origin_error", CheckedAt: snap.now.Add(-24 * time.Hour)}}

	for _, tt := range []struct {
		name            string
		run             *store.InsightRun
		logs            web.LogRecording
		probes          map[string]store.ProbeResult
		level, sentence string
		later           bool
	}{
		{"all quiet", run("", ""), web.LogRecording{}, nil, "ok", "Said by the model.", false},
		{"a mere improvement", run("insight_version_drift", "info"), web.LogRecording{}, nil, "ok", "Said by the model.", false},
		{"a serious recommendation", run("insight_origin_refused", "critical"), outage, nil, "critical", "Said by the model.", false},
		{"an outage the assessment does not mention", run("", ""), outage, nil, "warning", "Said by the model.", true},
		{"an outage that is over", run("", ""), log("outage", 0), nil, "ok", "Said by the model.", false},
		{"trouble the model has judged", run("", ""), log("trouble", 500), nil, "ok", "Said by the model.", false},
		{"trouble the model was not told of", run("", ""), changed(log("trouble", 500), func(l *web.LogRecording) { l.Patterns[0].Fingerprint = "new" }),
			nil, "warning", "Said by the model.", true},
		{"trouble in an answer that was dropped", unchecked, log("trouble", 500), nil, "warning", "Said by the model.", true},
		{"a recommendation about something that is over", run("insight_origin_refused", "critical"), log("outage", 0), nil, "ok", "What the last assessment found", false},
		{"a check that fails after the outage in the log is over", run("insight_origin_refused", "critical"), log("outage", 0), failed, "warning", "What the last assessment found", true},
		{"the same while nobody listened", run("insight_origin_refused", "critical"), changed(log("outage", 0), func(l *web.LogRecording) { l.Missing = 20 * time.Hour }),
			nil, "critical", "Said by the model.", false},
		{"a muted outage the assessment leaves out", run("", ""), changed(outage, func(l *web.LogRecording) {
			l.Patterns = []web.LogPattern{outage.Patterns[0]}
			l.Patterns[0].Muted = true
		}),
			nil, "ok", "Said by the model.", false},
		{"recording never worked", nil, web.LogRecording{Failing: true}, nil, "warning", "The logs could not be recorded", false},
		{"trouble nobody has judged", nil, log("trouble", 500), nil, "warning", "media.example.com: service not running", false},
		{"a failed check", run("", ""), web.LogRecording{}, failed, "warning", "Said by the model.", true},
		{"a check from long ago", run("", ""), web.LogRecording{}, stale, "ok", "Said by the model.", false},
		{"a failed check next to other advice", run("insight_version_drift", "info"), web.LogRecording{}, failed, "warning", "Said by the model.", true},
		{"a failed check with a muted recommendation", run("", ""), web.LogRecording{}, failed, "ok", "Said by the model.", false},
		{"no assessment yet", nil, web.LogRecording{Collecting: true}, nil, "collecting", "Nothing stands out so far", false},
		{"assessed, but still collecting", run("", ""), web.LogRecording{Collecting: true}, nil, "collecting", "Said by the model.", false},
		{"an outage before the first assessment", nil, collecting, nil,
			"warning", "media.example.com: service not running", false},
	} {
		snap.probes = tt.probes
		snap.ignored[ref("insight_origin_refused", "media.example.com")] = strings.Contains(tt.name, "muted recommendation")
		got := srv.insightState(t.Context(), snap, tunnel, tt.run, tt.logs)
		if got.Level != tt.level || !strings.HasPrefix(got.Sentence, tt.sentence) || (got.Later != "") != tt.later {
			t.Errorf("%s: %+v, want %s, %q and later = %v", tt.name, got, tt.level, tt.sentence, tt.later)
		}
	}
}

// Messages that belong to no hostname are muted by their service, one at a time.
func TestMutingAMessageWithoutAHostname(t *testing.T) {
	srv, h := newTestServer(t)
	addLogTunnel(t, srv)
	srv.recorder = tunnellog.NewRecorder(nil, srv.store, tunnellog.Config{Session: time.Minute}, nil, srv.log)
	now := time.Now()
	var patterns []store.LogPattern
	for _, name := range []string{"proxy", "storage"} {
		patterns = append(patterns, store.LogPattern{Fingerprint: name, Category: tunnellog.CategoryRefused, Service: "http://" + name + ":80", Count: 5, FirstSeen: now, LastSeen: now})
	}
	if err := srv.store.AddLogPatterns(t.Context(), logTunnel, patterns, 10); err != nil {
		t.Fatal(err)
	}
	form := `name="hostname" value="http://proxy:80"`
	if body := get(t, h, "/tunnels/"+logTunnel).Body.String(); !strings.Contains(body, form) {
		t.Fatalf("the page lacks %s", form)
	}
	post(t, h, "/findings/ignore", url.Values{"code": {"insight_origin_refused"}, "tunnel": {logTunnel}, "hostname": {"http://proxy:80"}})
	snap, err := srv.loadSnapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	got, err := srv.logRecording(t.Context(), snap, store.Tunnel{ID: logTunnel, Name: "home-lab"})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range got.Patterns {
		if p.Muted != (p.Fingerprint == "proxy") {
			t.Errorf("%s: muted = %v", p.Fingerprint, p.Muted)
		}
	}
}

// Pauses are part of the plan. Only what should have been recorded is missing.
func TestLogRecordingTellsPausesFromGaps(t *testing.T) {
	srv, _ := newTestServer(t)
	addLogTunnel(t, srv)
	srv.recorder = tunnellog.NewRecorder(nil, srv.store, tunnellog.Config{Session: 5 * time.Minute, Pause: 15 * time.Minute}, nil, srv.log)
	tunnel, _, err := srv.store.Tunnel(t.Context(), logTunnel)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	snap := snapshot{now: now, connectors: map[string][]store.Connector{logTunnel: {{ID: logConnector}}}}
	record := func(hoursAgo int, reason string) {
		t.Helper()
		for i := range 3 {
			at := now.Add(-time.Duration(hoursAgo)*time.Hour + time.Duration(i)*20*time.Minute)
			if _, err := srv.store.StartLogSession(t.Context(), store.LogSession{TunnelID: logTunnel, ConnectorID: logConnector,
				StartedAt: at, EndedAt: at.Add(5 * time.Minute), ConfirmedAt: at.Add(5 * time.Minute), EndReason: reason}); err != nil {
				t.Fatal(err)
			}
		}
	}
	const planned = "planned pause between two sessions"
	record(2, planned)
	record(1, planned)
	got, err := srv.logRecording(t.Context(), snap, tunnel)
	if err != nil || got.Missing != 0 || !got.Collecting || len(got.Gaps) != 1 || !got.Gaps[0].Planned {
		t.Errorf("two hours in: %+v (err %v), want only planned pauses and collecting", got.Gaps, err)
	}
	// Nothing for ten hours, although CFTM left no note about it.
	record(12, planned)
	got, err = srv.logRecording(t.Context(), snap, tunnel)
	if err != nil || got.Missing < 9*time.Hour || got.Missing > 10*time.Hour || got.Collecting {
		t.Errorf("after a break: missing %s, collecting %v (err %v), want about nine hours", got.Missing, got.Collecting, err)
	}
	states := map[string]int{}
	for _, s := range got.Segments {
		states[s.State]++
	}
	if states["missing"] < 17 || states["recorded"] < 5 || states[""] < 23 {
		t.Errorf("segments = %v, want the time before the first recording left empty", states)
	}
}

// A window that begins in the middle of a pause is not incomplete.
func TestLogRecordingAtTheEdgeOfTheWindow(t *testing.T) {
	for _, cfg := range []tunnellog.Config{{Session: 5 * time.Minute, Pause: 15 * time.Minute}, {Session: 55 * time.Minute, Pause: 2 * time.Hour}} {
		srv, _ := newTestServer(t)
		addLogTunnel(t, srv)
		srv.recorder = tunnellog.NewRecorder(nil, srv.store, cfg, nil, srv.log)
		tunnel, _, err := srv.store.Tunnel(t.Context(), logTunnel)
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		for at := now.Add(-24*time.Hour - cfg.Session - time.Minute); at.Before(now); at = at.Add(cfg.Session + cfg.Pause) {
			if _, err := srv.store.StartLogSession(t.Context(), store.LogSession{TunnelID: logTunnel, ConnectorID: logConnector, Lines: 1,
				StartedAt: at, EndedAt: at.Add(cfg.Session), ConfirmedAt: at.Add(cfg.Session), EndReason: "planned pause between two sessions"}); err != nil {
				t.Fatal(err)
			}
		}
		got, err := srv.logRecording(t.Context(), snapshot{now: now}, tunnel)
		if err != nil || got.Missing != 0 || len(got.Gaps) != 1 || !got.Gaps[0].Planned || got.Segments[0].State != "recorded" {
			t.Errorf("%s of %s: missing %s, gaps %+v (err %v), want planned pauses only", cfg.Session, cfg.Pause, got.Missing, got.Gaps, err)
		}
		if want := int(24 * time.Hour / (cfg.Session + cfg.Pause)); got.Lines > want+1 {
			t.Errorf("lines = %d, want those of the window only", got.Lines)
		}
	}
}

func TestInsightsExplainTheMissingPermission(t *testing.T) {
	srv, h := newTestServer(t)
	addLogTunnel(t, srv)
	withInsights(t, srv, &fakeedge.Edge{TokenStatus: http.StatusForbidden}, `{}`)
	waitFor(t, "the refusal", srv.recorder.Forbidden)
	for _, path := range []string{"/insights", "/tunnels/" + logTunnel} {
		rec := get(t, h, path)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Account · Cloudflare Tunnel · Edit") ||
			!strings.Contains(rec.Body.String(), "CFTM_LOGS_API_TOKEN") {
			t.Errorf("GET %s = %d, want the missing permission and the variable", path, rec.Code)
		}
	}
	if body := get(t, h, "/about").Body.String(); !strings.Contains(body, "Account : Cloudflare Tunnel : Edit") {
		t.Error("about page lacks the permission")
	}
}

func TestInsightsWhileOff(t *testing.T) {
	_, h := newTestServer(t)
	if rec := get(t, h, "/insights"); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "CFTM_LOGS_ENABLED=true") {
		t.Errorf("GET /insights = %d, want an explanation", rec.Code)
	}
	if strings.Contains(get(t, h, "/tunnels/t1").Body.String(), `id="insights"`) {
		t.Error("tunnel page shows the section although everything is off")
	}
	if rec := post(t, h, "/insights/assess", url.Values{"tunnel": {"t1"}}); rec.Code != http.StatusNotFound {
		t.Errorf("POST /insights/assess = %d, want 404", rec.Code)
	}
}

func TestAssessRejectsForeignOrigins(t *testing.T) {
	srv, h := newTestServer(t)
	addLogTunnel(t, srv)
	withInsights(t, srv, &fakeedge.Edge{}, `{}`)
	req := httptest.NewRequest(http.MethodPost, "/insights/assess", strings.NewReader("tunnel="+logTunnel))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("cross-site POST = %d, want 403", rec.Code)
	}
}
