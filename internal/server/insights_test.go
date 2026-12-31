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
	service := insights.New(client, srv.store, recorder, insights.Config{MonthlyBudget: 1, PriceInput: 1, PriceOutput: 1, SendHostnames: true}, log)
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
	for _, want := range []string{"media.example.com is down", "test-model", "&lt;b&gt;One&lt;/b&gt;", "1 statement(s) dropped", "What was sent", "[private-ip]:8096"} {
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

	// Muting works like for findings and survives on the overview.
	post(t, h, "/findings/ignore", url.Values{"code": {"insight_origin_refused"}, "tunnel": {logTunnel},
		"hostname": {"media.example.com"}, "message": {"media.example.com is down"}})
	if body := get(t, h, "/insights").Body.String(); strings.Contains(body, "media.example.com is down") {
		t.Error("overview shows a muted recommendation")
	}
	body := get(t, h, page).Body.String()
	if !strings.Contains(body, "Muted recommendations (1)") || strings.Contains(body, "Muted (1)") {
		t.Error("the muted recommendation is not listed on its own")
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
