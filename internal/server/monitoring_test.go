package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/daknoblo/CFTM/internal/cloudflare"
	"github.com/daknoblo/CFTM/internal/collector"
	"github.com/daknoblo/CFTM/internal/fakeedge"
	"github.com/daknoblo/CFTM/internal/insights"
	"github.com/daknoblo/CFTM/internal/prober"
	"github.com/daknoblo/CFTM/internal/store"
	"github.com/daknoblo/CFTM/internal/tunnellog"
	"github.com/daknoblo/CFTM/internal/web"
)

func switchTo(t *testing.T, h http.Handler, hostname, state string) {
	t.Helper()
	rec := postForm(t, h, "/hostnames/monitoring", url.Values{"hostname": {hostname}, "state": {state}, "note": {"moved"}, "tunnel": {"t1"}})
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/tunnels/t1#ingress" {
		t.Fatalf("switching %s to %s = %d to %q, want 303 back to the tunnel", hostname, state, rec.Code, rec.Header().Get("Location"))
	}
}

func detailOf(t *testing.T, srv *Server) web.TunnelDetail {
	t.Helper()
	d, found, err := srv.TunnelDetail(t.Context(), "t1")
	if err != nil || !found {
		t.Fatalf("TunnelDetail() = %v, %v", found, err)
	}
	return d
}

func codesFor(findings []web.Finding, hostname string) string {
	var out []string
	for _, f := range findings {
		if f.Hostname == hostname {
			out = append(out, f.Code)
		}
	}
	return strings.Join(out, ",")
}

const publicHost = "public-app.example.com"

func addProbe(t *testing.T, srv *Server, class string, at time.Time) {
	t.Helper()
	if err := srv.store.AddProbeResults(t.Context(), []store.ProbeResult{{Hostname: publicHost, CheckedAt: at, Class: class}}); err != nil {
		t.Fatal(err)
	}
}

func TestChecksOffOnlyStopsTheChecks(t *testing.T) {
	srv, h := newTestServer(t)
	addProbe(t, srv, prober.ClassOriginError, time.Now().Add(-time.Minute))
	before := detailOf(t, srv)

	switchTo(t, h, publicHost, store.MonitoringChecksOff)
	after := detailOf(t, srv)
	if len(after.Card.Findings) != len(before.Card.Findings) || after.Card.IngressCount != before.Card.IngressCount || after.Card.Disabled != 0 {
		t.Errorf("findings %d, hostnames %d, disabled %d, want everything but the probe as before", len(after.Card.Findings), after.Card.IngressCount, after.Card.Disabled)
	}
	if before.Card.Probes.Worst == "" || after.Card.Probes.Worst != "" || after.Card.Probes.Total != before.Card.Probes.Total-1 {
		t.Errorf("probes = %+v after %+v, want the old failure to be gone", after.Card.Probes, before.Card.Probes)
	}
}

func TestDisabledHostnameLeavesTheCounters(t *testing.T) {
	srv, h := newTestServer(t)
	addProbe(t, srv, prober.ClassOriginError, time.Now().Add(-time.Minute))
	before := detailOf(t, srv)
	if got := codesFor(before.Card.Findings, publicHost); got != collector.FindingAccessUnprotected {
		t.Fatalf("findings before = %q, want the missing Access application", got)
	}
	if got := codesFor(before.Card.Findings, "ssh.example.com"); got != "" {
		t.Fatalf("findings for ssh = %q, want none", got)
	}

	switchTo(t, h, publicHost, store.MonitoringDisabled)
	after := detailOf(t, srv)
	if codesFor(after.Card.Findings, publicHost) != "" || after.Card.IngressCount != before.Card.IngressCount-1 ||
		after.Card.Disabled != 1 || after.Card.Probes.Worst != "" {
		t.Errorf("card = %+v, want the hostname in no counter but the one for disabled", after.Card)
	}
	// What is published without protection stays on the page.
	if got := codesFor(after.Dormant, publicHost); got != collector.FindingAccessUnprotected || after.Dormant[0].Severity != "info" {
		t.Errorf("dormant = %+v, want the missing Access application, quietly", after.Dormant)
	}
	audit, err := srv.AuditPage(t.Context())
	if err != nil || len(audit.Unprotected) != 0 || len(audit.DisabledUnprotected) != 1 {
		t.Errorf("audit = %+v and %+v (err %v), want it among the disabled ones", audit.Unprotected, audit.DisabledUnprotected, err)
	}
	body := get(t, h, "/audit").Body.String()
	if strings.Contains(body, "Every public hostname is covered") || !strings.Contains(body, "Disabled, without an Access application (1)") {
		t.Error("the audit page claims full coverage or hides the disabled hostname")
	}

	for _, path := range []string{"/ingress", "/tunnels/t1"} {
		body := get(t, h, path).Body.String()
		for _, want := range []string{">disabled<", "moved", "Still published by the tunnel", "Switch on", `data-monitoring="disabled"`} {
			if !strings.Contains(body, want) {
				t.Errorf("%s lacks %q", path, want)
			}
		}
	}
	if body := get(t, h, "/events").Body.String(); !strings.Contains(body, "Service marked as disabled") {
		t.Error("the event log lacks the change")
	}

	var api struct{ Rules []web.Ingress }
	if err := json.Unmarshal(get(t, h, "/api/ingress").Body.Bytes(), &api); err != nil {
		t.Fatal(err)
	}
	for _, r := range api.Rules {
		want := store.MonitoringActive
		if r.Hostname == publicHost {
			want = store.MonitoringDisabled
		}
		if r.Monitoring.State != want || r.Hostname == publicHost && (r.Monitoring.Since.IsZero() || r.Monitoring.Note != "moved" || r.Probe.Known) {
			t.Errorf("api rule = %+v, want state %s", r, want)
		}
	}

	switchTo(t, h, publicHost, store.MonitoringActive)
	back := detailOf(t, srv)
	if codesFor(back.Card.Findings, publicHost) != collector.FindingAccessUnprotected || len(back.Dormant) != 0 || back.Card.IngressCount != before.Card.IngressCount {
		t.Errorf("card after the way back = %+v, want it as before", back.Card)
	}
	// The result from before the break is not the present.
	if back.Card.Probes.Checked != before.Card.Probes.Checked-1 {
		t.Errorf("checked = %d, want the old result to be ignored", back.Card.Probes.Checked)
	}
}

func TestMutingAndExpectedPublicKeepWorking(t *testing.T) {
	srv, h := newTestServer(t)
	srv.cfg.ExpectedPublic = map[string]bool{publicHost: true}
	switchTo(t, h, publicHost, store.MonitoringDisabled)
	if d := detailOf(t, srv); len(d.Dormant) != 0 {
		t.Errorf("dormant = %+v, want none for a hostname that is public on purpose", d.Dormant)
	}
	audit, err := srv.AuditPage(t.Context())
	if err != nil || len(audit.IntentionallyPublic) != 1 || len(audit.DisabledUnprotected) != 0 {
		t.Errorf("audit = %+v (err %v), want it among the intentional ones", audit, err)
	}
}

func TestMonitoringRequestsAreChecked(t *testing.T) {
	srv, h := newTestServer(t)
	tomorrow := time.Now().AddDate(0, 0, 1).Format(time.DateOnly)
	tests := []struct {
		name                    string
		hostname, state, resume string
		want                    int
	}{
		{"unknown hostname", "other.example.com", "disabled", "", http.StatusNotFound},
		{"no hostname", "", "disabled", "", http.StatusNotFound},
		{"unknown state", publicHost, "gone", "", http.StatusBadRequest},
		{"date in the past", publicHost, "disabled", "2020-01-01", http.StatusBadRequest},
		{"no date", publicHost, "disabled", "soon", http.StatusBadRequest},
		{"valid", strings.ToUpper(publicHost), "disabled", tomorrow, http.StatusSeeOther},
	}
	for _, tt := range tests {
		rec := postForm(t, h, "/hostnames/monitoring", url.Values{"hostname": {tt.hostname}, "state": {tt.state}, "resume": {tt.resume}})
		if rec.Code != tt.want {
			t.Errorf("%s: status = %d, want %d", tt.name, rec.Code, tt.want)
		}
	}

	req := httptest.NewRequest(http.MethodPost, "/hostnames/monitoring", strings.NewReader("hostname="+publicHost+"&state=active"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("cross-site request = %d, want 403", rec.Code)
	}
	if rec := get(t, h, "/hostnames/monitoring?hostname="+publicHost+"&state=active"); rec.Code == http.StatusSeeOther {
		t.Error("a GET request changed the state")
	}
	if d := detailOf(t, srv); d.Card.Disabled != 1 {
		t.Errorf("disabled = %d, want only the valid request to count", d.Card.Disabled)
	}
}

// A break is neither downtime nor uptime.
func TestAvailabilityShowsABreakAsAGap(t *testing.T) {
	srv, h := newTestServer(t)
	srv.cfg.ProbeInterval = 5 * time.Minute
	now := time.Now()
	monitor := func(state string, at time.Time) {
		t.Helper()
		if err := srv.store.SetMonitoring(t.Context(), "t1", store.MonitoringPeriod{Hostname: publicHost, State: state}, at); err != nil {
			t.Fatal(err)
		}
	}
	for minute := 600; minute > 0; minute -= 5 {
		class := prober.ClassOK
		if minute <= 300 && minute > 200 {
			class = prober.ClassOriginError
		}
		addProbe(t, srv, class, now.Add(-time.Duration(minute)*time.Minute))
	}
	monitor(store.MonitoringDisabled, now.Add(-300*time.Minute))
	monitor(store.MonitoringActive, now.Add(-200*time.Minute))
	// Shorter than the gap that would interrupt the line anyway.
	monitor(store.MonitoringChecksOff, now.Add(-99*time.Minute))
	monitor(store.MonitoringActive, now.Add(-97*time.Minute))

	d, _, err := srv.tunnelDetail(t.Context(), "t1", publicHost)
	if err != nil {
		t.Fatal(err)
	}
	q := d.Quality
	if q.Failures != 0 || q.Successful != 100 || q.FailurePercent == nil || *q.FailurePercent != 0 {
		t.Errorf("failures %d, successful %d, want the 20 checks of the break in neither", q.Failures, q.Successful)
	}
	if len(q.Breaks) != 2 || len(q.Chart.Bands) != 2 || strings.Count(q.Chart.LatencyPath, "M") < 3 {
		t.Errorf("breaks = %+v, path starts = %d, want two gaps in the line", q.Breaks, strings.Count(q.Chart.LatencyPath, "M"))
	}
	if body := get(t, h, "/partials/tunnels/t1/quality?hostname="+publicHost).Body.String(); strings.Count(body, "data-quality-break") != 2 {
		t.Error("the chart lacks the marks for the breaks")
	}
}

func TestDisabledHostnamesStayOutOfInsights(t *testing.T) {
	srv, h := newTestServer(t)
	addLogTunnel(t, srv)
	rules := []store.IngressRule{
		{TunnelID: logTunnel, Index: 0, Hostname: "media.example.com", Service: "http://192.168.7.20:8096"},
		{TunnelID: logTunnel, Index: 1, Hostname: "files.example.com", Service: "http://192.168.7.20:8080"},
	}
	if _, err := srv.store.ReplaceIngress(t.Context(), logTunnel, rules, time.Now()); err != nil {
		t.Fatal(err)
	}
	batch := tunnellog.NewBatch(rules, 100)
	for i, r := range rules {
		for range 7 {
			batch.Add(cloudflare.LogLine{Level: "error", Event: "http", OriginService: r.Service, IngressRule: i, Error: "EOF"}, time.Now())
		}
	}
	if err := srv.store.AddLogPatterns(t.Context(), logTunnel, batch.Take(), 100); err != nil {
		t.Fatal(err)
	}
	service := withInsights(t, srv, &fakeedge.Edge{Serve: func(s *fakeedge.Session) { s.Wait() }}, `{"assessment":"Two services fail.","recommendations":[
		{"urgency":"critical","title":"media fails","cause":"It stopped.","next_step":"Start it.","evidence":["L1"]},
		{"urgency":"critical","title":"files fails","cause":"It stopped.","next_step":"Start it.","evidence":["L2"]},
		{"urgency":"critical","title":"both fail","cause":"They stopped.","next_step":"Start them.","evidence":["L1","L2"]}]}`)
	if err := service.Assess(t.Context(), logTunnel, insights.TriggerManual, time.Now()); err != nil {
		t.Fatal(err)
	}

	facts, err := service.Facts(t.Context(), logTunnel)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(facts.Payload, "media.example.com") {
		t.Fatal("payload lacks the hostname before it is disabled")
	}
	off := facts.Evidence["L1"].Hostname
	postForm(t, h, "/hostnames/monitoring", url.Values{"hostname": {off}, "state": {store.MonitoringDisabled}})
	after, err := service.Facts(t.Context(), logTunnel)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(after.Payload, off) || after.Lines != 7 || after.Digest == facts.Digest {
		t.Errorf("payload = %s with %d lines, want nothing about %s and news to assess", after.Payload, after.Lines, off)
	}

	section := get(t, h, "/tunnels/"+logTunnel).Body.String()
	hidden, kept := strings.SplitN(off, ".", 2)[0]+" fails", "files fails"
	if hidden == kept {
		kept = "media fails"
	}
	if strings.Contains(section, hidden) || !strings.Contains(section, kept) || !strings.Contains(section, "both fail") || !strings.Contains(section, "1 hidden") {
		t.Errorf("want only the recommendation about nothing but %s to be hidden", off)
	}
	overview, err := srv.InsightsPage(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range overview.Tunnels {
		if row.ID == logTunnel && row.Messages != 7 {
			t.Errorf("messages on the overview = %d, want 7", row.Messages)
		}
	}
}

// Whatever a disabled service does must not color the light.
func TestDisabledServiceDoesNotColorTheLight(t *testing.T) {
	srv, h := newTestServer(t)
	addLogTunnel(t, srv)
	srv.insights = insights.New(nil, srv.store, nil, insights.Config{}, srv.log)
	srv.cfg.ProbeEnabled = true
	const host = "media.example.com"
	now := time.Now()
	if err := srv.store.AddProbeResults(t.Context(), []store.ProbeResult{{Hostname: host, CheckedAt: now, Class: prober.ClassOriginError}}); err != nil {
		t.Fatal(err)
	}
	tunnel, _, err := srv.store.Tunnel(t.Context(), logTunnel)
	if err != nil {
		t.Fatal(err)
	}
	run := &store.InsightRun{TunnelID: logTunnel, CreatedAt: now.Add(-time.Hour), Status: store.InsightOK, Assessment: "media.example.com is down.",
		Recommendations: `[{"code":"insight_origin_refused","hostname":"media.example.com","urgency":"critical","title":"Down","evidence":[{"kind":"probe","hostname":"media.example.com"}]}]`}
	state := func() web.InsightState {
		t.Helper()
		snap, err := srv.loadSnapshot(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range srv.findingsFor(t.Context(), snap, tunnel) {
			snap.ignored[store.FindingRef{Code: f.Code, TunnelID: logTunnel, Hostname: f.Hostname}] = true
		}
		logs := web.LogRecording{Percent: 25, Patterns: []web.LogPattern{{Label: "Service not running", Meaning: "outage", Hostname: host, Recent: 9,
			FirstSeen: now, Disabled: snap.disabled(host)}}}
		return srv.insightState(t.Context(), snap, tunnel, run, logs)
	}
	if got := state(); got.Level != web.LevelCritical || got.Recommendations != 1 {
		t.Errorf("before: %+v, want critical", got)
	}
	switchTo(t, h, host, store.MonitoringDisabled)
	if got := state(); got.Level != web.LevelOK || got.Recommendations != 0 || got.Later != "" || strings.Contains(got.Sentence, host) {
		t.Errorf("disabled: %+v, want all good without a word about it", got)
	}

	// Another problem remains, and one that both had is over for the other.
	run.Recommendations = strings.TrimSuffix(run.Recommendations, "]") + `,
		{"code":"insight_origin_eof","hostname":"files.example.com","urgency":"warning","title":"Files","evidence":[{"kind":"finding","hostname":"files.example.com"}]},
		{"code":"insight_origin_refused","hostname":"media.example.com","urgency":"critical","title":"Both","evidence":[
			{"kind":"log_pattern","hostname":"media.example.com","text":"Service not running: "},{"kind":"log_pattern","hostname":"files.example.com","text":"Empty answer: "}]}]`
	if got := state(); got.Level != web.LevelWarning || got.Recommendations != 1 || strings.Contains(got.Sentence, host) {
		t.Errorf("disabled next to another problem: %+v, want only the other one", got)
	}
}

// What was logged while a service was off is no news once it is back.
func TestReenabledServiceStartsFresh(t *testing.T) {
	srv, _ := newTestServer(t)
	addLogTunnel(t, srv)
	srv.recorder = tunnellog.NewRecorder(nil, srv.store, tunnellog.Config{Session: time.Minute}, nil, srv.log)
	service := insights.New(nil, srv.store, nil, insights.Config{SendHostnames: true}, srv.log)
	const host = "media.example.com"
	now := time.Now()
	log := func(at time.Time) {
		t.Helper()
		if err := srv.store.AddLogPatterns(t.Context(), logTunnel, []store.LogPattern{{Fingerprint: "a", Category: tunnellog.CategoryRefused,
			Hostname: host, Count: 500, FirstSeen: at, LastSeen: at}}, 10); err != nil {
			t.Fatal(err)
		}
	}
	recent := func() (page, model int) {
		t.Helper()
		snap, err := srv.loadSnapshot(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		logs, err := srv.logRecording(t.Context(), snap, store.Tunnel{ID: logTunnel, Name: "home-lab"})
		if err != nil {
			t.Fatal(err)
		}
		facts, err := service.Facts(t.Context(), logTunnel)
		if err != nil {
			t.Fatal(err)
		}
		return logs.Patterns[0].Recent, facts.Evidence["L1"].Recent
	}
	if err := srv.store.SetMonitoring(t.Context(), logTunnel, store.MonitoringPeriod{Hostname: host, State: store.MonitoringDisabled}, now.Add(-3*time.Hour)); err != nil {
		t.Fatal(err)
	}
	log(now.Add(-2 * time.Hour))
	if err := srv.store.SetMonitoring(t.Context(), logTunnel, store.MonitoringPeriod{Hostname: host, State: store.MonitoringActive}, now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if page, model := recent(); page != 0 || model != 0 {
		t.Errorf("after the break: %d on the page, %d for the model, want 0", page, model)
	}
	log(now)
	if page, model := recent(); page == 0 || model == 0 {
		t.Errorf("failing again: %d on the page, %d for the model, want it to count", page, model)
	}
}

func TestSettingsOfVanishedHostnamesCanBeForgotten(t *testing.T) {
	srv, h := newTestServer(t)
	switchTo(t, h, publicHost, store.MonitoringDisabled)
	if _, err := srv.store.ReplaceIngress(t.Context(), "t1", nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	if body := get(t, h, "/ingress").Body.String(); !strings.Contains(body, "Settings without a hostname") || !strings.Contains(body, publicHost) {
		t.Error("the ingress page lacks the kept setting")
	}
	switchTo(t, h, publicHost, store.MonitoringActive)
	if body := get(t, h, "/ingress").Body.String(); strings.Contains(body, "Settings without a hostname") {
		t.Error("the setting is still listed after forgetting it")
	}
}

// A recommendation goes away only if all of its reasons are switched off.
func TestOnlyDisabledRecommendationsAreHidden(t *testing.T) {
	rules := []store.IngressRule{
		{Hostname: "off.example.com", Path: "/a", Service: "http://media:8096"},
		{Hostname: "off.example.com", Path: "/b", Service: "http://media:8096"},
		{Hostname: "on.example.com", Service: "http://web:80"},
		{Hostname: "also-on.example.com", Service: "http://web:80"},
	}
	disabled := func(host string) bool { return host == "off.example.com" }
	named := insights.Evidence{Kind: insights.KindLog, Hostname: "off.example.com"}
	tests := []struct {
		name  string
		extra []insights.Evidence
		want  bool
	}{
		{"named", nil, true},
		{"by its service", []insights.Evidence{{Kind: insights.KindLog, Service: "http://media:8096"}}, true},
		{"its probe", []insights.Evidence{{Kind: insights.KindProbe, Hostname: "off.example.com"}}, true},
		{"whole tunnel in the log", []insights.Evidence{{Kind: insights.KindLog}}, false},
		{"whole tunnel as a finding", []insights.Evidence{{Kind: insights.KindFinding}}, false},
		{"service of others", []insights.Evidence{{Kind: insights.KindLog, Service: "http://web:80"}}, false},
		{"another hostname", []insights.Evidence{{Kind: insights.KindLog, Hostname: "on.example.com"}}, false},
	}
	for _, tt := range tests {
		r := insights.Recommendation{Evidence: append([]insights.Evidence{named}, tt.extra...)}
		if got := onlyDisabled(r, rules, disabled); got != tt.want {
			t.Errorf("%s: hidden = %v, want %v", tt.name, got, tt.want)
		}
	}
	byService := insights.Recommendation{Evidence: tests[1].extra}
	if !onlyDisabled(byService, rules, disabled) {
		t.Error("a recommendation that only names the disabled service is shown, want it hidden")
	}
}

func TestMonitoringNoteIsCountedInCharacters(t *testing.T) {
	srv, h := newTestServer(t)
	note := strings.Repeat("ä", maxMonitoringNote)
	postForm(t, h, "/hostnames/monitoring", url.Values{"hostname": {publicHost}, "state": {store.MonitoringDisabled}, "note": {note + "x"}})
	m, err := srv.store.Monitoring(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if p, _ := m.Current(publicHost, time.Now()); p.Note != note {
		t.Errorf("note has %d characters, want %d", len([]rune(p.Note)), maxMonitoringNote)
	}
}
