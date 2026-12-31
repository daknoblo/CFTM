package collector

import (
	"context"
	"testing"
	"time"

	"github.com/daknoblo/CFTM/internal/prober"
	"github.com/daknoblo/CFTM/internal/store"
)

type stubProber struct {
	class  string
	token  bool
	probed []prober.Target
	// during runs while the round is under way.
	during func()
}

func (s *stubProber) HasServiceToken() bool { return s.token }

func (s *stubProber) ProbeAll(_ context.Context, targets []prober.Target, skip func(string) bool) []store.ProbeResult {
	s.probed = targets
	if s.during != nil {
		defer s.during()
	}
	out := make([]store.ProbeResult, 0, len(targets))
	for _, target := range targets {
		if skip(target.Hostname) {
			continue
		}
		out = append(out, store.ProbeResult{
			Hostname:   target.Hostname,
			CheckedAt:  time.Now(),
			Class:      s.class,
			StatusCode: 200,
			LatencyMS:  12,
		})
	}
	return out
}

func (s *stubProber) hostnames() []string {
	out := make([]string, 0, len(s.probed))
	for _, target := range s.probed {
		out = append(out, target.Hostname)
	}
	return out
}

func TestProbeOnceStoresResultsAndTransitions(t *testing.T) {
	api := newFakeAPI()
	api.tunnels.Store(oneHealthyTunnel)
	api.connectors.Store(oneConnector)
	api.configuration.Store(`{"success":true,"result":{"version":3,"config":{"ingress":[
	  {"hostname":"app.example.com","service":"http://127.0.0.1:8091"},
	  {"hostname":"ssh.example.com","service":"ssh://localhost:22"},
	  {"service":"http_status:404"}
	]}}}`)

	c, st := newTestCollector(t, api)
	ctx := t.Context()
	c.PollOnce(ctx)

	p := &stubProber{class: prober.ClassOK, token: true}
	if err := c.ProbeOnce(ctx, p); err != nil {
		t.Fatalf("ProbeOnce() error = %v, want nil", err)
	}

	// Only the HTTP rule is probeable.
	if got := p.hostnames(); len(got) != 1 || got[0] != "app.example.com" {
		t.Fatalf("probed = %v, want only the HTTP hostname", got)
	}

	latest, err := st.LatestProbeResults(ctx)
	if err != nil {
		t.Fatalf("LatestProbeResults() error = %v", err)
	}
	if latest["app.example.com"].Class != prober.ClassOK {
		t.Errorf("stored class = %q, want %q", latest["app.example.com"].Class, prober.ClassOK)
	}

	events := probeEvents(t, st)
	if len(events) != 1 || events[0].ToState != prober.ClassOK {
		t.Fatalf("events = %+v, want one transition into ok", events)
	}
	if events[0].TunnelID != "t1" {
		t.Errorf("event tunnel = %q, want t1", events[0].TunnelID)
	}

	// An unchanged class must not produce another event.
	if err := c.ProbeOnce(ctx, p); err != nil {
		t.Fatalf("second ProbeOnce() error = %v", err)
	}
	if events := probeEvents(t, st); len(events) != 1 {
		t.Errorf("events = %d, want no event for an unchanged class", len(events))
	}

	// A class change is recorded with both states.
	p.class = prober.ClassTunnelDown
	if err := c.ProbeOnce(ctx, p); err != nil {
		t.Fatalf("third ProbeOnce() error = %v", err)
	}
	events = probeEvents(t, st)
	if len(events) != 2 {
		t.Fatalf("events = %d, want a transition to be recorded", len(events))
	}
	if events[0].FromState != prober.ClassOK || events[0].ToState != prober.ClassTunnelDown {
		t.Errorf("event = %+v, want ok -> tunnel_down", events[0])
	}
}

func TestProbeOnceWithoutIngress(t *testing.T) {
	c, _ := newTestCollector(t, newFakeAPI())
	p := &stubProber{class: prober.ClassOK}

	if err := c.ProbeOnce(t.Context(), p); err != nil {
		t.Fatalf("ProbeOnce() error = %v, want nil", err)
	}
	if p.probed != nil {
		t.Errorf("probed = %v, want no probes without ingress rules", p.probed)
	}
}

// The audit is what makes a hostname known to be public; before it has run,
// every target keeps the token so guarded hostnames are still reachable.
func TestProbeOnceWithholdsTokenFromPublicHostnames(t *testing.T) {
	api := newFakeAPI()
	api.tunnels.Store(oneHealthyTunnel)
	api.connectors.Store(oneConnector)
	api.configuration.Store(`{"success":true,"result":{"version":3,"config":{"ingress":[
	  {"hostname":"app.example.com","service":"http://127.0.0.1:8091"},
	  {"hostname":"public-app.example.com","service":"http://127.0.0.1:8096"}
	]}}}`)
	api.accessApps.Store(`{"success":true,"result":[
	  {"id":"a1","name":"app.example.com","domain":"app.example.com"}]}`)

	c, _ := newTestCollector(t, api)
	ctx := t.Context()
	c.PollOnce(ctx)

	p := &stubProber{class: prober.ClassOK, token: true}

	// Without an audit nothing is known to be public, so both carry the token.
	if err := c.ProbeOnce(ctx, p); err != nil {
		t.Fatalf("ProbeOnce() error = %v", err)
	}
	for _, target := range p.probed {
		if !target.UseServiceToken {
			t.Errorf("%s: UseServiceToken = false before the audit ran, want true", target.Hostname)
		}
	}

	if err := c.AuditAccess(ctx); err != nil {
		t.Fatalf("AuditAccess() error = %v", err)
	}
	if err := c.ProbeOnce(ctx, p); err != nil {
		t.Fatalf("ProbeOnce() error = %v", err)
	}

	byHost := map[string]prober.Target{}
	for _, target := range p.probed {
		byHost[target.Hostname] = target
	}
	if len(byHost) != 2 {
		t.Fatalf("probed = %v, want both hostnames", p.probed)
	}
	if !byHost["app.example.com"].UseServiceToken {
		t.Error("guarded hostname should keep the service token")
	}
	if byHost["public-app.example.com"].UseServiceToken {
		t.Error("public hostname must not receive the service token")
	}
}

func probeEvents(t *testing.T, st *store.Store) []store.Event {
	t.Helper()
	all, err := st.Events(t.Context(), 100)
	if err != nil {
		t.Fatalf("Events() error = %v", err)
	}
	var out []store.Event
	for _, e := range all {
		if e.Kind == store.EventProbe {
			out = append(out, e)
		}
	}
	return out
}

const twoHostnames = `{"success":true,"result":{"version":3,"config":{"ingress":[
  {"hostname":"app.example.com","service":"http://127.0.0.1:8091"},
  {"hostname":"files.example.com","service":"http://127.0.0.1:8092"},
  {"service":"http_status:404"}
]}}}`

func setMonitoring(t *testing.T, st *store.Store, hostname, state string) {
	t.Helper()
	if err := st.SetMonitoring(t.Context(), "t1", store.MonitoringPeriod{Hostname: hostname, State: state}, time.Now()); err != nil {
		t.Fatal(err)
	}
}

func TestProbeOnceLeavesOutSwitchedOffHostnames(t *testing.T) {
	for _, state := range []string{store.MonitoringChecksOff, store.MonitoringDisabled} {
		t.Run(state, func(t *testing.T) {
			api := newFakeAPI()
			api.tunnels.Store(oneHealthyTunnel)
			api.connectors.Store(oneConnector)
			api.configuration.Store(twoHostnames)
			c, st := newTestCollector(t, api)
			c.PollOnce(t.Context())

			setMonitoring(t, st, "app.example.com", state)
			p := &stubProber{class: prober.ClassOriginError}
			if err := c.ProbeOnce(t.Context(), p); err != nil {
				t.Fatal(err)
			}
			if got := p.hostnames(); len(got) != 1 || got[0] != "files.example.com" {
				t.Errorf("probed = %v, want only files.example.com", got)
			}

			setMonitoring(t, st, "app.example.com", store.MonitoringActive)
			if err := c.ProbeOnce(t.Context(), p); err != nil {
				t.Fatal(err)
			}
			if got := p.hostnames(); len(got) != 2 {
				t.Errorf("probed = %v, want both after switching on", got)
			}
		})
	}
}

// Switching off while the request is under way must not leave a result, an
// event or a notification behind.
func TestProbeOnceDropsResultsOfARoundUnderWay(t *testing.T) {
	api := newFakeAPI()
	api.tunnels.Store(oneHealthyTunnel)
	api.connectors.Store(oneConnector)
	api.configuration.Store(twoHostnames)
	c, st := newTestCollector(t, api)
	c.PollOnce(t.Context())

	p := &stubProber{class: prober.ClassOriginError}
	p.during = func() { setMonitoring(t, st, "app.example.com", store.MonitoringDisabled) }
	if err := c.ProbeOnce(t.Context(), p); err != nil {
		t.Fatal(err)
	}
	latest, err := st.LatestProbeResults(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, stored := latest["app.example.com"]; stored || len(latest) != 1 {
		t.Errorf("results = %+v, want only files.example.com", latest)
	}
	if got := probeEvents(t, st); len(got) != 1 || got[0].Hostname != "files.example.com" {
		t.Errorf("events = %+v, want only files.example.com", got)
	}
}

// Whoever switches a hostname on again wants to know how it is doing.
func TestProbeOnceReportsTheFirstResultAfterABreak(t *testing.T) {
	api := newFakeAPI()
	api.tunnels.Store(oneHealthyTunnel)
	api.connectors.Store(oneConnector)
	api.configuration.Store(twoHostnames)
	c, st := newTestCollector(t, api)
	c.PollOnce(t.Context())

	earlier := time.Now().Add(-time.Hour)
	if err := st.AddProbeResults(t.Context(), []store.ProbeResult{{Hostname: "app.example.com", CheckedAt: earlier, Class: prober.ClassOriginError}}); err != nil {
		t.Fatal(err)
	}
	setMonitoring(t, st, "app.example.com", store.MonitoringDisabled)
	setMonitoring(t, st, "app.example.com", store.MonitoringActive)
	if err := c.ProbeOnce(t.Context(), &stubProber{class: prober.ClassOriginError}); err != nil {
		t.Fatal(err)
	}
	for _, e := range probeEvents(t, st) {
		if e.Hostname == "app.example.com" && e.FromState == "" {
			return
		}
	}
	t.Error("no event for the first result, want one although the class is the old one")
}

// A failed or empty answer looks like a removal and must not cost the setting.
func TestPollKeepsMonitoringThroughFaultyAnswers(t *testing.T) {
	api := newFakeAPI()
	api.tunnels.Store(oneHealthyTunnel)
	api.connectors.Store(oneConnector)
	api.configuration.Store(twoHostnames)
	c, st := newTestCollector(t, api)
	c.PollOnce(t.Context())
	setMonitoring(t, st, "app.example.com", store.MonitoringDisabled)

	for _, broken := range []func(){
		func() { api.fail.Store(true) },
		func() { api.fail.Store(false); api.tunnels.Store(`{"success":true,"result":[]}`) },
	} {
		broken()
		c.PollOnce(t.Context())
		m, err := st.Monitoring(t.Context())
		if err != nil || !m.Disabled("app.example.com", time.Now()) {
			t.Fatalf("setting lost after a faulty answer (err %v)", err)
		}
	}
	api.tunnels.Store(oneHealthyTunnel)
	c.PollOnce(t.Context())
	m, _ := st.Monitoring(t.Context())
	if p, ok := m.Current("app.example.com", time.Now()); !ok || !p.MissingSince.IsZero() {
		t.Errorf("period = %+v, %v, want it untouched once the hostname is back", p, ok)
	}
}
