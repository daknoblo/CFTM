package store

import (
	"path/filepath"
	"testing"
	"time"
)

var monitoringStart = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func monitoringEvents(t *testing.T, s *Store) []Event {
	t.Helper()
	all, err := s.Events(t.Context(), 100)
	if err != nil {
		t.Fatal(err)
	}
	var out []Event
	for _, e := range all {
		if e.Kind == EventMonitoring {
			out = append(out, e)
		}
	}
	return out
}

func monitoringOf(t *testing.T, s *Store) Monitoring {
	t.Helper()
	m, err := s.Monitoring(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestMonitoringStatesSurviveARestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	set := func(state, note string, at time.Time) {
		t.Helper()
		if err := s.SetMonitoring(t.Context(), "t1", MonitoringPeriod{Hostname: "App.example.com", State: state, Note: note}, at); err != nil {
			t.Fatal(err)
		}
	}
	at := monitoringStart
	set(MonitoringActive, "", at)
	set(MonitoringChecksOff, "", at.Add(time.Hour))
	set(MonitoringDisabled, "moved", at.Add(2*time.Hour))
	set(MonitoringDisabled, "moved away", at.Add(3*time.Hour))

	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if s, err = Open(path); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()

	now := at.Add(4 * time.Hour)
	period, ok := monitoringOf(t, s).Current("app.EXAMPLE.com", now)
	if !ok || period.State != MonitoringDisabled || period.Note != "moved away" || !period.StartedAt.Equal(at.Add(2*time.Hour)) {
		t.Errorf("current = %+v, %v, want disabled since the first save, with the new note", period, ok)
	}
	if got := monitoringEvents(t, s); len(got) != 2 {
		t.Errorf("events = %+v, want one per change of state", got)
	}

	set(MonitoringActive, "", now)
	m := monitoringOf(t, s)
	if since, valid := m.ValidSince("app.example.com", now); m.Disabled("app.example.com", now) || !valid || !since.Equal(now) {
		t.Errorf("valid since %s, %v, want active from now on", since, valid)
	}
	if got := len(m.Of("app.example.com")); got != 2 {
		t.Errorf("periods = %d, want both to stay as history", got)
	}
}

func TestMonitoringEndsOnItsDate(t *testing.T) {
	s := openTest(t)
	resume := monitoringStart.Add(24 * time.Hour)
	if err := s.SetMonitoring(t.Context(), "t1", MonitoringPeriod{Hostname: "app.example.com", State: MonitoringDisabled, ResumeAt: resume}, monitoringStart); err != nil {
		t.Fatal(err)
	}
	m := monitoringOf(t, s)
	if !m.Disabled("app.example.com", resume.Add(-time.Second)) || m.Disabled("app.example.com", resume) {
		t.Error("the period must end exactly at its date, even before anybody writes that down")
	}
	for range 2 {
		if err := s.ResumeDueMonitoring(t.Context(), resume.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	if got := monitoringOf(t, s).Of("app.example.com"); len(got) != 1 || !got[0].EndedAt.Equal(resume) {
		t.Errorf("periods = %+v, want one that ended at the date", got)
	}
	if got := monitoringEvents(t, s); len(got) != 2 || got[0].ToState != MonitoringActive {
		t.Errorf("events = %+v, want one for each end", got)
	}
}

// A hostname can be published by two tunnels. Both events belong to the same one.
func TestMonitoringEndsInItsTunnel(t *testing.T) {
	s := openTest(t)
	for _, tunnel := range []string{"t1", "t2", "t3"} {
		if _, err := s.ReplaceIngress(t.Context(), tunnel, []IngressRule{{TunnelID: tunnel, Hostname: "app.example.com", Service: "http://a:80"}}, monitoringStart); err != nil {
			t.Fatal(err)
		}
	}
	resume := monitoringStart.Add(24 * time.Hour)
	if err := s.SetMonitoring(t.Context(), "t2", MonitoringPeriod{Hostname: "app.example.com", State: MonitoringDisabled, ResumeAt: resume}, monitoringStart); err != nil {
		t.Fatal(err)
	}
	if err := s.ResumeDueMonitoring(t.Context(), resume); err != nil {
		t.Fatal(err)
	}
	if got := monitoringEvents(t, s); len(got) != 2 || got[0].TunnelID != "t2" {
		t.Errorf("events = %+v, want both in t2", got)
	}
}

func TestMonitoringOfAVanishedHostname(t *testing.T) {
	const grace = 7 * 24 * time.Hour
	s := openTest(t)
	now := monitoringStart
	publish := func(tunnel string, hosts ...string) {
		t.Helper()
		rules := make([]IngressRule, 0, len(hosts))
		for i, h := range hosts {
			rules = append(rules, IngressRule{Index: i, Hostname: h, Service: "http://x:1"})
		}
		if _, err := s.ReplaceIngress(t.Context(), tunnel, rules, now); err != nil {
			t.Fatal(err)
		}
		if err := s.ReconcileMonitoring(t.Context(), true, grace, now); err != nil {
			t.Fatal(err)
		}
	}
	// pass lets days go by in which the same rules are seen again and again.
	pass := func(days int) {
		t.Helper()
		for range days * 4 {
			now = now.Add(6 * time.Hour)
			if err := s.ReconcileMonitoring(t.Context(), true, grace, now); err != nil {
				t.Fatal(err)
			}
		}
	}
	publish("t1", "App.example.com")
	if err := s.SetMonitoring(t.Context(), "t1", MonitoringPeriod{Hostname: "app.example.com", State: MonitoringDisabled}, now); err != nil {
		t.Fatal(err)
	}

	// Gone for six days, back in another tunnel, gone again: the clock restarts.
	publish("t1")
	pass(6)
	publish("t2", "app.example.com")
	pass(1)
	publish("t2")
	pass(6)
	if !monitoringOf(t, s).Disabled("app.example.com", now) {
		t.Fatal("setting lost within the grace period")
	}
	pass(2)
	if monitoringOf(t, s).Disabled("app.example.com", now) {
		t.Error("setting kept although the hostname is gone for good")
	}
	if got := monitoringEvents(t, s); len(got) != 2 {
		t.Errorf("events = %+v, want the start and the removal", got)
	}
}

// Two short faults far apart must not add up to one long absence.
func TestMonitoringSurvivesSeparateFaults(t *testing.T) {
	const grace = 7 * 24 * time.Hour
	rules := []IngressRule{{Hostname: "BÜCHER.example.com", Service: "http://x:1"}}
	for name, between := range map[string]func(s *Store, now *time.Time){
		"CFTM was off": func(_ *Store, now *time.Time) { *now = now.Add(8 * 24 * time.Hour) },
		"back, but another tunnel kept failing": func(s *Store, now *time.Time) {
			if _, err := s.ReplaceIngress(t.Context(), "t1", rules, *now); err != nil {
				t.Fatal(err)
			}
			for range 8 * 4 {
				*now = now.Add(6 * time.Hour)
				if err := s.ReconcileMonitoring(t.Context(), false, grace, *now); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := s.ReplaceIngress(t.Context(), "t1", nil, *now); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, now := openTest(t), monitoringStart
			if err := s.SetMonitoring(t.Context(), "t1", MonitoringPeriod{Hostname: "bücher.example.com", State: MonitoringDisabled}, now); err != nil {
				t.Fatal(err)
			}
			for i := range 2 {
				if i == 1 {
					between(s, &now)
				}
				if err := s.ReconcileMonitoring(t.Context(), true, grace, now); err != nil {
					t.Fatal(err)
				}
			}
			if !monitoringOf(t, s).Disabled("bücher.example.com", now) {
				t.Error("setting lost, want it kept")
			}
		})
	}
}
