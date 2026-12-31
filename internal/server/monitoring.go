package server

import (
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/daknoblo/CFTM/internal/scrub"
	"github.com/daknoblo/CFTM/internal/store"
)

// maxMonitoringNote is in characters, like the limit of the input field.
const maxMonitoringNote = 200

// handleMonitoring switches the checks or the whole monitoring of a hostname off
// or on. It changes nothing at Cloudflare.
func (s *Server) handleMonitoring(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	period := store.MonitoringPeriod{
		Hostname: strings.ToLower(strings.TrimSpace(r.FormValue("hostname"))),
		State:    r.FormValue("state"),
	}
	if note := []rune(scrub.Printable(r.FormValue("note"), 4*maxMonitoringNote)); len(note) > maxMonitoringNote {
		period.Note = string(note[:maxMonitoringNote])
	} else {
		period.Note = string(note)
	}
	switch period.State {
	case store.MonitoringActive, store.MonitoringChecksOff, store.MonitoringDisabled:
	default:
		http.Error(w, "the state must be active, checks_off or disabled", http.StatusBadRequest)
		return
	}
	if raw := r.FormValue("resume"); raw != "" {
		day, err := time.ParseInLocation(time.DateOnly, raw, time.Local)
		if err != nil || !day.After(now) {
			http.Error(w, "the day to switch it on again must be a date in the future", http.StatusBadRequest)
			return
		}
		period.ResumeAt = day
	}

	tunnelID, known, err := s.publishedBy(r, period.Hostname, now)
	if err != nil {
		s.serverError(w, r, "looking up the hostname", err)
		return
	}
	if !known {
		http.Error(w, "no tunnel publishes this hostname", http.StatusNotFound)
		return
	}
	if err := s.store.SetMonitoring(r.Context(), tunnelID, period, now); err != nil {
		s.serverError(w, r, "changing the monitoring state", err)
		return
	}

	target := "/ingress"
	if from := r.FormValue("tunnel"); from != "" {
		target = "/tunnels/" + url.PathEscape(from) + "#ingress"
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

// publishedBy finds the tunnel of a hostname, preferably the one whose page the
// request came from. A hostname that is gone is still
// known while its setting is kept, so the setting can be removed.
func (s *Server) publishedBy(r *http.Request, hostname string, now time.Time) (tunnelID string, known bool, err error) {
	if hostname == "" {
		return "", false, nil
	}
	rules, err := s.store.Ingress(r.Context(), "")
	if err != nil {
		return "", false, err
	}
	for _, rule := range rules {
		if strings.ToLower(rule.Hostname) == hostname && (!known || rule.TunnelID == r.FormValue("tunnel")) {
			tunnelID, known = rule.TunnelID, true
		}
	}
	if known {
		return tunnelID, true, nil
	}
	monitoring, err := s.store.Monitoring(r.Context())
	if err != nil {
		return "", false, err
	}
	_, kept := monitoring.Current(hostname, now)
	return "", kept, nil
}
