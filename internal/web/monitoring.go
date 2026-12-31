package web

import "time"

// MonitoringLabel names a monitoring state.
func MonitoringLabel(state string) string {
	switch state {
	case "checks_off":
		return "checks off"
	case "disabled":
		return "disabled"
	default:
		return "active"
	}
}

func dateValue(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.In(time.Local).Format(time.DateOnly)
}

// hostLabel marks a hostname that is not being checked in a list of options.
func hostLabel(q TunnelQuality, host string) string {
	if state := q.States[host]; state != "" {
		return host + " (" + MonitoringLabel(state) + ")"
	}
	return host
}

// accessTone keeps the state of a disabled hostname readable without alarming.
func accessTone(rule Ingress) string {
	if rule.Monitoring.State == "disabled" {
		return "badge badge-muted"
	}
	return accessBadgeClass(rule.Access)
}
