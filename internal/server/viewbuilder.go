package server

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/daknoblo/CFTM/internal/collector"
	"github.com/daknoblo/CFTM/internal/insights"
	"github.com/daknoblo/CFTM/internal/prober"
	"github.com/daknoblo/CFTM/internal/store"
	"github.com/daknoblo/CFTM/internal/web"
)

// heartbeatBuckets splits the last 24 hours into half-hour segments.
const heartbeatBuckets = 48

// uptimeWindows are the availability figures shown on a tunnel page.
var uptimeWindows = []struct {
	Label  string
	Window time.Duration
}{
	{"24 hours", 24 * time.Hour},
	{"7 days", 7 * 24 * time.Hour},
	{"30 days", 30 * 24 * time.Hour},
}

// snapshot is everything the read model needs, loaded once per request.
type snapshot struct {
	now            time.Time
	tunnels        []store.Tunnel
	connectors     map[string][]store.Connector
	connections    map[string][]store.Connection
	ingress        map[string][]store.IngressRule
	apps           []store.AccessApp
	tokens         []store.ServiceToken
	probes         map[string]store.ProbeResult
	latestRelease  string
	auditAvailable bool
	alertCoverage  collector.AlertCoverage

	// monitoring says which hostnames were switched off, and when.
	monitoring store.Monitoring
	// ignored are the findings the operator muted in the UI.
	ignored map[store.FindingRef]bool
	// expectedPublic merges the configured exceptions with the hostnames whose
	// coverage finding was muted, so both routes reach the same conclusion.
	expectedPublic map[string]bool
}

func (s *Server) loadSnapshot(ctx context.Context) (snapshot, error) {
	now := time.Now()
	snap := snapshot{
		now:         now,
		connectors:  map[string][]store.Connector{},
		connections: map[string][]store.Connection{},
		ingress:     map[string][]store.IngressRule{},
	}

	var err error
	if snap.tunnels, err = s.store.Tunnels(ctx); err != nil {
		return snap, fmt.Errorf("load tunnels: %w", err)
	}

	connectors, err := s.store.Connectors(ctx, "")
	if err != nil {
		return snap, fmt.Errorf("load connectors: %w", err)
	}
	for _, c := range connectors {
		snap.connectors[c.TunnelID] = append(snap.connectors[c.TunnelID], c)
	}

	connections, err := s.store.Connections(ctx, "")
	if err != nil {
		return snap, fmt.Errorf("load connections: %w", err)
	}
	for _, c := range connections {
		snap.connections[c.TunnelID] = append(snap.connections[c.TunnelID], c)
	}

	rules, err := s.store.Ingress(ctx, "")
	if err != nil {
		return snap, fmt.Errorf("load ingress: %w", err)
	}
	for _, r := range rules {
		snap.ingress[r.TunnelID] = append(snap.ingress[r.TunnelID], r)
	}

	if snap.apps, err = s.store.AccessApps(ctx); err != nil {
		return snap, fmt.Errorf("load access apps: %w", err)
	}
	if snap.tokens, err = s.store.ServiceTokens(ctx); err != nil {
		return snap, fmt.Errorf("load service tokens: %w", err)
	}
	if snap.probes, err = s.store.LatestProbeResults(ctx); err != nil {
		return snap, fmt.Errorf("load probe results: %w", err)
	}
	if snap.monitoring, err = s.store.Monitoring(ctx); err != nil {
		return snap, fmt.Errorf("load monitoring states: %w", err)
	}
	if snap.ignored, err = s.store.IgnoredFindingSet(ctx); err != nil {
		return snap, fmt.Errorf("load ignored findings: %w", err)
	}
	snap.expectedPublic = s.effectivePublic(snap.ignored)

	snap.latestRelease = s.collector.LatestRelease(ctx)
	snap.auditAvailable = !s.collector.AccessAuditAt(ctx).IsZero()
	snap.alertCoverage = s.collector.TunnelAlerts(ctx)

	return snap, nil
}

// effectivePublic treats a muted coverage finding like a configured exception:
// the hostname stays monitored but stops counting as a gap.
func (s *Server) effectivePublic(ignored map[store.FindingRef]bool) map[string]bool {
	out := make(map[string]bool, len(s.cfg.ExpectedPublic)+len(ignored))
	for host := range s.cfg.ExpectedPublic {
		out[host] = true
	}
	for ref := range ignored {
		if ref.Code == collector.FindingAccessUnprotected && ref.Hostname != "" {
			out[ref.Hostname] = true
		}
	}
	return out
}

// findingsFor evaluates the derived health signals of one tunnel.
func (s *Server) findingsFor(ctx context.Context, snap snapshot, t store.Tunnel) []collector.Finding {
	recent, err := s.store.StatusHistory(ctx, t.ID, snap.now.Add(-collector.FlapWindow))
	if err != nil {
		s.log.Warn("reading status history failed", "tunnel", t.ID, "err", err)
	}

	return collector.Evaluate(collector.HealthInput{
		Tunnel:               t,
		Connectors:           snap.connectors[t.ID],
		Connections:          snap.connections[t.ID],
		Ingress:              snap.ingress[t.ID],
		AccessApps:           snap.apps,
		ServiceTokens:        snap.tokens,
		AccessAuditAvailable: snap.auditAvailable,
		ExpectedPublic:       snap.expectedPublic,
		AlertCoverage:        snap.alertCoverage,
		LatestRelease:        snap.latestRelease,
		RecentChanges:        len(recent),
		Now:                  snap.now,
	})
}

func (snap snapshot) disabled(hostname string) bool {
	return hostname != "" && snap.monitoring.Disabled(hostname, snap.now)
}

// openFindings returns the findings that ask for something to be done, and apart
// from them those about the protection of disabled hostnames. The latter count
// nowhere, but they are shown: switching a service off does not unpublish it.
func (s *Server) openFindings(ctx context.Context, snap snapshot, t store.Tunnel) (open, dormant []collector.Finding) {
	for _, f := range visibleFindings(s.findingsFor(ctx, snap, t), t.ID, snap.ignored) {
		switch {
		case !snap.disabled(f.Hostname):
			open = append(open, f)
		case collector.ConcernsExposure(f.Code):
			f.Severity = collector.SeverityInfo
			dormant = append(dormant, f)
		}
	}
	return open, dormant
}

// buildCard renders one tunnel with the muted findings left out.
func (s *Server) buildCard(ctx context.Context, snap snapshot, t store.Tunnel) web.TunnelCard {
	visible, _ := s.openFindings(ctx, snap, t)

	uptime, err := s.store.UptimeFor(ctx, t.ID, 24*time.Hour, snap.now)
	if err != nil {
		s.log.Warn("computing uptime failed", "tunnel", t.ID, "err", err)
	}

	return web.TunnelCard{
		ID:           t.ID,
		Name:         t.Name,
		Status:       t.Status,
		Severity:     string(collector.WorstSeverity(visible)),
		Connectors:   len(snap.connectors[t.ID]),
		Connections:  len(snap.connections[t.ID]),
		Colos:        colosOf(snap.connections[t.ID]),
		Versions:     versionsOf(snap.connectors[t.ID]),
		IngressCount: countHostnames(snap, snap.ingress[t.ID], false),
		Disabled:     countHostnames(snap, snap.ingress[t.ID], true),
		Probes:       probeSummary(snap, snap.ingress[t.ID]),
		Findings:     toWebFindings(visible),
		Uptime24h:    toWebUptime("24 hours", 24*time.Hour, uptime),
		Heartbeats:   s.heartbeats(ctx, t.ID, snap.now),
		LastSeen:     t.LastSeen,
		ConnectedFor: web.FormatDuration(t.ConnsActiveAt, snap.now),
	}
}

// probeSummary counts the latest probe outcome across the hostnames of a tunnel
// that are being checked. Ones that were never checked count towards Total but not Checked,
// so a partly probed tunnel cannot look like a failing one.
func probeSummary(snap snapshot, rules []store.IngressRule) web.Probes {
	seen := map[string]bool{}
	var out web.Probes
	for _, r := range rules {
		if r.Hostname == "" || !isHTTPService(r.Service) || seen[r.Hostname] {
			continue
		}
		seen[r.Hostname] = true
		if snap.monitoring.State(r.Hostname, snap.now) != store.MonitoringActive {
			continue
		}
		out.Total++

		probe, ok := snap.latestProbe(r.Hostname)
		if !ok {
			continue
		}
		out.Checked++
		if probe.Class == prober.ClassOK {
			out.OK++
			continue
		}
		out.Worst = worseProbeClass(out.Worst, probe.Class)
	}
	return out
}

// probeFailed is the rank from which on a check counts as failed.
const probeFailed = 3

// latestProbe returns the last result of a hostname if it describes the present.
func (snap snapshot) latestProbe(hostname string) (store.ProbeResult, bool) {
	probe, ok := snap.probes[hostname]
	since, active := snap.monitoring.ValidSince(hostname, snap.now)
	return probe, ok && active && !probe.CheckedAt.Before(since)
}

// probeClassRank orders probe classes so the most serious one wins.
func probeClassRank(class string) int {
	switch class {
	case prober.ClassTunnelDown:
		return 6
	case prober.ClassOriginError:
		return 5
	case prober.ClassTimeout, prober.ClassDNSError, prober.ClassTLSError:
		return 4
	case prober.ClassHTTPError:
		return 3
	case prober.ClassAccessDenied:
		return 2
	case prober.ClassAccessChallenge, prober.ClassEdgeCached:
		return 1
	default:
		return 0
	}
}

func worseProbeClass(a, b string) string {
	if probeClassRank(b) > probeClassRank(a) {
		return b
	}
	return a
}

// visibleFindings drops the findings the operator muted.
func visibleFindings(findings []collector.Finding, tunnelID string, ignored map[store.FindingRef]bool) []collector.Finding {
	if len(ignored) == 0 {
		return findings
	}
	out := make([]collector.Finding, 0, len(findings))
	for _, f := range findings {
		ref := store.FindingRef{
			Code:     f.Code,
			TunnelID: tunnelID,
			Hostname: strings.ToLower(f.Hostname),
		}
		if !ignored[ref] {
			out = append(out, f)
		}
	}
	return out
}

// mutedFor lists what is muted for one tunnel. It reads the stored rows rather
// than the live evaluation, so a finding whose cause has gone away can still be
// un-muted. Muted recommendations share the table but are listed on their own.
func (s *Server) mutedFor(ctx context.Context, tunnelID string, recommendations bool) []web.Finding {
	ignored, err := s.store.IgnoredFindings(ctx)
	if err != nil {
		s.log.Warn("reading muted findings failed", "tunnel", tunnelID, "err", err)
		return nil
	}

	var out []web.Finding
	for _, f := range ignored {
		if f.TunnelID != tunnelID || strings.HasPrefix(f.Code, insights.MutePrefix) != recommendations {
			continue
		}
		out = append(out, web.Finding{
			Code:     f.Code,
			Severity: string(collector.SeverityInfo),
			Message:  f.Message,
			Hostname: f.Hostname,
			MutedAt:  f.CreatedAt,
		})
	}
	return out
}

// Dashboard assembles the index page model.
func (s *Server) Dashboard(ctx context.Context) (web.Dashboard, error) {
	snap, err := s.loadSnapshot(ctx)
	if err != nil {
		return web.Dashboard{}, err
	}

	d := web.Dashboard{Poll: s.pollStatus()}
	for _, t := range snap.tunnels {
		card := s.buildCard(ctx, snap, t)
		d.Tunnels = append(d.Tunnels, card)

		d.Totals.Tunnels++
		if t.Status == "healthy" {
			d.Totals.Healthy++
		}
		d.Totals.Connectors += card.Connectors
		d.Totals.Connections += card.Connections
		d.Totals.Hostnames += card.IngressCount
		d.Totals.Disabled += card.Disabled
		d.Totals.Findings += len(card.Findings)
	}

	for _, rule := range s.unprotectedOnly(snap) {
		_ = rule
		d.Totals.Unprotected++
	}

	d.Origins, _ = s.originSummary(ctx, nil)
	if len(d.Origins.Countries) > dashboardOriginCountries {
		d.Origins.Countries = d.Origins.Countries[:dashboardOriginCountries]
	}

	return d, nil
}

// unprotectedOnly is the genuine-gap half of unprotected.
func (s *Server) unprotectedOnly(snap snapshot) []store.IngressRule {
	unexpected, _, _ := s.unprotected(snap)
	return unexpected
}

// dashboardOriginCountries caps the tile, which is a glance and not a report.
const dashboardOriginCountries = 6

// originSummary folds the stored origin rows into the display model. Passing a
// hostname set narrows it to one tunnel; the account-wide login rows carry no
// hostname and drop out of that view by design.
func (s *Server) originSummary(ctx context.Context, hosts map[string]bool) (web.Origins, []web.OriginBreakdown) {
	out := web.Origins{Enabled: s.cfg.OriginsEnabled}
	if !out.Enabled {
		return out, nil
	}

	stored, err := s.store.RequestOrigins(ctx)
	if err != nil {
		s.log.Warn("reading request origins failed", "err", err)
		return out, nil
	}

	byCountry := map[string]*web.OriginCountry{}
	byHost := map[string]map[string]*web.OriginCountry{}
	add := func(m map[string]*web.OriginCountry, o store.RequestOrigin) {
		entry, ok := m[o.Country]
		if !ok {
			entry = &web.OriginCountry{Code: o.Country, Name: web.CountryName(o.Country)}
			m[o.Country] = entry
		}
		entry.Allowed += o.Allowed
		entry.Denied += o.Denied
		entry.Requests += o.Requests
	}

	for _, o := range stored {
		if hosts != nil && !hosts[o.Hostname] {
			continue
		}
		out.Requests += o.Requests
		out.Sampled = out.Sampled || o.Sampled
		add(byCountry, o)

		if o.Hostname == "" {
			continue
		}
		if byHost[o.Hostname] == nil {
			byHost[o.Hostname] = map[string]*web.OriginCountry{}
		}
		add(byHost[o.Hostname], o)
	}

	out.Countries = sortedCountries(byCountry, out.Requests)
	out.Collected = s.collector.RequestOriginsAt(ctx)
	out.Window = formatWindow(s.collector.OriginWindow(ctx))

	breakdowns := make([]web.OriginBreakdown, 0, len(byHost))
	for host, countries := range byHost {
		b := web.OriginBreakdown{Hostname: host}
		for _, c := range countries {
			b.Requests += c.Requests
		}
		b.Countries = sortedCountries(countries, b.Requests)
		breakdowns = append(breakdowns, b)
	}
	sort.Slice(breakdowns, func(i, j int) bool {
		if breakdowns[i].Requests != breakdowns[j].Requests {
			return breakdowns[i].Requests > breakdowns[j].Requests
		}
		return breakdowns[i].Hostname < breakdowns[j].Hostname
	})
	return out, breakdowns
}

func sortedCountries(m map[string]*web.OriginCountry, total int) []web.OriginCountry {
	out := make([]web.OriginCountry, 0, len(m))
	for _, c := range m {
		if total > 0 {
			c.Share = float64(c.Requests) / float64(total) * 100
		}
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Requests != out[j].Requests {
			return out[i].Requests > out[j].Requests
		}
		return out[i].Code < out[j].Code
	})
	return out
}

// formatWindow names the period the summary covers, which matters because the
// Cloudflare plan may have shortened it.
func formatWindow(d time.Duration) string {
	switch {
	case d <= 0:
		return ""
	case d >= 48*time.Hour:
		return fmt.Sprintf("%d days", int(d.Hours()/24))
	case d >= 24*time.Hour:
		return "24 hours"
	case d >= 2*time.Hour:
		return fmt.Sprintf("%d hours", int(d.Hours()))
	default:
		return "1 hour"
	}
}

// hostnameSet lists the hostnames of one tunnel, lowercased.
func hostnameSet(rules []store.IngressRule) map[string]bool {
	out := map[string]bool{}
	for _, r := range rules {
		if r.Hostname != "" {
			out[strings.ToLower(r.Hostname)] = true
		}
	}
	return out
}

// TunnelDetail assembles the model of a single tunnel page.
func (s *Server) TunnelDetail(ctx context.Context, id string) (web.TunnelDetail, bool, error) {
	return s.tunnelDetail(ctx, id, "")
}

func (s *Server) tunnelDetail(ctx context.Context, id, hostname string) (web.TunnelDetail, bool, error) {
	snap, err := s.loadSnapshot(ctx)
	if err != nil {
		return web.TunnelDetail{}, false, err
	}

	var tunnel store.Tunnel
	found := false
	for _, t := range snap.tunnels {
		if t.ID == id {
			tunnel, found = t, true
			break
		}
	}
	if !found {
		return web.TunnelDetail{}, false, nil
	}

	card := s.buildCard(ctx, snap, tunnel)
	detail := web.TunnelDetail{
		Card:       card,
		Ignored:    s.mutedFor(ctx, id, false),
		TunType:    tunnel.TunType,
		ConfigSrc:  tunnel.ConfigSrc,
		Remote:     tunnel.RemoteConfig,
		CreatedAt:  tunnel.CreatedAt,
		ActiveAt:   tunnel.ConnsActiveAt,
		InactiveAt: tunnel.ConnsInactiveAt,
	}

	for _, c := range snap.connectors[id] {
		detail.Connectors = append(detail.Connectors, web.Connector{
			ID:            c.ID,
			ShortID:       shortID(c.ID),
			Version:       c.Version,
			Arch:          c.Arch,
			ConfigVersion: c.ConfigVersion,
			Features:      c.Features,
			RunAt:         c.RunAt,
			Outdated:      snap.latestRelease != "" && c.Version != "" && c.Version != snap.latestRelease,
		})
	}

	for _, c := range snap.connections[id] {
		detail.Connections = append(detail.Connections, web.Connection{
			UUID:     c.UUID,
			Colo:     c.ColoName,
			OriginIP: c.OriginIP,
			OpenedAt: c.OpenedAt,
		})
	}

	_, dormant := s.openFindings(ctx, snap, tunnel)
	detail.Dormant = toWebFindings(dormant)

	names := tunnelNames(snap.tunnels)
	detail.Ingress = s.toWebIngress(snap, snap.ingress[id], names)
	detail.Quality, err = s.tunnelQuality(ctx, id, hostname, snap.ingress[id], snap.monitoring, snap.now)
	if err != nil {
		return web.TunnelDetail{}, false, err
	}
	detail.Origins, _ = s.originSummary(ctx, hostnameSet(snap.ingress[id]))
	if detail.Insights, err = s.tunnelInsights(ctx, snap, tunnel); err != nil {
		return web.TunnelDetail{}, false, err
	}
	if rules := snap.ingress[id]; len(rules) > 0 {
		detail.ConfigVer = rules[0].ConfigVersion
	}

	for _, w := range uptimeWindows {
		up, err := s.store.UptimeFor(ctx, id, w.Window, snap.now)
		if err != nil {
			s.log.Warn("computing uptime failed", "tunnel", id, "window", w.Label, "err", err)
			continue
		}
		detail.Uptimes = append(detail.Uptimes, toWebUptime(w.Label, w.Window, up))
	}

	events, err := s.store.Events(ctx, 200)
	if err != nil {
		return detail, true, fmt.Errorf("load events: %w", err)
	}
	for _, e := range events {
		if e.TunnelID != id {
			continue
		}
		detail.Events = append(detail.Events, toWebEvent(e, names))
		if len(detail.Events) >= 25 {
			break
		}
	}

	return detail, true, nil
}

// IngressPage assembles the ingress inventory model.
func (s *Server) IngressPage(ctx context.Context) (web.IngressPage, error) {
	snap, err := s.loadSnapshot(ctx)
	if err != nil {
		return web.IngressPage{}, err
	}

	names := tunnelNames(snap.tunnels)
	page := web.IngressPage{ProbeEnabled: s.cfg.ProbeEnabled, ProbeToken: s.cfg.ProbeToken}
	for _, t := range snap.tunnels {
		page.Rules = append(page.Rules, s.toWebIngress(snap, snap.ingress[t.ID], names)...)
	}
	for _, r := range page.Rules {
		switch r.Monitoring.State {
		case store.MonitoringChecksOff:
			page.ChecksOff++
		case store.MonitoringDisabled:
			page.Disabled++
		}
	}
	page.Missing = missingHostnames(snap)
	return page, nil
}

// AuditPage assembles the Access audit model.
func (s *Server) AuditPage(ctx context.Context) (web.AuditPage, error) {
	snap, err := s.loadSnapshot(ctx)
	if err != nil {
		return web.AuditPage{}, err
	}

	names := tunnelNames(snap.tunnels)
	unexpected, expected, dormant := s.unprotected(snap)
	page := web.AuditPage{
		AuditedAt:            s.collector.AccessAuditAt(ctx),
		Available:            snap.auditAvailable,
		Unprotected:          s.toWebIngress(snap, unexpected, names),
		IntentionallyPublic:  s.toWebIngress(snap, expected, names),
		DisabledUnprotected:  s.toWebIngress(snap, dormant, names),
		ProbeTokenConfigured: s.cfg.ProbeToken,
		LoginsEnabled:        s.cfg.AccessLoginsEnabled,
		LoginsAt:             s.collector.AccessLoginsAt(ctx),
	}

	if page.LoginsEnabled {
		logins, err := s.store.AccessLogins(ctx)
		if err != nil {
			return page, fmt.Errorf("load access logins: %w", err)
		}
		for _, l := range logins {
			page.Logins = append(page.Logins, web.AccessLogin{
				AppDomain: l.AppDomain,
				Allowed:   l.Allowed,
				Denied:    l.Denied,
				Users:     l.Users,
				LastAt:    l.LastAt,
			})
			page.LoginTotals.Allowed += l.Allowed
			page.LoginTotals.Denied += l.Denied
		}
		page.LoginTotals.Apps = len(page.Logins)
	}

	page.Origins, page.OriginHosts = s.originSummary(ctx, nil)

	hostnames := map[string]bool{}
	for _, rules := range snap.ingress {
		for _, r := range rules {
			if r.Hostname != "" {
				hostnames[strings.ToLower(r.Hostname)] = true
			}
		}
	}

	for _, app := range snap.apps {
		matched := false
		for _, d := range app.Domains {
			if hostnames[strings.ToLower(d)] {
				matched = true
				break
			}
		}
		page.Apps = append(page.Apps, web.AccessApp{
			Name:        app.Name,
			Domains:     app.Domains,
			Type:        app.Type,
			PolicyCount: app.PolicyCount,
			HasBypass:   app.HasBypass,
			HasToken:    app.HasToken,
			Matched:     matched,
		})
	}

	for _, token := range snap.tokens {
		item := web.ServiceToken{
			Name:      token.Name,
			ClientID:  token.ClientID,
			ExpiresAt: token.ExpiresAt,
			InUse:     s.cfg.ProbeClientID != "" && token.ClientID == s.cfg.ProbeClientID,
		}
		if item.InUse {
			page.ProbeTokenKnown = true
		}
		if !token.ExpiresAt.IsZero() {
			remaining := token.ExpiresAt.Sub(snap.now)
			item.DaysLeft = int(remaining.Hours() / 24)
			switch {
			case remaining <= 0:
				item.Severity = string(collector.SeverityCritical)
			case remaining <= collector.TokenExpiryWarning:
				item.Severity = string(collector.SeverityWarning)
			}
		}
		page.Tokens = append(page.Tokens, item)
	}

	return page, nil
}

// NotificationsPage assembles the notification outbox model.
func (s *Server) NotificationsPage(ctx context.Context) (web.NotificationsPageView, error) {
	items, err := s.store.Notifications(ctx, 200)
	if err != nil {
		return web.NotificationsPageView{}, fmt.Errorf("load notifications: %w", err)
	}

	page := web.NotificationsPageView{
		Enabled:     s.cfg.NotifyEnabled,
		Transport:   s.cfg.NotifyTransport,
		MinSeverity: s.cfg.NotifySeverity,
		Cooldown:    s.cfg.NotifyCooldown.String(),
	}
	for _, n := range items {
		page.Items = append(page.Items, web.NotificationItem{
			CreatedAt: n.CreatedAt,
			Severity:  n.Severity,
			Title:     n.Title,
			Body:      n.Body,
			Transport: n.Transport,
			Status:    n.Status,
			Error:     n.Error,
		})
	}
	return page, nil
}

// Events assembles the event log model.
func (s *Server) Events(ctx context.Context, limit int) ([]web.Event, error) {
	tunnels, err := s.store.Tunnels(ctx)
	if err != nil {
		return nil, fmt.Errorf("load tunnels: %w", err)
	}
	events, err := s.store.Events(ctx, limit)
	if err != nil {
		return nil, fmt.Errorf("load events: %w", err)
	}

	names := tunnelNames(tunnels)
	out := make([]web.Event, 0, len(events))
	for _, e := range events {
		out = append(out, toWebEvent(e, names))
	}
	return out, nil
}

// unprotected splits the hostnames without an Access application into the ones
// that are a genuine gap, the ones that are public on purpose and the ones whose
// service is disabled.
func (s *Server) unprotected(snap snapshot) (unexpected, expected, dormant []store.IngressRule) {
	if !snap.auditAvailable {
		return nil, nil, nil
	}
	protected := map[string]bool{}
	for _, app := range snap.apps {
		for _, d := range app.Domains {
			protected[strings.ToLower(d)] = true
		}
	}

	for _, rules := range snap.ingress {
		for _, r := range rules {
			if r.Hostname == "" || !isHTTPService(r.Service) {
				continue
			}
			host := strings.ToLower(r.Hostname)
			if protected[host] {
				continue
			}
			if snap.expectedPublic[host] {
				expected = append(expected, r)
				continue
			}
			if snap.disabled(host) {
				dormant = append(dormant, r)
				continue
			}
			unexpected = append(unexpected, r)
		}
	}
	sort.Slice(unexpected, func(i, j int) bool { return unexpected[i].Hostname < unexpected[j].Hostname })
	sort.Slice(expected, func(i, j int) bool { return expected[i].Hostname < expected[j].Hostname })
	sort.Slice(dormant, func(i, j int) bool { return dormant[i].Hostname < dormant[j].Hostname })
	return unexpected, expected, dormant
}

func (s *Server) toWebIngress(snap snapshot, rules []store.IngressRule, names map[string]string) []web.Ingress {
	appByDomain := map[string]store.AccessApp{}
	for _, app := range snap.apps {
		for _, d := range app.Domains {
			appByDomain[strings.ToLower(d)] = app
		}
	}

	out := make([]web.Ingress, 0, len(rules))
	for _, r := range rules {
		item := web.Ingress{
			TunnelID:    r.TunnelID,
			TunnelName:  names[r.TunnelID],
			Hostname:    r.Hostname,
			Path:        r.Path,
			Service:     r.Service,
			Kind:        serviceKind(r.Service),
			Probeable:   r.Hostname != "" && isHTTPService(r.Service),
			NoTLSVerify: strings.Contains(r.OriginRequest, `"noTLSVerify":true`),
			Monitoring:  web.Monitoring{State: store.MonitoringActive},
		}
		if period, ok := snap.monitoring.Current(r.Hostname, snap.now); ok {
			item.Monitoring = web.Monitoring{
				State: period.State, Note: period.Note, Since: period.StartedAt, ResumeAt: period.ResumeAt,
			}
		}

		if item.Probeable {
			app, ok := appByDomain[strings.ToLower(r.Hostname)]
			item.Access = web.AccessState{
				Known:     snap.auditAvailable,
				Protected: ok,
				AppName:   app.Name,
				HasBypass: app.HasBypass,
				HasToken:  app.HasToken,
			}
			if probe, ok := snap.latestProbe(r.Hostname); ok {
				item.Probe = web.Probe{
					Known:      true,
					Class:      probe.Class,
					StatusCode: probe.StatusCode,
					LatencyMS:  probe.LatencyMS,
					Error:      probe.Error,
					CheckedAt:  probe.CheckedAt,
				}
			}
		}
		out = append(out, item)
	}
	return out
}

func (s *Server) heartbeats(ctx context.Context, tunnelID string, now time.Time) []web.Heartbeat {
	from := now.Add(-24 * time.Hour)

	initial, _, err := s.store.StatusAt(ctx, tunnelID, from)
	if err != nil {
		s.log.Warn("reading status at window start failed", "tunnel", tunnelID, "err", err)
	}
	changes, err := s.store.StatusHistory(ctx, tunnelID, from)
	if err != nil {
		s.log.Warn("reading status history failed", "tunnel", tunnelID, "err", err)
	}

	return buildHeartbeats(initial, changes, from, now, heartbeatBuckets)
}

// buildHeartbeats renders the worst status seen in each bucket, so a short
// outage stays visible instead of being averaged away.
func buildHeartbeats(initial string, changes []store.StatusChange, from, to time.Time, buckets int) []web.Heartbeat {
	if buckets <= 0 || !to.After(from) {
		return nil
	}

	width := to.Sub(from) / time.Duration(buckets)
	out := make([]web.Heartbeat, 0, buckets)
	current := initial
	next := 0

	for i := range buckets {
		start := from.Add(time.Duration(i) * width)
		end := start.Add(width)

		worst := current
		for next < len(changes) && changes[next].ChangedAt.Before(end) {
			if !changes[next].ChangedAt.Before(start) {
				worst = worseStatus(worst, changes[next].Status)
			}
			current = changes[next].Status
			next++
		}

		label := start.UTC().Format("15:04") + " UTC"
		if worst != "" {
			label += " · " + worst
		} else {
			label += " · no data"
		}
		out = append(out, web.Heartbeat{Status: worst, Label: label})
	}
	return out
}

// statusRank orders statuses so the worst one wins inside a bucket.
func statusRank(status string) int {
	switch status {
	case "down":
		return 4
	case "degraded":
		return 3
	case "inactive":
		return 2
	case "healthy":
		return 1
	default:
		return 0
	}
}

func worseStatus(a, b string) string {
	if statusRank(b) > statusRank(a) {
		return b
	}
	return a
}

func toWebFindings(findings []collector.Finding) []web.Finding {
	out := make([]web.Finding, 0, len(findings))
	for _, f := range findings {
		out = append(out, web.Finding{
			Code:     f.Code,
			Severity: string(f.Severity),
			Message:  f.Message,
			Hostname: f.Hostname,
		})
	}
	return out
}

func toWebUptime(label string, nominal time.Duration, u store.Uptime) web.Uptime {
	return web.Uptime{
		Label:    label,
		Percent:  u.Percent(),
		Observed: u.Observed,
		Window:   u.Window,
		Nominal:  nominal,
	}
}

func toWebEvent(e store.Event, names map[string]string) web.Event {
	return web.Event{
		Timestamp:  e.Timestamp,
		Kind:       e.Kind,
		KindLabel:  eventLabel(e.Kind),
		TunnelID:   e.TunnelID,
		TunnelName: names[e.TunnelID],
		Hostname:   e.Hostname,
		From:       e.FromState,
		To:         e.ToState,
		Message:    e.Message,
		Severity:   eventSeverity(e),
	}
}

func eventLabel(kind string) string {
	return collector.EventLabel(kind)
}

func eventSeverity(e store.Event) string {
	return string(collector.EventSeverity(e))
}

func tunnelNames(tunnels []store.Tunnel) map[string]string {
	out := make(map[string]string, len(tunnels))
	for _, t := range tunnels {
		out[t.ID] = t.Name
	}
	return out
}

func colosOf(conns []store.Connection) []string {
	seen := map[string]bool{}
	var out []string
	for _, c := range conns {
		if c.ColoName == "" || seen[c.ColoName] {
			continue
		}
		seen[c.ColoName] = true
		out = append(out, c.ColoName)
	}
	sort.Strings(out)
	return out
}

func versionsOf(connectors []store.Connector) []string {
	seen := map[string]bool{}
	var out []string
	for _, c := range connectors {
		if c.Version == "" || seen[c.Version] {
			continue
		}
		seen[c.Version] = true
		out = append(out, c.Version)
	}
	sort.Strings(out)
	return out
}

// missingHostnames lists the settings of hostnames no tunnel publishes any more.
func missingHostnames(snap snapshot) []web.MissingHostname {
	published := map[string]bool{}
	for _, rules := range snap.ingress {
		for host := range hostnameSet(rules) {
			published[host] = true
		}
	}
	var out []web.MissingHostname
	for host := range snap.monitoring {
		period, paused := snap.monitoring.Current(host, snap.now)
		if !paused || published[host] {
			continue
		}
		since := period.MissingSince
		if since.IsZero() {
			since = snap.now
		}
		out = append(out, web.MissingHostname{Hostname: host, State: period.State, ForgottenAt: since.Add(collector.MonitoringGrace)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Hostname < out[j].Hostname })
	return out
}

// countHostnames counts either the disabled or the other routable rules, ignoring
// the trailing catch-all.
func countHostnames(snap snapshot, rules []store.IngressRule, disabled bool) int {
	n := 0
	for _, r := range rules {
		if r.Hostname != "" && snap.disabled(r.Hostname) == disabled {
			n++
		}
	}
	return n
}

func serviceKind(service string) string {
	switch {
	case strings.HasPrefix(service, "http://"), strings.HasPrefix(service, "https://"):
		return "http"
	case strings.HasPrefix(service, "ssh://"):
		return "ssh"
	case strings.HasPrefix(service, "rdp://"):
		return "rdp"
	case strings.HasPrefix(service, "tcp://"):
		return "tcp"
	case strings.HasPrefix(service, "http_status:"):
		return "catch-all"
	default:
		return "other"
	}
}

func isHTTPService(service string) bool {
	return strings.HasPrefix(service, "http://") || strings.HasPrefix(service, "https://")
}

func shortID(id string) string {
	if len(id) <= 8 {
		return id
	}
	return id[:8]
}
