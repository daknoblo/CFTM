package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/daknoblo/CFTM/internal/collector"
	"github.com/daknoblo/CFTM/internal/insights"
	"github.com/daknoblo/CFTM/internal/store"
	"github.com/daknoblo/CFTM/internal/tunnellog"
	"github.com/daknoblo/CFTM/internal/web"
)

const (
	// logSegments splits the last 24 hours into half-hour segments.
	logSegments = 48
	// overviewProblems is how many lines a tunnel gets on the overview.
	overviewProblems = 3
	// shownRuns is how many assessments stay readable on the tunnel page.
	shownRuns = 11
)

// OpenFindings implements insights.Source.
func (s *Server) OpenFindings(ctx context.Context, tunnelID string) ([]collector.Finding, error) {
	snap, err := s.loadSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	for _, t := range snap.tunnels {
		if t.ID == tunnelID {
			return visibleFindings(s.findingsFor(ctx, snap, t), t.ID, snap.ignored), nil
		}
	}
	return nil, nil
}

// LatestRelease implements insights.Source.
func (s *Server) LatestRelease(ctx context.Context) string { return s.collector.LatestRelease(ctx) }

func (s *Server) insightAI() web.InsightAI {
	if s.insights == nil {
		return web.InsightAI{}
	}
	client := s.insights.AI()
	model := client.Configured()
	if model == "" {
		model = "automatic, the most current one"
	}
	return web.InsightAI{Enabled: true, Ready: client.Ready(), Missing: client.Missing(), Destination: client.Destination(), Model: model}
}

func (s *Server) logTokenName() string {
	if s.cfg.LogsSeparateToken {
		return "CFTM_LOGS_API_TOKEN"
	}
	return "CLOUDFLARE_API_TOKEN"
}

func money(amount float64) string {
	if amount > 0 && amount < 0.01 {
		return fmt.Sprintf("$%.4f", amount)
	}
	return fmt.Sprintf("$%.2f", amount)
}

// tunnelInsights assembles the insights section of a tunnel page.
func (s *Server) tunnelInsights(ctx context.Context, t store.Tunnel) (web.Insights, error) {
	in := web.Insights{TunnelID: t.ID, Enabled: s.recorder != nil || s.insights != nil, AI: s.insightAI()}
	if !in.Enabled {
		return in, nil
	}

	now := time.Now()
	var err error
	if in.Logs, err = s.logRecording(ctx, t, now); err != nil {
		return in, err
	}

	runs, err := s.store.InsightRuns(ctx, t.ID, shownRuns)
	if err != nil {
		return in, fmt.Errorf("load assessments: %w", err)
	}
	ignored, err := s.store.IgnoredFindingSet(ctx)
	if err != nil {
		return in, fmt.Errorf("load muted recommendations: %w", err)
	}
	for i, run := range runs {
		view := toWebRun(run, ignored)
		switch {
		case in.Latest == nil && run.Status == store.InsightOK:
			in.Latest = &view
		case i == 0:
			in.Failed = &view
		default:
			in.Older = append(in.Older, view)
		}
	}
	in.Muted = s.mutedFor(ctx, t.ID, true)
	if in.Status, err = s.insightStatus(ctx, t); err != nil {
		return in, err
	}

	if s.insights != nil {
		facts, err := s.insights.Facts(ctx, t.ID)
		if err != nil {
			return in, fmt.Errorf("prepare the assessment: %w", err)
		}
		if !facts.Empty() && in.AI.Ready {
			in.Preview, in.PreviewCost = indent(facts.Payload), money(s.insights.Estimate(facts))
		}
	}
	return in, nil
}

func (s *Server) insightStatus(ctx context.Context, t store.Tunnel) (web.InsightStatus, error) {
	out := web.InsightStatus{TunnelID: t.ID, AI: s.insightAI(), LogsOn: s.recorder != nil}
	var err error
	if out.LatestID, err = s.store.LatestInsightID(ctx, t.ID); err != nil {
		return out, fmt.Errorf("load the last assessment: %w", err)
	}
	if s.recorder != nil {
		out.Covered = s.recorder.Covers(t.Name)
		for _, r := range s.recorder.Status(t.ID) {
			out.Recorders = append(out.Recorders, web.RecorderState{
				Connector: shortID(r.ConnectorID), State: r.State, Detail: r.Detail, NextAt: r.NextAt,
			})
		}
	}
	if s.insights != nil {
		out.Running, out.Note = s.insights.Running(t.ID), s.insights.LastNote(t.ID).Text
	}
	return out, nil
}

func (s *Server) logRecording(ctx context.Context, t store.Tunnel, now time.Time) (web.LogRecording, error) {
	if s.recorder == nil {
		return web.LogRecording{}, nil
	}
	cfg := s.recorder.Config()
	out := web.LogRecording{
		Enabled: true, Covered: s.recorder.Covers(t.Name), Level: cfg.Level, Forbidden: s.recorder.Forbidden(),
		TokenName: s.logTokenName(), Retention: cfg.RetentionDays, Session: cfg.Session, Pause: cfg.Pause,
	}
	coverage, err := s.logCoverage(ctx, t.ID, now)
	if err != nil {
		return out, err
	}
	out.Percent, out.Silent = coverage.Share*100, coverage.SilentShare*100
	out.Lines, out.Bursts = coverage.Lines, coverage.Bursts
	out.Segments = logSegmentsOf(coverage)
	out.Gaps = groupGaps(coverage.Gaps)

	patterns, err := s.store.LogPatterns(ctx, t.ID, now.Add(-insights.Window))
	if err != nil {
		return out, fmt.Errorf("load log patterns: %w", err)
	}
	for _, p := range patterns {
		label, explanation := tunnellog.Describe(p.Category)
		out.Patterns = append(out.Patterns, web.LogPattern{
			Label: label, Explanation: explanation, Level: p.Level, Text: p.Template, Hostname: p.Hostname, Service: p.Service,
			Count: p.Count, Recent: p.Recent, FirstSeen: p.FirstSeen, LastSeen: p.LastSeen,
		})
	}
	return out, nil
}

func (s *Server) logCoverage(ctx context.Context, tunnelID string, now time.Time) (tunnellog.Coverage, error) {
	since := now.Add(-insights.Window)
	sessions, err := s.store.LogSessions(ctx, tunnelID, since)
	if err != nil {
		return tunnellog.Coverage{}, fmt.Errorf("load log sessions: %w", err)
	}
	connectors, err := s.store.Connectors(ctx, tunnelID)
	if err != nil {
		return tunnellog.Coverage{}, fmt.Errorf("load connectors: %w", err)
	}
	return tunnellog.CoverageOf(sessions, connectors, since, now), nil
}

func logSegmentsOf(c tunnellog.Coverage) []web.LogSegment {
	width := c.Window.To.Sub(c.Window.From) / logSegments
	out := make([]web.LogSegment, 0, logSegments)
	for i := range logSegments {
		from := c.Window.From.Add(time.Duration(i) * width)
		to := from.Add(width)
		share, silent := partOf(c.Recorded, from, to), partOf(c.Silent, from, to)
		label := from.UTC().Format("15:04") + " UTC · " + web.FormatShare(share*100) + " recorded"
		if silent > 0 {
			label += ", " + web.FormatShare(silent*100) + " silent and unconfirmed"
		}
		out = append(out, web.LogSegment{Share: share, Silent: silent, Label: label})
	}
	return out
}

// partOf returns which part of a stretch of time the spans cover.
func partOf(spans []tunnellog.Span, from, to time.Time) float64 {
	var covered time.Duration
	for _, span := range spans {
		start, end := span.From, span.To
		if start.Before(from) {
			start = from
		}
		if end.After(to) {
			end = to
		}
		if end.After(start) {
			covered += end.Sub(start)
		}
	}
	return float64(covered) / float64(to.Sub(from))
}

func groupGaps(gaps []tunnellog.Gap) []web.LogGap {
	var out []web.LogGap
	index := map[string]int{}
	for _, g := range gaps {
		reason := g.Reason
		if reason == "" {
			reason = "not recorded"
		}
		i, ok := index[reason]
		if !ok {
			i = len(out)
			index[reason] = i
			out = append(out, web.LogGap{Reason: reason})
		}
		out[i].Count++
		out[i].Total += g.To.Sub(g.From)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Total > out[j].Total })
	return out
}

func toWebRun(run store.InsightRun, ignored map[store.FindingRef]bool) web.InsightRun {
	out := web.InsightRun{
		CreatedAt: run.CreatedAt, Trigger: run.Trigger, Model: run.Model, Error: run.Error, Assessment: run.Assessment,
		Discarded: run.Discarded, Lines: run.LogLines, Patterns: run.LogPatterns, Since: run.DataSince, Percent: run.Coverage * 100,
		Tokens:  fmt.Sprintf("%s tokens in, %s out", web.FormatCount(run.InputTokens), web.FormatCount(run.OutputTokens)),
		Cost:    "about " + money(float64(run.CostMicros)/1e6),
		Payload: indent(run.Payload),
	}
	for _, r := range insights.Decode(run) {
		if ignored[store.FindingRef{Code: r.Code, TunnelID: run.TunnelID, Hostname: strings.ToLower(r.Hostname)}] {
			out.Muted++
			continue
		}
		view := web.Recommendation{Code: r.Code, Hostname: r.Hostname, Urgency: r.Urgency, Title: r.Title, Cause: r.Cause, NextStep: r.NextStep}
		for _, e := range r.Evidence {
			view.Evidence = append(view.Evidence, web.InsightEvidence{
				Text: e.Text, Hostname: e.Hostname, Service: e.Service, Count: e.Count, Recent: e.Recent,
				FirstSeen: e.FirstSeen, LastSeen: e.LastSeen,
			})
		}
		out.Recommendations = append(out.Recommendations, view)
	}
	return out
}

func indent(payload string) string {
	var buf bytes.Buffer
	if json.Indent(&buf, []byte(payload), "", "  ") != nil {
		return payload
	}
	return buf.String()
}

// InsightsPage assembles the overview, most urgent tunnel first.
func (s *Server) InsightsPage(ctx context.Context) (web.InsightsPage, error) {
	page := web.InsightsPage{AI: s.insightAI(), LogsOn: s.recorder != nil, TokenName: s.logTokenName()}
	snap, err := s.loadSnapshot(ctx)
	if err != nil {
		return page, err
	}
	if s.recorder != nil {
		page.Forbidden = s.recorder.Forbidden()
	}
	if s.insights != nil {
		cfg := s.insights.Config()
		budget, err := s.insights.Budget(ctx)
		if err != nil {
			return page, err
		}
		page.Interval, page.Names = cfg.Interval, cfg.SendHostnames
		page.Spent, page.Limit = money(budget.Spent), money(budget.Limit)
		page.Models, page.Instructions = s.insights.AI().Models(), insights.Instructions()
	}

	for _, t := range snap.tunnels {
		row, err := s.insightTunnel(ctx, snap, t)
		if err != nil {
			return page, err
		}
		page.Tunnels = append(page.Tunnels, row)
	}
	sort.SliceStable(page.Tunnels, func(i, j int) bool {
		return collector.Severity(page.Tunnels[i].Urgency).Rank() > collector.Severity(page.Tunnels[j].Urgency).Rank()
	})
	return page, nil
}

func (s *Server) insightTunnel(ctx context.Context, snap snapshot, t store.Tunnel) (web.InsightTunnel, error) {
	row := web.InsightTunnel{ID: t.ID, Name: t.Name, Status: t.Status}

	runs, err := s.store.InsightRuns(ctx, t.ID, shownRuns)
	if err != nil {
		return row, fmt.Errorf("load assessments: %w", err)
	}
	var problems []web.InsightProblem
	for _, run := range runs {
		if s.insights == nil || run.Status != store.InsightOK {
			continue
		}
		row.Assessed = run.CreatedAt
		for _, r := range toWebRun(run, snap.ignored).Recommendations {
			problems = append(problems, web.InsightProblem{Urgency: r.Urgency, Text: r.Title, Source: "AI"})
		}
		break
	}
	for _, f := range visibleFindings(s.findingsFor(ctx, snap, t), t.ID, snap.ignored) {
		text := f.Message
		if f.Hostname != "" {
			text = f.Hostname + ": " + text
		}
		problems = append(problems, web.InsightProblem{Urgency: string(f.Severity), Text: text, Source: "CFTM"})
	}
	sort.SliceStable(problems, func(i, j int) bool {
		return collector.Severity(problems[i].Urgency).Rank() > collector.Severity(problems[j].Urgency).Rank()
	})
	if len(problems) > 0 {
		row.Urgency = problems[0].Urgency
	}
	row.More = max(len(problems)-overviewProblems, 0)
	row.Problems = problems[:min(len(problems), overviewProblems)]

	if s.recorder != nil {
		row.Covered = s.recorder.Covers(t.Name)
		coverage, err := s.logCoverage(ctx, t.ID, snap.now)
		if err != nil {
			return row, err
		}
		row.Percent, row.Silent = coverage.Share*100, coverage.SilentShare*100
		patterns, err := s.store.LogPatterns(ctx, t.ID, snap.now.Add(-insights.Window))
		if err != nil {
			return row, fmt.Errorf("load log patterns: %w", err)
		}
		for _, p := range patterns {
			row.Errors += p.Recent
		}
	}
	return row, nil
}

func (s *Server) handleInsights(w http.ResponseWriter, r *http.Request) {
	page, err := s.InsightsPage(r.Context())
	if err != nil {
		s.serverError(w, r, "building the insights overview", err)
		return
	}
	s.render(w, r, web.InsightsPageView(s.layout(r, "Insights"), page))
}

// handlePartialInsights refreshes the status line and reloads the page once a
// newer assessment is there.
func (s *Server) handlePartialInsights(w http.ResponseWriter, r *http.Request) {
	t, found, err := s.store.Tunnel(r.Context(), r.PathValue("id"))
	if err != nil {
		s.serverError(w, r, "loading tunnel", err)
		return
	}
	if !found {
		http.NotFound(w, r)
		return
	}
	status, err := s.insightStatus(r.Context(), t)
	if err != nil {
		s.serverError(w, r, "building insight status", err)
		return
	}
	if shown, err := strconv.ParseInt(r.URL.Query().Get("run"), 10, 64); err == nil && shown != status.LatestID {
		w.Header().Set("HX-Refresh", "true")
	}
	s.render(w, r, web.InsightStatusBar(status))
}

// handleAssess queues an assessment of one tunnel.
func (s *Server) handleAssess(w http.ResponseWriter, r *http.Request) {
	if s.insights == nil {
		http.Error(w, "AI assessments are off", http.StatusNotFound)
		return
	}
	id := r.FormValue("tunnel")
	_, found, err := s.store.Tunnel(r.Context(), id)
	if err != nil {
		s.serverError(w, r, "loading tunnel", err)
		return
	}
	if !found {
		http.NotFound(w, r)
		return
	}
	if err := s.insights.Start(id, insights.TriggerManual); err != nil {
		s.log.Info("assessment not started", "tunnel", id, "reason", err)
	}
	http.Redirect(w, r, "/tunnels/"+url.PathEscape(id)+"#insights", http.StatusSeeOther)
}

func (s *Server) logsFeature() web.FeatureState {
	f := web.FeatureState{Name: "Tunnel log recording", State: "off", Detail: "CFTM_LOGS_ENABLED is false"}
	if s.recorder == nil {
		return f
	}
	if s.recorder.Forbidden() {
		f.State, f.Detail = "unconfigured", s.logTokenName()+" lacks "+collector.RequiredPermission(collector.CapTunnelLogs)
		return f
	}
	cfg := s.recorder.Config()
	f.State, f.Detail = "on", fmt.Sprintf("Level %s and above, %s at a time with a pause of %s", cfg.Level, cfg.Session, cfg.Pause)
	return f
}

func (s *Server) aiFeature() web.FeatureState {
	f := web.FeatureState{Name: "AI assessment", State: "off", Detail: "CFTM_AI_ENABLED is false"}
	switch ai := s.insightAI(); {
	case !ai.Enabled:
	case !ai.Ready:
		f.State, f.Detail = "unconfigured", "Not set: "+strings.Join(ai.Missing, ", ")
	default:
		f.State, f.Detail = "on", ai.Destination+", model: "+ai.Model
	}
	return f
}
