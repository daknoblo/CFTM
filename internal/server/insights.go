package server

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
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
	// collectingFor is how long after the first recording there is too little to
	// judge.
	collectingFor = 6 * time.Hour
	// notableGap is how much has to be missing before the top of the page says so.
	notableGap = 30 * time.Minute
	trendHours = 24
	// notableTrouble is how many failures a day are worth a look without a model.
	notableTrouble = 10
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
			open, _ := s.openFindings(ctx, snap, t)
			return open, nil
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

// tunnelInsights assembles the insights section of a tunnel page.
func (s *Server) tunnelInsights(ctx context.Context, snap snapshot, t store.Tunnel) (web.Insights, error) {
	in := web.Insights{TunnelID: t.ID, Enabled: s.recorder != nil || s.insights != nil, AI: s.insightAI()}
	if !in.Enabled {
		return in, nil
	}

	var err error
	if in.Logs, err = s.logRecording(ctx, snap, t); err != nil {
		return in, err
	}

	runs, err := s.store.InsightRuns(ctx, t.ID, shownRuns)
	if err != nil {
		return in, fmt.Errorf("load assessments: %w", err)
	}
	for i, run := range runs {
		view := toWebRun(run, snap)
		if run.Status == store.InsightOK && in.Latest == nil {
			markOver(view.Recommendations, in.Logs)
		}
		switch {
		case in.Latest == nil && run.Status == store.InsightOK:
			in.Latest = &view
		case i == 0:
			in.Failed = &view
		default:
			in.Older = append(in.Older, view)
		}
	}
	if s.insights == nil {
		// What a model said before it was switched off is out of date by now.
		in.Latest, in.Failed, in.Older = nil, nil, nil
	}
	in.State = s.insightState(ctx, snap, t, lastGood(runs), in.Logs)
	in.Muted = s.mutedFor(ctx, t.ID, true)
	if in.Status, err = s.insightStatus(ctx, t); err != nil {
		return in, err
	}

	if s.insights != nil {
		in.Schedule = web.InsightSchedule{Interval: s.insights.Config().Interval, Retry: in.Failed != nil}
		if in.Schedule.Next, err = s.insights.Next(ctx, t); err != nil {
			in.Schedule.Reason = err.Error()
			if errors.Is(err, insights.ErrNotRecorded) {
				in.Schedule.Reason = "after the first recording"
			}
		}
		if in.Schedule.Next.Before(snap.now) {
			in.Schedule.Next = time.Time{}
		}
		facts, err := s.insights.Facts(ctx, t.ID)
		if err != nil {
			return in, fmt.Errorf("prepare the assessment: %w", err)
		}
		if !facts.Empty() && in.AI.Ready {
			in.Preview = indent(facts.Payload)
		}
	}
	return in, nil
}

// lastGood returns the newest assessment that worked.
func lastGood(runs []store.InsightRun) *store.InsightRun {
	for i := range runs {
		if runs[i].Status == store.InsightOK {
			return &runs[i]
		}
	}
	return nil
}

// insightState sums up a tunnel: what the last assessment said, what CFTM found,
// and what came up since. The assessment can be hours old, so it alone must not
// turn the light green.
func (s *Server) insightState(ctx context.Context, snap snapshot, t store.Tunnel, run *store.InsightRun, logs web.LogRecording) web.InsightState {
	if s.insights == nil {
		run = nil
	}
	var state web.InsightState
	assessed := 0
	var (
		assessedProblems []insights.Recommendation
		// over is set if a recommendation no longer applies, hidden counts those
		// about services disabled since.
		over   bool
		hidden int
	)
	if run != nil {
		// Advice about something that is over does not explain what fails now.
		assessedProblems = slices.DeleteFunc(insights.Decode(*run), func(r insights.Recommendation) bool {
			return !slices.ContainsFunc(r.Evidence, func(e insights.Evidence) bool {
				return current(e.Kind, e.Hostname, e.Service, e.Text, logs)
			})
		})
		view := toWebRun(*run, snap)
		recommendations := view.Recommendations
		hidden = view.Disabled
		markOver(recommendations, logs)
		for _, r := range recommendations {
			if r.Over {
				over = true
				continue
			}
			state.Points = append(state.Points, web.InsightProblem{Urgency: r.Urgency, Text: r.Title})
			state.Recommendations++
		}
		for _, p := range state.Points {
			assessed = max(assessed, collector.Severity(p.Urgency).Rank())
		}
	}

	// later is what the assessment has nothing to say about.
	var later []web.InsightProblem
	named := map[string]bool{}
	for _, p := range logs.Patterns {
		if p.Recent == 0 || p.Muted || p.Disabled || patternAssessed(assessedProblems, p) {
			continue
		}
		// What merely looks like trouble is for the model to judge, if it could.
		judged := run != nil && run.Discarded == 0 && slices.Contains(run.Judged, p.Fingerprint)
		if p.Meaning != string(tunnellog.MeaningOutage) && (judged || p.Meaning != string(tunnellog.MeaningTrouble) || p.Recent < notableTrouble) {
			continue
		}
		text := fmt.Sprintf("%s, logged %s times in 24 hours", strings.ToLower(p.Label), web.FormatCount(p.Recent))
		if p.Hostname != "" {
			text = p.Hostname + ": " + text
			named[p.Hostname] = true
		}
		later = append(later, web.InsightProblem{Urgency: web.LevelWarning, Text: text})
	}
	for _, r := range snap.ingress[t.ID] {
		host := strings.ToLower(r.Hostname)
		probe, ok := snap.latestProbe(r.Hostname)
		if ok && s.probesCurrent(probe, snap.now) && probeClassRank(probe.Class) >= probeFailed && !named[host] && !outageAssessed(assessedProblems, host) && !outageMuted(snap.ignored, t.ID, host) {
			named[host] = true
			later = append(later, web.InsightProblem{Urgency: web.LevelWarning, Text: r.Hostname + ": the last check failed"})
		}
	}
	if logs.Failing {
		later = append(later, web.InsightProblem{Urgency: web.LevelWarning, Text: "The logs could not be recorded so far"})
	}
	state.Points = append(state.Points, later...)

	findings, _ := s.openFindings(ctx, snap, t)
	state.Findings = len(findings)
	for _, f := range findings {
		text := f.Message
		if f.Hostname != "" {
			text = f.Hostname + ": " + text
		}
		state.Points = append(state.Points, web.InsightProblem{Urgency: string(f.Severity), Text: text})
	}
	sort.SliceStable(state.Points, func(i, j int) bool {
		return collector.Severity(state.Points[i].Urgency).Rank() > collector.Severity(state.Points[j].Urgency).Rank()
	})

	state.Level = web.LevelOK
	if len(state.Points) > 0 && state.Points[0].Urgency != string(collector.SeverityInfo) {
		state.Level = state.Points[0].Urgency
	} else if logs.Collecting {
		state.Level = web.LevelCollecting
	}

	if run != nil {
		state.Sentence = run.Assessment
		if hidden > 0 {
			// The sentence is likely to be about that service.
			state.Sentence = "A service from the last assessment has been disabled since."
		} else if over && state.Recommendations == 0 {
			state.Sentence = "What the last assessment found has not occurred for 24 hours."
		} else if state.Sentence == "" {
			state.Sentence = "The summary of the last assessment was dropped, because the data does not support it."
		}
		if len(later) > 0 {
			state.Later = later[0].Text
			if more := len(later) - 1; more > 0 {
				state.Later += fmt.Sprintf(", and %d more", more)
			}
		} else if state.Level != web.LevelOK && collector.Severity(state.Level).Rank() > assessed {
			// Say what makes the light worse than the assessment.
			state.Later = state.Points[0].Text
		}
		return state
	}
	switch {
	case state.Level == web.LevelCollecting:
		state.Sentence = "Nothing stands out so far, but the recording has only just begun."
	case state.Level != web.LevelOK:
		state.Sentence = state.Points[0].Text + "."
	case logs.Enabled && len(snap.connectors[t.ID]) == 0:
		state.Sentence = "No connector is running, so there is nothing to record."
	default:
		state.Sentence = "Nothing stands out."
	}
	return state
}

// probesCurrent reports whether a check still says something about now.
func (s *Server) probesCurrent(probe store.ProbeResult, now time.Time) bool {
	return s.cfg.ProbeEnabled && now.Sub(probe.CheckedAt) <= 3*s.cfg.ProbeInterval
}

// patternAssessed reports whether a recommendation, muted or not, rests on this
// log message.
func patternAssessed(problems []insights.Recommendation, p web.LogPattern) bool {
	for _, r := range problems {
		for _, e := range r.Evidence {
			if e.Kind == insights.KindLog && e.Hostname == p.Hostname && e.Service == p.Service && e.Text == p.Label+": "+p.Text {
				return true
			}
		}
	}
	return false
}

// current reports whether evidence may still hold. Only of a log message is it
// known that it is over, and only if somebody listened.
func current(kind, hostname, service, text string, logs web.LogRecording) bool {
	return kind != insights.KindLog || logs.Percent == 0 || logs.Missing > insights.Window/2 ||
		slices.ContainsFunc(logs.Patterns, func(p web.LogPattern) bool {
			return p.Recent > 0 && !p.Disabled && hostname == p.Hostname && service == p.Service && text == p.Label+": "+p.Text
		})
}

// markOver marks the recommendations that rest on nothing but log messages which
// have not occurred for a day. They go to the end.
func markOver(list []web.Recommendation, logs web.LogRecording) {
	for i, r := range list {
		list[i].Over = !slices.ContainsFunc(r.Evidence, func(e web.InsightEvidence) bool {
			return current(e.Kind, e.Hostname, e.Service, e.Text, logs)
		})
	}
	slices.SortStableFunc(list, func(a, b web.Recommendation) int {
		switch {
		case a.Over == b.Over:
			return 0
		case a.Over:
			return 1
		}
		return -1
	})
}

// outageMuted reports whether the operator does not want to hear that the service
// behind a hostname is down.
func outageMuted(ignored map[store.FindingRef]bool, tunnelID, host string) bool {
	for ref, muted := range ignored {
		topic, ok := strings.CutPrefix(ref.Code, insights.MutePrefix)
		if muted && ok && ref.TunnelID == tunnelID && ref.Hostname == host && (topic == insights.KindProbe || tunnellog.MeaningOf(topic) == tunnellog.MeaningOutage) {
			return true
		}
	}
	return false
}

// outageAssessed reports whether a recommendation, muted or not, is about the
// service behind a hostname being down. Any other advice about the hostname does
// not explain a failed check.
func outageAssessed(problems []insights.Recommendation, host string) bool {
	for _, r := range problems {
		if !strings.EqualFold(r.Hostname, host) || r.Urgency == string(collector.SeverityInfo) {
			continue
		}
		if tunnellog.MeaningOf(strings.TrimPrefix(r.Code, insights.MutePrefix)) == tunnellog.MeaningOutage {
			return true
		}
		for _, e := range r.Evidence {
			if e.Kind == insights.KindProbe {
				return true
			}
		}
	}
	return false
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

func (s *Server) logRecording(ctx context.Context, snap snapshot, t store.Tunnel) (web.LogRecording, error) {
	now := snap.now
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
	recording, err := s.store.LogRecording(ctx, t.ID, 0)
	if err != nil {
		return out, fmt.Errorf("load the first log session: %w", err)
	}
	began := recording.Began
	out.Since = began
	if out.Covered && !out.Forbidden && len(snap.connectors[t.ID]) > 0 {
		out.Collecting = recording.Tried.IsZero() || now.Sub(recording.Tried) < collectingFor
		out.Failing = began.IsZero() && !out.Collecting
	}
	out.Percent, out.Silent, out.Planned = coverage.Share*100, coverage.SilentShare*100, cfg.PlannedShare()*100
	out.Lines, out.Bursts = coverage.Lines, coverage.Bursts
	missing := missingGaps(cfg, coverage, began)
	out.Segments = logSegmentsOf(coverage, missing, began)
	out.Gaps = groupGaps(cfg, coverage.Gaps, began)
	for _, g := range missing {
		out.Missing += g.To.Sub(g.From)
	}
	if out.Missing < notableGap {
		out.Missing = 0
	}

	patterns, err := s.store.LogPatterns(ctx, t.ID, now.Add(-insights.Window))
	if err != nil {
		return out, fmt.Errorf("load log patterns: %w", err)
	}
	snap.monitoring.ForgetBreaks(patterns, now)
	hours, err := s.store.LogPatternHours(ctx, t.ID, now.Add(-trendHours*time.Hour))
	if err != nil {
		return out, fmt.Errorf("load the trend of log patterns: %w", err)
	}
	heard := heardHours(coverage, now)
	for _, p := range patterns {
		label, explanation := tunnellog.Describe(p.Category)
		// The same as in a recommendation about nothing but this message.
		subject := cmp.Or(p.Hostname, p.Service)
		out.Patterns = append(out.Patterns, web.LogPattern{
			Label: label, Explanation: explanation, Level: p.Level, Text: p.Template, Hostname: p.Hostname, Service: p.Service,
			Count: p.Count, Recent: p.Recent, FirstSeen: p.FirstSeen, LastSeen: p.LastSeen,
			Fingerprint: p.Fingerprint, Code: insights.MuteCode(p), Subject: subject,
			Muted:   snap.ignored[store.FindingRef{Code: insights.MuteCode(p), TunnelID: t.ID, Hostname: strings.ToLower(subject)}],
			Meaning: string(tunnellog.MeaningOf(p.Category)), Trend: trendOf(hours[p.Fingerprint], heard, now),
			Disabled: tunnellog.OnlyDisabled(p, snap.ingress[t.ID], snap.disabled),
		})
	}
	web.SortPatterns(out.Patterns)
	return out, nil
}

// heardHours returns for each hour of a trend whether anybody listened.
func heardHours(c tunnellog.Coverage, now time.Time) []bool {
	out := make([]bool, trendHours)
	for i := range out {
		from := now.Truncate(time.Hour).Add(time.Duration(i-trendHours+1) * time.Hour)
		out[i] = partOf(c.Recorded, from, from.Add(time.Hour))+partOf(c.Silent, from, from.Add(time.Hour)) > 0
	}
	return out
}

func trendOf(counts map[int64]int, heard []bool, now time.Time) []web.TrendHour {
	out := make([]web.TrendHour, trendHours)
	for i := range out {
		hour := now.Truncate(time.Hour).Add(time.Duration(i-trendHours+1) * time.Hour)
		out[i] = web.TrendHour{Count: counts[hour.Unix()], Heard: heard[i]}
	}
	return out
}

func (s *Server) logCoverage(ctx context.Context, tunnelID string, now time.Time) (tunnellog.Coverage, error) {
	since := now.Add(-insights.Window)
	sessions, err := s.store.LogSessions(ctx, tunnelID, since.Add(-s.recorder.Config().LongestPause()))
	if err != nil {
		return tunnellog.Coverage{}, fmt.Errorf("load log sessions: %w", err)
	}
	connectors, err := s.store.Connectors(ctx, tunnelID)
	if err != nil {
		return tunnellog.Coverage{}, fmt.Errorf("load connectors: %w", err)
	}
	return tunnellog.CoverageOf(sessions, connectors, since, now), nil
}

// missingGaps returns the gaps that are neither planned nor before the first
// recording.
func missingGaps(cfg tunnellog.Config, c tunnellog.Coverage, began time.Time) []tunnellog.Span {
	var out []tunnellog.Span
	for _, g := range c.Gaps {
		if !cfg.PlannedGap(g) && !beforeRecording(g, began) {
			out = append(out, g.Span)
		}
	}
	return out
}

func beforeRecording(g tunnellog.Gap, began time.Time) bool {
	return began.IsZero() || !g.To.After(began.Add(time.Second))
}

func logSegmentsOf(c tunnellog.Coverage, missing []tunnellog.Span, began time.Time) []web.LogSegment {
	width := c.Window.To.Sub(c.Window.From) / logSegments
	out := make([]web.LogSegment, 0, logSegments)
	for i := range logSegments {
		from := c.Window.From.Add(time.Duration(i) * width)
		to := from.Add(width)
		recorded, silent := partOf(c.Recorded, from, to), partOf(c.Silent, from, to)
		segment := web.LogSegment{State: "recorded"}
		text := "recorded as planned"
		switch {
		case began.IsZero() || to.Before(began):
			segment.State, text = "", "before the first recording"
		case partOf(missing, from, to) > 0.2:
			segment.State, text = "missing", "partly or fully missing"
		case silent > recorded:
			segment.State, text = "silent", "open, but silent and unconfirmed"
		}
		segment.Label = from.UTC().Format("15:04") + " UTC · " + text
		out = append(out, segment)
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

// groupGaps adds up the gaps by reason, the longest first.
func groupGaps(cfg tunnellog.Config, gaps []tunnellog.Gap, began time.Time) []web.LogGap {
	var out []web.LogGap
	index := map[string]int{}
	for _, g := range gaps {
		if beforeRecording(g, began) {
			continue
		}
		reason, planned := g.Reason, cfg.PlannedGap(g)
		if reason == "" || !planned && cfg.PlannedGap(tunnellog.Gap{Reason: reason}) {
			// A pause that never ended: whatever stopped the recording left no note.
			reason = "not recorded"
		}
		i, ok := index[reason]
		if !ok {
			i = len(out)
			index[reason] = i
			out = append(out, web.LogGap{Reason: reason, Planned: planned})
		}
		out[i].Count++
		out[i].Total += g.To.Sub(g.From)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Total > out[j].Total })
	return out
}

// onlyDisabled reports whether everything a recommendation rests on belongs to
// disabled hostnames.
func onlyDisabled(r insights.Recommendation, rules []store.IngressRule, disabled func(string) bool) bool {
	for _, e := range r.Evidence {
		if e.Kind == insights.KindLog {
			if !tunnellog.OnlyDisabled(store.LogPattern{Hostname: e.Hostname, Service: e.Service}, rules, disabled) {
				return false
			}
		} else if !disabled(e.Hostname) {
			return false
		}
	}
	return len(r.Evidence) > 0
}

func toWebRun(run store.InsightRun, snap snapshot) web.InsightRun {
	out := web.InsightRun{
		CreatedAt: run.CreatedAt, Trigger: run.Trigger, Model: run.Model, Error: run.Error, Assessment: run.Assessment,
		Discarded: run.Discarded, Lines: run.LogLines, Patterns: run.LogPatterns, Since: run.DataSince, Percent: run.Coverage * 100,
		Tokens:  fmt.Sprintf("%s tokens in, %s out", web.FormatCount(run.InputTokens), web.FormatCount(run.OutputTokens)),
		Payload: indent(run.Payload),
	}
	for _, r := range insights.Decode(run) {
		if onlyDisabled(r, snap.ingress[run.TunnelID], snap.disabled) {
			out.Disabled++
			continue
		}
		if snap.ignored[store.FindingRef{Code: r.Code, TunnelID: run.TunnelID, Hostname: strings.ToLower(r.Hostname)}] {
			out.Muted++
			continue
		}
		view := web.Recommendation{Code: r.Code, Hostname: r.Hostname, Urgency: r.Urgency, Title: r.Title, Cause: r.Cause, NextStep: r.NextStep}
		for _, e := range r.Evidence {
			view.Evidence = append(view.Evidence, web.InsightEvidence{
				Kind: e.Kind, Text: e.Text, Hostname: e.Hostname, Service: e.Service, Count: e.Count, Recent: e.Recent,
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
		if page.LimitReached, err = s.insights.LimitReached(ctx); err != nil {
			return page, fmt.Errorf("count today's assessments: %w", err)
		}
		page.Interval, page.Names = cfg.Interval, cfg.SendHostnames
		page.MaxPerDay = cfg.MaxPerDay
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
		return web.LevelRank(page.Tunnels[i].State.Level) < web.LevelRank(page.Tunnels[j].State.Level)
	})
	return page, nil
}

func (s *Server) insightTunnel(ctx context.Context, snap snapshot, t store.Tunnel) (web.InsightTunnel, error) {
	row := web.InsightTunnel{ID: t.ID, Name: t.Name, Status: t.Status}
	runs, err := s.store.InsightRuns(ctx, t.ID, 1)
	if err != nil {
		return row, fmt.Errorf("load assessments: %w", err)
	}
	logs, err := s.logRecording(ctx, snap, t)
	if err != nil {
		return row, err
	}
	run := lastGood(runs)
	if run != nil {
		row.Assessed = run.CreatedAt
	}
	row.State = s.insightState(ctx, snap, t, run, logs)
	row.Covered, row.Missing = logs.Covered, logs.Missing
	for _, p := range logs.Patterns {
		if !p.Disabled {
			row.Messages += p.Recent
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
	s.render(w, r, web.InsightStatusUpdate(status))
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
