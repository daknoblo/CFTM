package web

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Insights is what the logs and the model say about one tunnel.
type Insights struct {
	TunnelID string `json:"-"`
	// Enabled is false when neither log recording nor assessments are on.
	Enabled bool          `json:"enabled"`
	Logs    LogRecording  `json:"logs"`
	AI      InsightAI     `json:"ai"`
	State   InsightState  `json:"state"`
	Latest  *InsightRun   `json:"latest,omitempty"`
	Failed  *InsightRun   `json:"failed,omitempty"`
	Older   []InsightRun  `json:"-"`
	Muted   []Finding     `json:"-"`
	Status  InsightStatus `json:"-"`
	// Preview is what would be sent now.
	Preview  string          `json:"-"`
	Schedule InsightSchedule `json:"-"`
}

// Levels of a tunnel, worst first.
const (
	LevelCritical   = "critical"
	LevelWarning    = "warning"
	LevelCollecting = "collecting"
	LevelOK         = "ok"
)

// InsightState is a tunnel at a glance.
type InsightState struct {
	Level    string `json:"level"`
	Sentence string `json:"sentence"`
	// Later names what came up after the assessment the sentence is from.
	Later string `json:"later,omitempty"`
	// Points are all open problems, most urgent first.
	Points          []InsightProblem `json:"-"`
	Recommendations int              `json:"openRecommendations"`
	Findings        int              `json:"openFindings"`
}

// InsightSchedule says when a tunnel is assessed next.
type InsightSchedule struct {
	Interval time.Duration
	Next     time.Time
	// Retry is set if the last attempt failed.
	Retry bool
	// Reason is why there is no next time.
	Reason string
}

// InsightStatus is the part of the section that refreshes on its own.
type InsightStatus struct {
	TunnelID string
	// LatestID is the assessment the page shows. A newer one reloads it.
	LatestID  int64
	AI        InsightAI
	Running   bool
	Note      string
	LogsOn    bool
	Covered   bool
	Recorders []RecorderState
}

// RecorderState is the recording state of one connector.
type RecorderState struct {
	Connector string
	State     string
	Detail    string
	NextAt    time.Time
}

// InsightAI describes the configured model.
type InsightAI struct {
	Enabled bool     `json:"enabled"`
	Ready   bool     `json:"ready"`
	Missing []string `json:"-"`
	// Destination names where data is sent.
	Destination string `json:"destination,omitempty"`
	Model       string `json:"-"`
}

// LogRecording is the log data of one tunnel.
type LogRecording struct {
	Enabled bool `json:"enabled"`
	// Covered is false for a tunnel left out by CFTM_LOGS_TUNNELS.
	Covered   bool    `json:"covered"`
	Level     string  `json:"level,omitempty"`
	Forbidden bool    `json:"forbidden"`
	TokenName string  `json:"-"`
	Percent   float64 `json:"recordedPercent"`
	// Planned is the part of the time the settings record at best.
	Planned float64 `json:"plannedPercent"`
	// Since is the start of the first recording that is still known. Collecting is
	// set in the hours after it, while there is too little to judge.
	Since      time.Time `json:"since,omitzero"`
	Collecting bool      `json:"collecting"`
	// Failing is set if no session could be opened in all that time.
	Failing bool `json:"failing"`
	// Missing is how long nothing was recorded although it should have been.
	Missing time.Duration `json:"missingNanoseconds"`
	// Silent is the part in which a stream was open without a sign of cloudflared.
	Silent    float64       `json:"silentPercent"`
	Lines     int           `json:"lines"`
	Bursts    int           `json:"bursts"`
	Segments  []LogSegment  `json:"-"`
	Gaps      []LogGap      `json:"gaps"`
	Patterns  []LogPattern  `json:"patterns"`
	Retention int           `json:"-"`
	Session   time.Duration `json:"-"`
	Pause     time.Duration `json:"-"`
}

// LogSegment is one bucket of the recording bar.
type LogSegment struct {
	// State is recorded, silent, missing, or empty before the first recording.
	State string
	Label string
}

// LogGap sums up the time not recorded for one reason.
type LogGap struct {
	Reason string        `json:"reason"`
	Count  int           `json:"count"`
	Total  time.Duration `json:"totalNanoseconds"`
	// Planned is set for the pauses the settings ask for.
	Planned bool `json:"planned"`
}

// LogPattern is a group of equal log lines.
type LogPattern struct {
	Label       string    `json:"label"`
	Explanation string    `json:"explanation"`
	Level       string    `json:"level"`
	Text        string    `json:"text"`
	Hostname    string    `json:"hostname,omitempty"`
	Service     string    `json:"service,omitempty"`
	Count       int       `json:"count"`
	Recent      int       `json:"last24h"`
	FirstSeen   time.Time `json:"firstSeen"`
	LastSeen    time.Time `json:"lastSeen"`
	// Meaning is outage, trouble, unknown or harmless, whatever the level says.
	Meaning     string `json:"meaning"`
	Fingerprint string `json:"-"`
	// Code and Subject are what the message is muted by.
	Code    string `json:"-"`
	Subject string `json:"-"`
	Muted   bool   `json:"muted"`
	// Disabled marks messages about a service that is off on purpose.
	Disabled bool `json:"disabled"`
	// Trend counts per hour, oldest first.
	Trend []TrendHour `json:"-"`
}

// TrendHour is one bar of a trend.
type TrendHour struct {
	Count int
	// Heard is false if nobody listened in that hour.
	Heard bool
}

// InsightRun is one assessment.
type InsightRun struct {
	CreatedAt       time.Time        `json:"createdAt"`
	Trigger         string           `json:"trigger"`
	Model           string           `json:"model"`
	Error           string           `json:"error,omitempty"`
	Assessment      string           `json:"assessment,omitempty"`
	Recommendations []Recommendation `json:"recommendations"`
	Muted           int              `json:"muted"`
	Disabled        int              `json:"disabled"`
	Discarded       int              `json:"discarded"`
	Lines           int              `json:"logLines"`
	Patterns        int              `json:"logPatterns"`
	Since           time.Time        `json:"dataSince"`
	Percent         float64          `json:"recordedPercent"`
	Tokens          string           `json:"-"`
	Payload         string           `json:"-"`
}

// Recommendation is one suggestion with the evidence CFTM attached.
type Recommendation struct {
	Code     string `json:"code"`
	Hostname string `json:"hostname,omitempty"`
	Urgency  string `json:"urgency"`
	Title    string `json:"title"`
	Cause    string `json:"cause"`
	NextStep string `json:"nextStep"`
	// Over is set if it rests on log messages that no longer occur.
	Over     bool              `json:"over"`
	Evidence []InsightEvidence `json:"evidence"`
}

// InsightEvidence is one fact behind a recommendation, in the words of CFTM.
type InsightEvidence struct {
	Kind      string    `json:"kind"`
	Text      string    `json:"text"`
	Hostname  string    `json:"hostname,omitempty"`
	Service   string    `json:"service,omitempty"`
	Count     int       `json:"count,omitempty"`
	Recent    int       `json:"last24h,omitempty"`
	FirstSeen time.Time `json:"firstSeen,omitzero"`
	LastSeen  time.Time `json:"lastSeen,omitzero"`
}

// InsightsPage is the overview of all tunnels, most urgent first.
type InsightsPage struct {
	Tunnels   []InsightTunnel
	AI        InsightAI
	LogsOn    bool
	Forbidden bool
	TokenName string
	Interval  time.Duration
	// LimitReached is set when today's assessments are used up.
	LimitReached bool
	MaxPerDay    int
	Models       []string
	// Names reports whether names are sent.
	Names        bool
	Instructions string
}

// InsightTunnel is one row of the overview.
type InsightTunnel struct {
	ID     string
	Name   string
	Status string
	State  InsightState
	// Assessed is when the shown recommendations were written.
	Assessed time.Time
	Covered  bool
	Missing  time.Duration
	Messages int
}

// InsightProblem is one line of an overview row.
type InsightProblem struct {
	Urgency string
	Text    string
}

// LevelLabel names a level in words, so that the color is not needed.
func LevelLabel(level string) string {
	switch level {
	case LevelCritical:
		return "Needs action now"
	case LevelWarning:
		return "Worth a look"
	case LevelCollecting:
		return "Collecting"
	}
	return "All good"
}

func lightClass(level string) string {
	switch level {
	case LevelCritical:
		return "light light-critical"
	case LevelWarning:
		return "light light-warning"
	case LevelOK:
		return "light light-ok"
	}
	return "light"
}

// LevelRank orders levels, worst first.
func LevelRank(level string) int {
	return slices.Index([]string{LevelCritical, LevelWarning, LevelCollecting, LevelOK}, level)
}

// SegmentClass colors a bucket of the recording bar.
func SegmentClass(s LogSegment) string {
	switch s.State {
	case "recorded":
		return "beat beat-recorded"
	case "silent":
		return "beat beat-silent"
	case "missing":
		return "beat beat-missing"
	}
	return "beat"
}

// meaningLabel says what a message means for visitors.
func meaningLabel(p LogPattern) string {
	if p.Disabled {
		return "service disabled"
	}
	if p.Muted {
		return "muted"
	}
	switch p.Meaning {
	case "outage":
		return "visitors got an error"
	case "trouble":
		return "some requests may fail"
	case "harmless":
		return "usually harmless"
	}
	return "not explained"
}

// quiet reports whether a message needs no attention.
func (p LogPattern) quiet() bool {
	return p.Disabled || p.Muted || p.Recent == 0 || p.Meaning == "harmless"
}

func meaningClass(p LogPattern) string {
	switch {
	case p.quiet():
		return "meaning"
	case p.Meaning == "outage":
		return "meaning meaning-outage"
	case p.Meaning == "trouble":
		return "meaning meaning-trouble"
	}
	return "meaning meaning-unknown"
}

// patternHost names what a message is about.
func patternHost(p LogPattern) string {
	if p.Hostname != "" {
		return p.Hostname
	}
	if p.Service != "" {
		return p.Service
	}
	return "whole tunnel"
}

// trendBar is one bar of a trend, 4 units wide and up to 20 high.
type trendBar struct{ X, Y, Height string }

func trendBars(hours []TrendHour) []trendBar {
	most := trendMost(hours)
	var out []trendBar
	for i, h := range hours {
		height := 1.0
		switch {
		case h.Count > 0:
			height = max(3, 20*float64(h.Count)/float64(most))
		case !h.Heard:
			continue
		}
		out = append(out, trendBar{fmt.Sprint(i * 4), fmt.Sprintf("%.1f", 20-height), fmt.Sprintf("%.1f", height)})
	}
	return out
}

func trendMost(hours []TrendHour) int {
	most := 0
	for _, h := range hours {
		most = max(most, h.Count)
	}
	return most
}

// listensText is the recording plan in a few words.
func listensText(r LogRecording) string {
	switch {
	case r.Pause == 0:
		return "listens all the time"
	case r.Session+r.Pause < 2*time.Hour:
		return fmt.Sprintf("listens %.0f of every %.0f minutes", r.Session.Minutes(), (r.Session + r.Pause).Minutes())
	}
	return "listens " + FormatSpan(r.Session) + " in every " + FormatSpan(r.Session+r.Pause)
}

func triggerLabel(trigger string) string {
	if trigger == "manual" {
		return "by hand"
	}
	return "on schedule"
}

func recommendationEdge(r Recommendation) string {
	switch {
	case r.Over:
		return "border-l-slate-600"
	case r.Urgency == "critical":
		return "border-l-rose-500"
	case r.Urgency == "warning":
		return "border-l-amber-400"
	}
	return "border-l-sky-400"
}

// recorderProblem returns why a connector is not listened to, if that is not
// planned.
func recorderProblem(s InsightStatus) (RecorderState, bool) {
	for _, r := range s.Recorders {
		if r.State != "recording" && r.State != "paused" && r.State != "starting" && r.State != "forbidden" {
			return r, true
		}
	}
	return RecorderState{}, false
}

// FormatCount groups the digits of a number.
func FormatCount(n int) string {
	s := fmt.Sprint(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// FormatShare renders a percentage without pretending precision near the ends.
func FormatShare(percent float64) string {
	switch {
	case percent <= 0:
		return "0%"
	case percent < 1:
		return "under 1%"
	case percent > 99 && percent < 100:
		return "over 99%"
	}
	return fmt.Sprintf("%.0f%%", percent)
}

// FormatSpan renders a duration in its largest units.
func FormatSpan(d time.Duration) string {
	switch {
	case d < time.Minute:
		return "under a minute"
	case d < time.Hour:
		return fmt.Sprintf("%d min", int(d.Minutes()))
	case d < 48*time.Hour:
		if m := int(d.Minutes()) % 60; m > 0 {
			return fmt.Sprintf("%d h %d min", int(d.Hours()), m)
		}
		return fmt.Sprintf("%d h", int(d.Hours()))
	default:
		return fmt.Sprintf("%d days", int(d.Hours()/24))
	}
}

func recorderText(r RecorderState) string {
	switch r.State {
	case "recording":
		return "recording"
	case "paused":
		return "pausing"
	case "forbidden":
		return "permission missing"
	case "starting":
		return "starting"
	}
	return "waiting: " + r.Detail
}

func recorderClass(r RecorderState) string {
	switch r.State {
	case "recording":
		return "badge badge-ok"
	case "paused", "starting":
		return "badge badge-muted"
	}
	return "badge badge-warn"
}

func missingVariables(ai InsightAI) string {
	return strings.Join(ai.Missing, ", ")
}

// splitPatterns keeps the first ones visible and folds the rest.
func splitPatterns(patterns []LogPattern) (first, rest []LogPattern) {
	const visible = 10
	if len(patterns) <= visible+2 {
		return patterns, nil
	}
	return patterns[:visible], patterns[visible:]
}

// meaningRank orders messages by what they mean, worst first.
func meaningRank(p LogPattern) int {
	switch {
	case p.Disabled:
		return 6
	case p.Recent == 0:
		return 5
	case p.Muted:
		return 4
	}
	return slices.Index([]string{"outage", "trouble", "unknown", "harmless"}, p.Meaning)
}

// SortPatterns puts what matters first and what has gone quiet last.
func SortPatterns(patterns []LogPattern) {
	slices.SortStableFunc(patterns, func(a, b LogPattern) int {
		return cmp.Or(cmp.Compare(meaningRank(a), meaningRank(b)), cmp.Compare(b.Recent, a.Recent))
	})
}
