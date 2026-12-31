package web

import (
	"fmt"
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
	Latest  *InsightRun   `json:"latest,omitempty"`
	Failed  *InsightRun   `json:"failed,omitempty"`
	Older   []InsightRun  `json:"-"`
	Muted   []Finding     `json:"-"`
	Status  InsightStatus `json:"-"`
	// Preview is what would be sent now.
	Preview     string `json:"-"`
	PreviewCost string `json:"-"`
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
	Share float64
	// Silent is the part that was listened to without a sign of cloudflared.
	Silent float64
	Label  string
}

// LogGap sums up the time not recorded for one reason.
type LogGap struct {
	Reason string        `json:"reason"`
	Count  int           `json:"count"`
	Total  time.Duration `json:"totalNanoseconds"`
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
	Discarded       int              `json:"discarded"`
	Lines           int              `json:"logLines"`
	Patterns        int              `json:"logPatterns"`
	Since           time.Time        `json:"dataSince"`
	Percent         float64          `json:"recordedPercent"`
	Tokens          string           `json:"-"`
	Cost            string           `json:"-"`
	Payload         string           `json:"-"`
}

// Recommendation is one suggestion with the evidence CFTM attached.
type Recommendation struct {
	Code     string            `json:"code"`
	Hostname string            `json:"hostname,omitempty"`
	Urgency  string            `json:"urgency"`
	Title    string            `json:"title"`
	Cause    string            `json:"cause"`
	NextStep string            `json:"nextStep"`
	Evidence []InsightEvidence `json:"evidence"`
}

// InsightEvidence is one fact behind a recommendation, in the words of CFTM.
type InsightEvidence struct {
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
	Spent     string
	Limit     string
	Models    []string
	// Names reports whether names are sent.
	Names        bool
	Instructions string
}

// InsightTunnel is one row of the overview.
type InsightTunnel struct {
	ID       string
	Name     string
	Status   string
	Urgency  string
	Problems []InsightProblem
	More     int
	// Assessed is when the shown recommendations were written.
	Assessed time.Time
	Covered  bool
	Percent  float64
	Silent   float64
	Errors   int
}

// InsightProblem is one line of an overview row.
type InsightProblem struct {
	Urgency string
	Text    string
	// Source is "AI" or "CFTM".
	Source string
}

// UrgencyLabel names an urgency, including the absence of one.
func UrgencyLabel(urgency string) string {
	if urgency == "" {
		return "nothing open"
	}
	return urgency
}

// UrgencyBadgeClass colors an urgency.
func UrgencyBadgeClass(urgency string) string {
	if urgency == "" {
		return "badge badge-ok"
	}
	return BadgeClass(urgency)
}

// SegmentClass colors a bucket of the recording bar.
func SegmentClass(s LogSegment) string {
	switch {
	case s.Share >= 0.98:
		return "beat beat-recorded"
	case s.Share > 0:
		return "beat beat-partial"
	case s.Silent > 0:
		return "beat beat-silent"
	default:
		return "beat"
	}
}

// LevelBadgeClass colors a log level.
func LevelBadgeClass(level string) string {
	switch level {
	case "error":
		return "badge badge-error"
	case "warn":
		return "badge badge-warn"
	default:
		return "badge badge-muted"
	}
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
	const visible = 8
	if len(patterns) <= visible+2 {
		return patterns, nil
	}
	return patterns[:visible], patterns[visible:]
}
