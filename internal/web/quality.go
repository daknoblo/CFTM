package web

import "time"

// TunnelQuality describes HTTP observations, not ICMP or link-level telemetry.
type TunnelQuality struct {
	TunnelID   string   `json:"-"`
	RefreshURL string   `json:"-"`
	Enabled    bool     `json:"enabled"`
	Interval   string   `json:"interval"`
	Hostnames  []string `json:"hostnames"`
	Hostname   string   `json:"hostname"`
	// State is set while the hostname is not being checked, States for all.
	State  string            `json:"monitoring,omitempty"`
	States map[string]string `json:"-"`
	// Breaks are the times without checks. They count neither as up nor as down.
	Breaks         []QualityBreak `json:"breaks"`
	Since          time.Time      `json:"since"`
	Until          time.Time      `json:"until"`
	LastSample     time.Time      `json:"lastSample,omitzero"`
	Stale          bool           `json:"stale"`
	Samples        int            `json:"samples"`
	Successful     int            `json:"successful"`
	Failures       int            `json:"failures"`
	Excluded       int            `json:"excluded"`
	MedianMS       *float64       `json:"medianMs"`
	P95MS          *float64       `json:"p95Ms"`
	VariationMS    *float64       `json:"variationMs"`
	FailurePercent *float64       `json:"failurePercent"`
	Chart          QualityChart   `json:"-"`
}

// QualityBreak is a stretch in which a hostname was switched off.
type QualityBreak struct {
	State string    `json:"state"`
	Since time.Time `json:"since"`
	Until time.Time `json:"until"`
}

// QualityBand is a break in the coordinates of the chart.
type QualityBand struct{ X, Width, Label string }

// QualityChart keeps SVG geometry bounded to five-minute buckets.
type QualityChart struct {
	MaxMS         float64
	LatencyPath   string
	VariationPath string
	Points        []QualityPoint
	Bands         []QualityBand
}

type QualityPoint struct {
	X, Y, LowY, HighY, VariationY string
	HitX                          string
	Since, Until                  time.Time
	HasLatency, HasVariation      bool
	Failures, Excluded            int
	Label                         string
	Response, Variation           string
}
