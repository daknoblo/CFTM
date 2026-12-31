package tunnellog

import (
	"slices"
	"sort"
	"time"

	"github.com/daknoblo/CFTM/internal/store"
)

// Span is a stretch of time.
type Span struct{ From, To time.Time }

// Gap is a stretch in which log lines were not recorded.
type Gap struct {
	Span
	Reason string
}

// Coverage says which part of a window was recorded.
type Coverage struct {
	Window   Span
	Recorded []Span
	Gaps     []Gap
	// Share is the recorded part of the window, from 0 to 1.
	Share float64
	// Bursts counts the seconds in which cloudflared probably dropped lines.
	Bursts int
	Lines  int
}

// openGrace bridges the time since a running session was last written down.
const openGrace = 30 * time.Second

// CoverageOf works out what was recorded. A moment counts as recorded only if
// every connector known to have run then had an open session: a request may
// arrive through any of them. Rows without a length mark an attempt that failed
// or the moment recording stopped.
func CoverageOf(sessions []store.LogSession, connectors []store.Connector, from, to time.Time) Coverage {
	c := Coverage{Window: Span{from, to}}
	byConnector := map[string][]Span{}
	var all []Span
	// alive is when a connector ran, as far as it is known.
	alive := map[string]Span{}
	for _, s := range sessions {
		if s.EndReason == "" && to.Sub(s.EndedAt) < openGrace {
			s.EndedAt = to
		}
		c.Lines += s.Lines
		c.Bursts += s.Bursts
		span := Span{s.StartedAt, s.EndedAt}
		all = append(all, span)
		byConnector[s.ConnectorID] = append(byConnector[s.ConnectorID], span)
		life, known := alive[s.ConnectorID]
		if !known {
			life = span
		}
		if span.To.After(life.To) {
			life.To = span.To
		}
		alive[s.ConnectorID] = life
	}
	for _, connector := range connectors {
		alive[connector.ID] = Span{connector.RunAt, to}
	}

	recorded := merge(all, from, to)
	for id, life := range alive {
		for _, span := range merge([]Span{life}, from, to) {
			missing := invert(merge(byConnector[id], span.From, span.To), span.From, span.To)
			recorded = intersect(recorded, invert(missing, from, to))
		}
	}

	c.Recorded = recorded
	var total time.Duration
	for _, s := range recorded {
		total += s.To.Sub(s.From)
	}
	if window := to.Sub(from); window > 0 {
		c.Share = float64(total) / float64(window)
	}
	for _, s := range invert(recorded, from, to) {
		c.Gaps = append(c.Gaps, explain(sessions, s)...)
	}
	return c
}

// explain names what ended the last session before a gap, and divides the gap
// where something else kept recording from going on.
func explain(sessions []store.LogSession, gap Span) []Gap {
	var out []Gap
	current := Gap{Span: gap}
	sessions = slices.Clone(sessions)
	slices.SortStableFunc(sessions, func(a, b store.LogSession) int { return a.EndedAt.Compare(b.EndedAt) })
	for _, s := range sessions {
		switch {
		case s.EndReason == "" || !s.EndedAt.Before(gap.To):
		case !s.EndedAt.After(gap.From.Add(time.Second)):
			current.Reason = s.EndReason
		case s.EndReason != current.Reason:
			before := current
			before.To = s.EndedAt
			out = append(out, before)
			current = Gap{Span: Span{s.EndedAt, gap.To}, Reason: s.EndReason}
		}
	}
	return append(out, current)
}

func merge(spans []Span, from, to time.Time) []Span {
	var clipped []Span
	for _, s := range spans {
		if s.From.Before(from) {
			s.From = from
		}
		if s.To.After(to) {
			s.To = to
		}
		if s.To.After(s.From) {
			clipped = append(clipped, s)
		}
	}
	sort.Slice(clipped, func(i, j int) bool { return clipped[i].From.Before(clipped[j].From) })
	var out []Span
	for _, s := range clipped {
		if n := len(out); n > 0 && !s.From.After(out[n-1].To) {
			if s.To.After(out[n-1].To) {
				out[n-1].To = s.To
			}
			continue
		}
		out = append(out, s)
	}
	return out
}

// invert expects merged spans inside the window.
func invert(spans []Span, from, to time.Time) []Span {
	var out []Span
	for _, s := range spans {
		if s.From.After(from) {
			out = append(out, Span{from, s.From})
		}
		from = s.To
	}
	if to.After(from) {
		out = append(out, Span{from, to})
	}
	return out
}

func intersect(a, b []Span) []Span {
	var out []Span
	for _, x := range a {
		out = append(out, merge(b, x.From, x.To)...)
	}
	return out
}
