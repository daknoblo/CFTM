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
	Window Span
	// Recorded is when cloudflared was known to be listened to.
	Recorded []Span
	// Silent is when a stream was open without a sign of cloudflared. Either
	// nothing was logged, or it did not arrive.
	Silent []Span
	Gaps   []Gap
	// Share and SilentShare are parts of the window, from 0 to 1.
	Share, SilentShare float64
	// Bursts counts the seconds in which cloudflared probably dropped lines.
	Bursts int
	Lines  int
}

// openGrace bridges the time since a running session was last written down.
const openGrace = 30 * time.Second

// CoverageOf works out what was recorded. A moment counts as recorded only if
// every connector known to have run then had an open session: a request may
// arrive through any of them. Rows without a length mark an attempt that failed
// or the moment recording stopped. Sessions from before the window explain why it
// begins with a gap.
func CoverageOf(sessions []store.LogSession, connectors []store.Connector, from, to time.Time) Coverage {
	c := Coverage{Window: Span{from, to}}
	open, confirmed := map[string][]Span{}, map[string][]Span{}
	// alive is when a connector ran, as far as it is known.
	alive := map[string]Span{}
	for _, s := range sessions {
		if s.EndReason == "" && to.Sub(s.EndedAt) < openGrace {
			s.EndedAt = to
		}
		if s.EndedAt.After(from) {
			c.Lines += s.Lines
			c.Bursts += s.Bursts
		}
		span := Span{s.StartedAt, s.EndedAt}
		open[s.ConnectorID] = append(open[s.ConnectorID], span)
		confirmed[s.ConnectorID] = append(confirmed[s.ConnectorID], Span{s.StartedAt, s.ConfirmedAt})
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

	listened := together(open, alive, from, to)
	c.Recorded = together(confirmed, alive, from, to)
	c.Silent = intersect(listened, invert(c.Recorded, from, to))
	if window := to.Sub(from); window > 0 {
		c.Share = float64(total(c.Recorded)) / float64(window)
		c.SilentShare = float64(total(c.Silent)) / float64(window)
	}
	for _, s := range invert(listened, from, to) {
		c.Gaps = append(c.Gaps, explain(sessions, s)...)
	}
	return c
}

// together returns when every connector that was alive has a span.
func together(spans map[string][]Span, alive map[string]Span, from, to time.Time) []Span {
	var all []Span
	for _, s := range spans {
		all = append(all, s...)
	}
	out := merge(all, from, to)
	for id, life := range alive {
		for _, span := range merge([]Span{life}, from, to) {
			missing := invert(merge(spans[id], span.From, span.To), span.From, span.To)
			out = intersect(out, invert(missing, from, to))
		}
	}
	return out
}

func total(spans []Span) time.Duration {
	var sum time.Duration
	for _, s := range spans {
		sum += s.To.Sub(s.From)
	}
	return sum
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
