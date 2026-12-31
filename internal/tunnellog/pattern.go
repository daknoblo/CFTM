// Package tunnellog records the live logs of cloudflared as counted patterns.
package tunnellog

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/daknoblo/CFTM/internal/cloudflare"
	"github.com/daknoblo/CFTM/internal/scrub"
	"github.com/daknoblo/CFTM/internal/store"
)

// Categories group log patterns by what they mean.
const (
	CategoryRefused     = "origin_refused"
	CategoryUnreachable = "origin_unreachable"
	CategoryTimeout     = "origin_timeout"
	CategoryDNS         = "origin_dns"
	CategoryTLS         = "origin_tls"
	CategoryReset       = "origin_reset"
	CategoryEOF         = "origin_eof"
	CategoryCanceled    = "request_canceled"
	CategoryEdgeTimeout = "edge_timeout"
	CategoryEdge        = "edge_connection"
	CategoryOther       = "other"
)

// Meaning is what a message says about the service, whatever level cloudflared
// logs it at.
type Meaning string

// Meanings, worst first.
const (
	// MeaningOutage: whoever made the request got an error.
	MeaningOutage Meaning = "outage"
	// MeaningTrouble: some requests or connections failed.
	MeaningTrouble  Meaning = "trouble"
	MeaningUnknown  Meaning = "unknown"
	MeaningHarmless Meaning = "harmless"
)

// MeaningOf says how a category is to be taken.
func MeaningOf(category string) Meaning {
	switch category {
	case CategoryRefused, CategoryUnreachable, CategoryDNS, CategoryTLS:
		return MeaningOutage
	case CategoryTimeout, CategoryReset, CategoryEOF, CategoryEdgeTimeout, CategoryEdge:
		return MeaningTrouble
	case CategoryCanceled:
		return MeaningHarmless
	}
	return MeaningUnknown
}

// descriptions explain a category without a model.
var descriptions = map[string][2]string{
	CategoryRefused:     {"Service not running", "Nothing accepts connections on that address and port. The service is stopped or listens elsewhere."},
	CategoryUnreachable: {"Service unreachable", "There is no route to the machine the service runs on."},
	CategoryTimeout:     {"Service too slow", "The service did not answer in time."},
	CategoryDNS:         {"Name not found", "cloudflared cannot resolve the name of the service."},
	CategoryTLS:         {"Certificate problem", "The encrypted connection to the service could not be set up."},
	CategoryReset:       {"Connection dropped", "The service closed the connection in the middle of a request."},
	CategoryEOF:         {"Empty answer", "The service closed the connection without an answer, often because it restarted or closed an idle connection."},
	CategoryCanceled:    {"Request canceled", "The visitor or the application gave up before the answer was complete. Usually harmless."},
	CategoryEdgeTimeout: {"No answer from Cloudflare", "The QUIC connection to Cloudflare went silent. The network of the host or its UDP traffic was interrupted."},
	CategoryEdge:        {"Edge connection", "The connection between cloudflared and Cloudflare had a problem."},
	CategoryOther:       {"Other", "A message CFTM has no explanation for."},
	store.LogOverflow:   {"Not listed", "More different messages than the configured limit."},
}

// Describe returns a short label and an explanation for a category.
func Describe(category string) (label, explanation string) {
	d, ok := descriptions[category]
	if !ok {
		d = descriptions[CategoryOther]
	}
	return d[0], d[1]
}

const (
	originPrefix = "Unable to reach the origin service"
	originAdvice = ". The service may be down or it may not be responding to traffic from cloudflared"

	// burstLines is how many lines cloudflared buffers for a session
	// (management/session.go, logWindow). It silently drops what comes on top, so
	// a second with that many lines means the counts are too low.
	burstLines = 30

	// maxPending bounds the lines waiting for their duplicate.
	maxPending = 256
	maxSeen    = 512
)

var foreignPort = regexp.MustCompile(`(\[(?:loopback|private-ip|public-ip|ip|host)\]):\d+`)

// Names lists the host names an ingress configuration already contains.
func Names(rules []store.IngressRule) scrub.Names {
	known := map[string]bool{}
	for _, r := range rules {
		if r.Hostname != "" {
			known[strings.ToLower(r.Hostname)] = true
		}
		if u, err := url.Parse(r.Service); err == nil && u.Hostname() != "" {
			known[strings.ToLower(u.Hostname())] = true
		}
	}
	return func(host string) bool { return known[host] }
}

// OnlyDisabled reports whether a pattern belongs to nothing but disabled
// hostnames, by its hostname or else by a service that no other one uses.
func OnlyDisabled(p store.LogPattern, rules []store.IngressRule, disabled func(hostname string) bool) bool {
	if p.Hostname != "" {
		return disabled(p.Hostname)
	}
	if p.Service == "" {
		return false
	}
	known, found := Names(rules), false
	for _, r := range rules {
		if scrub.Service(r.Service, known) != p.Service {
			continue
		}
		if !disabled(r.Hostname) {
			return false
		}
		found = true
	}
	return found
}

// Batch turns log lines into counted patterns. It is not safe for concurrent use.
type Batch struct {
	rules    []store.IngressRule
	known    scrub.Names
	patterns map[string]*store.LogPattern
	limit    int

	// pending holds failed requests whose second log line is still to come.
	pending map[string]int
	// seen spares equal lines the work of being scrubbed again: a stopped
	// service writes the same line thousands of times.
	seen map[cloudflare.LogLine]store.LogPattern

	lines, bursts int
	second        int64
	inSecond      int
}

// NewBatch returns a Batch for one tunnel that holds at most limit patterns.
func NewBatch(rules []store.IngressRule, limit int) *Batch {
	b := &Batch{limit: limit, patterns: map[string]*store.LogPattern{}, pending: map[string]int{},
		seen: map[cloudflare.LogLine]store.LogPattern{}}
	b.SetRules(rules)
	return b
}

// SetRules updates the ingress rules lines are matched against.
func (b *Batch) SetRules(rules []store.IngressRule) {
	b.rules, b.known = rules, Names(rules)
	clear(b.seen)
}

// Counts returns the lines and bursts seen so far.
func (b *Batch) Counts() (lines, bursts int) { return b.lines, b.bursts }

// Take returns the patterns since the last call.
func (b *Batch) Take() []store.LogPattern {
	out := make([]store.LogPattern, 0, len(b.patterns))
	for _, p := range b.patterns {
		out = append(out, *p)
	}
	b.patterns = map[string]*store.LogPattern{}
	return out
}

// Add counts one line received at the given time.
func (b *Batch) Add(line cloudflare.LogLine, at time.Time) {
	if second := at.Unix(); second != b.second {
		b.second, b.inSecond = second, 0
	}
	if b.inSecond++; b.inSecond == burstLines {
		b.bursts++
	}
	if b.repeats(&line) {
		return
	}
	b.lines++

	p, ok := b.seen[line]
	if !ok {
		p = b.pattern(line)
		if len(b.seen) >= maxSeen {
			clear(b.seen)
		}
		b.seen[line] = p
	}
	entry, ok := b.patterns[p.Fingerprint]
	if !ok {
		if len(b.patterns) >= b.limit {
			p.Fingerprint, p.Category, p.Hostname, p.Service = store.LogOverflow, store.LogOverflow, "", ""
			p.Template = "Further messages that were only counted, because the pattern limit was reached"
		}
		if entry, ok = b.patterns[p.Fingerprint]; !ok {
			p.FirstSeen = at
			entry = &p
			b.patterns[p.Fingerprint] = entry
		}
	}
	entry.Count++
	entry.LastSeen = at
}

// repeats recognizes the second line cloudflared writes for one failed request:
// the proxy logs the error, then the connection logs the same error again.
func (b *Batch) repeats(line *cloudflare.LogLine) bool {
	second := line.Message == "Request failed" || line.Message == "failed to serve incoming request"
	if !second {
		if line.OriginService != "" && line.Error != "" {
			if len(b.pending) >= maxPending {
				clear(b.pending)
			}
			b.pending[line.Error]++
		}
		return false
	}
	line.Error = strings.TrimPrefix(line.Error, "failed to proxy HTTP: ")
	if b.pending[line.Error] == 0 {
		// The first line was dropped. This one says the same without the message.
		line.Message, line.Event = "", "http"
		return false
	}
	if b.pending[line.Error]--; b.pending[line.Error] == 0 {
		delete(b.pending, line.Error)
	}
	return true
}

func (b *Batch) pattern(line cloudflare.LogLine) store.LogPattern {
	rule, matched := b.match(line)
	text := line.Message
	if line.Error != "" {
		if text != "" {
			text += ": "
		}
		text += line.Error
	}
	text = strings.Replace(text, originPrefix+originAdvice, originPrefix, 1)

	p := store.LogPattern{
		Category: classify(text, line.OriginService != "" || line.Event != "cloudflared"),
		Level:    scrub.Printable(line.Level, 10),
		Event:    scrub.Printable(line.Event, 20),
		Template: scrub.Template(text, b.known),
		Service:  scrub.Service(line.OriginService, b.known),
	}
	if matched {
		p.Hostname = strings.ToLower(rule.Hostname)
		p.Service = scrub.Service(rule.Service, b.known)
	} else {
		// Without a rule the port was chosen by whoever connects, for example
		// through a private network. A port scan must not look like many problems.
		p.Template = foreignPort.ReplaceAllString(p.Template, "$1:N")
	}
	sum := sha256.Sum256([]byte(strings.Join([]string{p.Level, p.Event, p.Category, p.Hostname, p.Service, p.Template}, "\x00")))
	p.Fingerprint = hex.EncodeToString(sum[:8])
	return p
}

// match finds the ingress rule of a failed request. A host name is only ever
// taken from the configuration, never from the request.
func (b *Batch) match(line cloudflare.LogLine) (store.IngressRule, bool) {
	if line.OriginService != "" {
		service := scrub.Service(line.OriginService, b.known)
		var candidates []store.IngressRule
		for _, r := range b.rules {
			if scrub.Service(r.Service, b.known) != service {
				continue
			}
			if r.Index == line.IngressRule {
				return r, true
			}
			candidates = append(candidates, r)
		}
		if len(candidates) == 1 {
			return candidates[0], true
		}
		return store.IngressRule{}, false
	}
	u, err := url.Parse(line.Dest)
	if err != nil || u.Hostname() == "" {
		return store.IngressRule{}, false
	}
	host := strings.ToLower(u.Hostname())
	for _, r := range b.rules {
		pattern := strings.ToLower(r.Hostname)
		if pattern == "" {
			continue
		}
		suffix, wildcard := strings.CutPrefix(pattern, "*")
		if pattern == host || wildcard && strings.HasSuffix(host, suffix) {
			return r, true
		}
	}
	return store.IngressRule{}, false
}

func classify(text string, request bool) string {
	has := func(parts ...string) bool {
		for _, part := range parts {
			if strings.Contains(text, part) {
				return true
			}
		}
		return false
	}
	if !request {
		switch {
		case has("canceled by remote"):
			// The edge passes on that the visitor gave up.
			return CategoryCanceled
		case has("no recent network activity", "failed to dial to edge with quic", "Failed to dial a quic connection", "UDP to port 7844"):
			return CategoryEdgeTimeout
		case has("edge", "tunnel", "Tunnel", "Connection terminated", "Unable to establish connection", "quic", "QUIC"):
			return CategoryEdge
		}
		return CategoryOther
	}
	switch {
	case has("connection refused"):
		return CategoryRefused
	case has("ended abruptly", "context canceled", "canceled by remote"):
		return CategoryCanceled
	case has("no such host", "server misbehaving"):
		return CategoryDNS
	case has("no route to host", "network is unreachable", "host is down"):
		return CategoryUnreachable
	case has("x509:", "tls:", "certificate"):
		return CategoryTLS
	case has("connection reset", "broken pipe"):
		return CategoryReset
	case has("timeout", "deadline exceeded", "timed out"):
		return CategoryTimeout
	case has("EOF"):
		return CategoryEOF
	}
	return CategoryOther
}
