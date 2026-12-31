// Package insights turns what CFTM knows about a tunnel into an assessment
// written by a language model.
//
// The division of labor is strict: CFTM counts, dates and names the evidence,
// the model only puts it into words and order. What it answers is checked
// against the evidence before anybody sees it.
package insights

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/daknoblo/CFTM/internal/collector"
	"github.com/daknoblo/CFTM/internal/prober"
	"github.com/daknoblo/CFTM/internal/scrub"
	"github.com/daknoblo/CFTM/internal/store"
	"github.com/daknoblo/CFTM/internal/tunnellog"
)

// Window is the period recent figures refer to.
const Window = 24 * time.Hour

// Limits of a request. They bound its size.
const (
	maxLogEvidence     = 25
	maxFindingEvidence = 15
	maxProbeEvidence   = 15
	maxIngress         = 30
)

// Kinds of evidence, strongest first.
const (
	KindLog          = "log_pattern"
	KindFinding      = "finding"
	KindProbe        = "probe"
	KindAvailability = "availability"
)

// ProbeSummary is what the probes of one hostname said within the window.
type ProbeSummary struct {
	Hostname   string
	Class      string
	StatusCode int
	Checks     int
	Failures   int
	// Resumed says that checks were switched back on within the window.
	Resumed bool
}

// Input is everything an assessment of one tunnel is based on.
type Input struct {
	Tunnel        store.Tunnel
	Connectors    []store.Connector
	LatestRelease string
	Ingress       []store.IngressRule
	// Disabled are the rules of disabled hostnames. They are not sent, but their
	// names have to be known to be kept out of other messages.
	Disabled    []store.IngressRule
	Findings    []collector.Finding
	Probes      []ProbeSummary
	Uptime      store.Uptime
	Patterns    []store.LogPattern
	LogsEnabled bool
	Coverage    tunnellog.Coverage
	// PlannedShare is the part of the time that is recorded if all goes well.
	PlannedShare float64
	Now          time.Time
	// SendHostnames keeps names. Without it every name is replaced by a number.
	SendHostnames bool
}

// Evidence is one fact a recommendation can rest on. Text and the times are
// written by CFTM and shown as they are.
type Evidence struct {
	Kind      string    `json:"kind"`
	Text      string    `json:"text"`
	Hostname  string    `json:"hostname,omitempty"`
	Service   string    `json:"service,omitempty"`
	Count     int       `json:"count,omitempty"`
	Recent    int       `json:"recent,omitempty"`
	FirstSeen time.Time `json:"firstSeen,omitzero"`
	LastSeen  time.Time `json:"lastSeen,omitzero"`

	// topic names the problem independently of its wording and figures.
	topic string
}

// Facts is a request that is ready to be sent, together with what is needed to
// check the answer.
type Facts struct {
	// Payload is exactly what is sent as data.
	Payload string
	// Digest changes when there is something new to assess.
	Digest   string
	Evidence map[string]Evidence
	// Lines, Patterns and Since describe the log data behind the request.
	Lines    int
	Patterns int
	Since    time.Time
	// Judged are the fingerprints of the log messages of the last 24 hours that
	// are part of the request.
	Judged []string

	aliases []alias
}

// Empty reports that there is nothing to assess.
func (f Facts) Empty() bool { return len(f.Evidence) == 0 }

type alias struct {
	name, placeholder string
	re                *regexp.Regexp
}

type wireEvidence struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Category string `json:"category,omitempty"`
	Level    string `json:"level,omitempty"`
	Message  string `json:"message"`
	Hostname string `json:"hostname,omitempty"`
	Service  string `json:"service,omitempty"`
	Total    int    `json:"count_total,omitempty"`
	Recent   *int   `json:"count_last_24h,omitempty"`
	First    string `json:"first_seen,omitempty"`
	Last     string `json:"last_seen,omitempty"`
}

type wireRule struct {
	Hostname    string `json:"hostname"`
	Service     string `json:"service"`
	NoTLSVerify bool   `json:"no_tls_verify,omitempty"`
}

type wirePayload struct {
	Now         string         `json:"now"`
	Tunnel      string         `json:"tunnel"`
	Status      string         `json:"status"`
	Cloudflared []string       `json:"cloudflared_versions"`
	Latest      string         `json:"cloudflared_latest,omitempty"`
	Evidence    []wireEvidence `json:"evidence"`
	Ingress     []wireRule     `json:"ingress"`
	Recording   wireRecording  `json:"log_recording"`
	Reference   wireReference  `json:"reference"`
}

type wireRecording struct {
	Enabled bool `json:"enabled"`
	Planned int  `json:"percent_planned_by_the_operator"`
	Percent int  `json:"percent_of_last_24h_recorded"`
	Silent  int  `json:"percent_of_last_24h_silent_and_unconfirmed"`
	Partial bool `json:"counts_are_lower_bounds"`
}

// wireReference offers the few numbers that are common knowledge about tunnels,
// so an answer may use them.
type wireReference struct {
	EdgePort           int `json:"cloudflare_edge_port"`
	OriginDownStatus   int `json:"http_status_if_service_down"`
	NoConnectorError   int `json:"cloudflare_error_if_tunnel_down"`
	ExpectedConnection int `json:"expected_edge_connections"`
}

// Build turns the input into a request. It calculates everything there is to
// calculate, so the model does not have to.
func Build(in Input) Facts {
	known := tunnellog.Names(in.Ingress)
	names := func(host string) bool {
		return known(host) || strings.EqualFold(host, in.Tunnel.Name) || placeholderRe.FindString(host) == host
	}
	aliases := aliasesFor(in)
	// Names go first: scrubbing could cut a name into pieces that are no longer
	// recognized.
	private := func(s string) string { return scrub.Private(replaceNames(s, aliases), names) }
	service := func(s string) string { return scrub.Service(replaceNames(s, aliases), names) }

	f := Facts{Evidence: map[string]Evidence{}, aliases: aliases, Since: in.Now.Add(-Window)}
	payload := wirePayload{
		Now: stamp(in.Now), Tunnel: private(in.Tunnel.Name), Status: scrub.Printable(in.Tunnel.Status, 20),
		Latest: scrub.Printable(in.LatestRelease, 20), Evidence: []wireEvidence{}, Ingress: []wireRule{}, Cloudflared: []string{},
		Recording: wireRecording{Enabled: in.LogsEnabled, Planned: int(in.PlannedShare * 100), Percent: int(in.Coverage.Share * 100), Silent: int(in.Coverage.SilentShare * 100), Partial: in.Coverage.Share < 1 || in.Coverage.Bursts > 0},
		Reference: wireReference{EdgePort: 7844, OriginDownStatus: 502, NoConnectorError: 1033, ExpectedConnection: collector.ExpectedConnections},
	}
	for _, c := range in.Connectors {
		if v := scrub.Printable(c.Version, 20); v != "" && !slices.Contains(payload.Cloudflared, v) {
			payload.Cloudflared = append(payload.Cloudflared, v)
		}
	}
	var digest []string
	// news is what makes a fact a different one. Figures that move by themselves,
	// such as a share or the days until something expires, are none.
	add := func(id string, w wireEvidence, e Evidence, news ...any) {
		w.ID, w.Type, w.Hostname = id, e.Kind, replaceNames(e.Hostname, aliases)
		payload.Evidence = append(payload.Evidence, w)
		f.Evidence[id] = e
		digest = append(digest, fmt.Sprint(e.topic, "|", e.Hostname, "|", e.Service, "|", fmt.Sprint(news...)))
	}

	for i, p := range rankPatterns(in.Patterns) {
		f.Lines += p.Count
		f.Patterns++
		if p.FirstSeen.Before(f.Since) {
			f.Since = p.FirstSeen
		}
		if i >= maxLogEvidence {
			continue
		}
		if p.Recent > 0 {
			f.Judged = append(f.Judged, p.Fingerprint)
		}
		// Stored text was scrubbed before. Once more costs nothing and covers rows
		// written by an older version.
		label, _ := tunnellog.Describe(p.Category)
		topic := topicOf(p)
		add(fmt.Sprintf("L%d", i+1), wireEvidence{
			Category: p.Category, Level: p.Level, Message: private(p.Template), Service: service(p.Service),
			Total: p.Count, Recent: &p.Recent, First: stamp(p.FirstSeen), Last: stamp(p.LastSeen),
		}, Evidence{
			Kind: KindLog, Text: label + ": " + p.Template, Hostname: p.Hostname, Service: p.Service,
			Count: p.Count, Recent: p.Recent, FirstSeen: p.FirstSeen, LastSeen: p.LastSeen, topic: topic,
		}, p.Fingerprint, p.Count, p.Recent > 0)
	}

	for i, finding := range in.Findings {
		if i >= maxFindingEvidence {
			break
		}
		message := private(finding.Message)
		if finding.Code == collector.FindingAccessBypass {
			// The original lists the names of policies.
			message = "An Access application waives its rules for this hostname, so requests are neither checked nor logged"
		}
		add(fmt.Sprintf("F%d", i+1),
			wireEvidence{Category: finding.Code, Level: string(finding.Severity), Message: message},
			Evidence{Kind: KindFinding, Text: finding.Message, Hostname: finding.Hostname, topic: finding.Code}, finding.Severity)
	}

	logged := map[string]bool{}
	for _, p := range in.Patterns {
		logged[p.Hostname] = true
	}
	probes := 0
	for _, p := range in.Probes {
		// A probe that succeeds matters only where the log says otherwise.
		if p.Failures == 0 && !logged[strings.ToLower(p.Hostname)] || probes >= maxProbeEvidence {
			continue
		}
		probes++
		text := fmt.Sprintf("Latest check: %s", p.Class)
		if p.StatusCode > 0 {
			text += fmt.Sprintf(" (HTTP %d)", p.StatusCode)
		}
		period := "in the last 24 hours"
		if p.Resumed {
			period = "since they were switched back on"
		}
		text += fmt.Sprintf(", %d of %d checks failed %s", p.Failures, p.Checks, period)
		add(fmt.Sprintf("P%d", probes), wireEvidence{Category: p.Class, Message: text},
			Evidence{Kind: KindProbe, Text: text, Hostname: p.Hostname, topic: "probe"}, p.Class, p.Failures > 0)
	}

	if in.Uptime.Observed && (in.Uptime.Changes > 0 || in.Tunnel.Status != "healthy") {
		text := fmt.Sprintf("Tunnel is %s, healthy for %.1f%% of the last 24 hours with %d status changes",
			payload.Status, in.Uptime.Percent(), in.Uptime.Changes)
		add("U1", wireEvidence{Message: text}, Evidence{Kind: KindAvailability, Text: text, topic: "availability"}, payload.Status, in.Uptime.Changes)
	}

	for _, r := range in.Ingress {
		if r.Hostname == "" {
			continue
		}
		digest = append(digest, fmt.Sprint("ingress|", r.Hostname, "|", r.Service, "|", r.OriginRequest))
		if len(payload.Ingress) >= maxIngress {
			continue
		}
		payload.Ingress = append(payload.Ingress, wireRule{
			Hostname: replaceNames(r.Hostname, aliases), Service: service(r.Service),
			NoTLSVerify: strings.Contains(r.OriginRequest, `"noTLSVerify":true`),
		})
	}

	// Not indented: every space would be paid for.
	encoded, err := json.Marshal(payload)
	if err != nil {
		return Facts{}
	}
	f.Payload = string(encoded)

	sort.Strings(digest)
	digest = append(digest, payload.Status, payload.Latest, strings.Join(payload.Cloudflared, ","))
	sum := sha256.Sum256([]byte(strings.Join(digest, "\x00")))
	f.Digest = hex.EncodeToString(sum[:12])
	return f
}

// topicOf names the problem behind a log message.
func topicOf(p store.LogPattern) string {
	if p.Category == tunnellog.CategoryOther || p.Category == tunnellog.CategoryEdge {
		// These cover unrelated problems, which must not be muted together.
		return p.Category + "_" + p.Fingerprint
	}
	return p.Category
}

// MuteCode is the code of a recommendation about nothing but this message.
func MuteCode(p store.LogPattern) string { return MutePrefix + topicOf(p) }

// rankPatterns puts errors before warnings and recent before old.
func rankPatterns(patterns []store.LogPattern) []store.LogPattern {
	out := slices.Clone(patterns)
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		// A canceled request is noise in most cases and must not crowd out a cause.
		if x, y := a.Category == tunnellog.CategoryCanceled, b.Category == tunnellog.CategoryCanceled; x != y {
			return y
		}
		if x, y := a.Level == "error", b.Level == "error"; x != y {
			return x
		}
		if a.Recent != b.Recent {
			return a.Recent > b.Recent
		}
		return a.Count > b.Count
	})
	return out
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02T15:04Z")
}

func aliasPattern(name string) *regexp.Regexp {
	return regexp.MustCompile(`(?i)(^|[^a-z0-9.-])` + regexp.QuoteMeta(name) + `($|[^a-z0-9-])`)
}

// aliasesFor numbers the names of a tunnel unless they may be sent, longest first
// so that a name inside another one is not replaced on its own. Names that only
// belong to disabled hostnames are always taken out.
func aliasesFor(in Input) []alias {
	// A placeholder must not be the real name of something else.
	taken := map[string]bool{strings.ToLower(in.Tunnel.Name): true}
	for _, r := range slices.Concat(in.Ingress, in.Disabled) {
		taken[strings.ToLower(r.Hostname)] = true
		taken[strings.ToLower(serviceHost(r.Service))] = true
	}
	seen := map[string]bool{}
	var out []alias
	number := map[string]int{}
	add := func(kind, name string) {
		name = strings.ToLower(name)
		if name == "" || name == "localhost" || seen[name] {
			return
		}
		seen[name] = true
		if in.SendHostnames {
			return
		}
		number[kind]++
		for taken[fmt.Sprintf("%s-%d", kind, number[kind])] {
			number[kind]++
		}
		out = append(out, alias{name, fmt.Sprintf("%s-%d", kind, number[kind]), aliasPattern(name)})
	}
	add("tunnel", in.Tunnel.Name)
	for _, r := range in.Ingress {
		add("hostname", r.Hostname)
	}
	for _, r := range in.Ingress {
		if host := serviceHost(r.Service); host != "" {
			add("service", host)
		}
	}
	for _, r := range in.Disabled {
		for _, name := range []string{strings.ToLower(r.Hostname), strings.ToLower(serviceHost(r.Service))} {
			if name != "" && name != "localhost" && !seen[name] {
				seen[name] = true
				out = append(out, alias{name, "[host]", aliasPattern(name)})
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return len(out[i].name) > len(out[j].name) })
	return out
}

func serviceHost(service string) string {
	u, err := url.Parse(service)
	if err != nil {
		return ""
	}
	// Addresses were masked already.
	if host := u.Hostname(); strings.Trim(host, "0123456789.:abcdefABCDEF") != "" || !strings.ContainsAny(host, ".:") {
		return host
	}
	return ""
}

// replaceNames puts placeholders in the place of names.
func replaceNames(s string, aliases []alias) string {
	for _, a := range aliases {
		// Twice, because neighbors share the character between them.
		s = a.re.ReplaceAllString(s, "${1}"+a.placeholder+"${2}")
		s = a.re.ReplaceAllString(s, "${1}"+a.placeholder+"${2}")
	}
	return s
}

var placeholderRe = regexp.MustCompile(`\b(?:tunnel|hostname|service)-\d+\b`)

// restoreNames puts the real names back into an answer.
func (f Facts) restoreNames(s string) string {
	if len(f.aliases) == 0 {
		return s
	}
	return placeholderRe.ReplaceAllStringFunc(s, func(placeholder string) string {
		for _, a := range f.aliases {
			if a.placeholder == placeholder {
				return a.name
			}
		}
		return placeholder
	})
}

// SummarizeProbes condenses the probe history of one hostname.
func SummarizeProbes(hostname string, history []store.ProbeResult) (ProbeSummary, bool) {
	if len(history) == 0 {
		return ProbeSummary{}, false
	}
	latest := history[len(history)-1]
	s := ProbeSummary{Hostname: hostname, Class: latest.Class, StatusCode: latest.StatusCode}
	for _, r := range history {
		switch r.Class {
		case prober.ClassAccessChallenge, prober.ClassAccessDenied, prober.ClassEdgeCached:
			// These never reached the service and say nothing about it.
			continue
		case prober.ClassOK:
		default:
			s.Failures++
		}
		s.Checks++
	}
	return s, s.Checks > 0
}
