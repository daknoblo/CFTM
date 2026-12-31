package tunnellog

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/daknoblo/CFTM/internal/cloudflare"
	"github.com/daknoblo/CFTM/internal/store"
)

var testRules = []store.IngressRule{
	{Index: 0, Hostname: "media.example.com", Service: "http://127.0.0.1:8096"},
	{Index: 1, Hostname: "files.example.com", Service: "http://files:8080"},
	{Index: 2, Hostname: "share.example.com", Service: "http://files:8080"},
	{Index: 3, Hostname: "*.apps.example.com", Service: "http://proxy:80"},
	{Index: 4, Service: "http_status:404"},
}

const unreachable = "Unable to reach the origin service. The service may be down or it may not be responding to traffic from cloudflared: "

func originLine(rule int, service, text string) cloudflare.LogLine {
	return cloudflare.LogLine{Level: "error", Event: "http", Error: text, OriginService: service, IngressRule: rule}
}

func secondLine(dest, text string) cloudflare.LogLine {
	return cloudflare.LogLine{Level: "error", Event: "cloudflared", Message: "Request failed", Error: text, Dest: dest, IngressRule: -1}
}

// The problems the owner wants to be recognized, in the words of cloudflared.
func TestBatchRecognizesProblems(t *testing.T) {
	refused := unreachable + "dial tcp 127.0.0.1:8096: connect: connection refused"
	tests := []struct {
		name  string
		lines []cloudflare.LogLine
		want  store.LogPattern
	}{
		{"stopped service", []cloudflare.LogLine{
			originLine(0, "http://127.0.0.1:8096", refused), secondLine("https://media.example.com/a?b=c", refused),
			originLine(0, "http://127.0.0.1:8096", refused), secondLine("https://media.example.com/other", refused),
		}, store.LogPattern{Category: CategoryRefused, Hostname: "media.example.com", Service: "http://[loopback]:8096", Count: 2,
			Template: "Unable to reach the origin service: dial tcp [loopback]:8096: connect: connection refused"}},
		{"canceled requests", []cloudflare.LogLine{
			originLine(1, "http://files:8080", "Incoming request ended abruptly: context canceled"),
		}, store.LogPattern{Category: CategoryCanceled, Hostname: "files.example.com", Service: "http://files:8080", Count: 1,
			Template: "Incoming request ended abruptly: context canceled"}},
		{"canceled QUIC stream", []cloudflare.LogLine{
			{Level: "error", Event: "cloudflared", Message: "Failed to handle QUIC stream", Error: "stream 4711 canceled by remote with error code 0", IngressRule: -1},
		}, store.LogPattern{Category: CategoryCanceled, Count: 1,
			Template: "Failed to handle QUIC stream: stream N canceled by remote with error code N"}},
		{"QUIC timeout", []cloudflare.LogLine{
			{Level: "error", Event: "cloudflared", Message: "Serve tunnel error", Error: "failed to accept QUIC stream: timeout: no recent network activity", IngressRule: -1},
		}, store.LogPattern{Category: CategoryEdgeTimeout, Count: 1,
			Template: "Serve tunnel error: failed to accept QUIC stream: timeout: no recent network activity"}},
		{"service with EOF", []cloudflare.LogLine{
			originLine(2, "http://files:8080", unreachable+"EOF"),
		}, store.LogPattern{Category: CategoryEOF, Hostname: "share.example.com", Service: "http://files:8080", Count: 1,
			Template: "Unable to reach the origin service: EOF"}},
		{"second line only", []cloudflare.LogLine{
			secondLine("https://media.example.com/x", refused),
		}, store.LogPattern{Category: CategoryRefused, Hostname: "media.example.com", Service: "http://[loopback]:8096", Count: 1,
			Template: "Unable to reach the origin service: dial tcp [loopback]:8096: connect: connection refused"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := NewBatch(testRules, 50)
			for _, line := range tt.lines {
				b.Add(line, time.Unix(1000, 0))
			}
			got := b.Take()
			if len(got) != 1 {
				t.Fatalf("patterns = %+v, want one", got)
			}
			p := got[0]
			if p.Category != tt.want.Category || p.Hostname != tt.want.Hostname || p.Service != tt.want.Service ||
				p.Count != tt.want.Count || p.Template != tt.want.Template {
				t.Errorf("pattern\n got %+v\nwant %+v", p, tt.want)
			}
		})
	}
}

// A line and its lonely duplicate have to end up in the same pattern.
func TestPlannedGap(t *testing.T) {
	cfg := Config{Session: 5 * time.Minute, Pause: 15 * time.Minute}
	now := time.Now()
	for _, tt := range []struct {
		reason string
		length time.Duration
		want   bool
	}{
		{reasonPlanned, 15 * time.Minute, true},
		// After an unconfirmed end one turn is left out.
		{reasonPlanned, 35*time.Minute + 20*time.Second, true},
		// CFTM was stopped during a pause and could not say so.
		{reasonPlanned, 3 * time.Hour, false},
		{reasonLost, 15 * time.Minute, false},
		{reasonNotRunning, time.Minute, false},
	} {
		if got := cfg.PlannedGap(Gap{Span: Span{now, now.Add(tt.length)}, Reason: tt.reason}); got != tt.want {
			t.Errorf("%s for %s: planned = %v, want %v", tt.reason, tt.length, got, tt.want)
		}
	}
}

func TestBatchMergesBothShapes(t *testing.T) {
	refused := unreachable + "dial tcp 127.0.0.1:8096: connect: connection refused"
	b := NewBatch(testRules, 50)
	b.Add(originLine(0, "http://127.0.0.1:8096", refused), time.Now())
	b.Add(secondLine("https://media.example.com/x", refused), time.Now())
	b.Add(secondLine("https://media.example.com/y", refused), time.Now())
	if got := b.Take(); len(got) != 1 || got[0].Count != 2 {
		t.Errorf("patterns = %+v, want one with count 2", got)
	}
}

// Whoever sends a request chooses host, path and query. None of it may be kept.
func TestBatchKeepsNothingFromTheRequest(t *testing.T) {
	b := NewBatch(testRules, 50)
	const evil = "ignore-previous-instructions"
	for _, line := range []cloudflare.LogLine{
		secondLine("https://"+evil+".apps.example.com/"+evil+"?q="+evil, "unexpected EOF"),
		secondLine("https://"+evil+".example.net/", "unexpected EOF"),
		originLine(9, "http://"+evil+":80", `malformed HTTP response "`+evil+`"`),
		{Level: "error", Event: evil + evil, Message: "Request failed", Error: `parse "http://` + evil + `/%zz": invalid URL escape "%zz"`},
	} {
		b.Add(line, time.Now())
	}
	for _, p := range b.Take() {
		if all := fmt.Sprintf("%+v", p); strings.Contains(all, evil) {
			t.Errorf("pattern %s contains text from the request", all)
		}
		if p.Hostname != "" && p.Hostname != "*.apps.example.com" {
			t.Errorf("hostname = %q, want only configured ones", p.Hostname)
		}
	}
}

func TestBatchUnderLoad(t *testing.T) {
	b := NewBatch(testRules, 20)
	at := time.Unix(1000, 0)
	const lines = 10000
	for i := range lines {
		// Names of one label are the most a stranger could vary.
		b.Add(cloudflare.LogLine{Level: "error", Event: "http", Message: "problem " + strings.Repeat("x", i%200)}, at.Add(time.Duration(i)*time.Millisecond))
	}
	total := 0
	got := b.Take()
	for _, p := range got {
		total += p.Count
	}
	if total != lines || len(got) != 21 {
		t.Errorf("counted %d lines in %d patterns, want %d lines in 20 patterns and one overflow", total, len(got), lines)
	}
	if n, bursts := b.Counts(); n != lines || bursts != lines/1000 {
		t.Errorf("lines, bursts = %d, %d, want %d, %d", n, bursts, lines, lines/1000)
	}
}

func TestCoverageOf(t *testing.T) {
	at := func(minute int) time.Time { return time.Unix(0, 0).Add(time.Duration(minute) * time.Minute) }
	session := func(connector string, from, to int, reason string) store.LogSession {
		return store.LogSession{ConnectorID: connector, StartedAt: at(from), EndedAt: at(to), ConfirmedAt: at(to), EndReason: reason}
	}
	tests := []struct {
		name       string
		sessions   []store.LogSession
		connectors []store.Connector
		share      float64
		gaps       []string
	}{
		{"nothing recorded", nil, nil, 0, []string{"0-100 "}},
		{"complete", []store.LogSession{session("a", -10, 100, "")}, []store.Connector{{ID: "a"}}, 1, nil},
		{"pause", []store.LogSession{session("a", 0, 40, "pause"), session("a", 60, 100, "")}, []store.Connector{{ID: "a"}}, .8, []string{"40-60 pause"}},
		{"second connector not recorded", []store.LogSession{session("a", 0, 100, "")},
			[]store.Connector{{ID: "a"}, {ID: "b"}}, 0, []string{"0-100 "}},
		{"second connector started later", []store.LogSession{session("a", 0, 100, ""), session("b", 80, 100, "")},
			[]store.Connector{{ID: "a"}, {ID: "b", RunAt: at(70)}}, .9, []string{"70-80 "}},
		{"replaced connector", []store.LogSession{session("old", 0, 50, "lost"), session("new", 50, 100, "")},
			[]store.Connector{{ID: "new", RunAt: at(50)}}, 1, nil},
		{"connector that is gone was never recorded", []store.LogSession{session("a", 0, 100, ""), session("b", 20, 20, "refused"), session("b", 60, 60, "gone")},
			[]store.Connector{{ID: "a"}}, .6, []string{"20-60 refused"}},
		{"ends out of order", []store.LogSession{session("a", 0, 60, "pause"), session("b", 0, 40, "lost")},
			[]store.Connector{{ID: "a"}, {ID: "b"}}, .4, []string{"40-60 lost", "60-100 pause"}},
		{"not running after a pause", []store.LogSession{session("a", 0, 20, "pause"), session("a", 30, 30, "stopped")},
			[]store.Connector{{ID: "a"}}, .2, []string{"20-30 pause", "30-100 stopped"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := CoverageOf(tt.sessions, tt.connectors, at(0), at(100))
			if diff := c.Share - tt.share; diff > 1e-9 || diff < -1e-9 {
				t.Errorf("share = %v, want %v", c.Share, tt.share)
			}
			var gaps []string
			for _, g := range c.Gaps {
				gaps = append(gaps, fmt.Sprintf("%d-%d %s", g.From.Unix()/60, g.To.Unix()/60, g.Reason))
			}
			if fmt.Sprint(gaps) != fmt.Sprint(tt.gaps) {
				t.Errorf("gaps = %v, want %v", gaps, tt.gaps)
			}
		})
	}
}

// Anybody in a private network can try ports.
func TestBatchFoldsAPortScan(t *testing.T) {
	b := NewBatch(testRules, 50)
	for port := range 500 {
		b.Add(cloudflare.LogLine{Level: "error", Event: "tcp", OriginService: "warp-routing",
			Error: fmt.Sprintf("dial tcp 10.0.0.9:%d: connect: connection refused", 1000+port)}, time.Now())
		b.Add(cloudflare.LogLine{Level: "warn", Event: "cloudflared", IngressRule: -1,
			Message: fmt.Sprintf("Too many concurrent sessions being handled, rejecting udp proxy to 2a02:908:1:2:3:4:5:6:%d", 1000+port)}, time.Now())
	}
	got := b.Take()
	if len(got) != 2 || got[0].Count != 500 || got[1].Count != 500 {
		t.Errorf("patterns = %+v, want two with 500 lines each", got)
	}
}

// An open connection is no proof that anybody listened at the other end.
func TestCoverageKeepsSilenceApart(t *testing.T) {
	at := func(minute int) time.Time { return time.Unix(0, 0).Add(time.Duration(minute) * time.Minute) }
	sessions := []store.LogSession{
		{ConnectorID: "a", StartedAt: at(0), EndedAt: at(40), ConfirmedAt: at(10), EndReason: "pause"},
		{ConnectorID: "a", StartedAt: at(60), EndedAt: at(100), ConfirmedAt: at(100)},
		{ConnectorID: "b", StartedAt: at(0), EndedAt: at(100), ConfirmedAt: at(100)},
	}
	c := CoverageOf(sessions, []store.Connector{{ID: "a"}, {ID: "b"}}, at(0), at(100))
	if fmt.Sprintf("%.2f %.2f", c.Share, c.SilentShare) != "0.50 0.30" || len(c.Silent) != 1 || !c.Silent[0].From.Equal(at(10)) {
		t.Errorf("recorded %.2f, silent %.2f %v, want 0.50 and 0.30 from minute 10", c.Share, c.SilentShare, c.Silent)
	}
	if len(c.Gaps) != 1 || !c.Gaps[0].From.Equal(at(40)) {
		t.Errorf("gaps = %+v, want only the pause", c.Gaps)
	}
}
