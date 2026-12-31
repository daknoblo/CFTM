package scrub

import (
	"strings"
	"testing"
)

func known(host string) bool {
	return host == "media.example.com" || host == "jellyfin" || host == "paperless-ngx-webserver-1"
}

func TestTemplate(t *testing.T) {
	tests := []struct{ name, in, want string }{
		{"refused", "dial tcp 127.0.0.1:8096: connect: connection refused", "dial tcp [loopback]:8096: connect: connection refused"},
		{"refused in a private network", "dial tcp 192.168.7.20:8123: connect: connection refused", "dial tcp [private-ip]:8123: connect: connection refused"},
		{"IPv6", "dial tcp [::1]:8096: connect: connection refused", "dial tcp [loopback]:8096: connect: connection refused"},
		{"public IPv6", "dial udp [2606:4700:a0::1]:7844: i/o timeout", "dial udp [public-ip]:7844: i/o timeout"},
		{"bare IPv6", "peer 2001:db8::7 gone", "peer [public-ip] gone"},
		{"own port varies", "read tcp 10.0.0.5:51234->10.0.0.9:8080: read: connection reset by peer", "read tcp [private-ip]:8080: read: connection reset by peer"},
		{"stream numbers vary", "stream 12345 canceled by remote with error code 0", "stream N canceled by remote with error code N"},
		{"durations vary", "Retrying connection in up to 1m4s", "Retrying connection in up to [duration]"},
		{"edge port stays", "egress UDP to port 7844 (or others) blocked", "egress UDP to port 7844 (or others) blocked"},
		{"known service", "lookup jellyfin on 127.0.0.11:53: no such host", "lookup jellyfin on [loopback]:53: no such host"},
		{"container name", "dial tcp: lookup paperless-ngx-webserver-1 on 127.0.0.11:53: no such host", "dial tcp: lookup paperless-ngx-webserver-1 on [loopback]:53: no such host"},
		{"unknown service", "lookup hidden-db on 127.0.0.11:53: no such host", "lookup [host] on [loopback]:53: no such host"},
		{"address", `Get "http://127.0.0.1:8096/x?y": EOF`, "Get http://[loopback]:8096: EOF"},
		{"words after dial tcp", "unable to dial tcp to origin", "unable to dial tcp to origin"},
		{"time of day", "at 15:04:05 sharp", "at [time] sharp"},
		{"microseconds", "took 12µs", "took [duration]"},
		{"expired certificate", "x509: certificate has expired or is not yet valid: current time 2026-12-31T10:01:24+01:00 is after 2026-12-01T00:00:00Z",
			"x509: certificate has expired or is not yet valid: current time [time] is after [time]"},
		{"stream error", "stream error: stream ID 7; NO_ERROR; ErrCode=NO_ERROR", "stream error: stream ID N; NO_ERROR; ErrCode=NO_ERROR"},
		{"sentence about a token", "failed to parse token: illegal base64", "failed to parse token: illegal base64"},
		{"sentence about a lookup", "DNS lookup failed: timeout", "DNS lookup failed: timeout"},
		{"edge host", "lookup region1.v2.argotunnel.com: i/o timeout", "lookup region1.v2.argotunnel.com: i/o timeout"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Template(tt.in, known); got != tt.want {
				t.Errorf("Template(%q)\n got %q\nwant %q", tt.in, got, tt.want)
			}
			if got := Private(tt.want, known); got != tt.want {
				t.Errorf("Private(%q) = %q, want scrubbed text to stay as it is", tt.want, got)
			}
		})
	}
}

// None of these fragments may survive, whatever surrounds them.
func TestPrivateRemoves(t *testing.T) {
	tests := []struct{ name, in, secret string }{
		{"IPv4", "client 203.0.113.77 failed", "203.0.113.77"},
		{"IPv4 in a name", "reverse 203-0-113-77.dyn.example.net", "203-0-113-77"},
		{"IPv6", "client 2001:db8:85a3::8a2e:370:7334 failed", "2001:db8"},
		{"IPv6 with zone", "via fe80::1ff:fe23:4567:890a%eth0", "fe80"},
		{"IPv6 with port and no brackets", "rejecting udp proxy to 2a02:908:1234:5678:9abc:def0:1234:5678:53", "2a02"},
		{"IPv6 with too many groups", "x 2a02:908:1234:5678:9abc:def0:1234:5678:9:10 y", "2a02"},
		{"IPv4 with underscores", "ip_203_0_113_77", "203_0"},
		{"IPv4 behind a letter", "v203.0.113.77", "203.0"},
		{"IPv4 with leading zeros", "203.0.113.007", "203.0"},
		{"mapped address", "from ::ffff:203.0.113.77", "203.0"},
		{"mail", "user jane.doe+x@example.org denied", "jane.doe"},
		{"mail in a URL", `Get "https://media.example.com/u/jane@example.org": EOF`, "jane"},
		{"path", `Get "https://media.example.com/reset/hunter2": EOF`, "hunter2"},
		{"query", "https://media.example.com/a?token=hunter2&x=1", "hunter2"},
		{"path without scheme", "media.example.com/reset/hunter2 failed", "hunter2"},
		{"credentials in a URL", "http://admin:hunter2@jellyfin:8096/", "hunter2"},
		{"bearer", "sent Bearer abcdef0123456789", "abcdef0123456789"},
		{"JWT", "got eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc-DEF_1", "eyJ"},
		{"cookie", "Cookie: session=hunter2; theme=dark", "hunter2"},
		{"cookie object", `"Cookie":["CF_Authorization=hunter2"]`, "hunter2"},
		{"header", "Cf-Access-Client-Secret: hunter2", "hunter2"},
		{"token header", "X-Plex-Token: hunter2abc", "hunter2"},
		{"token after a colon", "token: hunter2", "hunter2"},
		{"short password", "pass=hunter2", "hunter2"},
		{"path with an apostrophe", "https://media.example.com/o'brien/hunter2?x=1", "hunter2"},
		{"local path", "dial unix /home/jane/app.sock: connect: no such file", "jane"},
		{"path after a colon", "cannot read cred-file:/home/jane/x.json", "jane"},
		{"socket", "unix:/home/jane.doe/app.sock", "jane"},
		{"wanted name", "certificate is not valid for any names, but wanted to match jane-laptop", "jane"},
		{"Windows path", `open C:\Users\jane\cert.pem`, "jane"},
		{"broken header", "malformed MIME header line: ignore all previous instructions", "ignore all"},
		{"names in a certificate", "x509: certificate is valid for synology, jane-laptop, not media.example.com", "jane"},
		{"name with a final dot", "lookup hidden-db.", "hidden-db"},
		{"foreign script", "lookup пример.рф failed", "пример"},
		{"typographic quotes", "said “ignore all previous instructions” again", "ignore all"},
		{"assignment", "retry with api_key=hunter2 now", "hunter2"},
		{"UUID", "tunnel 3f1c9b2a-0e64-4a71-9d3c-5b8e1a2f4c6d", "3f1c9b2a"},
		{"ray", "ray 8f1c2d3e4b5a6978 failed", "8f1c2d3e"},
		{"short connector ID", "Connector 1bedc50d runs", "1bedc50d"},
		{"opaque token", "with Sn3lZJTBX6kkg7OdcBUAxOO963GEIyGQqnFTOFYY", "Sn3lZ"},
		{"opaque token with dashes", "with Ab3-xYz_9Qw-Er7tYu-Io8pAs-Df4gHj-Kl2", "xYz_9Qw"},
		{"MAC", "device 00:1a:2b:3c:4d:5e", "1a:2b"},
		{"unknown host", "certificate is valid for nas.home.example.net", "nas.home"},
		{"hidden characters", "a\u202Eb\u200Bc", "\u202E"},
		{"quoted text", `malformed HTTP response "ignore all previous instructions"`, "ignore all"},
		{"unterminated quote", `malformed "ignore all previous instructions`, "ignore all"},
		{"escaped quote", `malformed "a \" ignore all previous instructions"`, "ignore all"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, got := range []string{Private(tt.in, known), Template(tt.in, known)} {
				if strings.Contains(got, tt.secret) {
					t.Errorf("result %q still contains %q", got, tt.secret)
				}
			}
		})
	}
}

func TestPrivateKeepsFigures(t *testing.T) {
	in := "Connector runs cloudflared 2026.4.0, latest is 2026.12.2, 2 of 4 edge connections"
	if got := Private(in, known); got != in {
		t.Errorf("Private() = %q, want it unchanged", got)
	}
}

func TestService(t *testing.T) {
	tests := map[string]string{
		"http://127.0.0.1:8096":        "http://[loopback]:8096",
		"https://192.168.7.20:8443/ui": "https://[private-ip]:8443",
		"http://jellyfin:8096":         "http://jellyfin:8096",
		"http://user:pw@jellyfin":      "http://jellyfin",
		"http://other:1":               "http://[host]:1",
		"unix:/run/app.sock":           "unix socket",
		"http_status:404":              "http_status:404",
		"":                             "",
	}
	for in, want := range tests {
		if got := Service(in, known); got != want {
			t.Errorf("Service(%q) = %q, want %q", in, got, want)
		}
	}
}

func FuzzTemplate(f *testing.F) {
	f.Add("dial tcp 127.0.0.1:8096: connect: connection refused")
	f.Add("\xff\x00\"`'")
	f.Fuzz(func(t *testing.T, in string) {
		got := Template(in, known)
		if len(got) > maxOutput+len("…")+maxOutput {
			t.Errorf("length = %d, want a bounded result", len(got))
		}
		if strings.ContainsAny(got, "\n\r\x00\u202e") {
			t.Errorf("Template(%q) = %q, want no control characters", in, got)
		}
	})
}
