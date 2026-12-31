// Package scrub removes what identifies people or grants access from log text.
// It runs before anything is stored and again before anything is sent to a
// model.
//
// Log lines are partly written by strangers: whoever sends a request decides
// about its path, headers and query. The rules therefore keep what is known to
// be harmless rather than searching for everything that is not.
package scrub

import (
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	maxInput  = 4096
	maxOutput = 240
)

// Names says which host names may stay. A nil function allows none.
type Names func(host string) bool

var (
	headerRe = regexp.MustCompile(`(?i)\b(?:proxy-)?(?:authorization|cookie|set-cookie|x-api-key|api-key|x-auth-[a-z-]+|cf-access-[a-z-]+|x-forwarded-[a-z-]+|cf-connecting-ip)\b["']?\s*[:=].*`)
	bearerRe = regexp.MustCompile(`(?i)\b(bearer|basic|digest)\s+[A-Za-z0-9._~+/=-]{6,}`)
	jwtRe    = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{5,}(?:\.[A-Za-z0-9_-]*)*`)
	secretRe = regexp.MustCompile(`(?i)\b([a-z0-9_-]*(?:token|secret|passw(?:or)?d|pwd|pass|api[_-]?key)["']?\s*[=:]\s*|[a-z0-9_-]*(?:session|sid|signature|sig|auth|key)=)([^\s&"',;]+)`)
	// Go repeats a broken header line without quoting it.
	mimeRe = regexp.MustCompile(`(malformed MIME header[^:]*):.*`)
	// A certificate names machines that are nobody's business.
	certRe = regexp.MustCompile(`(certificate is valid for )[^:]*|(wanted to match )\S+`)
	pathRe = regexp.MustCompile(`(^|[\s(=:\[])(?:~|\.{1,2})?/[^\s/",;:)\]][^\s",;:)\]]*|\b[A-Za-z]:\\[^\s",;)]+`)

	urlRe    = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^\s"<>` + "`" + `]+`)
	emailRe  = regexp.MustCompile(`[^\s@"'<>:;,()\[\]]+@[^\s@"'<>:;,()\[\]]+`)
	quotedRe = regexp.MustCompile("\"(?:[^\"\\\\]|\\\\.)*\"?|`[^`]*`?|[“„‘][^”“’]*[”“’]?|(^|[\\s(])'[^']*'")
	// foreignRe finds words outside plain English, which cloudflared does not use.
	foreignRe = regexp.MustCompile(`[^\s\[\]]*[^\x00-\x7F…\s][^\s\[\]]*`)

	macRe     = regexp.MustCompile(`(?i)\b[0-9a-f]{2}(?:[:-][0-9a-f]{2}){5,7}\b`)
	quadRe    = regexp.MustCompile(`\d+(?:[._-]\d+){3,}`)
	ipv6Re    = regexp.MustCompile(`(?i)\[?[0-9a-f]*:[0-9a-f:]*:[0-9a-f:.]*(?:%[a-z0-9]+)?\]?`)
	hostRe    = regexp.MustCompile(`(?i)(?:[a-z0-9_*-]+\.)+[a-z][a-z0-9-]*\.?`)
	hostPath  = regexp.MustCompile(`(\[host\]|(?:[A-Za-z0-9_-]+\.)+[A-Za-z][A-Za-z0-9-]*)(:\d+)?/[^\s",;)]*`)
	bareHost  = regexp.MustCompile(`(?i)\b(dial (?:tcp|udp)[46]?) ([a-z0-9_-]+)(:\d)|\b(lookup) ([a-z0-9_-]+)\.?(:| on |$)`)
	uuidRe    = regexp.MustCompile(`(?i)\b[0-9a-f]{8}(?:-?[0-9a-f]{4}){3}-?[0-9a-f]{12}\b`)
	opaqueRe  = regexp.MustCompile(`[A-Za-z0-9_+/=]{8,}`)
	base64URL = regexp.MustCompile(`[A-Za-z0-9_-]{32,}`)

	// maskedRe is an address that went through here before.
	maskedRe = regexp.MustCompile(`^[a-z][a-z0-9+.-]*://\[(?:loopback|private-ip|public-ip|ip|host)\](?::\d+)?$`)

	pairRe     = regexp.MustCompile(`\S+->`)
	stampRe    = regexp.MustCompile(`\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|\s?[+-]\d\d:?\d\d)?`)
	timeRe     = regexp.MustCompile(`\b\d{1,2}:\d{2}:\d{2}\b`)
	durationRe = regexp.MustCompile(`\b(?:\d+(?:\.\d+)?(?:ns|us|µs|ms|s|m|h))+\b`)
	numberRe   = regexp.MustCompile(`(^|[^\w:.\]-])\d+(?:\.\d+)*\b`)
	spaceRe    = regexp.MustCompile(`\s+`)
)

// edgePort appears in cloudflared's own advice and is worth keeping.
const edgePort = "7844"

// Private removes personal data and credentials but keeps figures, for text
// CFTM wrote itself.
func Private(s string, known Names) string {
	s = strings.ReplaceAll(printable(s), "µs", "us")
	s = mimeRe.ReplaceAllString(s, "$1")
	s = certRe.ReplaceAllString(s, "${1}${2}[host]")
	s = headerRe.ReplaceAllString(s, "[headers]")
	s = bearerRe.ReplaceAllString(s, "$1 [secret]")
	s = jwtRe.ReplaceAllString(s, "[secret]")
	s = urlRe.ReplaceAllStringFunc(s, func(raw string) string {
		trimmed := strings.TrimRight(raw, ".,;:)'")
		return address(trimmed, known) + raw[len(trimmed):]
	})
	s = secretRe.ReplaceAllStringFunc(s, func(match string) string {
		parts := secretRe.FindStringSubmatch(match)
		// "failed to parse token: illegal input" is a sentence, not a value.
		if strings.Contains(parts[1], ":") && len(parts[2]) < 12 && !strings.ContainsAny(parts[2], "0123456789") {
			return match
		}
		return parts[1] + "[secret]"
	})
	s = emailRe.ReplaceAllString(s, "[email]")
	s = quotedRe.ReplaceAllStringFunc(s, func(quoted string) string { return quotedText(quoted, known) })
	s = foreignRe.ReplaceAllString(s, "[text]")
	s = pathRe.ReplaceAllString(s, "${1}[path]")
	s = macRe.ReplaceAllString(s, "[id]")
	s = uuidRe.ReplaceAllString(s, "[id]")
	s = ipv6Re.ReplaceAllStringFunc(s, maskIPv6)
	s = quadRe.ReplaceAllStringFunc(s, maskQuad)
	s = hostPath.ReplaceAllString(s, "$1$2")
	s = hostRe.ReplaceAllStringFunc(s, func(host string) string {
		if keepHost(host, known) {
			return strings.TrimSuffix(host, ".")
		}
		return "[host]"
	})
	s = bareHost.ReplaceAllStringFunc(s, func(match string) string {
		parts := bareHost.FindStringSubmatch(match)
		verb, host, rest := parts[1]+parts[4], parts[2]+parts[5], parts[3]+parts[6]
		if keepHost(host, known) || host == "failed" {
			return match
		}
		return verb + " [host]" + rest
	})
	s = base64URL.ReplaceAllStringFunc(s, func(token string) string {
		if strings.ContainsAny(token, "0123456789") && strings.ToLower(token) != token && !named(token, known) {
			return "[id]"
		}
		return token
	})
	s = opaqueRe.ReplaceAllStringFunc(s, func(token string) string {
		if opaque(token) && !named(token, known) {
			return "[id]"
		}
		return token
	})
	return cut(strings.TrimSpace(spaceRe.ReplaceAllString(s, " ")), maxOutput)
}

// Template additionally replaces what varies between two occurrences of the
// same problem, so that both read equal and can be counted together.
func Template(s string, known Names) string {
	// A certificate error contains the current time.
	s = stampRe.ReplaceAllString(printable(s), "[time]")
	s = pairRe.ReplaceAllString(s, "")
	s = Private(s, known)
	s = timeRe.ReplaceAllString(s, "[time]")
	s = durationRe.ReplaceAllString(s, "[duration]")
	return numberRe.ReplaceAllStringFunc(s, func(match string) string {
		digits := strings.TrimLeftFunc(match, func(r rune) bool { return !unicode.IsDigit(r) })
		if digits == edgePort {
			return match
		}
		return match[:len(match)-len(digits)] + "N"
	})
}

// Service reduces an origin service to scheme, host and port.
func Service(s string, known Names) string {
	s = printable(strings.TrimSpace(s))
	switch {
	case s == "":
		return ""
	case strings.Contains(s, "://"):
		return address(s, known)
	case strings.HasPrefix(s, "unix:"), strings.HasPrefix(s, "unix+tls:"):
		return "unix socket"
	}
	return Private(s, known)
}

// address keeps scheme, host and port of a URL: no credentials, path or query.
func address(raw string, known Names) string {
	if maskedRe.MatchString(raw) {
		return raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "[url]"
	}
	host := u.Hostname()
	switch {
	case isIP(host):
		host = maskIP(host)
	case !keepHost(host, known):
		host = "[host]"
	}
	if port := u.Port(); port != "" {
		host += ":" + port
	}
	return strings.ToLower(u.Scheme) + "://" + host
}

// quotedText drops quoted text, which is where Go errors repeat what somebody
// else sent. Addresses and permitted names were reduced already and stay.
func quotedText(quoted string, known Names) string {
	lead := ""
	if quoted[0] != '"' && quoted[0] != '`' && quoted[0] != '\'' {
		lead, quoted = quoted[:1], quoted[1:]
	}
	inner := strings.Trim(quoted, "\"`'")
	if urlRe.FindString(inner) == inner && inner != "" || keepHost(inner, known) {
		return lead + inner
	}
	return lead + "[text]"
}

func keepHost(host string, known Names) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" {
		return false
	}
	if host == "localhost" || strings.HasSuffix(host, ".argotunnel.com") || strings.HasSuffix(host, ".cloudflare.com") {
		return true
	}
	return known != nil && known(host)
}

func named(token string, known Names) bool { return known != nil && known(strings.ToLower(token)) }

func isIP(s string) bool {
	_, err := netip.ParseAddr(s)
	return err == nil
}

// maskIP replaces an address by its kind, which is all an assessment needs.
func maskIP(s string) string {
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return "[ip]"
	}
	addr = addr.Unmap()
	switch {
	case addr.IsLoopback():
		return "[loopback]"
	case addr.IsPrivate(), addr.IsLinkLocalUnicast(), addr.IsUnspecified(), netip.MustParsePrefix("100.64.0.0/10").Contains(addr):
		return "[private-ip]"
	default:
		return "[public-ip]"
	}
}

func maskIPv6(match string) string {
	inner := strings.TrimSuffix(strings.TrimPrefix(match, "["), "]")
	if isIP(inner) {
		return maskIP(inner)
	}
	// cloudflared prints "addr:port" without brackets, and a colon may follow.
	if i := strings.LastIndexByte(inner, ':'); i > 0 && isIP(inner[:i]) {
		return maskIP(inner[:i]) + inner[i:]
	}
	// A time of day has two colons. Anything with more is some kind of address.
	if strings.Count(inner, ":") > 2 || strings.Contains(inner, "::") {
		return "[ip]"
	}
	return match
}

// maskQuad masks an IPv4 address in any spelling, also inside a name.
func maskQuad(match string) string {
	parts := strings.FieldsFunc(match, func(r rune) bool { return r == '.' || r == '-' || r == '_' })
	for i := 0; i+4 <= len(parts); i++ {
		short := true
		for _, part := range parts[i : i+4] {
			short = short && len(part) <= 3
		}
		if short {
			return maskIP(match)
		}
	}
	return match
}

// opaque reports whether a word looks like an identifier or a credential.
func opaque(token string) bool {
	digits, letters, hex, upper, lower := 0, 0, true, false, false
	for _, r := range token {
		switch {
		case r >= '0' && r <= '9':
			digits++
		case r >= 'a' && r <= 'z':
			letters++
			lower = true
			hex = hex && r <= 'f'
		case r >= 'A' && r <= 'Z':
			letters++
			upper = true
			hex = hex && r <= 'F'
		default:
			hex = false
		}
	}
	switch {
	case hex && digits > 0 && letters > 0:
		return true
	case digits >= 10 && letters == 0:
		return true
	case digits > 0 && letters > 0 && (len(token) >= 16 || upper && lower && digits > 1):
		return true
	default:
		return len(token) >= 32
	}
}

// printable drops control and invisible characters, which could hide text from
// a reader or forge structure.
func printable(s string) string {
	s = strings.ToValidUTF8(cut(s, maxInput), "")
	return strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r), unicode.IsControl(r):
			return ' '
		case !unicode.IsPrint(r):
			return -1
		}
		return r
	}, s)
}

// Printable makes foreign text safe to show on one line and bounds its length.
func Printable(s string, limit int) string {
	return cut(strings.TrimSpace(spaceRe.ReplaceAllString(printable(s), " ")), limit)
}

func cut(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	for limit > 0 && !utf8.RuneStart(s[limit]) {
		limit--
	}
	return s[:limit] + "…"
}
