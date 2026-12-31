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
	secretRe = regexp.MustCompile(`(?i)\b([a-z0-9_-]*(?:token|secret|passw(?:or)?d|pwd|apikey|api_key|session|sid|signature|sig|auth|code|key))=[^\s&"',;]+`)

	urlRe    = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^\s"'<>` + "`" + `]+`)
	emailRe  = regexp.MustCompile(`[^\s@"'<>:;,()\[\]]+@[^\s@"'<>:;,()\[\]]+`)
	quotedRe = regexp.MustCompile("\"(?:[^\"\\\\]|\\\\.)*\"?|`[^`]*`?|(^|[\\s(])'[^']*'")

	macRe     = regexp.MustCompile(`(?i)\b[0-9a-f]{2}(?:[:-][0-9a-f]{2}){5,7}\b`)
	ipv4Re    = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}\b`)
	dashedRe  = regexp.MustCompile(`\b\d{1,3}(?:-\d{1,3}){3}\b`)
	ipv6Re    = regexp.MustCompile(`(?i)\[?[0-9a-f]*:[0-9a-f:]*:[0-9a-f:.]*(?:%[a-z0-9]+)?\]?`)
	hostRe    = regexp.MustCompile(`(?i)(?:[a-z0-9_*-]+\.)+[a-z][a-z0-9-]*\.?`)
	hostPath  = regexp.MustCompile(`(\[host\]|(?:[A-Za-z0-9_-]+\.)+[A-Za-z][A-Za-z0-9-]*)(:\d+)?/[^\s",;)]*`)
	bareHost  = regexp.MustCompile(`(?i)\b(lookup|dial tcp|dial udp|dial tcp4|dial tcp6) ([a-z0-9_-]+)(:|\s|$)`)
	uuidRe    = regexp.MustCompile(`(?i)\b[0-9a-f]{8}(?:-?[0-9a-f]{4}){3}-?[0-9a-f]{12}\b`)
	opaqueRe  = regexp.MustCompile(`[A-Za-z0-9_+/=]{8,}`)
	base64URL = regexp.MustCompile(`[A-Za-z0-9_-]{32,}`)

	// maskedRe is an address that went through here before.
	maskedRe = regexp.MustCompile(`^[a-z][a-z0-9+.-]*://\[(?:loopback|private-ip|public-ip|ip|host)\](?::\d+)?$`)

	pairRe     = regexp.MustCompile(`\S+->`)
	durationRe = regexp.MustCompile(`\b(?:\d+(?:\.\d+)?(?:ns|us|µs|ms|s|m|h))+\b`)
	numberRe   = regexp.MustCompile(`(^|[^\w:.\]-])\d+(?:\.\d+)*\b`)
	spaceRe    = regexp.MustCompile(`\s+`)
)

// edgePort appears in cloudflared's own advice and is worth keeping.
const edgePort = "7844"

// Private removes personal data and credentials but keeps figures, for text
// CFTM wrote itself.
func Private(s string, known Names) string {
	s = printable(s)
	s = headerRe.ReplaceAllString(s, "[headers]")
	s = bearerRe.ReplaceAllString(s, "$1 [secret]")
	s = jwtRe.ReplaceAllString(s, "[secret]")
	s = urlRe.ReplaceAllStringFunc(s, func(raw string) string {
		trimmed := strings.TrimRight(raw, ".,;:)")
		return address(trimmed, known) + raw[len(trimmed):]
	})
	s = secretRe.ReplaceAllString(s, "$1=[secret]")
	s = emailRe.ReplaceAllString(s, "[email]")
	s = quotedRe.ReplaceAllStringFunc(s, func(quoted string) string { return quotedText(quoted, known) })
	s = macRe.ReplaceAllString(s, "[id]")
	s = uuidRe.ReplaceAllString(s, "[id]")
	s = ipv6Re.ReplaceAllStringFunc(s, maskIPv6)
	s = ipv4Re.ReplaceAllStringFunc(s, maskIP)
	s = dashedRe.ReplaceAllString(s, "[ip]")
	s = hostPath.ReplaceAllString(s, "$1$2")
	s = hostRe.ReplaceAllStringFunc(s, func(host string) string {
		if keepHost(host, known) {
			return strings.TrimSuffix(host, ".")
		}
		return "[host]"
	})
	s = bareHost.ReplaceAllStringFunc(s, func(match string) string {
		parts := bareHost.FindStringSubmatch(match)
		if keepHost(parts[2], known) {
			return match
		}
		return parts[1] + " [host]" + parts[3]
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
	s = pairRe.ReplaceAllString(printable(s), "")
	s = Private(s, known)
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
	case dashedRe.MatchString(host), !keepHost(host, known):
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
	// Go prints "[addr]:port", but a bare "addr:" is followed by a colon.
	if trimmed := strings.TrimSuffix(inner, ":"); trimmed != inner && isIP(trimmed) {
		return maskIP(trimmed) + ":"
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
