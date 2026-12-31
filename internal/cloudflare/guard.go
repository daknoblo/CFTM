package cloudflare

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// ErrCallNotAllowed is returned for a request that is not on the list of calls
// this client may send. Nothing has left the process when it is returned.
var ErrCallNotAllowed = errors.New("cloudflare: call is not on the read-only allow list")

// logsTokenBody is the only body the management token endpoint is ever sent. The
// resulting token can stream logs and nothing else.
const logsTokenBody = `{"resources":["logs"]}`

// segment is an identifier in a path. Escapes and dots are not part of any, and
// could address something else once a server decodes them.
const segment = `[A-Za-z0-9_-]+`

// uuidPattern keeps a tunnel identifier from addressing another endpoint.
const uuidPattern = `[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}`

// allowedCall is one permitted request. Paths are matched as a whole, relative
// to the API root.
type allowedCall struct {
	method string
	path   *regexp.Regexp
	body   func([]byte) bool
}

// readCalls lists everything the monitor reads. A log stream needs a token that
// may also change tunnels, so what the token could do must not decide what this
// client does.
func readCalls(accountID string) []allowedCall {
	account := `/accounts/` + regexp.QuoteMeta(url.PathEscape(accountID))
	calls := []allowedCall{
		{http.MethodPost, regexp.MustCompile(`^` + graphQLPath + `$`), isGraphQLQuery},
	}
	for _, path := range []string{
		account + `/cfd_tunnel`,
		account + `/cfd_tunnel/` + segment,
		account + `/cfd_tunnel/` + segment + `/connections`,
		account + `/cfd_tunnel/` + segment + `/configurations`,
		account + `/access/apps`,
		account + `/access/apps/` + segment + `/policies`,
		account + `/access/service_tokens`,
		account + `/access/logs/access_requests`,
		account + `/alerting/v3/policies`,
		`/zones`,
	} {
		calls = append(calls, allowedCall{http.MethodGet, regexp.MustCompile(`^` + path + `$`), hasNoBody})
	}
	return calls
}

// logTokenCall is the single exception to reading. It creates a short-lived
// credential for the log stream and changes nothing in the account.
func logTokenCall(accountID string) allowedCall {
	return allowedCall{
		http.MethodPost,
		regexp.MustCompile(`^/accounts/` + regexp.QuoteMeta(url.PathEscape(accountID)) +
			`/cfd_tunnel/` + uuidPattern + `/management$`),
		func(body []byte) bool { return string(body) == logsTokenBody },
	}
}

func hasNoBody(body []byte) bool { return len(body) == 0 }

// isGraphQLQuery accepts a single read operation in exactly the form this
// package writes it. Repeated keys, which another parser may read differently,
// do not survive the comparison.
func isGraphQLQuery(body []byte) bool {
	var req graphQLRequest
	if json.Unmarshal(body, &req) != nil {
		return false
	}
	if canonical, err := json.Marshal(req); err != nil || !bytes.Equal(canonical, body) {
		return false
	}
	query := strings.TrimSpace(req.Query)
	return (strings.HasPrefix(query, "query") || strings.HasPrefix(query, "{")) &&
		!strings.Contains(query, "mutation") && !strings.Contains(query, "subscription")
}

// guard sits below the HTTP client, so no code path, retry or redirect can send
// the API token anywhere that is not on the list.
type guard struct {
	base    *url.URL
	allowed []allowedCall
	next    http.RoundTripper
}

// RoundTrip implements http.RoundTripper.
func (g *guard) RoundTrip(req *http.Request) (*http.Response, error) {
	body, err := bodyOf(req)
	if err == nil {
		err = g.check(req, body)
	}
	if req.Body != nil {
		_ = req.Body.Close()
	}
	if err != nil {
		return nil, err
	}
	// What was checked is what is sent.
	checked := req.Clone(req.Context())
	checked.Body, checked.GetBody, checked.ContentLength = nil, nil, 0
	if len(body) > 0 {
		// net/http repeats a request on a fresh connection if an idle one has died.
		checked.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
		checked.Body, _ = checked.GetBody()
		checked.ContentLength = int64(len(body))
	}
	return g.next.RoundTrip(checked)
}

func (g *guard) check(req *http.Request, body []byte) error {
	path, inside := strings.CutPrefix(req.URL.EscapedPath(), g.base.EscapedPath())
	if !inside || req.URL.Scheme != g.base.Scheme || req.URL.Host != g.base.Host ||
		(req.Host != "" && req.Host != g.base.Host) {
		return fmt.Errorf("%w: foreign destination", ErrCallNotAllowed)
	}
	if req.URL.Opaque != "" || req.URL.User != nil {
		return fmt.Errorf("%w: unusual address", ErrCallNotAllowed)
	}
	for name := range req.Header {
		if strings.Contains(strings.ToLower(name), "method") {
			return fmt.Errorf("%w: header %s", ErrCallNotAllowed, name)
		}
	}
	for _, call := range g.allowed {
		if req.Method == call.method && call.path.MatchString(path) && call.body(body) {
			return nil
		}
	}
	return fmt.Errorf("%w: %s %s", ErrCallNotAllowed, req.Method, path)
}

// bodyOf reads a copy of the request body, leaving the original untouched.
func bodyOf(req *http.Request) ([]byte, error) {
	if req.Body == nil || req.Body == http.NoBody {
		return nil, nil
	}
	if req.GetBody == nil {
		return nil, fmt.Errorf("%w: body cannot be inspected", ErrCallNotAllowed)
	}
	body, err := req.GetBody()
	if err != nil {
		return nil, err
	}
	defer body.Close()
	var buf bytes.Buffer
	if _, err := io.Copy(&buf, io.LimitReader(body, maxResponseBytes)); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
