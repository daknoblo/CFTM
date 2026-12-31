package cloudflare

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

const testTunnel = "f70ff985-a4ef-4643-bbbc-4a0ed4fc8415"

func TestGuardSendsOnlyListedCalls(t *testing.T) {
	var reached atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached.Add(1) }))
	defer srv.Close()

	management := "/accounts/acct/cfd_tunnel/" + testTunnel + "/management"
	query := `{"query":"query { viewer { zones { zoneTag } } }"}`
	tests := []struct {
		name    string
		opts    []Option
		method  string
		url     string
		body    string
		allowed bool
	}{
		{"list tunnels", nil, "GET", srv.URL + "/accounts/acct/cfd_tunnel?page=1", "", true},
		{"analytics query", nil, "POST", srv.URL + "/graphql", query, true},
		{"analytics mutation", nil, "POST", srv.URL + "/graphql", `{"query":"mutation { x }"}`, false},
		{"query followed by a mutation", nil, "POST", srv.URL + "/graphql", `{"query":"query { x } mutation { y }"}`, false},
		{"delete a tunnel", nil, "DELETE", srv.URL + "/accounts/acct/cfd_tunnel/" + testTunnel, "", false},
		{"create a tunnel", nil, "POST", srv.URL + "/accounts/acct/cfd_tunnel", `{}`, false},
		{"change the configuration", nil, "PUT", srv.URL + "/accounts/acct/cfd_tunnel/" + testTunnel + "/configurations", `{}`, false},
		{"rename a tunnel", nil, "PATCH", srv.URL + "/accounts/acct/cfd_tunnel/" + testTunnel, `{}`, false},
		{"drop connections", nil, "DELETE", srv.URL + "/accounts/acct/cfd_tunnel/" + testTunnel + "/connections", "", false},
		{"read the run token", nil, "GET", srv.URL + "/accounts/acct/cfd_tunnel/" + testTunnel + "/token", "", false},
		{"another account", nil, "GET", srv.URL + "/accounts/other/cfd_tunnel", "", false},
		{"unlisted read", nil, "GET", srv.URL + "/user/tokens", "", false},
		{"another host", nil, "GET", "http://127.0.0.1:1/accounts/acct/cfd_tunnel", "", false},
		{"escaped path into the token", nil, "GET", srv.URL + "/accounts/acct/cfd_tunnel/" + testTunnel + "%2ftoken", "", false},
		{"escaped dot segments", nil, "GET", srv.URL + "/accounts/acct/cfd_tunnel/..%2f..%2fother", "", false},
		{"repeated key", nil, "POST", srv.URL + "/graphql", `{"query":"mutation { x }","query":"query { a }"}`, false},
		{"key in another case", nil, "POST", srv.URL + "/graphql", `{"Query":"query { a }"}`, false},
		{"dot segments", nil, "GET", srv.URL + "/accounts/acct/cfd_tunnel/../access", "", false},

		{"log token while logs are off", nil, "POST", srv.URL + management, logsTokenBody, false},
		{"log token", []Option{WithLogStreaming()}, "POST", srv.URL + management, logsTokenBody, true},
		{"token for more than logs", []Option{WithLogStreaming()}, "POST", srv.URL + management, `{"resources":["logs","admin"]}`, false},
		{"log token with a crafted tunnel", []Option{WithLogStreaming()}, "POST", srv.URL + "/accounts/acct/cfd_tunnel/x/management", logsTokenBody, false},
		{"delete with a log client", []Option{WithLogStreaming()}, "DELETE", srv.URL + "/accounts/acct/cfd_tunnel/" + testTunnel, "", false},

		{"separate token requests logs", []Option{WithLogStreamingOnly()}, "POST", srv.URL + management, logsTokenBody, true},
		{"separate token reads nothing", []Option{WithLogStreamingOnly()}, "GET", srv.URL + "/accounts/acct/cfd_tunnel", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reached.Store(0)
			c := New("acct", "token", append([]Option{WithBaseURL(srv.URL), WithHTTPClient(srv.Client())}, tt.opts...)...)
			var body io.Reader
			if tt.body != "" {
				body = strings.NewReader(tt.body)
			}
			req, err := http.NewRequestWithContext(t.Context(), tt.method, tt.url, body)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := c.httpClient.Do(req)
			if err == nil {
				_ = resp.Body.Close()
			}
			if got := reached.Load() == 1; got != tt.allowed {
				t.Errorf("request reached the server = %v, want %v (err %v)", got, tt.allowed, err)
			}
			if !tt.allowed && !errors.Is(err, ErrCallNotAllowed) {
				t.Errorf("error = %v, want ErrCallNotAllowed", err)
			}
		})
	}
}

func TestGuardRejectsHiddenIntentions(t *testing.T) {
	var reached atomic.Int32
	c := newTestClient(t, func(http.ResponseWriter, *http.Request) { reached.Add(1) })
	target := c.baseURL + "/accounts/acct/cfd_tunnel"
	for name, change := range map[string]func(*http.Request){
		"method override": func(r *http.Request) { r.Header.Set("X-HTTP-Method-Override", "DELETE") },
		"opaque address":  func(r *http.Request) { r.URL.Opaque = "//" + r.URL.Host + "/accounts/acct/tokens" },
		"unreadable body": func(r *http.Request) { r.Body = io.NopCloser(strings.NewReader("x")) },
	} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
		if err != nil {
			t.Fatal(err)
		}
		change(req)
		if resp, err := c.httpClient.Do(req); err == nil {
			_ = resp.Body.Close()
			t.Errorf("%s: request was sent", name)
		}
	}
	if got := reached.Load(); got != 0 {
		t.Errorf("requests = %d, want 0", got)
	}
}

// A redirect must not lead the token to a call that is not on the list.
func TestGuardChecksRedirects(t *testing.T) {
	var foreign atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { foreign.Add(1) }))
	defer other.Close()

	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/accounts/acct/cfd_tunnel", http.StatusTemporaryRedirect)
	})
	_, err := c.ListTunnels(context.Background())
	if !errors.Is(err, ErrCallNotAllowed) {
		t.Errorf("ListTunnels() error = %v, want ErrCallNotAllowed", err)
	}
	if got := foreign.Load(); got != 0 {
		t.Errorf("requests to the redirect target = %d, want 0", got)
	}
}
