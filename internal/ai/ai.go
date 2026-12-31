// Package ai asks a language model one question at a time. The model is a
// deployment in Azure AI Foundry, found the same way as in
// github.com/daknoblo/MediaManager, or any OpenAI-compatible endpoint, as in
// github.com/daknoblo/waim.
package ai

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/daknoblo/CFTM/internal/foundry"
)

// AskTimeout is the longest time a question takes, including retries.
const AskTimeout = 3 * time.Minute

// Reasons a question was not answered. None of them repeats what was sent or
// what the service wrote.
var (
	ErrNotConfigured = errors.New("no AI service is configured")
	ErrDenied        = errors.New("the AI service refuses access; check the key or the role Cognitive Services OpenAI User")
	ErrModel         = errors.New("the AI service does not offer the configured model")
	ErrBusy          = errors.New("the AI service is busy")
	ErrUnavailable   = errors.New("the AI service did not answer")
	ErrRefused       = errors.New("the AI service rejected the request")
	ErrTruncated     = errors.New("the answer did not fit into the output limit")
	ErrLimit         = errors.New("the model accepts no output limit, so its cost could not be bounded")

	// ErrMaybeBilled is joined to an error if the model may have worked on the
	// question although no answer arrived.
	ErrMaybeBilled = errors.New("the request may have been charged")
)

// Config selects a model.
type Config struct {
	Azure foundry.Identity
	// Endpoint and APIKey address an OpenAI-compatible service. They are only
	// used without an Azure identity.
	Endpoint, APIKey string
	// Model is a deployment, account/deployment, or a model name. Empty selects
	// the most current deployment in Azure.
	Model string
	// MaxOutputTokens bounds an answer, including the reasoning before it.
	MaxOutputTokens int
}

// Client asks the configured model.
type Client struct {
	cfg      Config
	azure    *foundry.Provider
	endpoint *url.URL
	http     *http.Client
	log      *slog.Logger
}

// New validates the settings. A client without any is valid but not Ready.
func New(cfg Config, log *slog.Logger) (*Client, error) {
	return newClient(cfg, foundry.NewProvider(cfg.Azure), &http.Client{}, log)
}

// NewWith is New with another HTTP client, for tests and the demo.
func NewWith(cfg Config, client *http.Client, log *slog.Logger) (*Client, error) {
	return newClient(cfg, foundry.NewProviderWith(cfg.Azure, client), client, log)
}

func newClient(cfg Config, azure *foundry.Provider, client *http.Client, log *slog.Logger) (*Client, error) {
	c := &Client{cfg: cfg, azure: azure, log: log}
	copied := *client
	// A redirect would hand the credentials to another host.
	copied.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	c.http = &copied
	if cfg.Endpoint == "" {
		return c, nil
	}
	endpoint, err := parseEndpoint(cfg.Endpoint)
	if err != nil {
		return nil, err
	}
	c.endpoint = endpoint
	return c, nil
}

// parseEndpoint accepts the root of an OpenAI-compatible interface or the full
// address of its chat completions.
func parseEndpoint(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	// The value is not repeated: somebody may have put a key into it.
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return nil, errors.New("CFTM_AI_ENDPOINT must be an address such as https://api.example.com/v1, without credentials")
	}
	for key := range u.Query() {
		if key != "api-version" {
			return nil, errors.New("CFTM_AI_ENDPOINT may carry no query other than api-version")
		}
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !isLocal(u.Hostname())) {
		return nil, errors.New("CFTM_AI_ENDPOINT must use https unless the service runs in the local network")
	}
	u.Path = strings.TrimSuffix(u.Path, "/")
	if !strings.HasSuffix(u.Path, chatPath) {
		u.Path += chatPath
	}
	return u, nil
}

func isLocal(host string) bool {
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.IsLoopback() || addr.IsPrivate()
	}
	return !strings.Contains(host, ".") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".lan")
}

// Ready reports whether a service is configured. It does not say it answers.
func (c *Client) Ready() bool {
	if c.azure.Enabled() {
		return len(c.cfg.Azure.Missing()) == 0
	}
	return c.endpoint != nil && c.cfg.Model != ""
}

// Missing names the variables that keep the service from being ready.
func (c *Client) Missing() []string {
	switch {
	case c.azure.Enabled():
		return c.cfg.Azure.Missing()
	case c.endpoint == nil:
		return c.cfg.Azure.Missing()
	case c.cfg.Model == "":
		return []string{"CFTM_AI_MODEL"}
	}
	return nil
}

// Destination names where questions go.
func (c *Client) Destination() string {
	switch {
	case c.azure.Enabled():
		return "Azure AI Foundry"
	case c.endpoint != nil:
		return c.endpoint.Hostname()
	}
	return ""
}

// Configured returns the model setting, empty for the automatic choice.
func (c *Client) Configured() string { return c.cfg.Model }

// MaxOutputTokens returns the limit for one answer.
func (c *Client) MaxOutputTokens() int { return c.cfg.MaxOutputTokens }

// Models lists the deployments found so far, as values for CFTM_AI_MODEL. It
// never waits for Azure.
func (c *Client) Models() []string {
	if !c.azure.Enabled() {
		return nil
	}
	var out []string
	for _, d := range c.azure.Cached().Snapshot.Deployments {
		out = append(out, d.Account+"/"+d.Name)
	}
	sort.Strings(out)
	return out
}

// Question is what a model is asked. The answer is a JSON object that follows
// the schema.
type Question struct {
	System, User string
	Schema       map[string]any
}

// Answer is what a model said and what it took. Metered is false if the service
// did not report the tokens.
type Answer struct {
	Text                      string
	Model                     string
	InputTokens, OutputTokens int
	Metered                   bool
}

// Ask sends a question. An answer that cannot be used still reports its tokens.
func (c *Client) Ask(ctx context.Context, q Question) (Answer, error) {
	if !c.Ready() {
		return Answer{}, ErrNotConfigured
	}
	ctx, cancel := context.WithTimeout(ctx, AskTimeout)
	defer cancel()

	call := call{model: c.cfg.Model, limit: c.cfg.MaxOutputTokens, http: c.http, log: c.log}
	if !c.azure.Enabled() {
		call.url = func(operation string) string {
			u := *c.endpoint
			u.Path = strings.TrimSuffix(u.Path, chatPath) + operation
			return u.String()
		}
		call.authorize = func(req *http.Request) error {
			if c.cfg.APIKey != "" {
				req.Header.Set("Authorization", "Bearer "+c.cfg.APIKey)
				req.Header.Set("api-key", c.cfg.APIKey) // the Azure spelling
			}
			return nil
		}
		return call.ask(ctx, q)
	}

	snapshot, err := c.azure.Catalog(ctx, false)
	if err != nil {
		return Answer{}, fmt.Errorf("finding the models in Azure: %w", err)
	}
	accountName, name, qualified := strings.Cut(c.cfg.Model, "/")
	if !qualified {
		accountName, name = "", c.cfg.Model
	}
	if name == "" {
		best, ok := snapshot.Best()
		if !ok {
			return Answer{}, ErrModel
		}
		accountName, name = best.Account, best.Name
	}
	account, _, listed, err := snapshot.Resolve(accountName, name)
	if err != nil || !listed {
		return Answer{}, ErrModel
	}
	call.model = name
	call.url = func(operation string) string { return account.Endpoint + operation }
	call.authorize = c.azure.Authorize
	return call.ask(ctx, q)
}
