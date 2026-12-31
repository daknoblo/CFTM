package ai

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/daknoblo/CFTM/internal/foundry"
)

const okAnswer = `{"choices":[{"finish_reason":"stop","message":{"content":"{}"}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`

func ask(t *testing.T, handler http.HandlerFunc) (Answer, error) {
	t.Helper()
	old := retryBase
	retryBase = time.Millisecond
	t.Cleanup(func() { retryBase = old })
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	c, err := NewWith(Config{Endpoint: srv.URL + "/v1", APIKey: "hidden-key", Model: "m", MaxOutputTokens: 100}, srv.Client(), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	return c.Ask(t.Context(), Question{System: "s", User: "u", Schema: map[string]any{"type": "object"}})
}

func TestAskAdaptsToTheModel(t *testing.T) {
	refuse := func(w http.ResponseWriter, text string) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":{"message":"`+text+`"}}`)
	}
	var paths []string
	got, err := ask(t, func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		paths = append(paths, r.URL.Path)
		format, _ := body["response_format"].(map[string]any)
		switch {
		case r.Header.Get("Authorization") != "Bearer hidden-key":
			w.WriteHeader(http.StatusUnauthorized)
		case body["max_completion_tokens"] != nil:
			refuse(w, "Unsupported parameter: max_completion_tokens")
		case body["max_tokens"] != float64(100):
			refuse(w, "no limit")
		case format["type"] == "json_schema":
			refuse(w, "response_format json_schema is not supported")
		default:
			_, _ = io.WriteString(w, okAnswer)
		}
	})
	if err != nil || got.Text != "{}" || got.InputTokens != 10 || got.OutputTokens != 5 || !got.Metered {
		t.Errorf("Ask() = %+v, %v, want the answer with its tokens", got, err)
	}
	if len(paths) != 3 || paths[0] != "/v1/chat/completions" {
		t.Errorf("requests = %v, want three to the chat completions", paths)
	}
}

func TestAskUsesTheResponsesInterface(t *testing.T) {
	got, err := ask(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/responses" {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"error":{"message":"This is not a chat model"}}`)
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["store"] != false || body["max_output_tokens"] != float64(100) {
			t.Errorf("request = %v, want an output limit and no storage", body)
		}
		_, _ = io.WriteString(w, `{"status":"completed","output":[{"content":[{"type":"output_text","text":"{}"}]}],"usage":{"input_tokens":7,"output_tokens":3}}`)
	})
	if err != nil || got.Text != "{}" || got.InputTokens != 7 || got.OutputTokens != 3 {
		t.Errorf("Ask() = %+v, %v, want the answer with its tokens", got, err)
	}
}

func TestAskFailures(t *testing.T) {
	answer := func(status int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			_, _ = io.WriteString(w, body)
		}
	}
	tests := []struct {
		name    string
		handler http.HandlerFunc
		want    error
		billed  bool
		tokens  int
	}{
		{"denied", answer(401, `hidden details`), ErrDenied, false, 0},
		{"unknown model", answer(404, ``), ErrModel, false, 0},
		{"busy", answer(429, ``), ErrBusy, false, 0},
		{"rejected", answer(400, `{"error":{"code":"content_filter"}}`), ErrRefused, false, 0},
		{"gateway gave up", answer(504, ``), ErrUnavailable, true, 0},
		{"overloaded", answer(503, ``), ErrBusy, false, 0},
		{"server error", answer(500, ``), ErrUnavailable, true, 0},
		{"proxy timeout", answer(524, ``), ErrUnavailable, true, 0},
		{"connection lost", func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }, ErrUnavailable, true, 0},
		{"not json", answer(200, `<html>`), ErrUnavailable, true, 0},
		{"no output limit", answer(400, `{"error":{"message":"max_completion_tokens and max_tokens are unknown"}}`), ErrLimit, false, 0},
		{"cut off", answer(200, `{"choices":[{"finish_reason":"length","message":{"content":"{"}}],"usage":{"prompt_tokens":10,"completion_tokens":100}}`), ErrTruncated, false, 110},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ask(t, tt.handler)
			if !errors.Is(err, tt.want) || errors.Is(err, ErrMaybeBilled) != tt.billed {
				t.Errorf("error = %v, want %v, possibly billed %v", err, tt.want, tt.billed)
			}
			if err != nil && (strings.Contains(err.Error(), "hidden") || strings.Contains(err.Error(), "127.0.0.1")) {
				t.Errorf("error %q repeats the answer, the key or the address", err)
			}
			if got.InputTokens+got.OutputTokens != tt.tokens {
				t.Errorf("tokens = %d, want %d", got.InputTokens+got.OutputTokens, tt.tokens)
			}
		})
	}
}

func TestAskRepeatsOnlyWhatWasNotCharged(t *testing.T) {
	for status, want := range map[int]int{429: maxAttempts, 500: 1, 502: 1, 503: 1} {
		requests := 0
		_, err := ask(t, func(w http.ResponseWriter, _ *http.Request) { requests++; w.WriteHeader(status) })
		if err == nil || requests != want {
			t.Errorf("status %d: %d requests (err %v), want %d", status, requests, err, want)
		}
	}
}

func TestAskDoesNotFollowRedirects(t *testing.T) {
	reached := false
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	defer other.Close()
	_, err := ask(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	})
	if err == nil || reached {
		t.Errorf("error = %v, redirect followed = %v, want a refusal", err, reached)
	}
}

func TestNewChecksTheEndpoint(t *testing.T) {
	tests := map[string]bool{
		"https://api.example.com/v1":                                true,
		"https://api.example.com/v1/chat/completions?api-version=1": true,
		"http://ollama:11434/v1":                                    true,
		"http://192.168.7.2:11434/v1":                               true,
		"http://api.example.com/v1":                                 false,
		"https://user:hidden@api.example.com/v1":                    false,
		"https://api.example.com/v1?key=hidden":                     false,
		"api.example.com":                                           false,
	}
	for endpoint, valid := range tests {
		_, err := New(Config{Endpoint: endpoint, Model: "m"}, slog.New(slog.DiscardHandler))
		if (err == nil) != valid {
			t.Errorf("New(%q) error = %v, want valid = %v", endpoint, err, valid)
		}
		if err != nil && strings.Contains(err.Error(), "hidden") {
			t.Errorf("error %q repeats the credentials", err)
		}
	}
}

func TestMissingNamesTheVariables(t *testing.T) {
	c, err := New(Config{Azure: foundry.Identity{TenantID: "x"}}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(c.Missing(), " "); c.Ready() || got != "AZURE_RESOURCE_ID AZURE_CLIENT_ID AZURE_CLIENT_SECRET" {
		t.Errorf("Ready() = %v, Missing() = %q, want the three variables not set", c.Ready(), got)
	}
}
