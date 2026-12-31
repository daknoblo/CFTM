package cloudflare

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/daknoblo/CFTM/internal/version"
)

// defaultManagementURL is where cloudflared answers management requests, see
// cmd/cloudflared/tail/cmd.go in cloudflare/cloudflared.
const defaultManagementURL = "https://management.argotunnel.com/logs"

// Close codes defined in management/service.go of cloudflare/cloudflared.
const (
	streamClosedNormally  = 1000
	streamSessionLimit    = 4002
	statusNoConnectorHTTP = 530
)

var uuidRe = regexp.MustCompile(`^` + uuidPattern + `$`)

// Log levels a stream can be filtered by. Debug is left out on purpose: at that
// level cloudflared logs the headers and cookies of every request.
var streamLevels = map[string]int{"info": 1, "warn": 2, "error": 3}

// ValidLogLevel reports whether a stream may be opened at the level.
func ValidLogLevel(level string) bool { return streamLevels[level] > 0 }

// LogLine is one line of a tunnel log. Only the listed fields are decoded, so
// request headers and paths never get further than this package.
type LogLine struct {
	Level   string
	Event   string
	Message string
	Error   string
	// OriginService and IngressRule name the rule a failed request matched.
	OriginService string
	IngressRule   int
	// Dest is the requested address of a failed request.
	Dest string
}

// StreamError explains why a log stream could not be opened or ended.
type StreamError struct {
	Status    int // of a refused upgrade
	CloseCode int // of a close frame
	Err       error
}

func (e *StreamError) Error() string { return "cloudflare: log stream: " + e.Err.Error() }

func (e *StreamError) Unwrap() error { return e.Err }

// Busy reports that cloudflared already serves a log session to somebody else.
func (e *StreamError) Busy() bool { return e.CloseCode == streamSessionLimit }

// NoConnector reports that no cloudflared could be reached for the stream.
func (e *StreamError) NoConnector() bool { return e.Status == statusNoConnectorHTTP }

// EndedNormally reports a close that was not a failure: the session limit of one
// hour, or another viewer of the same account taking over.
func (e *StreamError) EndedNormally() bool { return e.CloseCode == streamClosedNormally }

// LogStream is an open log session of one connector.
type LogStream struct {
	conn     *wsConn
	minLevel int
}

// managementToken requests the short-lived credential for a log stream.
func (c *Client) managementToken(ctx context.Context, tunnelID string) (string, error) {
	path := c.accountPath("cfd_tunnel", tunnelID, "management")
	body, err := c.send(ctx, request{
		method: http.MethodPost, path: path, url: c.baseURL + path,
		body: []byte(logsTokenBody), once: true,
	})
	if err != nil {
		return "", err
	}
	var env envelope[string]
	if err := json.Unmarshal(body, &env); err != nil {
		// The decoder error could quote the answer, which holds the token.
		return "", fmt.Errorf("cloudflare: POST %s: unexpected response", path)
	}
	if !env.Success || env.Result == "" {
		return "", &APIError{StatusCode: http.StatusOK, Method: http.MethodPost, Path: path, Details: env.Errors}
	}
	return env.Result, nil
}

// OpenLogStream starts a log session on one connector of a tunnel, the way
// "cloudflared tail" does. It costs one API request.
func (c *Client) OpenLogStream(ctx context.Context, tunnelID, connectorID, level string) (*LogStream, error) {
	if !uuidRe.MatchString(tunnelID) || !uuidRe.MatchString(connectorID) || !ValidLogLevel(level) {
		return nil, errors.New("cloudflare: log stream needs a tunnel, a connector and a level of info, warn or error")
	}
	token, err := c.managementToken(ctx, tunnelID)
	if err != nil {
		return nil, err
	}

	target, err := url.Parse(c.managementURL)
	if err != nil {
		return nil, fmt.Errorf("cloudflare: management address: %w", err)
	}
	target.RawQuery = url.Values{"access_token": {token}, "connector_id": {connectorID}}.Encode()

	conn, status, err := dialWS(ctx, c.streamTransport, target, http.Header{
		"User-Agent": {"cftm/" + version.Version},
	})
	if err != nil {
		return nil, &StreamError{Status: status, Err: err}
	}

	start, err := json.Marshal(map[string]any{
		"type":    "start_streaming",
		"filters": map[string]any{"level": level, "sampling": 1},
	})
	if err != nil {
		conn.close()
		return nil, err
	}
	if err := conn.write(wsOpText, start); err != nil {
		conn.close()
		return nil, &StreamError{Err: err}
	}
	return &LogStream{conn: conn, minLevel: streamLevels[level]}, nil
}

// Close ends the session. It unblocks a pending Next.
func (s *LogStream) Close() { s.conn.close() }

// LastHeard is when the other side was last known to be there.
func (s *LogStream) LastHeard() time.Time { return time.Unix(0, s.conn.heard.Load()) }

// Next waits for the next lines.
func (s *LogStream) Next() ([]LogLine, error) {
	message, err := s.conn.readText()
	if err != nil {
		streamErr := &StreamError{Err: err}
		var closed *wsCloseError
		if errors.As(err, &closed) {
			// The reason text is not repeated: it is written by the remote side.
			streamErr.CloseCode = closed.Code
			streamErr.Err = fmt.Errorf("closed by the other side with code %d", closed.Code)
		}
		return nil, streamErr
	}

	var event struct {
		Type string `json:"type"`
		Logs []struct {
			Level   string                     `json:"level"`
			Event   string                     `json:"event"`
			Message string                     `json:"message"`
			Fields  map[string]json.RawMessage `json:"fields"`
		} `json:"logs"`
	}
	if err := json.Unmarshal(message, &event); err != nil {
		return nil, &StreamError{Err: errors.New("unreadable log message")}
	}
	if event.Type != "logs" {
		return nil, nil
	}

	lines := make([]LogLine, 0, len(event.Logs))
	for _, l := range event.Logs {
		// The filter is applied by cloudflared. An older version that ignored it
		// must not flood the store.
		if streamLevels[l.Level] < s.minLevel {
			continue
		}
		line := LogLine{
			Level: l.Level, Event: l.Event, Message: l.Message,
			Error:         textField(l.Fields["error"]),
			OriginService: textField(l.Fields["originService"]),
			Dest:          textField(l.Fields["dest"]),
			IngressRule:   -1,
		}
		if line.Event == "" {
			line.Event = "cloudflared"
		}
		if raw, ok := l.Fields["ingressRule"]; ok {
			var rule int
			if json.Unmarshal(raw, &rule) == nil {
				line.IngressRule = rule
			}
		}
		lines = append(lines, line)
	}
	return lines, nil
}

func textField(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return ""
	}
	return strings.TrimSpace(s)
}
