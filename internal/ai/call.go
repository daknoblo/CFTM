package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	chatPath      = "/chat/completions"
	responsesPath = "/responses"

	maxAnswerBytes = 1 << 20
	maxAttempts    = 3
	maxPause       = 30 * time.Second
)

// retryBase is the first pause without a Retry-After header.
var retryBase = 2 * time.Second

// call is one question to one model.
type call struct {
	url       func(operation string) string
	model     string
	limit     int
	authorize func(*http.Request) error
	http      *http.Client
	log       *slog.Logger
}

// Answer formats, from the strictest to none. Not every model knows them all.
const (
	formatSchema = iota
	formatObject
	formatNone
)

// ask adapts the request to what the model accepts. A refused request costs
// nothing, so trying is fine.
func (c *call) ask(ctx context.Context, q Question) (Answer, error) {
	operation, format, limitName := chatPath, formatSchema, "max_completion_tokens"
	for {
		status, body, err := c.send(ctx, operation, c.body(operation, q, format, limitName))
		if err != nil {
			return Answer{Model: c.model}, err
		}
		if status >= 200 && status < 300 {
			return c.read(operation, body)
		}

		text := strings.ToLower(string(body))
		if status == http.StatusBadRequest || status == http.StatusUnprocessableEntity || status == http.StatusNotFound {
			switch {
			case operation == chatPath && responsesOnly(text):
				operation = responsesPath
				continue
			case operation == chatPath && limitName == "max_completion_tokens" && strings.Contains(text, limitName):
				limitName = "max_tokens"
				continue
			case strings.Contains(text, limitName):
				return Answer{Model: c.model}, ErrLimit
			case format < formatNone && aboutFormat(text):
				format++
				continue
			}
		}

		c.log.WarnContext(ctx, "AI request refused", "model", c.model, "status", status, "code", errorCode(body))
		reason := ErrUnavailable
		switch {
		case status == http.StatusServiceUnavailable || status == 529:
			// Turned away for lack of capacity, before any work was done.
			reason = ErrBusy
		case status >= 500 || status == http.StatusRequestTimeout:
			// The model may have finished behind a gateway that gave up.
			reason = errors.Join(ErrUnavailable, ErrMaybeBilled)
		case status == http.StatusUnauthorized || status == http.StatusForbidden:
			reason = ErrDenied
		case status == http.StatusNotFound:
			reason = ErrModel
		case status == http.StatusTooManyRequests:
			reason = ErrBusy
		case status == http.StatusBadRequest || status == http.StatusUnprocessableEntity:
			reason = ErrRefused
		}
		return Answer{Model: c.model}, fmt.Errorf("%w (HTTP %d)", reason, status)
	}
}

func aboutFormat(text string) bool {
	for _, part := range []string{"response_format", "text.format", "json_schema", "json_object"} {
		if strings.Contains(text, part) {
			return true
		}
	}
	return false
}

// responsesOnly recognizes the refusal of models that only exist in the
// Responses API.
func responsesOnly(text string) bool {
	return strings.Contains(text, "operationnotsupported") || strings.Contains(text, "not a chat model") ||
		strings.Contains(text, "responses") && (strings.Contains(text, "chat") || strings.Contains(text, "operation"))
}

func (c *call) body(operation string, q Question, format int, limitName string) map[string]any {
	type object = map[string]any
	messages := []object{{"role": "system", "content": q.System}, {"role": "user", "content": q.User}}
	schema := object{"name": "assessment", "strict": true, "schema": q.Schema}

	if operation == responsesPath {
		// The service must not keep the request.
		request := object{"model": c.model, "store": false, "input": messages, "max_output_tokens": c.limit}
		switch format {
		case formatSchema:
			schema["type"] = "json_schema"
			request["text"] = object{"format": schema}
		case formatObject:
			request["text"] = object{"format": object{"type": "json_object"}}
		}
		return request
	}
	request := object{"model": c.model, "messages": messages, limitName: c.limit}
	switch format {
	case formatSchema:
		request["response_format"] = object{"type": "json_schema", "json_schema": schema}
	case formatObject:
		request["response_format"] = object{"type": "json_object"}
	}
	return request
}

// send repeats a request the service turned away before working on it. Any other
// failure may have been charged, so it is not repeated.
func (c *call) send(ctx context.Context, operation string, body any) (int, []byte, error) {
	data, err := json.Marshal(body)
	if err != nil {
		return 0, nil, fmt.Errorf("encode request: %w", err)
	}
	for attempt := 1; ; attempt++ {
		status, header, answer, err := c.post(ctx, operation, data)
		if err != nil {
			return 0, nil, err
		}
		busy := status == http.StatusTooManyRequests
		pause := retryBase << (attempt - 1)
		if seconds, err := strconv.Atoi(header.Get("Retry-After")); err == nil && seconds >= 0 {
			pause = time.Duration(min(seconds, 3600)) * time.Second
		}
		deadline, limited := ctx.Deadline()
		if !busy || attempt == maxAttempts || pause > maxPause || limited && time.Until(deadline) < pause {
			return status, answer, nil
		}
		select {
		case <-ctx.Done():
			return 0, nil, ErrUnavailable
		case <-time.After(pause):
		}
	}
}

func (c *call) post(ctx context.Context, operation string, data []byte) (int, http.Header, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url(operation), bytes.NewReader(data))
	if err != nil {
		return 0, nil, nil, ErrNotConfigured
	}
	req.Header.Set("Content-Type", "application/json")
	if err := c.authorize(req); err != nil {
		return 0, nil, nil, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		// The transport error names the address, which is of no use on the page.
		c.log.WarnContext(ctx, "AI request failed", "model", c.model, "timeout", ctx.Err() != nil)
		return 0, nil, nil, errors.Join(ErrUnavailable, ErrMaybeBilled)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswerBytes+1))
	if err != nil || len(body) > maxAnswerBytes {
		return 0, nil, nil, errors.Join(ErrUnavailable, ErrMaybeBilled)
	}
	return resp.StatusCode, resp.Header, body, nil
}

// errorCode returns the machine-readable part of an error answer for the log.
func errorCode(body []byte) string {
	var failure struct {
		Error struct {
			Code any `json:"code"`
		} `json:"error"`
	}
	_ = json.Unmarshal(body, &failure)
	code := fmt.Sprint(failure.Error.Code)
	if len(code) > 60 || strings.ContainsAny(code, " \r\n") {
		return ""
	}
	return code
}

// read unwraps an answer of either interface.
func (c *call) read(operation string, body []byte) (Answer, error) {
	out := Answer{Model: c.model}
	var wire struct {
		Choices []struct {
			FinishReason string `json:"finish_reason"`
			Message      struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
		Status string `json:"status"`
		Output []struct {
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
		} `json:"output"`
		Usage *struct {
			PromptTokens     int `json:"prompt_tokens"`
			CompletionTokens int `json:"completion_tokens"`
			InputTokens      int `json:"input_tokens"`
			OutputTokens     int `json:"output_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(body, &wire); err != nil {
		return out, errors.Join(ErrUnavailable, ErrMaybeBilled)
	}
	if u := wire.Usage; u != nil {
		out.InputTokens, out.OutputTokens = u.PromptTokens+u.InputTokens, u.CompletionTokens+u.OutputTokens
		out.Metered = out.InputTokens > 0 && out.OutputTokens >= 0
	}

	var text strings.Builder
	truncated := wire.Status == "incomplete"
	if operation == chatPath {
		if len(wire.Choices) > 0 {
			text.WriteString(wire.Choices[0].Message.Content)
			truncated = wire.Choices[0].FinishReason == "length"
		}
	} else {
		for _, item := range wire.Output {
			for _, part := range item.Content {
				if part.Type == "output_text" {
					text.WriteString(part.Text)
				}
			}
		}
	}
	out.Text = strings.TrimSpace(text.String())
	switch {
	case truncated:
		return out, ErrTruncated
	case out.Text == "":
		return out, fmt.Errorf("%w: empty answer", ErrRefused)
	}
	return out, nil
}
