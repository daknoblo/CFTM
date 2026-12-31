// Package fakeedge stands in for Cloudflare's log streaming in tests and in the
// demo: it hands out management tokens and serves scripted log sessions over a
// real websocket. Nothing leaves the process.
package fakeedge

import (
	"bufio"
	"crypto/sha1" //nolint:gosec // G505: RFC 6455 fixes SHA-1 for the handshake
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// Token is the management token the fake issues.
const Token = "eyJhbGciOiJFUzI1NiJ9.ZmFrZS1tYW5hZ2VtZW50LXRva2Vu.c2lnbmF0dXJl" //nolint:gosec // G101: made up

// Line is a log line in the shape cloudflared sends it.
type Line struct {
	Time    string         `json:"time,omitempty"`
	Level   string         `json:"level,omitempty"`
	Event   string         `json:"event,omitempty"`
	Message string         `json:"message,omitempty"`
	Fields  map[string]any `json:"fields,omitempty"`
}

// OriginError is the line cloudflared writes when a request to a service fails.
func OriginError(rule int, service, text string) Line {
	return Line{Level: "error", Event: "http", Fields: map[string]any{
		"error": text, "originService": service, "ingressRule": rule, "connIndex": 1, "cfRay": "8f1c2d3e4b5a6978-FRA",
	}}
}

// Session is one accepted log session as the server sees it.
type Session struct {
	Number      int
	ConnectorID string
	// Start is the first message of the client.
	Start string

	edge  *Edge
	began time.Time

	conn net.Conn
	br   *bufio.Reader
}

// Edge serves the token endpoint and the log stream.
type Edge struct {
	// TokenStatus answers the token request, 200 if it is 0.
	TokenStatus int
	// UpgradeStatus refuses the websocket with this status if it is not 0.
	UpgradeStatus int
	// Serve scripts a session. The connection closes when it returns.
	Serve func(s *Session)
	// Unreachable plays a cloudflared that is gone while Cloudflare's edge still
	// holds the connection and answers pings.
	Unreachable bool
	// NoPong leaves pings unanswered.
	NoPong bool
	// Lingers is how long cloudflared stays busy after a session that ended
	// without the request to stop.
	Lingers time.Duration

	mu       sync.Mutex
	tokens   int
	sessions int
	busy     time.Duration
}

// Busy returns how long cloudflared was occupied with sessions that have ended.
func (e *Edge) Busy() time.Duration {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.busy
}

// TokenRequests returns how many tokens were asked for.
func (e *Edge) TokenRequests() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.tokens
}

// Sessions returns how many log sessions were accepted.
func (e *Edge) Sessions() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.sessions
}

// Register adds the two endpoints to a stub of the Cloudflare API.
func (e *Edge) Register(mux *http.ServeMux, accountID string) {
	mux.HandleFunc("POST /accounts/"+accountID+"/cfd_tunnel/{id}/management", e.handleToken)
	mux.HandleFunc("GET /logs", e.handleLogs)
}

func (e *Edge) handleToken(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	e.mu.Lock()
	e.tokens++
	e.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if e.TokenStatus != 0 && e.TokenStatus != http.StatusOK {
		w.WriteHeader(e.TokenStatus)
		_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":10000,"message":"Authentication error"}]}`))
		return
	}
	if string(body) != `{"resources":["logs"]}` {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	_, _ = w.Write([]byte(`{"success":true,"errors":[],"result":"` + Token + `"}`))
}

func (e *Edge) handleLogs(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("access_token") != Token {
		http.Error(w, "missing access_token", http.StatusBadRequest)
		return
	}
	if e.UpgradeStatus != 0 {
		w.WriteHeader(e.UpgradeStatus)
		return
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "no hijacking", http.StatusInternalServerError)
		return
	}
	conn, rw, err := hijacker.Hijack()
	if err != nil {
		return
	}
	defer func() { _ = conn.Close() }()

	sum := sha1.Sum([]byte(r.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")) //nolint:gosec // G401: see the import
	_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + base64.StdEncoding.EncodeToString(sum[:]) + "\r\n\r\n")
	if rw.Flush() != nil {
		return
	}

	e.mu.Lock()
	e.sessions++
	s := &Session{Number: e.sessions, ConnectorID: r.URL.Query().Get("connector_id"), edge: e, conn: conn, br: rw.Reader}
	e.mu.Unlock()

	_, start, err := s.Read()
	if err != nil {
		return
	}
	s.Start = string(start)
	s.began = time.Now()
	defer s.idle(e.Lingers)
	if e.Serve != nil {
		e.Serve(s)
	}
}

// Send streams lines, one message each, as cloudflared does.
func (s *Session) Send(lines ...Line) bool {
	for _, line := range lines {
		payload, err := json.Marshal(map[string]any{"type": "logs", "logs": []Line{line}})
		if err != nil || !s.Frame(true, 0x1, payload) {
			return false
		}
	}
	return true
}

// Frame writes one raw websocket frame.
func (s *Session) Frame(final bool, opcode byte, payload []byte) bool {
	head := []byte{opcode, 0}
	if final {
		head[0] |= 0x80
	}
	switch n := len(payload); {
	case n < 126:
		head[1] = byte(n)
	case n <= 0xFFFF:
		head[1] = 126
		head = binary.BigEndian.AppendUint16(head, uint16(n))
	default:
		head[1] = 127
		head = binary.BigEndian.AppendUint64(head, uint64(n))
	}
	_, err := s.conn.Write(append(head, payload...))
	return err == nil
}

// Close sends a close frame with the code.
func (s *Session) Close(code int, reason string) {
	n, _ := strconv.ParseUint(strconv.Itoa(code), 10, 16)
	s.Frame(true, 0x8, append(binary.BigEndian.AppendUint16(nil, uint16(n)), reason...))
}

// Wait holds the session open in silence until the client ends it. As on the real
// way through Cloudflare no ping ever arrives at the client. cloudflared answers
// a message it does not know by closing the connection.
func (s *Session) Wait() {
	for {
		op, payload, err := s.Read()
		switch {
		case err != nil || op == 0x8:
			return
		case op == 0x9 && !s.edge.NoPong:
			s.Frame(true, 0xA, payload)
		case op == 0x1 && !s.edge.Unreachable:
			var message struct{ Type string }
			_ = json.Unmarshal(payload, &message)
			if message.Type == "stop_streaming" {
				s.idle(0)
				continue
			}
			s.Close(1003, "invalid client message type was provided: "+message.Type)
			return
		}
	}
}

// idle marks the end of the busy loop.
func (s *Session) idle(lingers time.Duration) {
	s.edge.mu.Lock()
	defer s.edge.mu.Unlock()
	if !s.began.IsZero() {
		s.edge.busy += time.Since(s.began) + lingers
		s.began = time.Time{}
	}
}

// Read returns one frame of the client. Clients have to mask their frames.
func (s *Session) Read() (opcode byte, payload []byte, err error) {
	_ = s.conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	head := make([]byte, 2)
	if _, err := io.ReadFull(s.br, head); err != nil {
		return 0, nil, err
	}
	if head[1]&0x80 == 0 {
		return 0, nil, io.ErrUnexpectedEOF
	}
	size := int(head[1] & 0x7F)
	if size == 126 {
		ext := make([]byte, 2)
		if _, err := io.ReadFull(s.br, ext); err != nil {
			return 0, nil, err
		}
		size = int(binary.BigEndian.Uint16(ext))
	}
	mask := make([]byte, 4)
	if _, err := io.ReadFull(s.br, mask); err != nil {
		return 0, nil, err
	}
	payload = make([]byte, size)
	if _, err := io.ReadFull(s.br, payload); err != nil {
		return 0, nil, err
	}
	for i := range payload {
		payload[i] ^= mask[i%4]
	}
	return head[0] & 0x0F, payload, nil
}
