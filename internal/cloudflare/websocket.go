package cloudflare

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // G505: RFC 6455 fixes SHA-1 for the handshake
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// This is the receiving half of RFC 6455 and no more: one text message is sent,
// text messages are read, pings are sent and answered. net/http already performs
// the upgrade, so a dependency would only add what is not used here.

const (
	wsOpContinuation = 0x0
	wsOpText         = 0x1
	wsOpClose        = 0x8
	wsOpPing         = 0x9
	wsOpPong         = 0xA

	wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

	// maxWSMessage bounds one message. A log line is a few hundred bytes.
	maxWSMessage = 1 << 20
	maxWSControl = 125

	wsHandshakeTimeout = 20 * time.Second
	wsWriteTimeout     = 5 * time.Second
	// wsPingInterval is how often this side asks for a sign of life. The pings
	// cloudflared sends do not arrive here, so silence alone means nothing.
	wsPingInterval = 20 * time.Second
	// wsMissedPings is how many answers in a row may be missing.
	wsMissedPings = 3
)

var errWSProtocol = errors.New("websocket protocol error")

// wsCloseError is a close frame sent by the other side.
type wsCloseError struct {
	Code   int
	Reason string
}

func (e *wsCloseError) Error() string {
	return fmt.Sprintf("closed by the other side (%d %s)", e.Code, e.Reason)
}

type wsConn struct {
	rwc io.ReadWriteCloser
	br  *bufio.Reader
	// heard is when the last frame arrived and spoken when the last message did,
	// in Unix nanoseconds. A frame may come from Cloudflare's edge, a message only
	// from cloudflared.
	heard, spoken atomic.Int64
	// answers says that the other side answers pings at all.
	answers atomic.Bool
	done    chan struct{}

	writeMu   sync.Mutex
	closeOnce sync.Once
}

// dialWS upgrades a connection. A refused upgrade returns the response status
// with a nil connection. Errors never contain the URL, which carries the token.
func dialWS(ctx context.Context, transport http.RoundTripper, target *url.URL, header http.Header, ping time.Duration) (*wsConn, int, error) {
	ctx, cancel := context.WithTimeout(ctx, wsHandshakeTimeout)
	defer cancel()

	nonce := make([]byte, 16)
	_, _ = rand.Read(nonce)
	key := base64.StdEncoding.EncodeToString(nonce)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, 0, errors.New("the log stream address is invalid")
	}
	req.Header = header.Clone()
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", key)

	// RoundTrip instead of Client.Do: no redirect may carry the token along, and
	// a client timeout would end the stream.
	resp, err := transport.RoundTrip(req) //nolint:bodyclose // closed below or owned by the connection
	if err != nil {
		// net/http quotes parts of a malformed answer, which may repeat the address
		// and with it the token.
		if ctx.Err() != nil {
			return nil, 0, errors.New("connecting to the log stream took too long")
		}
		return nil, 0, errors.New("connecting to the log stream failed")
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = resp.Body.Close()
		return nil, resp.StatusCode, fmt.Errorf("the log stream was refused with status %d", resp.StatusCode)
	}
	sum := sha1.Sum([]byte(key + wsGUID)) //nolint:gosec // G401: see the import
	rwc, writable := resp.Body.(io.ReadWriteCloser)
	if !writable || !strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") ||
		resp.Header.Get("Sec-WebSocket-Accept") != base64.StdEncoding.EncodeToString(sum[:]) {
		_ = resp.Body.Close()
		return nil, resp.StatusCode, errors.New("the log stream did not complete the websocket handshake")
	}
	c := &wsConn{rwc: rwc, br: bufio.NewReader(rwc), done: make(chan struct{})}
	now := time.Now().UnixNano()
	c.heard.Store(now)
	c.spoken.Store(now)
	go c.keepAlive(ping)
	return c, resp.StatusCode, nil
}

// keepAlive notices a dead connection. An answer only proves that Cloudflare's
// edge is there. A side that never answered a ping is not judged by it.
func (c *wsConn) keepAlive(interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-c.done:
			return
		case <-ticker.C:
		}
		if c.answers.Load() && time.Since(time.Unix(0, c.heard.Load())) > wsMissedPings*interval+interval/2 {
			_ = c.rwc.Close()
			return
		}
		if c.writeWithin(wsWriteTimeout, wsOpPing, nil) != nil {
			return
		}
	}
}

// writeWithin drops the connection if the write hangs on a dead peer.
func (c *wsConn) writeWithin(limit time.Duration, opcode byte, payload []byte) error {
	stop := time.AfterFunc(limit, func() { _ = c.rwc.Close() })
	defer stop.Stop()
	return c.write(opcode, payload)
}

// close says goodbye and drops the connection. It is safe to call twice.
func (c *wsConn) close() {
	c.closeOnce.Do(func() {
		close(c.done)
		_ = c.writeWithin(time.Second, wsOpClose, []byte{0x03, 0xE8})
		_ = c.rwc.Close()
	})
}

// write sends one unfragmented frame. Clients have to mask what they send.
func (c *wsConn) write(opcode byte, payload []byte) error {
	header := []byte{0x80 | opcode}
	switch n := len(payload); {
	case n <= maxWSControl:
		header = append(header, 0x80|byte(n))
	case n <= 0xFFFF:
		header = append(header, 0x80|126)
		header = binary.BigEndian.AppendUint16(header, uint16(n))
	default:
		return errors.New("websocket message too large to send")
	}
	mask := make([]byte, 4)
	_, _ = rand.Read(mask)
	frame := append(header, mask...)
	for i, b := range payload {
		frame = append(frame, b^mask[i%4])
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_, err := c.rwc.Write(frame)
	return err
}

// readText returns the next text message, answering control frames on the way.
func (c *wsConn) readText() ([]byte, error) {
	var message []byte
	started := false
	for {
		final, opcode, payload, err := c.readFrame(maxWSMessage - len(message))
		if err != nil {
			return nil, err
		}
		c.heard.Store(time.Now().UnixNano())

		switch opcode {
		case wsOpPing:
			if err := c.write(wsOpPong, payload); err != nil {
				return nil, err
			}
			continue
		case wsOpPong:
			c.answers.Store(true)
			continue
		case wsOpClose:
			closed := &wsCloseError{Code: 1005}
			if len(payload) >= 2 {
				closed.Code = int(binary.BigEndian.Uint16(payload))
				closed.Reason = string(payload[2:])
			}
			return nil, closed
		case wsOpText:
			if started {
				return nil, errWSProtocol
			}
			started = true
		case wsOpContinuation:
			if !started {
				return nil, errWSProtocol
			}
		default:
			return nil, errWSProtocol
		}

		message = append(message, payload...)
		if final {
			if !utf8.Valid(message) {
				return nil, errWSProtocol
			}
			c.spoken.Store(time.Now().UnixNano())
			return message, nil
		}
	}
}

func (c *wsConn) readFrame(limit int) (final bool, opcode byte, payload []byte, err error) {
	var head [2]byte
	if _, err := io.ReadFull(c.br, head[:]); err != nil {
		return false, 0, nil, err
	}
	final, opcode = head[0]&0x80 != 0, head[0]&0x0F
	// No extension was negotiated and servers must not mask.
	if head[0]&0x70 != 0 || head[1]&0x80 != 0 {
		return false, 0, nil, errWSProtocol
	}
	size := uint64(head[1] & 0x7F)
	switch size {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(c.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		size = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(c.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		size = binary.BigEndian.Uint64(ext[:])
	}
	if opcode >= wsOpClose && (size > maxWSControl || !final) {
		return false, 0, nil, errWSProtocol
	}
	if size > uint64(max(limit, 0)) && opcode < wsOpClose { //nolint:gosec // G115: limit is not negative here
		return false, 0, nil, errors.New("websocket message exceeds the permitted size")
	}
	payload = make([]byte, size)
	if _, err := io.ReadFull(c.br, payload); err != nil {
		return false, 0, nil, err
	}
	return final, opcode, payload, nil
}
