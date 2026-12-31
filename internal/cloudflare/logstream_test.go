package cloudflare

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/daknoblo/CFTM/internal/fakeedge"
)

// testPing stands for the 20 seconds between two pings.
const testPing = 20 * time.Millisecond

const testConnector = "1bedc50d-42b3-473c-b108-ff3d10c0d925"

func newLogClient(t *testing.T, edge *fakeedge.Edge) *Client {
	t.Helper()
	mux := http.NewServeMux()
	edge.Register(mux, "acct")
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return New("acct", "api-token", WithBaseURL(srv.URL), WithHTTPClient(srv.Client()),
		WithManagementURL(srv.URL+"/logs"), WithLogStreaming(), WithBackoffBase(time.Millisecond), WithStreamPing(testPing))
}

func TestLogStreamDeliversLines(t *testing.T) {
	var start, connector string
	pong := make(chan string, 1)
	edge := &fakeedge.Edge{Serve: func(s *fakeedge.Session) {
		start, connector = s.Start, s.ConnectorID
		s.Frame(true, 0x9, []byte("are you there"))
		if _, payload, err := s.Read(); err == nil {
			pong <- string(payload)
		}
		// A message may arrive in pieces with a ping in between.
		s.Frame(false, 0x1, []byte(`{"type":"logs","logs":[{"level":"error","event":"http",`))
		s.Frame(true, 0x9, nil)
		s.Frame(true, 0x0, []byte(`"fields":{"error":"EOF","originService":"http://web:80","ingressRule":2,"headers":{"Cookie":["secret"]}}}]}`))
		s.Send(fakeedge.Line{Level: "debug", Message: "GET /private"}, fakeedge.Line{Level: "warn", Message: "slow"})
		s.Close(1000, "context closed")
	}}
	stream, err := newLogClient(t, edge).OpenLogStream(t.Context(), testTunnel, testConnector, "warn")
	if err != nil {
		t.Fatalf("OpenLogStream() error = %v, want nil", err)
	}
	defer stream.Close()

	var got []LogLine
	for {
		lines, err := stream.Next()
		if err != nil {
			var streamErr *StreamError
			if !errors.As(err, &streamErr) || !streamErr.EndedNormally() {
				t.Errorf("last error = %v, want a normal end", err)
			}
			break
		}
		got = append(got, lines...)
	}
	want := []LogLine{
		{Level: "error", Event: "http", Error: "EOF", OriginService: "http://web:80", IngressRule: 2},
		{Level: "warn", Event: "cloudflared", Message: "slow", IngressRule: -1},
	}
	if len(got) != len(want) {
		t.Fatalf("lines = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("line %d = %+v, want %+v", i, got[i], want[i])
		}
	}
	if connector != testConnector || !strings.Contains(start, `"start_streaming"`) || !strings.Contains(start, `"level":"warn"`) {
		t.Errorf("session = connector %q, start %q", connector, start)
	}
	if got := <-pong; got != "are you there" {
		t.Errorf("pong payload = %q, want the payload of the ping", got)
	}
}

func TestLogStreamRefusals(t *testing.T) {
	t.Run("permission", func(t *testing.T) {
		edge := &fakeedge.Edge{TokenStatus: http.StatusForbidden}
		_, err := newLogClient(t, edge).OpenLogStream(t.Context(), testTunnel, testConnector, "warn")
		var apiErr *APIError
		if !errors.As(err, &apiErr) || !apiErr.IsAuth() {
			t.Errorf("error = %v, want an authorization error", err)
		}
	})
	t.Run("server errors are not retried here", func(t *testing.T) {
		edge := &fakeedge.Edge{TokenStatus: http.StatusBadGateway}
		_, err := newLogClient(t, edge).OpenLogStream(t.Context(), testTunnel, testConnector, "warn")
		if err == nil || edge.TokenRequests() != 1 {
			t.Errorf("error = %v after %d requests, want one failed request", err, edge.TokenRequests())
		}
	})
	t.Run("no connector", func(t *testing.T) {
		edge := &fakeedge.Edge{UpgradeStatus: 530}
		_, err := newLogClient(t, edge).OpenLogStream(t.Context(), testTunnel, testConnector, "warn")
		var streamErr *StreamError
		if !errors.As(err, &streamErr) || !streamErr.NoConnector() {
			t.Errorf("error = %v, want no connector", err)
		}
	})
	t.Run("debug level", func(t *testing.T) {
		edge := &fakeedge.Edge{}
		if _, err := newLogClient(t, edge).OpenLogStream(t.Context(), testTunnel, testConnector, "debug"); err == nil || edge.TokenRequests() != 0 {
			t.Errorf("error = %v after %d requests, want a refusal without a request", err, edge.TokenRequests())
		}
	})
}

// The management token travels in the address, which net/http likes to print.
func TestLogStreamErrorsHideTheToken(t *testing.T) {
	mux := http.NewServeMux()
	(&fakeedge.Edge{}).Register(mux, "acct")
	srv := httptest.NewServer(mux)
	defer srv.Close()
	// This one repeats the request line as its status.
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = echo.Close() }()
	go func() {
		conn, err := echo.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		line, _ := bufio.NewReader(conn).ReadString('\n')
		_, _ = io.WriteString(conn, "HTTP/1.1 "+strings.TrimPrefix(line, "GET ")+"\r\n")
	}()

	for _, address := range []string{"127.0.0.1:1", echo.Addr().String()} {
		c := New("acct", "api-token", WithBaseURL(srv.URL), WithHTTPClient(srv.Client()),
			WithManagementURL("http://"+address+"/logs"), WithLogStreaming())
		_, err := c.OpenLogStream(t.Context(), testTunnel, testConnector, "warn")
		if err == nil {
			t.Fatal("OpenLogStream() error = nil, want a failed connection")
		}
		for _, secret := range []string{fakeedge.Token[:10], "access_token", "api-token"} {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("error %q contains %q", err, secret)
			}
		}
	}
}

func TestLogStreamRejectsBrokenFrames(t *testing.T) {
	tests := map[string]func(*fakeedge.Session){
		"oversized message":  func(s *fakeedge.Session) { s.Frame(true, 0x1, make([]byte, maxWSMessage+1)) },
		"binary":             func(s *fakeedge.Session) { s.Frame(true, 0x2, []byte("x")) },
		"lone continuation":  func(s *fakeedge.Session) { s.Frame(true, 0x0, []byte("x")) },
		"fragmented control": func(s *fakeedge.Session) { s.Frame(false, 0x9, nil) },
		"reserved bits":      func(s *fakeedge.Session) { s.Frame(true, 0x41, []byte("x")) },
		"not json":           func(s *fakeedge.Session) { s.Frame(true, 0x1, []byte("x")) },
	}
	for name, serve := range tests {
		t.Run(name, func(t *testing.T) {
			stream, err := newLogClient(t, &fakeedge.Edge{Serve: serve}).OpenLogStream(t.Context(), testTunnel, testConnector, "warn")
			if err != nil {
				t.Fatal(err)
			}
			defer stream.Close()
			var streamErr *StreamError
			if _, err := stream.Next(); !errors.As(err, &streamErr) || streamErr.EndedNormally() {
				t.Errorf("Next() error = %v, want a failure", err)
			}
		})
	}
}

// Quiet tunnels are the normal case: no line and no ping for minutes.
func TestLogStreamOutlastsSilence(t *testing.T) {
	edge := &fakeedge.Edge{Serve: func(s *fakeedge.Session) { s.Wait() }}
	stream, err := newLogClient(t, edge).OpenLogStream(t.Context(), testTunnel, testConnector, "warn")
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	go func() {
		time.Sleep(40 * testPing)
		_ = stream.AskToEnd()
	}()
	_, err = stream.Next()
	var streamErr *StreamError
	if !errors.As(err, &streamErr) || !streamErr.FromConnector {
		t.Errorf("Next() error = %v, want the end that cloudflared announced", err)
	}
	if spoken, heard := stream.LastSpoken(), stream.LastHeard(); !heard.After(spoken) {
		t.Errorf("last spoken %s, last heard %s, want the pongs to count as heard only", spoken, heard)
	}
}

// Any proxy on the way may close with the same code. Only cloudflared repeats what
// it was sent.
func TestLogStreamNeedsTheAnswerOfTheConnector(t *testing.T) {
	edge := &fakeedge.Edge{Serve: func(s *fakeedge.Session) {
		for {
			if op, _, err := s.Read(); err != nil || op == 0x1 {
				s.Close(1003, "unsupported data")
				return
			}
		}
	}}
	stream, err := newLogClient(t, edge).OpenLogStream(t.Context(), testTunnel, testConnector, "warn")
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	_ = stream.AskToEnd()
	_, err = stream.Next()
	var streamErr *StreamError
	if !errors.As(err, &streamErr) || streamErr.CloseCode != 1003 || streamErr.FromConnector {
		t.Errorf("Next() error = %+v, want an end that cloudflared did not announce", err)
	}
}

// Nobody promises that pings are answered, so that alone proves nothing.
func TestLogStreamOutlastsUnansweredPings(t *testing.T) {
	edge := &fakeedge.Edge{NoPong: true, Serve: func(s *fakeedge.Session) { s.Wait() }}
	stream, err := newLogClient(t, edge).OpenLogStream(t.Context(), testTunnel, testConnector, "warn")
	if err != nil {
		t.Fatal(err)
	}
	ended := make(chan error, 1)
	go func() { _, err := stream.Next(); ended <- err }()
	select {
	case err := <-ended:
		t.Errorf("Next() error = %v, want the stream to stay open", err)
	case <-time.After(40 * testPing):
	}
	stream.Close()
}

func TestLogStreamNoticesThatAnswersStop(t *testing.T) {
	edge := &fakeedge.Edge{Serve: func(s *fakeedge.Session) {
		for range 3 {
			if _, payload, err := s.Read(); err != nil || !s.Frame(true, 0xA, payload) {
				return
			}
		}
		// From here on the connection is open, but dead.
		time.Sleep(100 * testPing)
	}}
	stream, err := newLogClient(t, edge).OpenLogStream(t.Context(), testTunnel, testConnector, "warn")
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	started := time.Now()
	if _, err := stream.Next(); err == nil || time.Since(started) > 50*testPing {
		t.Errorf("Next() error = %v after %s, want the dead connection to be noticed", err, time.Since(started))
	}
}

// A close frame alone leaves the loop in cloudflared running.
func TestLogStreamCloseStopsStreamingFirst(t *testing.T) {
	got := make(chan string, 2)
	edge := &fakeedge.Edge{Serve: func(s *fakeedge.Session) {
		for range 2 {
			op, payload, _ := s.Read()
			got <- fmt.Sprintf("%d %s", op, payload)
		}
	}}
	stream, err := newLogClient(t, edge).OpenLogStream(t.Context(), testTunnel, testConnector, "warn")
	if err != nil {
		t.Fatal(err)
	}
	stream.Close()
	if first, second := <-got, <-got; first != `1 {"type":"stop_streaming"}` || !strings.HasPrefix(second, "8 ") {
		t.Errorf("frames = %q, %q, want stop_streaming and then the close frame", first, second)
	}
}
