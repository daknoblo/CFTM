package demo

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/daknoblo/CFTM/internal/ai"
	"github.com/daknoblo/CFTM/internal/cloudflare"
	"github.com/daknoblo/CFTM/internal/collector"
	"github.com/daknoblo/CFTM/internal/fakeedge"
	"github.com/daknoblo/CFTM/internal/insights"
	"github.com/daknoblo/CFTM/internal/store"
	"github.com/daknoblo/CFTM/internal/tunnellog"
)

const (
	demoSession = 5 * time.Minute
	demoPause   = 15 * time.Minute
	demoLimit   = 200

	originDown = "Unable to reach the origin service. The service may be down or it may not be responding to traffic from cloudflared: "
)

// demoLine is a fabricated log line and how often it occurs per hour.
type demoLine struct {
	perHour int
	// since is how many hours ago the problem began.
	since int
	line  cloudflare.LogLine
}

func request(rule int, service, text string) cloudflare.LogLine {
	return cloudflare.LogLine{Level: "error", Event: "http", Error: text, OriginService: service, IngressRule: rule}
}

// demoLogs are the problems a home setup typically has.
var demoLogs = map[string][]demoLine{
	tunnelHome: {
		{214, 71, request(0, "http://127.0.0.1:8096", originDown+"dial tcp 127.0.0.1:8096: connect: connection refused")},
		{37, 71, request(1, "http://127.0.0.1:2342", "Incoming request ended abruptly: context canceled")},
		{3, 71, request(4, "http://127.0.0.1:9925", originDown+"dial tcp 127.0.0.1:9925: connect: connection refused")},
		{4, 40, request(2, "http://127.0.0.1:8083", originDown+"EOF")},
		{2, 28, cloudflare.LogLine{Level: "error", Event: "cloudflared", Message: "Serve tunnel error", IngressRule: -1,
			Error: "failed to accept QUIC stream: timeout: no recent network activity"}},
		{1, 28, cloudflare.LogLine{Level: "error", Event: "cloudflared", Message: "Failed to dial a quic connection", IngressRule: -1,
			Error: "failed to dial to edge with quic: timeout: no recent network activity"}},
	},
	tunnelEdge: {
		{6, 60, request(0, "http://127.0.0.1:3000", "Incoming request ended abruptly: context canceled")},
		{1, 9, request(2, "http://127.0.0.1:1080", originDown+"dial tcp 127.0.0.1:1080: i/o timeout")},
	},
	tunnelOffice: {
		{3, 50, request(0, "http://127.0.0.1:8090", "Incoming request ended abruptly: context canceled")},
	},
}

// SeedInsights fills three days of log patterns and starts the real recorder
// against a scripted log server and the real assessments against a scripted
// model.
func SeedInsights(ctx context.Context, st *store.Store, coll *collector.Collector, log *slog.Logger) (*tunnellog.Recorder, *insights.Service, func(), error) {
	now := time.Now()
	if err := backfillLogs(ctx, st, now, 72, 24); err != nil {
		return nil, nil, nil, fmt.Errorf("backfill logs: %w", err)
	}

	mux := http.NewServeMux()
	edge := &fakeedge.Edge{Serve: func(s *fakeedge.Session) { s.Wait() }}
	edge.Register(mux, AccountID)
	api := httptest.NewServer(mux)
	cf := cloudflare.New(AccountID, "demo-token-never-used",
		cloudflare.WithBaseURL(api.URL), cloudflare.WithHTTPClient(api.Client()),
		cloudflare.WithManagementURL(api.URL+"/logs"), cloudflare.WithLogger(log), cloudflare.WithLogStreamingOnly())
	recorder := tunnellog.NewRecorder(cf, st, tunnellog.Config{
		Level: "warn", Session: demoSession, Pause: demoPause, RetentionDays: 14, MaxPatterns: demoLimit,
	}, coll.RecordLogAccess, log)

	client, err := ai.NewWith(ai.Config{Endpoint: "https://models.example.com/v1", Model: "demo-model", MaxOutputTokens: 6000},
		&http.Client{Transport: scriptedModel{}}, log)
	if err != nil {
		api.Close()
		return nil, nil, nil, err
	}
	service := insights.New(client, st, recorder, insights.Config{
		Interval: 6 * time.Hour, MaxPerDay: 100, SendHostnames: true,
	}, log)

	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{}, 2)
	go func() { recorder.Run(runCtx); done <- struct{}{} }()
	go func() { service.Run(runCtx); done <- struct{}{} }()
	stop := func() {
		cancel()
		<-done
		<-done
		api.Close()
	}
	// The page should show a running recording, not one that is just starting.
	for range 100 {
		if edge.Sessions() == len(demoLogs) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	return recorder, service, stop, nil
}

// Assess writes yesterday's and today's assessment through the production path.
func Assess(ctx context.Context, st *store.Store, service *insights.Service) error {
	now := time.Now()
	for _, id := range []string{tunnelHome, tunnelEdge, tunnelOffice} {
		if err := service.Assess(ctx, id, insights.TriggerSchedule, now.Add(-24*time.Hour)); err != nil {
			return fmt.Errorf("assess %s: %w", id, err)
		}
	}
	if err := backfillLogs(ctx, st, now, 24, 0); err != nil {
		return fmt.Errorf("backfill logs: %w", err)
	}
	for _, id := range []string{tunnelHome, tunnelEdge, tunnelOffice} {
		if err := service.Assess(ctx, id, insights.TriggerSchedule, now); err != nil {
			return fmt.Errorf("assess %s: %w", id, err)
		}
	}
	// The token belongs to no tunnel, so every one of them reports it.
	if err := st.IgnoreFinding(ctx, store.FindingRef{Code: collector.FindingTokenExpiring, TunnelID: tunnelOffice},
		"Access service token \"ci-pipeline\" expires soon", now); err != nil {
		return fmt.Errorf("mute finding: %w", err)
	}
	return st.IgnoreFinding(ctx, store.FindingRef{
		Code: insights.MutePrefix + tunnellog.CategoryCanceled, TunnelID: tunnelHome, Hostname: "photos.example.com",
	}, "Requests to photos.example.com are canceled", now)
}

// backfillLogs records the hours between from and to hours ago in sessions with
// pauses, the way the recorder would have.
func backfillLogs(ctx context.Context, st *store.Store, now time.Time, from, to int) error {
	for tunnelID, connectorID := range map[string]string{tunnelHome: connectorHome, tunnelEdge: connectorEdge, tunnelOffice: connectorOffice} {
		rules, err := st.Ingress(ctx, tunnelID)
		if err != nil {
			return err
		}
		for hour := from; hour > to; hour-- {
			start := now.Add(-time.Duration(hour) * time.Hour)
			batch := tunnellog.NewBatch(rules, demoLimit)
			for _, l := range demoLogs[tunnelID] {
				if hour > l.since || tunnelID == tunnelHome && hour > 9 && hour < 13 {
					continue
				}
				for i := range l.perHour {
					batch.Add(l.line, start.Add(time.Duration(i)*time.Second))
				}
			}
			if err := st.AddLogPatterns(ctx, tunnelID, batch.Take(), demoLimit); err != nil {
				return err
			}
			for i := range 3 {
				reason := "planned pause between two sessions"
				if tunnelID == tunnelHome && hour > 9 && hour <= 13 {
					// The QUIC problem took the log stream down as well.
					if hour < 13 || i > 0 {
						continue
					}
					reason = "the connection was lost"
				}
				at := start.Add(time.Duration(i) * (demoSession + demoPause))
				confirmed := at.Add(demoSession)
				if tunnelID == tunnelEdge && hour > 4 && hour <= 6 {
					confirmed = at
				}
				if _, err := st.StartLogSession(ctx, store.LogSession{
					TunnelID: tunnelID, ConnectorID: connectorID, StartedAt: at, EndedAt: at.Add(demoSession), ConfirmedAt: confirmed, EndReason: reason,
				}); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// scriptedModel answers like a model would. The text is written by hand, but it
// has to pass the same checks as a real answer.
type scriptedModel struct{}

func (scriptedModel) RoundTrip(r *http.Request) (*http.Response, error) {
	var body struct {
		Messages []struct {
			Content string `json:"content"`
		} `json:"messages"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body.Messages) != 2 {
		return nil, errors.New("demo: unexpected request")
	}
	var facts struct {
		Evidence []struct {
			ID       string `json:"id"`
			Category string `json:"category"`
			Hostname string `json:"hostname"`
		} `json:"evidence"`
	}
	if err := json.Unmarshal([]byte(body.Messages[1].Content), &facts); err != nil {
		return nil, err
	}

	type object = map[string]any
	recommendations := []object{}
	ids := func(match func(category, hostname string) bool) []string {
		var out []string
		for _, e := range facts.Evidence {
			if match(e.Category, e.Hostname) {
				out = append(out, e.ID)
			}
		}
		return out
	}
	add := func(evidence []string, urgency, title, cause, next string) {
		if len(evidence) > 0 {
			recommendations = append(recommendations, object{"urgency": urgency, "title": title, "cause": cause, "next_step": next, "evidence": evidence})
		}
	}
	add(ids(func(c, h string) bool { return h == "media.example.com" && c != "access_unprotected" }), "critical",
		"media.example.com is down: nothing listens on port 8096",
		"cloudflared reaches the host, but the service behind media.example.com refuses every connection. It is most likely stopped or crashed. Visitors see an error page.",
		"On the host, check whether the media server runs, for example with docker ps -a, and look at its own log for the reason it stopped.")
	add(ids(func(c, _ string) bool {
		return c == tunnellog.CategoryEdgeTimeout || c == "low_ha_connections" || c == "single_colo"
	}), "warning",
		"The connection to Cloudflare goes silent now and then",
		"The QUIC connections time out and only some of the expected edge connections are up. An unstable line or a router that drops idle UDP traffic is likely.",
		"Check the router and firewall for limits on outgoing UDP traffic to port 7844. As a test, run cloudflared with the protocol http2.")
	add(ids(func(c, _ string) bool { return c == "version_drift" }), "warning",
		"cloudflared is outdated",
		"The connector runs an older version than the current one and lacks fixes for connection problems.",
		"Update cloudflared on the host and restart its service.")
	add(ids(func(c, h string) bool { return c == tunnellog.CategoryEOF && h == "books.example.com" }), "warning",
		"books.example.com sometimes closes the connection without an answer",
		"Only this service is affected, so the tunnel is not the cause. The service probably restarts or closes idle connections early.",
		"Look at the log of the service on port 8083 around the time of the last occurrence.")
	add(ids(func(c, h string) bool { return c == tunnellog.CategoryCanceled && h == "photos.example.com" }), "info",
		"Requests to photos.example.com are canceled",
		"Browsers and apps give up while pictures load. That is normal when somebody scrolls quickly.",
		"Nothing to do, unless users report slow pictures.")
	add(ids(func(c, h string) bool { return c == tunnellog.CategoryTimeout && h == "mail.example.com" }), "warning",
		"mail.example.com answers too slowly at times",
		"The service accepts no connection in time. It may be overloaded or starting.",
		"Check the load of the host and the log of the mail service.")

	assessment := "The tunnel works and nothing needs attention."
	if len(ids(func(c, _ string) bool { return c == tunnellog.CategoryTimeout })) > 0 {
		assessment = "The tunnel works, but one service was slow at times."
	}
	if len(ids(func(c, _ string) bool { return c == tunnellog.CategoryRefused })) > 0 {
		assessment = "One service is down for visitors: nothing answers behind media.example.com. The tunnel itself runs, but its connection to Cloudflare is not stable."
	}
	content, err := json.Marshal(object{"assessment": assessment, "recommendations": recommendations})
	if err != nil {
		return nil, err
	}
	answer, err := json.Marshal(object{
		"choices": []object{{"finish_reason": "stop", "message": object{"content": string(content)}}},
		"usage":   object{"prompt_tokens": len(body.Messages[0].Content+body.Messages[1].Content) / 4, "completion_tokens": len(content)/4 + 900},
	})
	if err != nil {
		return nil, err
	}
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(answer)), Request: r}, nil
}
