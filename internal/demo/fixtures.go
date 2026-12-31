// Package demo builds a browsable CFTM instance from fabricated data and
// exports it as a static site, so the README can link to something real.
package demo

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"
)

// AccountID is the fictional account the fixtures belong to.
const AccountID = "0123456789abcdef0123456789abcdef"

// tunnel identifiers, kept short so the demo URLs stay readable.
const (
	tunnelEdge = "3f1c9b2a-0e64-4a71-9d3c-5b8e1a2f4c6d"
	tunnelHome = "8c5d0e71-2b93-4f18-a6e2-7d4b9c3a1e50"
	tunnelLab  = "b27a6f04-91d5-4c3e-8f17-2a6c5e0b9d84"
	// tunnelOffice has no problem at all.
	tunnelOffice = "6d3e8a15-47b0-4c29-b5f8-1e9a7c2d0f36"
)

const (
	connectorEdge   = "5e0a7d34-6c1f-4b92-8a3e-91d27c4f60b8"
	connectorHome   = "d94b1f62-3a87-4e05-b7c9-08f5e2a6137d"
	connectorOffice = "27c8f0b4-95de-4a61-8d02-e4b7a93c5f10"
)

// Handler serves the subset of the Cloudflare API that the collector uses. The
// demo runs the real collector against it, so the fixtures can never drift from
// what the production code path expects.
func Handler(now time.Time) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /accounts/"+AccountID+"/cfd_tunnel", func(w http.ResponseWriter, _ *http.Request) {
		writeResult(w, tunnels(now))
	})
	mux.HandleFunc("GET /accounts/"+AccountID+"/cfd_tunnel/{id}/connections", func(w http.ResponseWriter, r *http.Request) {
		writeResult(w, connectors(r.PathValue("id"), now))
	})
	mux.HandleFunc("GET /accounts/"+AccountID+"/cfd_tunnel/{id}/configurations", func(w http.ResponseWriter, r *http.Request) {
		writeResult(w, configuration(r.PathValue("id")))
	})
	mux.HandleFunc("GET /accounts/"+AccountID+"/access/apps", func(w http.ResponseWriter, _ *http.Request) {
		writeResult(w, accessApps())
	})
	mux.HandleFunc("GET /accounts/"+AccountID+"/access/apps/{id}/policies", func(w http.ResponseWriter, r *http.Request) {
		writeResult(w, policies(r.PathValue("id")))
	})
	mux.HandleFunc("GET /accounts/"+AccountID+"/access/service_tokens", func(w http.ResponseWriter, _ *http.Request) {
		writeResult(w, serviceTokens(now))
	})
	mux.HandleFunc("GET /accounts/"+AccountID+"/alerting/v3/policies", func(w http.ResponseWriter, _ *http.Request) {
		writeResult(w, alertPolicies())
	})
	mux.HandleFunc("GET /accounts/"+AccountID+"/access/logs/access_requests", func(w http.ResponseWriter, _ *http.Request) {
		writeResult(w, accessRequests(now))
	})
	mux.HandleFunc("GET /zones", func(w http.ResponseWriter, _ *http.Request) {
		writeResult(w, zones())
	})
	mux.HandleFunc("POST /graphql", func(w http.ResponseWriter, r *http.Request) {
		writeGraphQL(w, r)
	})

	return mux
}

func zones() []map[string]any {
	return []map[string]any{{
		"id": "7d1e4c8b93f2a05e6c4b1a9d8e3f27c0", "name": "example.com",
		"status": "active", "plan": map[string]any{"name": "Free Website"},
	}}
}

// writeGraphQL answers the analytics queries. The dataset is picked from the
// query text, which is how the single endpoint serves both of them.
func writeGraphQL(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Query string `json:"query"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)

	var data any
	switch {
	case strings.Contains(req.Query, "settings"):
		data = map[string]any{"viewer": map[string]any{"zones": []map[string]any{{
			"settings": map[string]any{"httpRequestsAdaptiveGroups": map[string]any{
				// Three days is what a Free plan keeps, which is exactly the
				// case the window clamping exists for.
				"maxDuration": 259200, "maxPageSize": 10000, "notOlderThan": 259200,
			}},
		}}}}
	case strings.Contains(req.Query, "accessLoginRequestsAdaptiveGroups"):
		data = map[string]any{"viewer": map[string]any{"accounts": []map[string]any{{
			"accessLoginRequestsAdaptiveGroups": loginGroups(),
		}}}}
	default:
		data = map[string]any{"viewer": map[string]any{"zones": []map[string]any{{
			"httpRequestsAdaptiveGroups": httpGroups(),
		}}}}
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"data": data, "errors": nil})
}

// httpGroups fabricates traffic that is mostly local with a visible tail from
// elsewhere, including refusals, so the display has something to say.
func httpGroups() []map[string]any {
	group := func(country, host, path string, status, count, sample int) map[string]any {
		return map[string]any{
			"count": count,
			"avg":   map[string]any{"sampleInterval": sample},
			"dimensions": map[string]any{
				"clientCountryName": country, "clientRequestHTTPHost": host,
				"clientRequestPath": path, "edgeResponseStatus": status,
			},
		}
	}
	return []map[string]any{
		group("DE", "git.example.com", "/", 200, 4820, 1),
		group("DE", "wiki.example.com", "/", 200, 2140, 1),
		group("DE", "status.example.com", "/", 200, 1960, 1),
		group("AT", "wiki.example.com", "/", 200, 410, 1),
		group("CH", "git.example.com", "/", 200, 260, 1),
		group("US", "status.example.com", "/", 200, 180, 10),
		group("US", "vault.example.com", "/", 403, 95, 10),
		group("CN", "vault.example.com", "/", 403, 74, 10),
		group("RU", "mail.example.com", "/", 403, 51, 10),
		group("NL", "media.example.com", "/", 200, 38, 1),
		group("", "preview.example.com", "/", 200, 12, 1),
	}
}

func loginGroups() []map[string]any {
	group := func(country string, success, count int) map[string]any {
		return map[string]any{
			"count":      count,
			"dimensions": map[string]any{"country": country, "isSuccessfulLogin": success},
		}
	}
	return []map[string]any{
		group("DE", 1, 214),
		group("AT", 1, 18),
		group("US", 0, 26),
		group("CN", 0, 11),
	}
}

// accessRequests fabricates an authentication log, including a run of denials
// on one application so the UI has a real reason to draw attention.
func accessRequests(now time.Time) []map[string]any {
	entry := func(domain, user string, allowed bool, ago time.Duration) map[string]any {
		return map[string]any{
			"action": "login", "allowed": allowed, "app_domain": domain,
			"user_email": user, "connection": "onetimepin",
			"ip_address": "203.0.113.44",
			"created_at": rfc3339(now.Add(-ago)),
		}
	}

	var out []map[string]any
	usage := []struct {
		domain string
		count  int
	}{
		{"git.example.com", 18},
		{"wiki.example.com", 11},
		{"photos.example.com", 7},
		{"books.example.com", 4},
	}
	users := []string{"ada@example.com", "grace@example.com"}
	for _, u := range usage {
		for i := range u.count {
			out = append(out, entry(u.domain, users[i%len(users)], true, time.Duration(i)*37*time.Minute))
		}
	}

	// Someone repeatedly bounced off a policy: the case worth noticing.
	for i := range 5 {
		out = append(out, entry("vault.example.com", "contractor@example.org", false, time.Duration(i)*11*time.Minute))
	}
	out = append(out, entry("vault.example.com", "ada@example.com", true, 2*time.Hour))

	return out
}

// alertPolicies leaves out two tunnels, so they demonstrate the finding for a tunnel Cloudflare would stay quiet about.
func alertPolicies() []map[string]any {
	return []map[string]any{{
		"id": "pol-tunnel-health", "name": "Edge tunnel health",
		"alert_type": "tunnel_health_event", "enabled": true,
		"filters":    map[string]any{"tunnel_id": []string{tunnelEdge, tunnelOffice}},
		"mechanisms": map[string]any{"email": []map[string]any{{"id": "ops@example.com"}}},
	}}
}

func writeResult(w http.ResponseWriter, result any) {
	w.Header().Set("Content-Type", "application/json")
	// Mirrors the quota headers the client records for the status bar.
	w.Header().Set("Ratelimit-Limit", "1200")
	w.Header().Set("Ratelimit-Remaining", "1160")
	_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "errors": []any{}, "result": result})
}

func rfc3339(t time.Time) string { return t.UTC().Format(time.RFC3339) }

func tunnels(now time.Time) []map[string]any {
	conn := func(uuid, colo, origin string, opened time.Time) map[string]any {
		connector := connectorEdge
		switch origin {
		case "198.51.100.42":
			connector = connectorHome
		case "192.0.2.80":
			connector = connectorOffice
		}
		return map[string]any{
			"uuid": uuid, "client_id": connector, "colo_name": colo,
			"origin_ip": origin, "opened_at": rfc3339(opened),
		}
	}

	return []map[string]any{
		{
			"id": tunnelEdge, "name": "edge-frankfurt", "status": "healthy",
			"tun_type": "cfd_tunnel", "config_src": "cloudflare", "remote_config": true,
			"created_at":      rfc3339(now.AddDate(-1, -2, 0)),
			"conns_active_at": rfc3339(now.Add(-19 * 24 * time.Hour)),
			"connections": []map[string]any{
				conn("a1b2c3d4-1111-4a2b-8c3d-000000000001", "FRA", "203.0.113.17", now.Add(-19*24*time.Hour)),
				conn("a1b2c3d4-1111-4a2b-8c3d-000000000002", "FRA", "203.0.113.17", now.Add(-19*24*time.Hour)),
				conn("a1b2c3d4-1111-4a2b-8c3d-000000000003", "AMS", "203.0.113.17", now.Add(-19*24*time.Hour)),
				conn("a1b2c3d4-1111-4a2b-8c3d-000000000004", "AMS", "203.0.113.17", now.Add(-19*24*time.Hour)),
			},
		},
		{
			// Two connections instead of four, and every one of them in the same
			// data center: the low_ha_connections and single_colo findings.
			"id": tunnelHome, "name": "home-lab", "status": "degraded",
			"tun_type": "cfd_tunnel", "config_src": "cloudflare", "remote_config": true,
			"created_at":      rfc3339(now.AddDate(0, -7, 0)),
			"conns_active_at": rfc3339(now.Add(-4 * time.Hour)),
			"connections": []map[string]any{
				conn("a1b2c3d4-2222-4a2b-8c3d-000000000001", "MUC", "198.51.100.42", now.Add(-4*time.Hour)),
				conn("a1b2c3d4-2222-4a2b-8c3d-000000000002", "MUC", "198.51.100.42", now.Add(-4*time.Hour)),
			},
		},
		{
			"id": tunnelLab, "name": "staging", "status": "down",
			"tun_type": "cfd_tunnel", "config_src": "cloudflare", "remote_config": true,
			"created_at":        rfc3339(now.AddDate(0, -2, 0)),
			"conns_inactive_at": rfc3339(now.Add(-95 * time.Minute)),
			"connections":       []map[string]any{},
		},
		{
			"id": tunnelOffice, "name": "office", "status": "healthy",
			"tun_type": "cfd_tunnel", "config_src": "cloudflare", "remote_config": true,
			"created_at":      rfc3339(now.AddDate(0, -5, 0)),
			"conns_active_at": rfc3339(now.Add(-9 * 24 * time.Hour)),
			"connections": []map[string]any{
				conn("a1b2c3d4-3333-4a2b-8c3d-000000000001", "HAM", "192.0.2.80", now.Add(-9*24*time.Hour)),
				conn("a1b2c3d4-3333-4a2b-8c3d-000000000002", "HAM", "192.0.2.80", now.Add(-9*24*time.Hour)),
				conn("a1b2c3d4-3333-4a2b-8c3d-000000000003", "AMS", "192.0.2.80", now.Add(-9*24*time.Hour)),
				conn("a1b2c3d4-3333-4a2b-8c3d-000000000004", "AMS", "192.0.2.80", now.Add(-9*24*time.Hour)),
			},
		},
	}
}

func connectors(tunnelID string, now time.Time) []map[string]any {
	switch tunnelID {
	case tunnelEdge:
		return []map[string]any{{
			"id": connectorEdge, "arch": "linux_amd64", "config_version": 14,
			"version": latestCloudflared, "features": []string{"ha-origin", "quic"},
			"run_at": rfc3339(now.Add(-19 * 24 * time.Hour)),
		}}
	case tunnelHome:
		return []map[string]any{{
			// An old cloudflared: the version_drift finding.
			"id": connectorHome, "arch": "linux_arm64", "config_version": 6,
			"version": "2026.1.2", "features": []string{"ha-origin"},
			"run_at": rfc3339(now.Add(-4 * time.Hour)),
		}}
	case tunnelOffice:
		return []map[string]any{{
			"id": connectorOffice, "arch": "linux_amd64", "config_version": 3,
			"version": latestCloudflared, "features": []string{"ha-origin", "quic"},
			"run_at": rfc3339(now.Add(-9 * 24 * time.Hour)),
		}}
	default:
		return []map[string]any{}
	}
}

func configuration(tunnelID string) map[string]any {
	rule := func(host, service string, extra map[string]any) map[string]any {
		out := map[string]any{"hostname": host, "service": service}
		if extra != nil {
			out["originRequest"] = extra
		}
		return out
	}
	catchAll := map[string]any{"service": "http_status:404"}

	switch tunnelID {
	case tunnelEdge:
		return map[string]any{
			"version": 14, "source": "cloudflare", "tunnel_id": tunnelID,
			"config": map[string]any{"ingress": []map[string]any{
				rule("git.example.com", "http://127.0.0.1:3000", nil),
				rule("wiki.example.com", "http://127.0.0.1:8080", nil),
				rule("mail.example.com", "http://127.0.0.1:1080", nil),
				rule("status.example.com", "http://127.0.0.1:3001", nil),
				// Self-signed origin certificate: the ingress_no_tls_verify finding.
				rule("vault.example.com", "https://127.0.0.1:8200", map[string]any{"noTLSVerify": true}),
				rule("feed.example.com", "http://127.0.0.1:8088", nil),
				rule("ssh.example.com", "ssh://localhost:22", nil),
				catchAll,
			}},
		}
	case tunnelHome:
		return map[string]any{
			"version": 6, "source": "cloudflare", "tunnel_id": tunnelID,
			"config": map[string]any{"ingress": []map[string]any{
				rule("media.example.com", "http://127.0.0.1:8096", nil),
				rule("photos.example.com", "http://127.0.0.1:2342", nil),
				rule("books.example.com", "http://127.0.0.1:8083", nil),
				rule("home.example.com", "http://127.0.0.1:8123", nil),
				// Switched off on purpose, but still in the configuration.
				rule("recipes.example.com", "http://127.0.0.1:9925", nil),
				catchAll,
			}},
		}
	case tunnelOffice:
		return map[string]any{
			"version": 3, "source": "cloudflare", "tunnel_id": tunnelID,
			"config": map[string]any{"ingress": []map[string]any{
				rule("files.example.com", "http://127.0.0.1:8090", nil),
				rule("tickets.example.com", "http://127.0.0.1:8085", nil),
				catchAll,
			}},
		}
	default:
		return map[string]any{
			"version": 2, "source": "cloudflare", "tunnel_id": tunnelID,
			"config": map[string]any{"ingress": []map[string]any{
				rule("preview.example.com", "http://127.0.0.1:4321", nil),
				catchAll,
			}},
		}
	}
}

// latestCloudflared is what the release check would resolve to. Pinning it
// keeps the demo reproducible instead of depending on GitHub.
const latestCloudflared = "2026.7.3"

func accessApps() []map[string]any {
	app := func(id, name string, domains ...string) map[string]any {
		return map[string]any{
			"id": id, "name": name, "domain": domains[0],
			"self_hosted_domains": domains, "type": "self_hosted",
		}
	}
	// media, feed and preview deliberately have no application.
	return []map[string]any{
		app("app-git", "Git", "git.example.com"),
		app("app-wiki", "Wiki", "wiki.example.com"),
		app("app-mail", "Webmail", "mail.example.com"),
		app("app-status", "Status page", "status.example.com"),
		app("app-vault", "Vault", "vault.example.com"),
		app("app-photos", "Photos", "photos.example.com"),
		app("app-books", "Books", "books.example.com"),
		app("app-home", "Home automation", "home.example.com"),
		app("app-files", "Files", "files.example.com"),
		app("app-tickets", "Tickets", "tickets.example.com"),
		app("app-orphan", "Retired service", "old.example.com"),
	}
}

func policies(appID string) []map[string]any {
	token := map[string]any{
		"id": "pol-token-" + appID, "name": "Monitoring", "decision": "non_identity",
		"include": []map[string]any{{"any_valid_service_token": map[string]any{}}},
	}
	people := map[string]any{
		"id": "pol-team-" + appID, "name": "Team", "decision": "allow",
		"include": []map[string]any{{"email_domain": map[string]any{"domain": "example.com"}}},
	}
	if appID == "app-status" {
		// A bypass policy makes the application public to everyone.
		return []map[string]any{{
			"id": "pol-bypass", "name": "Public status page", "decision": "bypass",
			"include": []map[string]any{{"everyone": map[string]any{}}},
		}}
	}
	return []map[string]any{people, token}
}

func serviceTokens(now time.Time) []map[string]any {
	return []map[string]any{
		{
			"id": "tok-monitor", "name": "cftm-monitor", "client_id": DemoClientID,
			"created_at": rfc3339(now.AddDate(0, -1, 0)),
			"expires_at": rfc3339(now.AddDate(1, 0, -1)),
		},
		{
			// Inside the 30-day window: the service_token_expiring finding.
			"id": "tok-ci", "name": "ci-pipeline", "client_id": "5f2a9c1e7b3d.access",
			"created_at": rfc3339(now.AddDate(-1, 0, 11)),
			"expires_at": rfc3339(now.Add(11 * 24 * time.Hour)),
		},
	}
}

// DemoClientID is the Access client ID the demo claims to probe with, so the
// audit page can mark it. There is no matching secret anywhere.
const DemoClientID = "d4e9f0a1c2b3.access"
