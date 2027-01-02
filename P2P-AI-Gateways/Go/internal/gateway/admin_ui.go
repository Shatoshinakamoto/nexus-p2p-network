// admin_ui.go: the operator admin GUI served at GET /admin and the admin-only API routes that
// only the GUI needs (P2P-AI-Gateways/docs/GUI-PLAN.md, docs/features/gateway-admin-gui.md).
//
// Routes (all JSON routes need an admin API key; the static page and its assets hold no data):
//
//	GET  /admin, /admin/app.js, /admin/app.css  the page (strict CSP, no inline code)
//	GET  /v1/admin/jobs                         recent jobs (all replicas with shared state), newest first
//	GET  /v1/admin/audit, /v1/admin/usage/history   audit trail and hourly usage (admin_observe.go)
//	GET  /v1/admin/usage/summary   month totals, daily totals and the tokens-saved ledger (usage_summary.go)
//	GET  /v1/admin/config/schema                every GATEWAY_* setting (type, range) + presets
//	POST /v1/admin/config/validate              run the gateway's own config rules on a
//	                                            proposed setting set; nothing is applied. With
//	                                            "overlay": true the proposal is laid over this
//	                                            gateway's own running environment (desktop app)
//	GET  /v1/admin/agents/runs?limit=           every key's agent runs, newest first (summaries only:
//	                                            no prompt, result or tool arguments; desktop app G-5)
//
// The page also reads routes other files serve (all admin-only, see docs/features/gateway-admin-gui.md):
// /v1/status (with the build info below), /v1/admin/discovery, /v1/admin/scheduler/explain,
// /v1/admin/nodes/state, /v1/admin/nodes/{id}/trust, /v1/admin/models/catalog, /v1/toolkits/stats
// and the federation routes. isAdminPath lists every admin-only path, so adminGuard covers them all.
//
// Trust boundaries: the browser (admin key typed by the operator, kept in page memory only) and
// the request body of /v1/admin/config/validate (untrusted text, allow-listed by key).
//
// Security controls:
//   - Deny by default: adminGuard runs before routing and refuses every /v1/admin/* and
//     /v1/status request that does not carry an admin key, so a route added later cannot be
//     exposed by forgetting its own check (OWASP API5 BFLA, CWE-862, NIST AC-3, AC-6).
//   - Strict page headers: CSP with no inline script or style, no framing, no referrer, no
//     caching (CWE-79, CWE-1021, ASVS V14.4).
//   - The config validator accepts only known GATEWAY_* keys with bounded values, enforces the
//     schema's types and ranges, runs the same parse + rules as start-up, never touches the
//     file system for anything the request names (no TLS file loads, CWE-22/CWE-200) and never
//     echoes submitted values (secrets, CWE-532). The page sends placeholders for secrets, not the
//     secrets. In overlay mode the base is the gateway's own process environment, with its
//     GATEWAY_*_FILE secrets resolved exactly as at start-up; those paths come from the operator's
//     own deployment, never from the request, and no secret is returned.
//
// Dependencies: standard library only.
package gateway

import (
	"embed"
	"fmt"
	"log"
	"math"
	"net/http"
	"os"
	"regexp"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"time"
)

//go:embed assets/admin.html assets/admin.js assets/admin.css
var adminAssets embed.FS

// adminPageCSP is the Content-Security-Policy for the admin page and its assets.
// SECURITY: default-src 'none' plus explicit 'self' for scripts, styles, images and fetch only;
// no 'unsafe-inline', no eval, no framing, no <base> rewrites, no form posts (CWE-79, CWE-1021).
const adminPageCSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; " +
	"base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

// adminPageHeaders are sent with every admin page asset.
var adminPageHeaders = map[string]string{
	"Content-Security-Policy":      adminPageCSP,
	"X-Frame-Options":              "DENY",        // legacy clickjacking guard next to frame-ancestors
	"Cross-Origin-Opener-Policy":   "same-origin", // no window handle for other origins
	"Cross-Origin-Resource-Policy": "same-origin", // other origins cannot embed the assets
	"Permissions-Policy":           "camera=(), microphone=(), geolocation=(), payment=()",
}

// isAdminPath reports whether p is an admin-only API path: /v1/status, everything under
// /v1/admin, the admin-only Ollama-style /api/pull (api_pull.go) and the gateway-wide tool-call
// counters /v1/toolkits/stats (tool_stats.go; per-tool timings are operator data, CWE-200).
func isAdminPath(p string) bool {
	return p == "/v1/status" || p == "/v1/admin" || strings.HasPrefix(p, "/v1/admin/") || p == "/api/pull" || p == "/v1/toolkits/stats"
}

// buildInfo is the release information /v1/status shows admins under gateway.build: the Go
// version and, when the binary was built from a checkout, the VCS revision, commit time and
// whether the tree was modified. It is read once at start.
//
// SECURITY: admin-only (adminGuard); the module path and build settings such as -ldflags or
// the build directory are left out, so no file system paths leak (CWE-200, CWE-209).
var buildInfo = readBuildInfo(debug.ReadBuildInfo)

// readBuildInfo turns the runtime's build info into the gateway.build map. read is a parameter so
// the test can cover a binary without VCS stamps.
func readBuildInfo(read func() (*debug.BuildInfo, bool)) Map {
	out := Map{"version": Version, "go_version": "", "vcs_revision": "", "vcs_time": "", "vcs_modified": false}
	bi, ok := read()
	if !ok || bi == nil {
		return out
	}
	out["go_version"] = bi.GoVersion
	for _, kv := range bi.Settings {
		switch kv.Key {
		case "vcs.revision":
			out["vcs_revision"] = kv.Value
		case "vcs.time":
			out["vcs_time"] = kv.Value
		case "vcs.modified":
			out["vcs_modified"] = kv.Value == "true"
		}
	}
	return out
}

// adminGuard is the deny-by-default check for admin API paths.
//
// It returns nil for paths that are not admin paths (they do their own checks) and for admin
// paths with a valid admin key. Every other admin path request gets 401/403 before routing, so
// unknown admin paths also answer 401 to non-admins and cannot be enumerated.
//
// Security: authorization is decided on the server for every request (NIST AC-3); a failed
// attempt counts toward the per-IP lock-out like any other auth failure (NIST AC-7).
func (g *Gateway) adminGuard(r *http.Request, ip string) *apiErr {
	if !isAdminPath(r.URL.Path) {
		return nil
	}
	// SECURITY: with GATEWAY_ADMIN_ALLOW_CIDRS set, other addresses are refused before the key is checked
	// (NIST AC-3(7), CWE-284). The address is the TCP peer, so a forwarded header cannot fake it.
	if !g.Cfg.adminSourceAllowed(ip) {
		g.metrics.observeAuthFailure()
		return newErr(403, "admin access is not allowed from this address", "forbidden")
	}
	_, e := g.auth(ip, r, true)
	return e
}

// adminUIRoute serves the GUI's routes. handled is false when the request is not one of them.
// Preconditions: adminGuard has already run for this request.
func (g *Gateway) adminUIRoute(w http.ResponseWriter, r *http.Request, ip string) (handled bool, e *apiErr) {
	m, p := r.Method, r.URL.Path
	switch {
	case m == "GET" && (p == "/admin" || p == "/admin/"):
		return true, serveAdminAsset(w, "assets/admin.html", "text/html; charset=utf-8")
	case m == "GET" && p == "/admin/app.js":
		return true, serveAdminAsset(w, "assets/admin.js", "text/javascript; charset=utf-8")
	case m == "GET" && p == "/admin/app.css":
		return true, serveAdminAsset(w, "assets/admin.css", "text/css; charset=utf-8")
	case m == "GET" && p == "/v1/admin/jobs":
		if _, e := g.auth(ip, r, true); e != nil { // SECURITY: second check, defence in depth
			return true, e
		}
		return true, ok(w, g.adminJobs())
	case m == "GET" && p == "/v1/admin/audit":
		if _, e := g.auth(ip, r, true); e != nil {
			return true, e
		}
		events, local := g.auditView(300)
		return true, ok(w, Map{"events": events, "replica_only": local})
	case m == "GET" && p == "/v1/admin/usage/history":
		if _, e := g.auth(ip, r, true); e != nil {
			return true, e
		}
		hours := 168
		if v := r.URL.Query().Get("hours"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > usageHours {
				return true, newErr(400, "hours must be 1..168", "invalid_request")
			}
			hours = n
		}
		return true, ok(w, g.usageHistoryView(hours))
	case m == "GET" && p == "/v1/admin/usage/summary":
		// B4 (usage_summary.go): month totals, a year of daily totals and the tokens-saved ledger for the desktop
		// app's Usage page. SECURITY: admin or observe key (second check, defence in depth); counts only (CWE-200);
		// days is an allow-listed range (CWE-20).
		if _, e := g.auth(ip, r, true); e != nil {
			return true, e
		}
		days := usageSummaryDays
		if v := r.URL.Query().Get("days"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > usageDays {
				return true, newErr(400, "days must be 1..366", "invalid_request")
			}
			days = n
		}
		return true, ok(w, g.usageSummary(days))
	case m == "GET" && p == "/v1/admin/agents/runs":
		// Every key's agent runs for the operator (desktop app G-5). The per-key route
		// GET /v1/agents/runs lists only the caller's own runs, so an admin could not see them.
		// SECURITY: admin only (adminGuard and auth, NIST AC-3); summaries only, never a prompt,
		// result or tool argument (CWE-200); bounded by limit (CWE-400).
		if _, e := g.auth(ip, r, true); e != nil {
			return true, e
		}
		if g.agents == nil {
			return true, newErr(404, "agent runs are not enabled on this gateway", "not_found")
		}
		limit := 100
		if v := r.URL.Query().Get("limit"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > agentAdminListMax {
				return true, newErr(400, fmt.Sprintf("limit must be a whole number from 1 to %d", agentAdminListMax), "invalid_request")
			}
			limit = n
		}
		return true, ok(w, g.agents.adminView(limit))
	case m == "GET" && p == "/v1/admin/config/schema":
		if _, e := g.auth(ip, r, true); e != nil {
			return true, e
		}
		return true, ok(w, Map{"settings": configSchema, "presets": configPresets,
			"choices": configChoices, "words": configWords, "live": configLive, "common": configCommon})
	case m == "POST" && p == "/v1/admin/config/validate":
		if _, e := g.auth(ip, r, true); e != nil {
			return true, e
		}
		b, e := g.readBody(w, r) // SECURITY: bounded by GATEWAY_MAX_BODY_BYTES (CWE-770)
		if e != nil {
			return true, e
		}
		// SECURITY: overlay is opt-in and its base is this process's own environment, never a path
		// or value from the request (CWE-73); a base that cannot be read fails closed (CWE-636).
		var base func(string) string
		if o, _ := b["overlay"].(bool); o {
			get, err := withSecretFiles(os.Getenv)
			if err != nil {
				return true, ok(w, Map{"valid": false, "error": "this gateway's running settings could not be read"})
			}
			base = get
		}
		out, e := validateProposedConfig(b, base)
		if e != nil {
			return true, e
		}
		return true, ok(w, out)
	}
	return false, nil
}

// serveAdminAsset writes one embedded page asset with the strict page headers.
func serveAdminAsset(w http.ResponseWriter, name, ctype string) *apiErr {
	b, err := adminAssets.ReadFile(name)
	if err != nil { // only possible if the binary was built without the asset
		return newErr(500, "internal error", "internal")
	}
	w.Header().Set("Content-Type", ctype)
	send(w, 200, b, adminPageHeaders)
	return nil
}

// adminJobsMax caps GET /v1/admin/jobs (the in-memory job list itself holds at most 500).
const adminJobsMax = 100

// adminJobs lists this replica's most recent jobs, newest first, with the owning key id.
// Jobs started on other replicas are not listed (their status is only readable by id).
func (g *Gateway) adminJobs() Map {
	// With shared state (Redis) the list covers every replica; if Redis cannot answer, fall back to this replica.
	if g.shared != nil {
		if jobs, err := g.shared.ListJobs(adminJobsMax); err == nil {
			running := 0
			for _, j := range jobs {
				if j["state"] == "running" {
					running++
				}
			}
			return Map{"jobs": jobs, "running": running, "replica_only": false}
		} else {
			log.Printf("gateway: shared job list failed (%s); showing this replica only", sanitizeRedisErr(err))
		}
	}
	now := time.Now()
	g.mu.Lock()
	out := make([]Map, 0, adminJobsMax)
	running := 0
	for i := len(g.jobOrder) - 1; i >= 0; i-- {
		j := g.jobs[g.jobOrder[i]]
		if j == nil {
			continue
		}
		if j.State == "running" {
			running++
		}
		if len(out) < adminJobsMax {
			pub := j.pub()
			pub["owner_key_id"] = j.Owner
			age := 0.0
			if !j.Started.IsZero() {
				age = math.Round(now.Sub(j.Started).Seconds()*10) / 10
			}
			pub["age_s"] = age
			out = append(out, pub)
		}
	}
	g.mu.Unlock()
	return Map{"jobs": out, "running": running, "replica_only": true}
}

// ---------------------------------------------------------------- config wizard

// configSetting describes one GATEWAY_* setting for the config wizard.
// Type is one of: string, secret, number, integer, bool, enum, list, json.
// Min/Max (numbers) are wizard ranges: they are at least as strict as start-up validation.
type configSetting struct {
	Key     string   `json:"key"` // without the GATEWAY_ prefix
	Group   string   `json:"group"`
	Type    string   `json:"type"`
	Default string   `json:"default"`
	Min     *float64 `json:"min,omitempty"`
	Max     *float64 `json:"max,omitempty"`
	Options []string `json:"options,omitempty"`
	Help    string   `json:"help"`
}

func fp(f float64) *float64 { return &f }

// configSchema lists every setting ConfigFromEnv reads. TestConfigSchemaMatchesConfig keeps the
// two in step: a setting added to config.go without an entry here fails the test. Group is a
// display label only: the page orders the groups itself (GROUP_ORDER in admin.js, pinned by
// TestAdminPageCatchUp), so an entry may be added anywhere in this list.
var configSchema = []configSetting{
	{"LISTEN", "network", "string", "127.0.0.1:8080", nil, nil, nil, "API listen address host:port. Non-loopback needs TLS."},
	{"ADMIN_ALLOW_CIDRS", "network", "list", "", nil, nil, nil, "Only these client addresses (CIDR blocks or IPs, at most 32) may use the admin API; others get 403. The address is the TCP peer, so behind a reverse proxy it is the proxy. Empty = any address with an admin key."},
	{"ADMIN_HISTORY_FILE", "logging", "string", "", nil, nil, nil, "Keep the admin usage history and audit trail across restarts in this owner-only JSON file (counters and request records only). Empty = in memory only."},
	{"ADMIN_HISTORY_DAYS", "logging", "integer", "30", fp(1), fp(90), nil, "How many days audit events are kept (the usage chart always shows 7 days)."},
	{"ID", "network", "string", "gw-1", nil, nil, nil, "Gateway id shown to nodes and in logs."},
	{"TLS_CERT", "network", "string", "", nil, nil, nil, "Path to the PEM certificate (set with TLS_KEY)."},
	{"TLS_KEY", "network", "string", "", nil, nil, nil, "Path to the PEM private key (owner-only file)."},
	{"ALLOW_INSECURE_HTTP", "network", "bool", "false", nil, nil, nil, "INSECURE, DEV ONLY: plain HTTP off loopback."},
	{"ADMIN_KEY", "secrets", "secret", "", fp(16), nil, nil, "Root admin key, at least 16 characters. Required."},
	{"ENROLL_TOKEN", "secrets", "secret", "", fp(16), nil, nil, "Node enrollment token, at least 16 characters."},
	{"SIGNING_KEY", "secrets", "secret", "", nil, nil, nil, "HMAC key for gateway-to-node requests. Empty = random per start."},
	{"METRICS_TOKEN", "secrets", "secret", "", fp(16), nil, nil, "Bearer token for /metrics. Empty = /metrics is off."},
	{"CLUSTERS", "routing", "string", "edge:0,mid:16,apex:64", nil, nil, nil, "Tiers name:min_vram_gb, strictly ascending."},
	{"APEX_MIN_VRAM_GB", "routing", "number", "", fp(0), fp(4096), nil, "Overrides the last tier's minimum VRAM."},
	{"ROUTING_MODE", "routing", "enum", "climb", nil, nil, []string{"climb", "tiered"}, "climb = one node answers, a higher tier takes over when it fails; tiered = lower tiers write notes for the top tier."},
	{"LICENCE_ATTESTERS", "routing", "list", "", nil, nil, nil, "LIC-7b: comma-separated 40-hex peer ids of your own nodes whose licence report (bound to the catalogue's pinned digest) may fill a model's missing catalogue licence for routing. Empty: reports never route."},
	{"LICENCE_POOLS", "routing", "bool", "false", nil, nil, nil, "LIC-10: leave a model's optional licence-manifest units out instead of refusing it, only on nodes listing licence_pool_v1."},
	{"DISTRIBUTED_MODELS", "routing", "list", "", nil, nil, nil, "Comma-separated models served by the distributed cluster."},
	{"LOCAL_VRAM_GB", "routing", "number", "24", fp(0), fp(4096), nil, "VRAM credited to the local Ollama node."},
	{"OLLAMA_URL", "routing", "string", "", nil, nil, nil, "Local Ollama fallback URL. Forbidden with P2P_ONLY."},
	{"P2P_ONLY", "routing", "bool", "false", nil, nil, nil, "Serve only from network nodes (no Ollama fallback)."},
	{"MODEL_VRAM_GB", "routing", "json", "", nil, nil, nil, `JSON object model -> VRAM GB, e.g. {"llama3:70b":40}.`},
	// Model catalog (models_catalog.go); start-up checks the file and the combination.
	{"MODEL_CATALOG_FILE", "scheduler", "string", "", nil, nil, nil, "Allow-list of models pinned to sha256 digests (not group/other writable). Empty = off."},
	{"MODEL_AUTO_PROVISION", "scheduler", "bool", "false", nil, nil, nil, "Ask an attached node to pull an auto_provision catalog model. Needs MODEL_CATALOG_FILE and NODE_LISTEN."},
	{"COMPRESS_MIN_BYTES", "routing", "integer", "1024", fp(0), fp(1 << 30), nil, "Gzip node requests at or above this size."},
	{"CONTEXT_BUDGET_TOKENS", "routing", "integer", "32768", fp(256), fp(1 << 24), nil, "Context budget for prompt compression."},
	{"MAX_OUTPUT_TOKENS", "limits", "integer", "4096", fp(1), fp(1000000), nil, "Default and cap for the tokens one request may generate."},
	{"IP_RATE_RPS", "limits", "number", "20", fp(0.1), fp(100000), nil, "Requests per second per client IP (pre-auth)."},
	// Client address behind a reverse proxy or tunnel (client_ip.go); the gateway checks the values again at start.
	{"TRUSTED_PROXIES", "limits", "list", "", nil, nil, nil, "Reverse proxies or tunnels (IP or CIDR, at most 32) whose forwarded client address is believed for per-IP limits and logs. Empty: never."},
	{"CLIENT_IP_HEADER", "limits", "enum", "x-forwarded-for", nil, nil, []string{"x-forwarded-for", "cf-connecting-ip", "x-real-ip"}, "Header a trusted proxy puts the client address in (cf-connecting-ip behind a Cloudflare Tunnel)."},
	{"IP_RATE_BURST", "limits", "number", "40", fp(1), fp(100000), nil, "Burst per client IP."},
	{"KEY_RATE_RPS", "limits", "number", "5", fp(0.1), fp(100000), nil, "Requests per second per API key."},
	{"KEY_RATE_BURST", "limits", "number", "10", fp(1), fp(100000), nil, "Burst per API key."},
	{"MAX_CONCURRENT_PER_KEY", "limits", "integer", "4", fp(1), fp(10000), nil, "In-flight requests per key."},
	{"MAX_CONCURRENT_GLOBAL", "limits", "integer", "256", fp(1), fp(100000), nil, "In-flight requests for the gateway."},
	{"AUTH_FAIL_LIMIT", "limits", "integer", "10", fp(1), fp(1000), nil, "Failed auths per IP per minute before lock-out."},
	{"DEFAULT_MONTHLY_TOKENS", "limits", "integer", "1000000", fp(0), fp(1e15), nil, "Monthly token cap for new user keys."},
	{"MAX_BODY_BYTES", "limits", "integer", "4194304", fp(1024), fp(1 << 30), nil, "Largest request body."},
	{"MAX_ATTACHMENT_BYTES", "limits", "integer", "8388608", fp(1024), fp(1 << 30), nil, "Largest uploaded file."},
	{"HEARTBEAT_TIMEOUT_SEC", "nodes", "number", "30", fp(3), fp(3600), nil, "A node is offline after this long without a heartbeat."},
	{"REBALANCE_INTERVAL_SEC", "nodes", "number", "15", fp(1), fp(86400), nil, "Seconds between automatic rebalances."},
	{"NODE_TIMEOUT_SEC", "nodes", "number", "300", fp(1), fp(86400), nil, "Time to wait for a node's response headers."},
	{"ALLOW_PRIVATE_NODES", "nodes", "bool", "true", nil, nil, nil, "Allow HTTP nodes on private addresses (false for public)."},
	{"NODE_PRIVATE_HOSTS", "nodes", "list", "", nil, nil, nil, "Comma-separated host:port of HTTP nodes that may sit on a private address while ALLOW_PRIVATE_NODES is false. Cloud metadata addresses stay closed."},
	{"TIER_PROMPT_CHECK", "routing", "bool", "true", nil, nil, nil, "Tiered mode: drop a lower-tier note that drifts from the original prompt and stop the climb."},
	{"NODE_LISTEN", "nodes", "string", "", nil, nil, nil, "Node attachment listener host:port, e.g. 0.0.0.0:8090."},
	{"NODE_KEY_FILE", "nodes", "string", "", nil, nil, nil, "Private Ed25519 seed file for node commands (0600)."},
	{"NODE_PQ_KEY_FILE", "nodes", "string", "", nil, nil, nil, "Optional private ML-DSA-65 seed file (64 hex chars, 0600) for v2 hybrid PQ NEXUS swarm grants (PRC-F-20, FIPS 204). Must differ from NODE_KEY_FILE."},
	{"NODE_PUBKEY_FILE", "nodes", "string", "", nil, nil, nil, "Where to publish the public key for nodes."},
	{"NODE_ALLOWED_PEERS", "trust", "list", "", nil, nil, nil, "Comma-separated 40-hex peer ids allowed to attach."},
	{"NODE_REQUIRE_APPROVAL", "trust", "bool", "false", nil, nil, nil, "New nodes wait for admin approval before routing."},
	{"NODE_OPEN_ENROLLMENT", "trust", "bool", "false", nil, nil, nil, "Let nodes attach without the enrollment token. They are always public trust and capped (NODE_OPEN_MAX). Set GATEWAY_DISCOVERY_ENROLLMENT=open to match."},
	{"ACCEPT_HOST_RUNNERS", "trust", "bool", "false", nil, nil, nil, "Send code (runs, workspace tools, sessions) to peers that run it on their own computer inside an OS sandbox (isolation host-os, such as TandemForge), not only to container runners."},
	{"ACCEPT_POLICY_ONLY_RUNNERS", "trust", "bool", "false", nil, nil, nil, "INSECURE: also send code to host peers that only check command lists (isolation policy-only, no OS sandbox). Needs ACCEPT_HOST_RUNNERS."},
	{"TOOL_HOST", "trust", "enum", "any", nil, nil, []string{"any", "gateway", "tools-node"}, "Where tools run (project copies, sandbox runs, web, compose): any node with a sandbox, only this gateway's own tools nodes (LOCAL_TOOL_PEERS), or only nodes set to tools. Never below a call's trust level."},
	{"LOCAL_TOOL_PEERS", "trust", "list", "", nil, nil, nil, "Comma-separated 40-hex peer ids of this gateway's own tools nodes (routed at trust private). The volunteer setup fills it for --gateway-sandbox tools-node."},
	{"SANDBOX", "trust", "enum", "off", nil, nil, []string{"off", "local"}, "local: run a built-in tools node inside the gateway that attaches to its own node listener and uses the sandbox runner at SANDBOX_SOCKET (EXPERIMENTAL). Its peer id joins LOCAL_TOOL_PEERS automatically."},
	{"SANDBOX_SOCKET", "trust", "string", "", nil, nil, nil, "Unix socket of the p2psandbox runner for SANDBOX=local (absolute path, at most 99 bytes)."},
	{"SANDBOX_DATA_DIR", "trust", "string", "", nil, nil, nil, "Folder for the built-in node's key and project copies (absolute, owner-only)."},
	{"SANDBOX_NODE_URL", "trust", "string", "", nil, nil, nil, "This gateway's node listener as the built-in node reaches it: https://host:port, or http:// to a loopback address."},
	{"SANDBOX_NODE_CA_FILE", "trust", "string", "", nil, nil, nil, "Optional CA certificate that signed the node listener's certificate (absolute path)."},
	{"NET_ACCEPT_UNCONFINED", "trust", "bool", "false", nil, nil, nil, "INSECURE: also send web tools to a node whose built-in web runner runs without its sandbox (network unconfined). The node must opt in too."},
	{"PUBLIC_HOST_CODE", "trust", "bool", "false", nil, nil, nil, "Let code that came from the public network reach host peers. Needs ACCEPT_HOST_RUNNERS."},
	{"NODE_OPEN_MAX", "trust", "integer", "20", fp(1), fp(1000), nil, "Most open-enrolled nodes at one time."},
	{"NODE_OPEN_PER_ADDRESS_DAY", "trust", "integer", "3", fp(1), fp(1000), nil, "Most new open-enrolled node keys a day from one address (IPv4 /32, IPv6 /64)."},
	{"NODE_OPEN_PER_RANGE_DAY", "trust", "integer", "10", fp(1), fp(10000), nil, "Most new open-enrolled node keys a day from one address range (IPv4 /24, IPv6 /56)."},
	// Reputation of public nodes (reputation.go, rank 9a); the ranges match Config.Validate.
	{"REPUTATION", "trust", "bool", "false", nil, nil, nil, "Score public nodes by their record: new ones get little traffic until they have one, and a bad record is quarantined until an admin clears it. For gateways that take strangers' nodes."},
	{"REPUTATION_HALF_LIFE_DAYS", "trust", "number", "7", fp(0.01), fp(365), nil, "How fast a node's old behaviour fades from its record (its good and bad tallies halve this often)."},
	{"REPUTATION_QUARANTINE", "trust", "number", "0.25", fp(0.01), fp(0.9), nil, "Score (0 to 1, a new node is 0.2) below which a public node with enough record is quarantined."},
	{"REPUTATION_FILE", "trust", "string", "", nil, nil, nil, "Owner-only file that keeps reputation records across restarts. Empty = in memory only."},
	// Output checks of public nodes (output_checks.go, rank 9b); they need REPUTATION.
	{"CANARY_FILE", "trust", "string", "", nil, nil, nil, "Your pool of known-answer prompts (JSON, version 1). Public nodes are sent one now and then; a wrong answer counts against their record. Needs REPUTATION."},
	{"CANARY_EVERY", "trust", "integer", "50", fp(2), fp(10000), nil, "Chance 1 in this many that a request a public node completed is followed by a known-answer check."},
	{"DUPLICATE_SHARE", "trust", "number", "0", fp(0), fp(0.5), nil, "Share of temperature-0 answers from public nodes that are re-run on a trusted or private node and compared; 0 = off. Uses capacity on your trusted nodes. Needs REPUTATION."},
	{"DUPLICATE_MIN_SIMILARITY", "trust", "number", "0.5", fp(0.05), fp(1), nil, "Word overlap (0 to 1) below which the two answers count as a mismatch."},
	// Contributor credits, no money (credits.go, rank 9c); they need REPUTATION and NODE_REQUIRE_APPROVAL.
	{"CREDITS", "trust", "bool", "false", nil, nil, nil, "Tokens an approved node serves become credits for the contributor key named in its approval, after a holding period, if the node passes its checks. Credits only let that key go past its monthly cap; there is no money. Needs REPUTATION and NODE_REQUIRE_APPROVAL. With REDIS_URL the ledger is shared by all replicas in Redis."},
	{"CREDITS_HOLD_DAYS", "trust", "number", "7", fp(0.01), fp(90), nil, "How long served tokens wait before they become credits. A strike against the node in that time voids them."},
	{"CREDITS_SOLVED_BONUS_PCT", "trust", "number", "0", fp(0), fp(50), nil, "Bonus for agent runs that end with passing tests: this percent of the run's model tokens, split 21/63/16 over small-model, top-tier and tools-node contributors. 0 = off. Needs CREDITS."},
	{"CREDITS_NEXUS_SAVED", "trust", "bool", "false", nil, nil, nil, "Also credit prompt tokens a NEXUS node says it saved by packing the prompt, like served tokens. Capped by the request's own size, so one request can never earn more than without it. Off by default. Needs CREDITS."},
	{"CREDITS_FILE", "trust", "string", "", nil, nil, nil, "Owner-only file that keeps the credits ledger across restarts. Empty = in memory only (or in Redis with REDIS_URL; not both)."},
	// Contributor accounts with MFA bound to node keys (contributor_accounts.go, PRC-B-31).
	{"CONTRIBUTOR_ACCOUNTS", "trust", "enum", "off", nil, nil, []string{"off", "on", "require"}, "Let people who signed in with an account and a passkey or authenticator code bind their node keys to that account; a bound node's credits go to the account. require: a public node must be bound before it can be approved. Needs ACCOUNTS_ACCEPT=on and NODE_REQUIRE_APPROVAL."},
	{"CONTRIBUTOR_ACCOUNTS_FILE", "trust", "string", "", nil, nil, nil, "Owner-only file that keeps node-to-account bindings across restarts. Empty = in memory only (or in Redis with REDIS_URL; not both)."},
	{"CONTRIBUTOR_MAX_NODES", "trust", "integer", "8", fp(1), fp(1000), nil, "Most nodes one contributor account may bind here."},
	{"CONTRIBUTOR_TERMS_VERSION", "trust", "string", "", nil, nil, nil, "Version of your contributor terms. Approvals must record it; after you change it, nodes approved under the old terms get no work until approved again. Needs NODE_REQUIRE_APPROVAL."},
	{"NODE_APPROVALS_FILE", "trust", "string", "", nil, nil, nil, "Owner-only file that keeps approvals across restarts."},
	{"NODE_TRUST", "trust", "enum", "trusted", nil, nil, []string{"trusted", "public"}, "Trust level of enrolled nodes; public for an open network."},
	{"DEFAULT_MIN_TRUST", "trust", "enum", "trusted", nil, nil, []string{"private", "trusted", "public"}, "Lowest node level for keys without min_trust."},
	// Scheduler (scheduler.go); the ranges match Config.Validate.
	{"MODEL_IDLE_TTL_SEC", "scheduler", "number", "900", fp(0), fp(7 * 86400), nil, "Unload a model after this long unused (a node keeps its last model); 0 = never."},
	{"NODE_QUARANTINE_SEC", "scheduler", "number", "30", fp(1), fp(86400), nil, "A node that fails 3 requests in a row gets no work for this long."},
	{"NODE_ACK_TIMEOUT_SEC", "scheduler", "number", "5", fp(1), fp(3600), nil, "How long an attached node may take to acknowledge a job a heartbeat carried to it; a node that does not is taken out of routing until its next heartbeat and the job fails over."},
	{"JOB_FAILOVER", "scheduler", "bool", "false", nil, nil, nil, "Move a job whose node was lost while it ran to another node of the same or higher trust and the same model digest; a stream that already sent text ends with job_moved_restart_required."},
	{"JOB_FAILOVER_MAX_MOVES", "scheduler", "integer", "1", fp(0), fp(2), nil, "Moves of a running job per request (with GATEWAY_JOB_FAILOVER=on); 0 = never move."},
	{"JOB_FAILOVER_STALL_SEC", "scheduler", "number", "0", fp(0), fp(3600), nil, "A job whose node sent no event for this long is lost (0 = off, else 1..3600; with GATEWAY_JOB_FAILOVER=on)."},
	{"NODE_MAX_INFLIGHT", "scheduler", "integer", "0", fp(0), fp(100000), nil, "Most requests in flight per node; 0 = no cap."},
	{"KV_CACHE_RATIO", "scheduler", "number", "0.025", fp(0), fp(1), nil, "GB of context memory reserved per 1,000 tokens above the default context, per GB of model; 0 = off."},
	{"DEFAULT_CONTEXT_TOKENS", "scheduler", "integer", "4096", fp(256), fp(131072), nil, "Context the model memory estimates already cover; longer requests reserve more."},
	{"STATE_FILE", "storage", "string", "", nil, nil, nil, "Keys and usage file. Empty = in memory only."},
	{"ATTACHMENT_DIR", "storage", "string", "/data/attachments", nil, nil, nil, "Uploaded file storage."},
	{"WORKSPACE_DIR", "storage", "string", "/data/workspaces", nil, nil, nil, "Agent workspace storage."},
	{"REDIS_URL", "storage", "secret", "", nil, nil, nil, "Shared state for replicas; rediss:// off loopback. May hold a password."},
	{"REDIS_PREFIX", "storage", "string", "p2pgw", nil, nil, nil, "Key namespace in Redis, 1-32 of [A-Za-z0-9_-]."},
	{"REPLICA_RELAY", "storage", "bool", "false", nil, nil, nil, "Replicas phase 2: route nodes attached to the other replicas, jobs relayed through Redis (signed). Needs REDIS_URL and NODE_KEY_FILE."},
	{"UPLOAD_SHARED", "storage", "bool", "false", nil, nil, nil, "Shared upload storage: upload sessions and files on a volume every replica mounts, indexes kept consistent with a Redis lock and version. Needs REDIS_URL."},
	{"NODE_SESSIONS", "storage", "enum", "local", nil, nil, []string{"local", "shared", "failover"}, "shared: pending hellos and node sessions (digests only) in Redis; a node call on another replica is forwarded to the session's replica. failover: shared, plus another replica takes over a stopped replica's node sessions and relayed chat jobs (command queues and job events in Redis). Needs REPLICA_RELAY."},
	{"RELAY_SHARED_VRAM", "storage", "bool", "false", nil, nil, nil, "Attached nodes also take GPU memory reservations in Redis by peer id, so replicas cannot together over-commit them. Needs REPLICA_RELAY."},
	{"RELAY_TRACE_JOIN", "storage", "bool", "false", nil, nil, nil, "Relayed jobs carry the caller's trace context (signed), so the home replica's spans join the trace. Needs REPLICA_RELAY; records only with TRACING=otlp."},
	{"REDIS_MODE", "storage", "enum", "single", nil, nil, []string{"single", "sentinel", "cluster"}, "How REDIS_URL is read: one server, Sentinels (?master_name=) or Cluster seeds (?addr=)."},
	{"UPLOAD_DIR", "uploads", "string", "", nil, nil, nil, "Staging directory for resumable uploads. Empty = <ATTACHMENT_DIR>/staging (same filesystem)."},
	{"UPLOAD_MAX_FILE_BYTES", "uploads", "integer", "1073741824", fp(1), fp(1 << 40), nil, "Largest file one upload session may produce (needs <= 10000 parts)."},
	{"UPLOAD_PART_BYTES", "uploads", "integer", "8388608", fp(64 << 10), fp(64 << 20), nil, "Size of one upload part."},
	{"UPLOAD_SESSION_TTL_SEC", "uploads", "number", "86400", fp(60), fp(7 * 86400), nil, "An unfinished upload session expires after this long."},
	{"UPLOAD_OWNER_QUOTA_BYTES", "uploads", "integer", "10737418240", fp(1), fp(1 << 50), nil, "Stored plus staged bytes per key (at least the max file size)."},
	{"UPLOAD_STAGING_QUOTA_BYTES", "uploads", "integer", "21474836480", fp(1), fp(1 << 50), nil, "Staged bytes across all open sessions (at least the max file size)."},
	{"UPLOAD_MAX_OPEN_SESSIONS", "uploads", "integer", "8", fp(1), fp(10000), nil, "Open upload sessions per key."},
	{"UPLOAD_ALLOWED_EXTENSIONS", "uploads", "list", "", nil, nil, nil, "Comma-separated extensions to allow (narrows the built-in list). Empty = built-in list."},
	{"SCAN_CLAMD_ADDR", "uploads", "string", "", nil, nil, nil, "Malware scanning through clamd: unix:/path or tcp:host:port. Empty = off."},
	{"EXPORT_TTL_SEC", "uploads", "number", "604800", fp(60), fp(30 * 86400), nil, "How long an export ZIP is kept."},
	{"EXPORT_MAX_FILES", "uploads", "integer", "1000", fp(1), fp(10000), nil, "Most files in one export ZIP."},
	{"FILE_RETENTION_SEC", "uploads", "integer", "0", fp(0), fp(315360000), nil, "Keep uploaded files this long; 0 = until deleted, otherwise at least 3600."},
	{"ARTIFACT_RETENTION_SEC", "uploads", "integer", "0", fp(0), fp(315360000), nil, "Keep job outputs this long; 0 = until deleted, otherwise at least 3600."},
	{"WORKSPACE_SYNC", "agents", "bool", "false", nil, nil, nil, "Let project editors copy a workspace onto an attached node (files leave the gateway). Needs NODE_LISTEN."},
	{"WORKSPACE_TOOLS", "agents", "bool", "false", nil, nil, nil, "Let project members run workspace tools on a project's node copy (viewers read, editors write). Needs WORKSPACE_SYNC."},
	{"AGENT_RUNS", "agents", "bool", "false", nil, nil, nil, "Durable agent runs (/v1/agents/runs): a model works on a project for several steps. Tools in a run need WORKSPACE_TOOLS."},
	{"REMOTE_CONTROL", "agents", "bool", "false", nil, nil, nil, "Let a key holder pair a phone or browser (page /remote) that follows their agent runs and answers approvals. Needs AGENT_RUNS and HTTPS."},
	{"EXPERIENCE", "experimental", "bool", "false", nil, nil, nil, "EXPERIMENTAL experience store (ADR-023): records of what worked in Autopilot runs (tool sequences, outcomes per task type, model and environment, admin-written facts), without project text; /v1/experimental/experience."},
	{"EXPERIENCE_MAX_RECORDS", "experimental", "integer", "5000", fp(100), fp(100000), nil, "Most experience records kept; the lowest-evidence ones drop first."},
	{"EXPERIENCE_HINTS", "experimental", "bool", "false", nil, nil, nil, "EXPERIMENTAL: add one fixed line to each Autopilot work run's task naming the tool order of this gateway's own best-supported recipe (and failed pattern) for the same task type, environment and model. Own records only, tool names the run is offered only, no record text. Needs EXPERIENCE. Off keeps prompts unchanged."},
	{"EXPERIENCE_SHARE", "experimental", "bool", "false", nil, nil, nil, "EXPERIMENTAL: send this gateway's own experience records (task type, OS label without image names, model, tool names, counts; no facts, no project text) to its federation hub for the other members. Needs EXPERIENCE and FEDERATION."},
	{"EXPERIENCE_ACCEPT_TRUST", "experimental", "enum", "none", nil, nil, []string{"none", "trusted", "public"}, "EXPERIMENTAL: lowest origin level of experience records from other federation members that this gateway stores (apart from its own). none stores nothing. Needs EXPERIENCE."},
	{"FEDERATION_HUB_EXPERIENCE", "federation", "bool", "false", nil, nil, nil, "EXPERIMENTAL: as a hub, relay experience records between approved members (checked and stamped with their origin; the hub stores none). Needs FEDERATION_HUB."},
	{"SELF_TRAINING", "experimental", "bool", "false", nil, nil, nil, "EXPERIMENTAL idle evaluations (ADR-023): nodes that opted in (self_training in the node file) and report idle get a few short questions with known answers for a loaded model; the gateway grades them and keeps pass counts per model and environment; /v1/experimental/self-training. No model is trained."},
	{"SELF_TRAINING_SCORE_TRUST", "experimental", "enum", "trusted", nil, nil, []string{"private", "trusted", "public"}, "Lowest node trust level that gets idle evaluations. Scores are self-reported, so public is for open test networks only."},
	{"SELF_TRAINING_EVAL_HOURS", "experimental", "integer", "24", fp(1), fp(720), nil, "Least hours between two idle evaluations of the same model in the same environment."},
	{"AUTO_IMPROVE", "experimental", "bool", "false", nil, nil, nil, "EXPERIMENTAL Auto Improve missions (/v1/missions): background model requests that only write proposals for a person to triage. Also needs the project owner's toggle and an explicit start."},
	{"AGENT_TOOL_SHORTLIST", "agents", "integer", "8", fp(0), fp(32), nil, "Most tools an agent run offers per step to a model below 8 billion parameters: the tools already used, suggest_tools, then the best matches for the task. 0 offers all tools. The run's tool policy is unchanged."},
	{"RUN_AFFINITY", "agents", "bool", "true", nil, nil, nil, "Agent runs prefer the node that served their previous step while it is free, so the prompt prefix stays cached. Ordering only."},
	{"EDIT_LINT", "agents", "bool", "true", nil, nil, nil, "After replace_in_file or apply_patch wrote a file, run the read-only checker for its type and return its findings with the edit. Runs only where EXEC allows the caller's key."},
	{"TOOL_OUTPUT_REDUCERS", "agents", "list", "off", nil, nil, nil, "Shorten what run_tests, run_command, run_python and git_status return to the model in agent runs: off, all, or a list of go_test, pytest, git_status, build_log, dedup. Passing-test, progress and repeated lines go; every error and failure line stays."},
	{"AGENT_WRITE_GUARD", "agents", "bool", "true", nil, nil, nil, "For write_file calls of agent runs: write line breaks that arrived as backslash-n as real line breaks when the file type proves it, answer a Python or Go file that cannot parse instead of writing it, and return the checker's findings with the write. Acts before the approval prompt."},
	{"AUTOPILOT", "experimental", "bool", "false", nil, nil, nil, "EXPERIMENTAL Autopilot missions: the gateway runs the owner's acceptance checks in the sandbox and starts agent runs whose writes wait for approval. Needs AGENT_RUNS, WORKSPACE_TOOLS and EXEC, the owner's toggle and an explicit start."},
	{"AUTOPILOT_MODEL_SIZES", "experimental", "string", "", nil, nil, nil, "Optional model sizes in billions of parameters, name=size pairs separated by commas (qwen3-coder:30b=30,my-tune=7). Autopilot sizes its attempt budget by it: models up to 7B get more attempts (up to 9) and 3 doubling retries, larger ones 3 attempts and 1 doubling. Without an entry the size is read from the model name (7b, 14b); an unknown size counts as large."},
	{"AUTOPILOT_ASSIST_MODELS", "experimental", "string", "", nil, nil, nil, "EXPERIMENTAL. Comma list of models a project owner may pick as an Autopilot assist model (for example an Ollama cloud model such as gpt-oss:120b-cloud). The assist model plans every cycle and takes over the agent runs after the first fail-safe retry. A cloud model sends file names, failing test output and file contents it reads to the cloud. Empty = off."},
	{"AUTOPILOT_ASSIST_BY_SCORE", "experimental", "bool", "false", nil, nil, nil, "EXPERIMENTAL. When a new Autopilot mission names no assist model, pick the allow-listed assist model with the best stored scorecard score (GATEWAY_TOOL_SCORES_FILE, written by scripts/toolcall_scorecard.py --save-score) that the key may use and that scores above the mission model. Needs GATEWAY_TOOL_SCORE_MIN above 0 so the scores file is loaded. No stored score = no assist model."},
	{"AUTOPILOT_ASSIST_MAX_CALLS", "experimental", "integer", "40", fp(1), fp(1000), nil, "Most plans and agent runs one Autopilot mission gives its assist model. After that the mission goes on with its own model (event assist_capped), which bounds the cost and the data sent to a cloud model."},
	{"AUTO_IMPROVE_FORMAT", "experimental", "bool", "true", nil, nil, nil, "Auto Improve asks for its proposals with a fixed JSON shape, so a node that supports it (Go and Python nodes with a current Ollama) can only answer with valid proposal JSON. Other nodes ignore it. If the shaped call fails the proposals are asked for once more without it (event proposal_format_fallback)."},
	{"AUTOPILOT_PLAN_FORMAT", "experimental", "bool", "true", nil, nil, nil, "Autopilot asks for its plan with a fixed JSON shape, so a node that supports it (Go and Python nodes with a current Ollama) can only answer with valid plan JSON. Other nodes ignore it. If the shaped call fails the plan is asked for once more without it (event plan_format_fallback)."},
	{"AUTOPILOT_TERSE", "experimental", "bool", "false", nil, nil, nil, "The Autopilot work prompt asks the model for short output: no explanations or repeated code in its replies, one short closing line. The plan prompt stays the default. On CPU most model time is spent writing tokens, so this shortens runs. Off keeps the prompts unchanged."},
	{"AUTOPILOT_AUTO_TEST", "experimental", "bool", "false", nil, nil, nil, "In an Autopilot work run, after a step that changed a file, the gateway runs the mission's tests itself and shows the result to the model, so the model does not spend a call and a reply on it. The call is budgeted and approved like a model call. Needs a tests acceptance check and the run_tests tool."},
	{"AUTOPILOT_PROTECT_TESTS", "experimental", "bool", "false", nil, nil, nil, "Autopilot work runs may not write test files (test_*.py, *_test.go, *.test.js and similar). For goals like \"make the tests pass\" the tests judge the work, so a write to them is refused at once. Leave it off when the goal is to write or fix tests."},
	{"AUTOPILOT_REPO_MAP", "experimental", "bool", "true", nil, nil, nil, "The Autopilot plan prompt lists what the files named in the failing output define (functions, classes and types with their line), so a small model can point at the right place. Names only, at most 8 files. With a cloud assist model these names are sent to the cloud with the file names."},
	{"AUTOPILOT_ROLLBACK", "experimental", "bool", "true", nil, nil, nil, "Autopilot saves a snapshot of the project copy each time its checks reach a new best, and goes back to it when a later attempt makes things worse. Only changes that were already approved are brought back. Needs a node with the workspace snapshot tools; elsewhere it is skipped (event rollback_unavailable)."},
	{"AUTOPILOT_BEST_OF_N", "experimental", "integer", "3", fp(1), fp(4), nil, "For models under 8B parameters: how many agent runs one task may get, each from the best state of the copy, keeping the best. 1 = off. Each extra run costs the same as the first; needs Autopilot rollback."},
	{"AUTOPILOT_AUTO_APPROVE", "experimental", "bool", "false", nil, nil, nil, "EXPERIMENTAL Auto-approve: lets a project owner start an Autopilot mission whose file writes and commands are approved automatically, without a person. The owner still has to choose it per mission. Every auto-approved call is logged and listed in the mission events. Leave off unless the projects are throw-away or fully trusted."},
	{"AUTOPILOT_AUTO_APPROVE_GUARD", "experimental", "bool", "true", nil, nil, nil, "With Auto-approve, changes to protected paths (CI and automation files, version control internals, key and credential files, .env) and content that looks like a password or token are not approved automatically and wait for a person. Turn off only on throw-away test stacks."},
	{"MISSION_MAX_ACTIVE", "experimental", "integer", "2", fp(1), fp(32), nil, "Most missions running at once on this gateway."},
	{"MISSION_MAX_PER_KEY", "experimental", "integer", "1", fp(1), fp(8), nil, "Most missions one key may have running."},
	{"MISSION_MAX_CYCLES", "experimental", "integer", "20", fp(1), fp(1000), nil, "Most cycles one mission runs; a mission can only lower it."},
	{"MISSION_MAX_HOURS", "experimental", "integer", "12", fp(1), fp(720), nil, "Longest wall-clock time of one mission; a mission can only lower it."},
	{"MISSION_MIN_CYCLE_S", "experimental", "integer", "900", fp(60), fp(86400), nil, "Shortest wait between two cycles of a mission."},
	{"MISSION_TOKENS_PER_DAY", "experimental", "integer", "200000", fp(1000), fp(1e9), nil, "Tokens (prompt and completion) all missions of one key may use per UTC day."},
	{"SHELL_SESSIONS", "agents", "bool", "false", nil, nil, nil, "Offer the shell-session toolkit: long-running processes (a server, a REPL) in the sandbox runner of the node holding a project's copy, with process_start, process_read, process_write, process_stop, process_list and session_close. Needs WORKSPACE_TOOLS and EXEC; a session holds that node's runner while it is open (idle limit 300 s)."},
	{"ORCHESTRATION_TOOLS", "agents", "bool", "false", nil, nil, nil, "Experimental: offer the orchestration toolkit (the environments tool, which lists the OS environments, images, languages and toolkits the network offers) to agent runs and MCP sessions. Needs WORKSPACE_TOOLS."},
	{"CONTEXT_POOL", "agents", "bool", "false", nil, nil, nil, "Per-project context pool (/v1/projects/{id}/context): search and outline over a project's text files, and the context-pool tools for runs and MCP. Derived data is stored under WORKSPACE_DIR/context-pool."},
	{"CONTEXT_POOL_SUMMARY_MODEL", "agents", "string", "", nil, nil, nil, "Model that builds context pool summaries when a build request names none. Needs CONTEXT_POOL."},
	{"CONTEXT_POOL_EMBED_MODEL", "agents", "string", "", nil, nil, nil, "Embedding model for context pool chunk vectors when a build asks for embeddings and names none. Needs CONTEXT_POOL."},
	{"CONTEXT_POOL_SIZE", "agents", "enum", "standard", nil, nil, []string{"standard", "large"}, "Context pool size preset. standard = today's limits (64 MiB of text, 20,000 chunks and vectors, 10,000 files per project). large = 100 to 500 MB codebases (512 MiB, 120,000 chunks and vectors, 50,000 files, 3 h builds) for machines with 64 GB+ unified memory. large needs CONTEXT_POOL."},
	{"MCP_ENDPOINT", "agents", "bool", "false", nil, nil, nil, "Remote MCP endpoint (/v1/projects/{id}/mcp) for MCP clients such as Hermes: a project's workspace tools. Needs WORKSPACE_TOOLS."},
	// SECURITY: sandbox tools for MCP clients run code; off by default, each such call waits for an approval.
	{"MCP_EXEC", "agents", "bool", "false", nil, nil, nil, "MCP sessions opened with ?access=exec may call sandbox tools (run_command, run_tests, ...); every call that runs code waits for an approval of the session's key (/v1/projects/{id}/mcp/approvals). Needs MCP_ENDPOINT and EXEC."},
	// Flow files (flow_api.go, ADR-035): the gateway's ceiling; owners and P2P-AI.md can only narrow it.
	{"FLOW_COPY_KINDS", "agents", "list", "universal,linux", nil, nil, nil, "Copy kinds flow runs may use: universal, linux, windows, macos. Add windows and macos only where those sandbox runners exist."},
	{"FLOW_SYNC_METHODS", "agents", "list", "drafts", nil, nil, nil, "Sync methods owners may turn on: drafts, shared-volume, git. shared-volume is still refused for public projects."},
	{"FLOW_DEFAULT_PRESET", "agents", "enum", "universal-first", nil, nil, []string{"universal-first", "os-direct", "universal-only", "matrix-test", "review", "port"}, "Preset for projects without a flow file or an owner choice."},
	// SECURITY: package registries widen the supply-chain surface; off by default.
	{"FLOW_ALLOW_REGISTRIES", "agents", "bool", "false", nil, nil, nil, "Flows may ask for network: registries when the owner allows it too (needs the egress allow-list)."},
	{"FLOW_MAX_STEPS", "agents", "integer", "200", fp(1), fp(1000), nil, "Most model steps any flow may set."},
	{"FLOW_WALL_MINUTES", "agents", "integer", "120", fp(1), fp(1440), nil, "Longest run in minutes any flow may set."},
	{"FLOW_IMAGES", "agents", "list", "", nil, nil, nil, "Signed image names flows may pick, as kind=name,kind=name. Empty = the setup default image only."},
	{"FLOW_WINDOWS_BACKENDS", "agents", "list", "vm,appcontainer,codex-elevated,windows-mxc", nil, nil, nil, "Windows sandbox backends Windows project copies may use, in preference order: vm, appcontainer, codex-elevated, windows-mxc (built-in native sandbox). codex-restricted is never allowed for model work."},
	{"FLOW_LINUX_BACKENDS", "agents", "list", "container,linux-native,codex-linux", nil, nil, nil, "Linux sandbox backends Linux project copies may use, in preference order: container (the container runner), linux-native (built-in native sandbox, no Docker) and codex-linux (the Codex sandbox with the system bubblewrap)."},
	{"LOG_FORMAT", "logging", "enum", "text", nil, nil, []string{"text", "json"}, "Log line format: text or json (one JSON object per line)."},
	{"ACCESS_LOG", "logging", "bool", "true", nil, nil, nil, "One access log line per request (audit record); false turns it off."},
	// Request tracing (tracing.go): opt-in; spans never hold prompts, answers, keys or tokens.
	{"TRACING", "logging", "enum", "off", nil, nil, []string{"off", "otlp"}, "Request traces (OpenTelemetry). otlp sends them to TRACING_ENDPOINT; off records nothing."},
	{"TRACING_ENDPOINT", "logging", "string", "", nil, nil, nil, "OTLP/HTTP collector base URL, e.g. http://jaeger:4318 (/v1/traces is added). Plain http only to this host or a private network."},
	{"TRACING_SAMPLE", "logging", "number", "1", fp(0), fp(1), nil, "Share of requests traced, 0 to 1."},
	{"TRACING_TRUST_PARENT", "logging", "bool", "false", nil, nil, nil, "Join a client's traceparent header (only behind your own front end); false starts a new trace per request."},
	{"TRACING_SERVICE_NAME", "logging", "string", "p2p-ai-gateway", nil, nil, nil, "service.name of this gateway's spans."},
	{"TRACING_HEADERS", "logging", "secret", "", nil, nil, nil, "Name=value pairs sent to the collector (a hosted backend's credential). Use TRACING_HEADERS_FILE."},
	{"PLAN_KEY_FILE", "agents", "string", "", nil, nil, nil, "Ed25519 seed file for signing execution plans (0600). Empty = off. Must differ from NODE_KEY_FILE."},
	{"PLAN_JOURNAL_FILE", "agents", "string", "", nil, nil, nil, "Append-only journal of every signed plan (0600, created if missing) so a restarted gateway still knows its live leases. A corrupt file stops the start. Needs PLAN_KEY_FILE. Empty = no journal."},
	{"NEXUS_PARITY_LIST_FILE", "agents", "string", "", nil, nil, nil, "NEXUS Engine parity pass list (ADR-038 E3). A node's parity-passed models count only when this list confirms them; shown in the status. Empty = off. A bad file stops the start."},
	{"SHARD_DRIFT", "agents", "bool", "true", nil, nil, nil, "Look at every answer of a split model for broken output (empty, control characters, loops); logged and counted, and a strike for a public head node."},
	{"SHARD_SAMPLE_SHARE", "agents", "number", "0", fp(0), fp(0.5), nil, "Share of split-model answers that are computed a second time on the pipeline's check_stages machines and compared; 0 = off. Uses their capacity. Needs SHARDED_PIPELINES_FILE."},
	{"SHARDED_PIPELINES_FILE", "agents", "string", "", nil, nil, nil, "JSON file of split (sharded) models: head node, model digest and stage layers. The gateway signs a one-time plan for each request to the head. Needs PLAN_KEY_FILE. Empty = off."},
	// SECURITY: runs execute code on volunteer peers; off by default (docs/features/sandbox-runner.md).
	{"EXEC_GATEWAY", "agents", "enum", "off", nil, nil, []string{"off", "readonly"}, "readonly = compose files are read in a separate process without files, network or programs, so a bug in the reader cannot reach the gateway. Linux only; the gateway does not start when the system cannot confine it."},
	{"EXEC", "agents", "enum", "off", nil, nil, []string{"off", "admin", "all"}, "POST /v1/runs: jobs in an attached peer's sandbox runner. off = 404, admin = admin key only, all = any key. Needs NODE_LISTEN."},
	{"RUN_MAX_REQUEST_BYTES", "agents", "integer", "12582912", fp(65536), fp(33554432), nil, "Largest POST /v1/runs body."},
	{"RUN_MAX_RESULT_BYTES", "agents", "integer", "25165824", fp(1048576), fp(67108864), nil, "Largest result a peer may return for a run it was sent."},
	{"RUN_MAX_CONCURRENT", "agents", "integer", "4", fp(1), fp(64), nil, "Runs in flight gateway-wide."},
	// B2 client dialects (api_dialects.go): Anthropic Messages and OpenAI Responses on the chat path.
	{"API_DIALECTS", "network", "list", "anthropic,responses", nil, nil, nil, "Extra chat API dialects: anthropic (POST /v1/messages) and/or responses (POST /v1/responses), or none. Same keys, limits and caps as /v1/chat/completions."},
	// ADR-063 offline security labs (labs.go): sandbox-only pentests of the caller's own code, no network.
	{"OFFLINE_LAB", "agents", "enum", "off", nil, nil, []string{"off", "on"}, "POST /v1/labs: sandbox-only pentests of your own code in a no-network lab runner. Needs EXEC on."},
	{"OFFLINE_LAB_ENGINES", "agents", "list", "native", nil, nil, nil, "Lab engines allowed: native and/or artex (comma-separated)."},
	{"OFFLINE_LAB_PUBLIC", "agents", "bool", "false", nil, nil, nil, "Allow labs on or for public-network peers (still container-only)."},
	{"OFFLINE_LAB_MAX_WALL_S", "agents", "integer", "1800", fp(60), fp(3600), nil, "Longest a lab may run."},
	{"OFFLINE_LAB_PER_KEY_DAY", "agents", "integer", "10", fp(1), fp(1000), nil, "Labs per key per day."},
	{"OFFLINE_LAB_APPROVABLE", "agents", "list", "", nil, nil, nil, "Lab tools that need a per-run approval (tools that run against the app on loopback, password audits) which callers may approve in a lab request: tool ids, or all. Empty = none can be approved."},
	{"OFFLINE_LAB_REQUIRE_APPROVAL", "agents", "list", "", nil, nil, nil, "Lab tools that normally run without approval (for example rea, the release-exposure audit) but need a per-run approval on this gateway. Only adds approvals. Also list them in OFFLINE_LAB_APPROVABLE, or they never run."},
	// SECURITY: internet tools read pages through volunteers' web runners; off by default, page text is untrusted
	// data (docs/features/web-fetch.md).
	{"NET_TOOLS", "agents", "enum", "off", nil, nil, []string{"off", "admin", "all"}, "Internet tools (web_fetch, web_browse): an approved node's web runner fetches one public page as text, or opens it in a headless browser. off = not offered, admin = admin keys only, all = any key. Needs NODE_LISTEN and WORKSPACE_TOOLS."},
	{"NET_ALLOWED_HOSTS", "agents", "list", "", nil, nil, nil, "Hosts an agent run may fetch from without asking its owner: exact names, or .domain for a domain with its subdomains (at most 256). Every other host waits for the owner's approval once per run. Empty = every new host asks."},
	{"NET_MAX_TEXT_BYTES", "agents", "integer", "65536", fp(4096), fp(1048576), nil, "Most page text one web_fetch returns; a larger max_chars is lowered to it."},
	// SECURITY: the provider templates of web_search and docs_lookup (net_lookup.go); the caller's words go to that host.
	{"NET_SEARCH_URL", "agents", "string", "", nil, nil, nil, "web_search provider: https address with {query} as a query parameter, e.g. https://html.duckduckgo.com/html/?q={query} or your SearXNG /search?q={query}. Empty = web_search off. The query leaves for that host."},
	{"CONNECTORS", "agents", "enum", "off", nil, nil, []string{"off", "admin", "all"}, "Remote MCP connectors (ADR-058): key holders sign in to operator-listed services with OAuth and the gateway keeps the tokens. off = not offered, admin = admin keys only, all = any key. Needs CONNECTORS_FILE, CONNECTOR_KEY_FILE and CONNECTOR_CALLBACK_URL."},
	{"CONNECTORS_FILE", "agents", "string", "", nil, nil, nil, "Path of the connector allow-list (JSON): only listed remote MCP servers exist. See docs/files/connectors.md."},
	{"CONNECTOR_KEY_FILE", "agents", "string", "", nil, nil, nil, "Path of the 32-byte key that seals stored connector tokens (AES-256-GCM). Keep it owner-only and back it up: without it stored sign-ins are lost."},
	{"CONNECTOR_STORE_FILE", "agents", "string", "", nil, nil, nil, "Path where sealed connector tokens are kept across restarts (owner-only). Empty = memory only."},
	{"CONNECTOR_CALLBACK_URL", "agents", "string", "", nil, nil, nil, "This gateway's public https address of /v1/connectors/oauth/callback, registered as the redirect URI with each service."},
	{"SCHEDULES", "agents", "enum", "off", nil, nil, []string{"off", "admin", "on", "all"}, "Scheduled prompts (ADR-059): the gateway keeps a prompt and runs it at set times, keeping the answers until the chat app collects them. off = not offered, admin = admin keys only, on or all = any key. Needs SCHEDULE_KEY_FILE unless SCHEDULE_PLAIN."},
	{"SCHEDULE_KEY_FILE", "agents", "string", "", nil, nil, nil, "Path of the 32-byte key that seals stored scheduled prompts and answers (AES-256-GCM). Its own key: not the connector or node key. Keep it owner-only and back it up separately from the data."},
	{"SCHEDULE_PLAIN", "agents", "bool", "false", nil, nil, nil, "Store scheduled prompts and answers without sealing them. Not recommended: they are readable on disk and in backups. A warning is logged at every start."},
	{"SCHEDULE_AUTO", "agents", "bool", "false", nil, nil, nil, "Allow scheduled agent runs that change project files unattended, only on projects whose owner turned it on. Every write passes the Autopilot guard; web, connector and command calls are never approved unattended."},
	{"SCHEDULE_MAX_PER_KEY", "agents", "integer", "20", fp(1), fp(200), nil, "Most schedules one key may have."},
	{"SCHEDULE_TOKENS_PER_DAY", "agents", "integer", "200000", fp(1000), fp(1e9), nil, "Tokens (prompt and completion) all scheduled runs of one key may use per UTC day, on top of the key's monthly cap."},
	{"FEEDBACK", "agents", "bool", "false", nil, nil, nil, "Accept thumbs ratings of a key's own finished answers (POST /v1/feedback); admins see totals per model. No prompt, answer, key id or node id is stored; kept 90 days."},
	{"FEEDBACK_COMMENTS", "agents", "bool", "false", nil, nil, nil, "Also keep an optional rating comment of at most 280 characters, redacted (keys, e-mail and IP addresses removed) before storing. Needs FEEDBACK."},
	{"FEEDBACK_REPUTATION", "agents", "bool", "false", nil, nil, nil, "Let down ratings with reason wrong or unsafe from 3 different keys within 7 days add a small bad mark to the public node that served them. Never against trusted or private nodes; never raises a level. Needs FEEDBACK and REPUTATION."},
	{"APPROVAL_WINDOW", "agents", "bool", "false", nil, nil, nil, "Let a project's owner or editors open a 15, 30 or 60 minute approval window: the gateway then approves their own agent runs' workspace writes and the project's check commands itself, with an audit line each. Sensitive paths, web, connector and person-only calls still ask. Needs AGENT_RUNS."},
	{"APPROVAL_WINDOW_ANY_COMMAND", "agents", "bool", "false", nil, nil, nil, "Also offer windows that approve any command in the sandbox, not only the project's checks. Not recommended: model-chosen commands then run unreviewed. Needs APPROVAL_WINDOW."},
	{"APPROVAL_WINDOW_LONG", "agents", "bool", "false", nil, nil, nil, "Also offer 2 and 4 hour approval windows. Needs APPROVAL_WINDOW."},
	{"SPAWN_AGENT", "agents", "bool", "false", nil, nil, nil, "Offer the spawn_agent tool: a run may start up to 4 helper runs for sub-tasks, one level deep, sharing its steps, tool calls and time. Needs AGENT_RUNS."},
	{"NEXUS_RECEIPTS_ADMIN", "agents", "bool", "false", nil, nil, nil, "List recent NEXUS answer receipts (tokens saved, execution mode, prefix hash) to admin keys at /v1/admin/nexus/receipts. Never prompt or answer text or which key asked. Off: each key sees only its own receipts."},
	{"CHAT_MEMORY", "agents", "bool", "false", nil, nil, nil, "Keep each key's chat-app memories on the gateway, sealed with CHAT_MEMORY_KEY_FILE, so they follow the person to other browsers. Off: memories stay in the browser's encrypted vault only. Needs CHAT_MEMORY_KEY_FILE; not with REDIS_URL yet."},
	{"CHAT_MEMORY_KEY_FILE", "agents", "string", "", nil, nil, nil, "Path of the 32-byte key that seals stored chat memories (AES-256-GCM). Its own key: not the schedule, connector or node key. Keep it owner-only and back it up separately from the data."},
	{"MEDIA", "agents", "bool", "false", nil, nil, nil, "Media generation jobs (pictures, speech, music) on nodes whose local NEXUS runtime makes them. Every output must carry a NEXUS provenance mark signed with the node's reported key; it is stored as the key's artifact for 30 days."},
	{"MEDIA_KINDS", "agents", "list", "image,speech", nil, nil, nil, "Media kinds offered: image, speech, music (clips of at most 30 s). Video is not available yet."},
	{"MEDIA_PUBLIC", "agents", "bool", "false", nil, nil, nil, "Let a request choose trust any, so media jobs may run on public volunteer nodes. The gateway prompt check, the signed mark and the file checks always apply there; the app shows a warning first."},
	{"MEDIA_GATE", "agents", "enum", "gateway", nil, nil, []string{"gateway", "node"}, "gateway = the gateway checks every prompt before routing and the node's NEXUS gate checks again; node = skip the gateway check for trusted and private nodes only (public nodes are always checked). The mark and file checks never stop."},
	{"MEDIA_LIKENESS", "agents", "enum", "off", nil, nil, []string{"off", "own"}, "off = voice and likeness jobs are not offered; own = a request with trust own may carry a NEXUS consent id, which the operator's private node's NEXUS install must hold and confirm."},
	{"MEDIA_PER_DAY", "agents", "integer", "50", fp(1), fp(10000), nil, "Media jobs one key may start per UTC day. One job runs at a time per key."},
	{"PAY_QUOTES", "agents", "bool", "false", nil, nil, nil, "Offer gateway-signed x402 price quotes for paid jobs (POST /v1/p2p/pay/quotes). Free use stays the default and needs no wallet. Needs PAY_QUOTE_KEY_FILE and PAY_QUOTES_FILE."},
	{"A10_MARKETPLACE", "agents", "bool", "false", nil, nil, nil, "Enable the opt-in A-10 marketplace catalog, signed provider capacity adverts/reservations, immutable relay deploy previews, and signed usage receipts (/v1/p2p/marketplace/*, /v1/p2p/capacity/*, /v1/p2p/deploy-previews*, /v1/p2p/usage-receipts)."},
	{"DIRECTORY_FILE", "agents", "string", "", nil, nil, nil, "Full path of the file with the measured reach of nodes. Set, it offers API keys the list of providers (GET /v1/p2p/directory). Not possible with REDIS_URL."},
	{"WEB_JOBS", "agents", "bool", "false", nil, nil, nil, "Read, extract, crawl, watch and research web pages through the web runners of nodes (/v1/web). Needs NET_TOOLS and WEB_JOBS_DIR. Not possible with REDIS_URL."},
	{"WEB_JOBS_DIR", "agents", "string", "", nil, nil, nil, "Full path of the folder for web jobs. It holds addresses, questions and page text of API keys for up to 7 days after a job ends."},
	{"WEB_JOBS_MAX_PAGES", "agents", "integer", "200", fp(1), fp(1000), nil, "Most pages of one web job."},
	{"WEB_PAGES_PER_DAY", "agents", "integer", "2000", fp(1), fp(1000000), nil, "Most web pages that one API key can read through /v1/web in a day (UTC)."},
	{"WEB_SITE_PACE_MS", "agents", "integer", "1000", fp(200), fp(60000), nil, "Shortest time between two requests to the same website, over all jobs and nodes, in milliseconds. A longer Crawl-delay of the site wins."},
	{"BUCKETS", "agents", "bool", "false", nil, nil, nil, "Offer encrypted file buckets to API keys (/v1/buckets). Needs BUCKETS_DIR. Not possible with REDIS_URL."},
	{"BUCKETS_DIR", "agents", "string", "", nil, nil, nil, "Full path of the folder for buckets. Its owner.secret opens every file: keep a copy in a safe place. It is also a p2phost home folder: p2phost provider add tells it who keeps copies."},
	{"BUCKETS_PUBLIC", "agents", "bool", "false", nil, nil, nil, "Allow buckets whose files everybody can read by address. Signed links work without it."},
	{"BUCKETS_FILE_MAX_MB", "agents", "integer", "1024", fp(1), fp(100000), nil, "Largest file in a bucket, in MiB."},
	{"BUCKETS_KEY_MAX_GB", "agents", "integer", "5", fp(1), fp(100000), nil, "Storage of one API key in all its buckets, in GiB."},
	{"BUCKETS_MAX_GB", "agents", "integer", "50", fp(1), fp(100000), nil, "Storage of all buckets together, in GiB. 5 GiB of the disk always stay free."},
	{"PAY_QUOTE_KEY_FILE", "agents", "string", "", nil, nil, nil, "Ed25519 seed file that signs price quotes (0600, created if missing). Its own key: must differ from NODE_KEY_FILE, PLAN_KEY_FILE and FEDERATION_KEY_FILE."},
	{"PAY_QUOTES_FILE", "agents", "string", "", nil, nil, nil, "JSON price list: rate_card, gateway_fee_micro_usd (default 0) and accepts (chain, USD-pegged asset, decimals, pay_to). Checked at start; a bad file stops the gateway."},
	{"PAY_QUOTE_TTL", "agents", "integer", "120", fp(30), fp(600), nil, "Seconds a price quote stays valid. Short lifetimes limit replay of an old price."},
	{"PAY_FACILITATOR_URL", "agents", "string", "", nil, nil, nil, "x402 facilitator (https) that verifies and settles payments for paid chat jobs (clients send X-P2P-Pay: paid). Needs PAY_QUOTES and PAY_LEDGER_FILE. Empty = paid jobs off; free use is unchanged."},
	{"PAY_FACILITATOR_TOKEN_FILE", "agents", "string", "", nil, nil, nil, "Optional owner-only file (0600) holding the facilitator's bearer token. Never logged."},
	{"PAY_FEDERATION_PAYOUT", "agents", "enum", "operator", nil, nil, []string{"operator", "member"}, "Who is owed the price of a paid job that a federation member answers. operator: this hub keeps price and fee and settles with members itself. member: the member signs the answer with its federation key and the price is owed to payout key fed-<member id>; the fee stays here. Needs PAY_FACILITATOR_URL."},
	{"PAY_LEDGER_FILE", "agents", "string", "", nil, nil, nil, "Append-only JSON-lines file (0600) of signed payment receipts (settled and refund_due). Every line must verify at start or the gateway stops."},
	{"A2A", "agents", "bool", "false", nil, nil, nil, "Serve the Agent2Agent (A2A) 1.0 protocol as an opt-in door to agent runs: a signed Agent Card at /.well-known/agent-card.json, JSON-RPC at /a2a/v1 and HTTP+JSON at /a2a/rest. Needs AGENT_RUNS, A2A_PUBLIC_URL and A2A_KEY_FILE; refused when NODE_TRUST=public."},
	{"A2A_PUBLIC_URL", "agents", "string", "", nil, nil, nil, "The https base URL that clients reach this gateway at; the Agent Card names it. Never taken from the Host header."},
	{"A2A_KEY_FILE", "agents", "string", "", nil, nil, nil, "Ed25519 seed file that signs the Agent Card (0600, created if missing). Its own key: must differ from every other gateway key."},
	{"A2A_NAME", "agents", "string", "NEXUS P2P gateway", nil, nil, nil, "The Agent Card's name (1-80 printable characters)."},
	{"A2A_DEFAULT_MODEL", "agents", "string", "", nil, nil, nil, "Model for an A2A task whose metadata names none. Empty = the client must name one."},
	{"A2A_DEFAULT_PROJECT", "agents", "string", "", nil, nil, nil, "Project for an A2A task whose metadata names none; the caller must still be a member. Empty = the client must name one."},
	{"A2A_BLOCK_S", "agents", "integer", "60", fp(1), fp(600), nil, "Seconds a blocking SendMessage waits for the task to finish or ask for input before it answers with the task still working."},
	{"A2A_DIRECTORY", "agents", "bool", "false", nil, nil, nil, "Federation A2A agent directory (needs A2A). On a hub: serve /a2a/directory, a list of trusted members' A2A cards signed with this gateway's card key. On a member: publish this gateway's card to its hub."},
	{"A2A_PUSH", "agents", "bool", "false", nil, nil, nil, "A2A push notifications (needs A2A and A2A_PUSH_HOSTS): clients may register a webhook that gets every state change of their task. Deliveries go only to listed hosts, on port 443, at public addresses, without a proxy."},
	{"A2A_PUSH_HOSTS", "agents", "string", "", nil, nil, nil, "Comma-separated webhook host names clients may name (\".example.com\" covers the domain and its subdomains). No IP addresses, no wildcard for everything."},
	{"MEDIA_INTIMATE_RULE", "agents", "enum", "on", nil, nil, []string{"on", "off"}, "on = also refuse intimate-content prompts for pictures. The child-safety rule is always on and has no switch."},
	{"NET_DOCS_URL", "agents", "string", "", nil, nil, nil, "docs_lookup service: https address with {library} and optional {topic}, e.g. https://context7.com/api/v1/{library}?type=txt&topic={topic}. Empty = docs_lookup off. The library and topic leave for that host."},
	{"COMPOSE_TESTS", "agents", "bool", "false", nil, nil, nil, "Offer the compose-test toolkit (compose_up_test): a project's compose file, made safe like compose_check, runs on an approved node's own Docker engine behind its compose broker with no network, one check runs, and everything is removed. An exec tool: EXEC decides which keys may call it and every call in an agent run waits for the owner. Needs NODE_LISTEN, WORKSPACE_TOOLS and EXEC (admin or all); the volunteer runs setup.sh --docker-tests."},
	{"SPACES", "agents", "enum", "off", nil, nil, []string{"off", "admin", "all"}, "Workspaces: off = 404, admin = admin keys only, all = every key. A person opens a container or VM workspace on an approved node, runs any project there, moves files and opens a preview (/v1/spaces). Everything runs behind that node's compose broker; no port of the node is opened. Needs NODE_LISTEN; the volunteer turns workspaces on with setup.sh --spaces."},
	{"SPACES_AGENTS", "agents", "bool", "false", nil, nil, nil, "Let models in agent runs open and use workspaces (toolkit space). Changing calls still need approval. Needs SPACES other than off."},
	{"SPACES_PER_KEY", "agents", "integer", "2", fp(1), fp(16), nil, "Open workspaces one key may have at once."},
	{"SPACES_FILE", "agents", "string", "", nil, nil, nil, "Owner-only file that keeps the list of workspaces across restarts. Empty = in memory only; nodes close workspaces nobody renews."},
	{"SPACES_PREVIEW_LISTEN", "agents", "string", "", nil, nil, nil, "Own listener host:port for previews of web pages that run in a workspace. Empty = no previews. Never the API's address."},
	{"SPACES_PREVIEW_ORIGIN", "agents", "string", "", nil, nil, nil, "Address people open previews at, with a wildcard DNS name behind it, e.g. https://preview.example.org. Use a domain that holds nothing else: strangers' pages run there."},
	// Federation member (federation_member.go, docs/features/federation-member.md). SECURITY: off by
	// default; the token and key are files, never values in this form (CWE-526).
	{"FEDERATION", "federation", "enum", "off", nil, nil, []string{"off", "on"}, "Join a federation hub: it may send this gateway inference requests over an outbound HTTPS link."},
	{"FEDERATION_URL", "federation", "string", "", nil, nil, nil, "The hub's member address, https:// only."},
	{"FEDERATION_HUB_KEYS", "federation", "list", "", nil, nil, nil, "The hub's command public key (64 hex); two, comma-separated, only during a key rotation."},
	{"FEDERATION_TOKEN_FILE", "federation", "string", "", nil, nil, nil, "Owner-only file holding the hub's member enrollment token."},
	{"FEDERATION_KEY_FILE", "federation", "string", "", nil, nil, nil, "The member's Ed25519 seed file (0600), created on first start. Must differ from NODE_KEY_FILE and PLAN_KEY_FILE."},
	{"FEDERATION_CA_FILE", "federation", "string", "", nil, nil, nil, "PEM CA bundle for a hub with a private CA. Empty = system roots."},
	{"FEDERATION_TLS_PIN_SHA256", "federation", "string", "", nil, nil, nil, "SHA-256 of the hub's leaf certificate (64 hex). Empty = no pin."},
	{"FEDERATION_PROXY", "federation", "string", "", nil, nil, nil, "http://host:port of a CONNECT proxy for the hub link only, such as the reach sidecar for a hub behind NAT (ADR-026). Empty = direct."},
	{"FEDERATION_CLIENT_CERT", "federation", "string", "", nil, nil, nil, "Client certificate for mutual TLS with the hub (set with FEDERATION_CLIENT_KEY)."},
	{"FEDERATION_CLIENT_KEY", "federation", "string", "", nil, nil, nil, "Client private key for mutual TLS with the hub (owner-only file)."},
	{"FEDERATION_MAX_CONCURRENT", "federation", "integer", "2", fp(1), fp(256), nil, "Federated requests in flight; at most MAX_CONCURRENT_PER_KEY."},
	{"FEDERATION_MONTHLY_TOKENS", "federation", "integer", "1000000", fp(1), fp(1e15), nil, "Monthly token cap of the internal federation key."},
	{"FEDERATION_MIN_NODE_TRUST", "federation", "enum", "trusted", nil, nil, []string{"private", "trusted", "public"}, "Lowest node level that serves federated requests."},
	{"FEDERATION_MODELS", "federation", "list", "", nil, nil, nil, "Models offered to the federation, comma-separated. Empty = every model."},
	{"FEDERATION_HUB", "federation", "enum", "off", nil, nil, []string{"off", "on"}, "Act as a federation hub: member gateways join it and run its users' requests (docs/features/federation-hub.md)."},
	{"FEDERATION_HUB_LISTEN", "federation", "string", "", nil, nil, nil, "host:port of the hub's member listener (HTTPS only, with TLS_CERT/TLS_KEY)."},
	{"DISCOVERY_ADVERTISE", "discovery", "enum", "off", nil, nil, []string{"off", "on"}, "Publish a signed advertisement to discovery directories and answer /v1/probe (docs/features/discovery-advertise.md)."},
	{"DISCOVERY_DIRECTORIES", "discovery", "list", "", nil, nil, nil, "Directory URLs (https only, 1-8), comma-separated."},
	{"DISCOVERY_KEY_FILE", "discovery", "string", "", nil, nil, nil, "Discovery signing key, created owner-only on first start; must differ from the other key files."},
	{"DISCOVERY_PUBLIC_URL", "discovery", "string", "", nil, nil, nil, "This gateway's public https URL (API and probe)."},
	{"DISCOVERY_ATTACH_URL", "discovery", "string", "", nil, nil, nil, "This gateway's public https URL of the node port."},
	{"DISCOVERY_HUB_URL", "discovery", "string", "", nil, nil, nil, "Public https member address of the open federation hub; makes the advertisement offer the public network. Needs FEDERATION_HUB=on and FEDERATION_HUB_OPEN=true."},
	// ADR-039 M3a (orchestrator.go): the Dev-Orchestrator mode and its lower-only slot caps.
	{"ROLE", "discovery", "enum", "gateway", nil, nil, []string{"gateway", "dev-orchestrator"}, "gateway: a normal gateway. dev-orchestrator: your own private hub that gathers opted-in nodes into capped slots and serves only you; federation, the master gateway, open enrollment and public client access must stay off."},
	{"ORCH_SLOTS_BIG_NEXUS", "discovery", "integer", "10", fp(0), fp(10), nil, "Dev-Orchestrator only: slots for Nexus nodes with 600B+ models or swarm entries (lower only, at most 10)."},
	{"ORCH_SLOTS_BIG_OLLAMA", "discovery", "integer", "5", fp(0), fp(5), nil, "Dev-Orchestrator only: slots for Ollama nodes with 600B+ models (at most 5)."},
	{"ORCH_SLOTS_MEDIUM_NEXUS", "discovery", "integer", "20", fp(0), fp(20), nil, "Dev-Orchestrator only: slots for Nexus nodes with 30B-600B models (at most 20)."},
	{"ORCH_SLOTS_MEDIUM_OLLAMA", "discovery", "integer", "10", fp(0), fp(10), nil, "Dev-Orchestrator only: slots for Ollama nodes with 30B-600B models (at most 10)."},
	{"ORCH_SLOTS_SMALL_NEXUS", "discovery", "integer", "40", fp(0), fp(40), nil, "Dev-Orchestrator only: slots for Nexus nodes with models under 30B (at most 40)."},
	{"ORCH_SLOTS_SMALL_OLLAMA", "discovery", "integer", "20", fp(0), fp(20), nil, "Dev-Orchestrator only: slots for Ollama nodes with models under 30B (at most 20)."},
	{"ORCH_SLOTS_TOOLS", "discovery", "integer", "12", fp(0), fp(12), nil, "Dev-Orchestrator only: tools (sandbox) places in total (at most 12)."},
	{"ORCH_SLOTS_TOOLS_PER_OS", "discovery", "integer", "3", fp(0), fp(3), nil, "Dev-Orchestrator only: tools places for each sandbox OS (Linux, Windows, macOS, universal; at most 3, not more than the total)."},
	{"ORCH_BLOCKS_FILE", "discovery", "string", "", nil, nil, nil, "Dev-Orchestrator only: owner-only file that keeps blocked node keys across restarts (a node that over-claimed its model size stays blocked until you unblock it). Empty = in memory only."},
	{"ORCH_SWARM_COUNT", "discovery", "enum", "members", nil, nil, []string{"members", "head"}, "Dev-Orchestrator only: how NEXUS swarms count in the Nexus places. members = every member is a hub node named in a signed grant; head also allows grantless head-only runs for public-trust requests, whose stage peers come from NEXUS's own peering (only on nodes whose runtime owner allowed it)."},
	{"DISCOVERY_ENROLLMENT", "discovery", "enum", "closed", nil, nil, []string{"closed", "approval", "open"}, "How nodes may join: closed = enrollment token needed; approval = needs GATEWAY_NODE_REQUIRE_APPROVAL; open = needs GATEWAY_NODE_OPEN_ENROLLMENT (no token, public trust only)."},
	{"DISCOVERY_TLS_PIN", "discovery", "enum", "off", nil, nil, []string{"off", "auto"}, "auto = put the fingerprint of this gateway's TLS certificate (TLS_CERT) in the signed advertisement, so nodes that join on their own can check a certificate from your own CA. Needs TLS_CERT."},
	{"DISCOVERY_LAN", "discovery", "enum", "off", nil, nil, []string{"off", "on"}, "on = nodes on this network find this gateway over multicast DNS and join it directly (they check the signed advertisement and the certificate pin). Works with ADVERTISE on, or alone for a LAN-only gateway. Needs DISCOVERY_TLS_PIN=auto."},
	{"DISCOVERY_LAN_IFACE", "discovery", "string", "", nil, nil, nil, "The network interface to answer LAN discovery on; empty = the system's default."},
	{"DISCOVERY_INTERVAL_SEC", "discovery", "integer", "600", fp(60), fp(1800), nil, "Seconds between publications (an advertisement lives one hour)."},
	{"DISCOVERY_REGION", "discovery", "string", "", nil, nil, nil, "Optional coarse region label (32 characters), shown to nodes."},
	{"DISCOVERY_TERMS_URL", "discovery", "string", "", nil, nil, nil, "Optional https URL of your contributor terms."},
	{"DISCOVERY_CONTACT", "discovery", "string", "", nil, nil, nil, "Optional public abuse contact (128 characters)."},
	{"DISCOVERY_REACH_RELAYS", "discovery", "string", "", nil, nil, nil, "ADR-026: 1-4 public https relays that hold this gateway's tunnel (comma separated) when it has no open port; then DISCOVERY_PUBLIC_URL and _ATTACH_URL may be empty. Nodes older than 2026-11-16 refuse such adverts."},
	{"DISCOVERY_REACH_RENDEZVOUS", "discovery", "string", "", nil, nil, nil, "ADR-026: 0-4 public https rendezvous services for hole punching (comma separated); needs DISCOVERY_REACH_RELAYS, or DISCOVERY_REACH_STUN for a rendezvous-only advert."},
	{"DISCOVERY_REACH_STUN", "discovery", "string", "", nil, nil, nil, "ADR-026 rendezvous-only adverts: 0-4 public STUN host:port pairs (comma separated) that nodes use to punch to this gateway. With DISCOVERY_REACH_RENDEZVOUS set and no relays, the advert lists no relay; nodes that cannot punch skip it."},
	{"REACH_RENDEZVOUS", "discovery", "enum", "off", nil, nil, []string{"off", "on"}, "ADR-026: serve the HTTPS rendezvous (/v1/reach/*) so gateways behind NAT can use this public gateway or hub for hole-punch signaling. Needs TLS."},
	{"REACH_RENDEZVOUS_HOST", "discovery", "string", "", nil, nil, nil, "Host name (optional :port) that rendezvous registrations must sign. Empty = the request's Host header."},
	{"SETTINGS_SHARES", "discovery", "enum", "off", nil, nil, []string{"off", "open", "keys"}, "Relay for NEXUS settings share codes (/v1/settings-shares/*): end-to-end encrypted blobs kept in memory up to 30 days. open = no key needed (home/LAN), keys = an API key is needed."},
	{"SETTINGS_SHARES_MAX", "discovery", "integer", "2048", fp(1), fp(100000), nil, "Settings shares kept at once (also capped at 64 MiB in all)."},
	{"SETTINGS_SHARES_DIR", "discovery", "string", "", nil, nil, nil, "Absolute folder that keeps settings shares across restarts (ciphertext and expiry only, owner-only files). Empty = memory only."},
	{"REACH_RENDEZVOUS_MAX", "discovery", "integer", "1024", fp(1), fp(100000), nil, "Rendezvous registrations at once."},
	{"REACH_SERVE", "discovery", "enum", "off", nil, nil, []string{"off", "on"}, "ADR-026 phase 6: run the connectivity agent inside the gateway (relay tunnel, hole punching) instead of a p2preach serve container, so nodes reach a gateway behind NAT by its relay name. Needs TLS and a key file."},
	{"REACH_SERVE_RELAY", "discovery", "string", "", nil, nil, nil, "The one public https relay that holds this gateway's tunnel (usually the first of DISCOVERY_REACH_RELAYS)."},
	{"REACH_SERVE_RENDEZVOUS", "discovery", "list", "", nil, nil, nil, "0-4 https rendezvous services for punch signaling (comma separated); needs REACH_SERVE_PUNCH on."},
	{"REACH_SERVE_KEY_FILE", "discovery", "string", "", nil, nil, nil, "Key the relay name is made from (0600, 64 hex). Empty = DISCOVERY_KEY_FILE, so the relay name matches the advert."},
	{"REACH_SERVE_PUNCH", "discovery", "enum", "on", nil, nil, []string{"on", "off"}, "Offer a direct QUIC path through both NATs after the first relayed connection; the relay stays the fallback."},
	{"REACH_SERVE_PUNCH_BIND", "discovery", "string", ":0", nil, nil, nil, "UDP address of the punch socket (STUN and QUIC)."},
	{"REACH_SERVE_PUNCH_TCP", "discovery", "enum", "off", nil, nil, []string{"off", "on"}, "Also offer the direct path as TLS over TCP on the punch port (for dialers whose network blocks UDP); needs punching."},
	{"REACH_SERVE_PORTMAP", "discovery", "string", "off", nil, nil, nil, "Router port mapping of the punch socket with PCP/NAT-PMP: off, auto, or the router's private IPv4 address. Needs the host's own network."},
	{"REACH_SERVE_STUN", "discovery", "list", "", nil, nil, nil, "0-4 extra STUN servers host:port (their operators see this gateway's address); required without a relay."},
	{"REACH_SERVE_CA_FILE", "discovery", "string", "", nil, nil, nil, "PEM CA bundle for the relay's and rendezvous' TLS (a relay with its own CA). Empty = system roots."},
	{"REACH_SERVE_API", "discovery", "enum", "off", nil, nil, []string{"off", "on"}, "Also let relay dialers reach the API port, not only the node port."},
	{"REACH_SERVE_MAX_CONNS", "discovery", "integer", "64", fp(1), fp(1024), nil, "Forwarded connections at once."},
	{"REACH_SERVE_ALLOW_PRIVATE", "discovery", "enum", "off", nil, nil, []string{"off", "on"}, "Allow a relay or rendezvous on a private or loopback address (LAN relays, tests)."},
	{"REACH_SERVE_TURN", "discovery", "list", "", nil, nil, nil, "0-4 TURN servers you run (turn:HOST[:PORT][?transport=udp|tcp] or turns:HOST[:PORT]) for networks that block UDP. The gateway keeps an allocation on each and offers it as a direct-path candidate. Needs punching and TURN_SECRET_FILE."},
	{"REACH_SERVE_TURN_SECRET_FILE", "discovery", "string", "", nil, nil, nil, "File with your TURN servers' shared secret (coturn static-auth-secret). Short-lived credentials are made from it; the secret never leaves this computer. Not writable by others."},
	{"REACH_SERVE_TURN_TTL", "discovery", "string", "10m", nil, nil, nil, "Lifetime of each TURN credential, 2m to 1h (for example 10m). Allocations are renewed before it ends."},
	{"REACH_SERVE_TURN_CA_FILE", "discovery", "string", "", nil, nil, nil, "PEM CA bundle for turns: servers with their own CA. Empty = system roots."},
	{"REACH_SERVE_TURN_LEND", "discovery", "enum", "off", nil, nil, []string{"off", "on"}, "Lend short-lived TURN credentials to nodes that ask, so nodes on UDP-blocked networks connect with no TURN of their own. Also limit peers on the TURN server (see the TURN guide)."},
	{"REACH_SERVE_TURN_LEND_ALLOW", "discovery", "list", "", nil, nil, nil, "Lend only to nodes whose public address is in these CIDR prefixes. Empty = any node."},
	{"REACH_SERVE_TURN_PEERS", "discovery", "enum", "off", nil, nil, []string{"off", "on"}, "Accept nodes' own TURN relayed addresses without running TURN here (always on with TURN)."},
	{"REACH_SERVE_TURN_PEER_ALLOW", "discovery", "list", "", nil, nil, nil, "Accept nodes' TURN relayed addresses only in these CIDR prefixes. Empty = any public address."},
	// PRC-B-38 (reach_mode.go): the one reach mode switch; a ceiling that only turns reach settings off.
	{"REACH_MODE", "discovery", "enum", "auto", nil, nil, []string{"auto", "public", "off"}, "Reach mode: auto uses the reach settings as configured; public turns off the connectivity agent and the advert's relays (reached at its own address only); off also turns off LAN discovery, the offered relay and the rendezvous."},
	{"REACH_SERVE_DIAL_ALLOW_FILE", "discovery", "string", "", nil, nil, nil, "File of device public keys (base64 Ed25519, one per line, at most 64). When set, only these devices reach this gateway through its relay, which must run in dial allow-list mode; ordinary nodes can no longer dial it there. Punching, rendezvous, TURN and port mapping must be off. Read again when it changes; removed devices are cut off."},
	{"REACH_SERVE_REQUIRE_POST_QUANTUM", "discovery", "enum", "off", nil, nil, []string{"off", "on"}, "Refuse every session through this gateway's relay or its direct path that has no post-quantum key exchange (X25519 with ML-KEM-768). Off: such sessions work and the log names them (key_exchange). On: nodes with an older TLS library can no longer connect that way."},
	{"REACH_RELAY_OFFER", "discovery", "enum", "off", nil, nil, []string{"off", "on"}, "Volunteer relay: carry the relay traffic of gateways behind NAT on its own port (needs a public address or a forwarded TCP+UDP port). Its pinned URL is logged."},
	{"REACH_RELAY_LISTEN", "discovery", "string", ":8444", nil, nil, nil, "TCP (relay) and UDP (STUN) address of the volunteer relay; its own port."},
	{"REACH_RELAY_NAME", "discovery", "string", "", nil, nil, nil, "This relay's public host name or public IP address; the certificate names it."},
	{"REACH_RELAY_PUBLIC_PORT", "discovery", "integer", "0", fp(0), fp(65535), nil, "The port other gateways reach the relay on (a forwarded port); 0 = the listen port."},
	{"REACH_RELAY_STATE_DIR", "discovery", "string", "", nil, nil, nil, "Folder for the relay's self-signed certificate and key (owner-only). Deleting it changes the pinned URL."},
	{"REACH_RELAY_STUN", "discovery", "enum", "on", nil, nil, []string{"on", "off"}, "Also answer STUN on the relay port over UDP (for hole punching)."},
	{"REACH_RELAY_MAX_GATEWAYS", "discovery", "integer", "64", fp(1), fp(10000), nil, "Gateways registered at once."},
	{"REACH_RELAY_DIALS_PER_MIN", "discovery", "integer", "120", fp(1), fp(6000), nil, "Dials per minute per source network."},
	{"REACH_RELAY_ALLOW_IDS_FILE", "discovery", "string", "", nil, nil, nil, "Optional file of gateway ids (40 hex, one per line) allowed to register; empty = any gateway."},
	{"REACH_RELAY_DIAL_ALLOWLIST", "discovery", "enum", "off", nil, nil, []string{"off", "on"}, "Dial allow-list mode of the volunteer relay: a registered node is reachable only by the device keys it lists, everyone else hears offline. Turning it on cuts off nodes that dial through this relay without a device key."},
	{"REACH_RELAY_MAX_PER_SOURCE", "discovery", "integer", "16", fp(1), fp(1000), nil, "Allow-list mode: live sessions at once per source network."},
	{"REACH_RELAY_ROUTE_BYTES_PER_SEC", "discovery", "integer", "8388608", fp(65536), fp(1073741824), nil, "Allow-list mode: bytes per second shared by all sessions of one node."},
	{"ACCOUNTS_ACCEPT", "accounts", "enum", "off", nil, nil, []string{"off", "on"}, "ADR-030: accept universal account sign-ins (5-minute tokens from the account services in ACCOUNTS_HOMES). Needs a unique GATEWAY_ID and ACCOUNTS_KEY."},
	// PRC-B-39 revocation feed for gateways that pin a home without a hub (accounts_feed.go). The key is set as a file.
	{"ACCOUNTS_FEED_POLL_SEC", "accounts", "integer", "30", fp(5), fp(600), nil, "How often to ask each pinned account service for revocations (needs ACCOUNTS_FEED_KEY_FILE)."},
	{"ACCOUNTS_FEED_MAX_STALE_SEC", "accounts", "integer", "600", fp(0), fp(86400), nil, "Refuse a pinned account service's sign-ins when its revocation list has not been read for this long. 0 = never refuse."},
	{"ACCOUNTS_HOMES", "accounts", "list", "", nil, nil, nil, "Account services to trust, comma separated: https://host|<Ed25519 public key, base64url> (at most 8; the key is the x value of the service's /v1/keys)."},
	{"ACCOUNTS_KEY", "accounts", "secret", "", fp(32), nil, nil, "Secret, at least 32 characters, that turns each account into its own user key on this gateway. Keep it the same across restarts and replicas."},
	{"ACCOUNTS_FEED_KEY", "accounts", "secret", "", fp(32), nil, nil, "PRC-B-39: the key this gateway sends to its pinned account services to read their revocations (GET /v1/revocations). The service lists its SHA-256 in ACCOUNTS_GATEWAY_FEED_KEYS_FILE. Must differ from every other key."},
	{"FEDERATION_HUB_ACCOUNTS_HOME", "accounts", "string", "", nil, nil, nil, "Hub only: the account service beside this hub, https://host|<Ed25519 public key>. The hub announces it to members, lists them there, and passes on revocations within seconds. Needs FEDERATION_HUB_ACCOUNTS_KEY."},
	{"FEDERATION_HUB_ACCOUNTS_KEY", "accounts", "secret", "", fp(32), nil, nil, "Hub only: the account service's ACCOUNTS_HUB_KEY (32+ characters), so the hub can list its gateways and read revocations. Set it as a file."},
	{"DISCOVERY_CLIENT_ACCESS", "discovery", "enum", "off", nil, nil, []string{"off", "key", "signup"}, "ADR-028 client side: list this gateway for users (key = people ask you for a key; signup = an open sign-up page). Adds a signed client_access block to the advertisement; parsers older than 2026-11-17 refuse it. Needs DISCOVERY_ADVERTISE=on and DISCOVERY_CLIENT_LOGS_PROMPTS (docs/features/discovery-client-access.md)."},
	{"DISCOVERY_CLIENT_API_URL", "discovery", "string", "", nil, nil, nil, "Public https address users send requests to; default DISCOVERY_PUBLIC_URL."},
	{"DISCOVERY_CLIENT_SIGNUP_URL", "discovery", "string", "", nil, nil, nil, "Public https sign-up page; required for DISCOVERY_CLIENT_ACCESS=signup, refused for key."},
	{"DISCOVERY_CLIENT_FEATURES", "discovery", "list", "chat,openai_api", nil, nil, nil, "What users may use: chat, openai_api, agent_runs (agent_runs needs AGENT_RUNS=true)."},
	{"DISCOVERY_CLIENT_TERMS_URL", "discovery", "string", "", nil, nil, nil, "Optional public https URL of your terms for users."},
	{"DISCOVERY_CLIENT_LOGS_PROMPTS", "discovery", "enum", "", nil, nil, []string{"", "true", "false"}, "Your statement to users: are prompts kept in logs? Required when client access is on."},
	{"DISCOVERY_CLIENT_RETENTION_DAYS", "discovery", "integer", "0", fp(0), fp(3650), nil, "How long logged prompts are kept (days); 0 when prompts are not logged."},
	{"FEDERATION_HUB_KEY_FILE", "federation", "string", "", nil, nil, nil, "Hub command signing key, created owner-only on first start."},
	{"FEDERATION_HUB_PUBKEY_FILE", "federation", "string", "", nil, nil, nil, "Optional file that receives the hub public key for member operators."},
	{"FEDERATION_OPEN", "federation", "bool", "false", nil, nil, nil, "Join an open hub without a token (public network offer). Work runs only on nodes that opted in (serve_public_network). No token file."},
	// ADR-032 phase 2: sharing with the P2P-AI master gateway (opt-out, M1). The wizard only checks the value; the
	// gateway validates it again at start (CWE-20).
	{"MASTER", "federation", "enum", "off", nil, nil, []string{"on", "off"}, "Share with the P2P-AI master gateway (opt in). off: nothing is sent to the master and this gateway is not auto-discoverable through it; STUN still uses public servers, and port forwarding or a relay is needed only when STUN fails."},
	{"MASTER_URL", "federation", "string", "", nil, nil, nil, "The master's https member address; empty uses the one built into the release (none yet: sharing stays dormant)."},
	{"MASTER_HUB_KEYS", "federation", "list", "", nil, nil, nil, "The master's command public key (64 hex; two during a rotation); empty uses the built-in key."},
	{"PUBLIC_OFFER", "federation", "bool", "false", nil, nil, nil, "Pick the open hub from discovery by latency and join it (needs FEDERATION=on, FEDERATION_OPEN=true, PUBLIC_OFFER_DIRECTORIES; no fixed hub URL or keys)."},
	{"PUBLIC_OFFER_DIRECTORIES", "federation", "list", "", nil, nil, nil, "Directory URLs (https only, 1-8) searched for open hubs, comma-separated."},
	{"PUBLIC_OFFER_DENYLIST", "federation", "list", "", nil, nil, nil, "Gateway ids never joined, comma-separated."},
	{"PUBLIC_OFFER_PROBES", "federation", "integer", "3", fp(1), fp(10), nil, "Latency probes per candidate hub (median is used)."},
	{"PUBLIC_OFFER_TOP", "federation", "integer", "3", fp(1), fp(10), nil, "Join one of this many fastest hubs at random, so load spreads."},
	{"FEDERATION_HUB_OPEN", "federation", "bool", "false", nil, nil, nil, "Let member gateways join without a token: auto-approved at public trust, capped (FEDERATION_HUB_OPEN_MAX). Public network consume side."},
	{"FEDERATION_HUB_OPEN_MAX", "federation", "integer", "20", fp(1), fp(1000), nil, "Most open-joined members at one time."},
	{"FEDERATION_HUB_OPEN_CLUSTER", "federation", "string", "volunteers", nil, nil, nil, "Cluster that open-joined members go into (created on first use); none = no cluster."},
	{"FEDERATION_HUB_MEMBERS_FILE", "federation", "string", "", nil, nil, nil, "Enrollment token digests, member approvals and the pseudonym key (owner-only)."},
	{"TOOLCHAIN_MANIFEST_FILE", "agents", "string", "", nil, nil, nil, "Signed toolchain manifest of the official sandbox images (toolchain-manifest.json). Needs TOOLCHAIN_MANIFEST_KEY_FILE. A probed runner whose image digest it lists reaches the level manifest (docs/features/toolchain-manifests.md). Empty = off."},
	{"TOOLCHAIN_MANIFEST_BUNDLE_FILE", "agents", "string", "", nil, nil, nil, "Cosign bundle of the manifest. Empty = the manifest file name with .json replaced by .sigstore.json."},
	{"TOOLCHAIN_MANIFEST_KEY_FILE", "agents", "string", "", nil, nil, nil, "Release public key (cosign.pub, ECDSA P-256) that must verify the manifest. Not writable by group or others."},
	{"RUN_PROBE", "agents", "enum", "on", nil, nil, []string{"on", "off"}, "Probe each runner's claimed toolchains; runs with requirements use only what the probe confirmed (docs/features/probe-jobs.md)."},
}

// configPreset is a named set of values the wizard applies on top of the defaults.
type configPreset struct {
	ID     string            `json:"id"`
	Name   string            `json:"name"`
	Help   string            `json:"help"`
	Values map[string]string `json:"values"`
}

// configPresets are the simplification presets of GUI-PLAN item 4. Secrets are never part of a
// preset: the page generates them in the browser.
var configPresets = []configPreset{
	{"home-lab", "Home lab", "One machine or a trusted LAN. Loopback API, generous limits, nodes on private addresses.",
		map[string]string{"LISTEN": "127.0.0.1:8080", "ROUTING_MODE": "climb", "IP_RATE_RPS": "20", "IP_RATE_BURST": "40",
			"KEY_RATE_RPS": "5", "KEY_RATE_BURST": "10", "MAX_CONCURRENT_PER_KEY": "4", "MAX_CONCURRENT_GLOBAL": "64",
			"AUTH_FAIL_LIMIT": "10", "DEFAULT_MONTHLY_TOKENS": "1000000", "ALLOW_PRIVATE_NODES": "true",
			"NODE_LISTEN": "127.0.0.1:8090", "NODE_KEY_FILE": "/keys/gateway_node_key", "NODE_PUBKEY_FILE": "/keys/gateway_public_key_hex"}},
	{"small-team", "Small team", "A few known users and nodes. TLS on, node approval on, moderate limits.",
		map[string]string{"LISTEN": "0.0.0.0:8443", "TLS_CERT": "/certs/tls.crt", "TLS_KEY": "/certs/tls.key", "ROUTING_MODE": "climb",
			"IP_RATE_RPS": "20", "IP_RATE_BURST": "40", "KEY_RATE_RPS": "5", "KEY_RATE_BURST": "10",
			"MAX_CONCURRENT_PER_KEY": "4", "MAX_CONCURRENT_GLOBAL": "128", "AUTH_FAIL_LIMIT": "10",
			"DEFAULT_MONTHLY_TOKENS": "2000000", "ALLOW_PRIVATE_NODES": "true",
			"NODE_LISTEN": "0.0.0.0:8090", "NODE_KEY_FILE": "/keys/gateway_node_key", "NODE_PUBKEY_FILE": "/keys/gateway_public_key_hex",
			"NODE_REQUIRE_APPROVAL": "true", "NODE_APPROVALS_FILE": "/data/node_approvals.json", "STATE_FILE": "/data/state.json"}},
	{"public", "Public", "Open to the internet. TLS, node approval, no private-address nodes, tight per-key limits, metrics token.",
		map[string]string{"LISTEN": "0.0.0.0:8443", "TLS_CERT": "/certs/tls.crt", "TLS_KEY": "/certs/tls.key", "ROUTING_MODE": "climb",
			"IP_RATE_RPS": "10", "IP_RATE_BURST": "20", "KEY_RATE_RPS": "2", "KEY_RATE_BURST": "4",
			"MAX_CONCURRENT_PER_KEY": "2", "MAX_CONCURRENT_GLOBAL": "256", "AUTH_FAIL_LIMIT": "5",
			"DEFAULT_MONTHLY_TOKENS": "200000", "ALLOW_PRIVATE_NODES": "false",
			"NODE_LISTEN": "0.0.0.0:8090", "NODE_KEY_FILE": "/keys/gateway_node_key", "NODE_PUBKEY_FILE": "/keys/gateway_public_key_hex",
			"NODE_REQUIRE_APPROVAL": "true", "NODE_APPROVALS_FILE": "/data/node_approvals.json", "STATE_FILE": "/data/state.json",
			// Strangers' nodes start public; keys stay on trusted or better unless an admin
			// creates one with min_trust public (docs/features/gateway-trust-levels.md).
			"NODE_TRUST": "public", "DEFAULT_MIN_TRUST": "trusted"}},
}

var (
	configSchemaByKey = func() map[string]configSetting {
		m := map[string]configSetting{}
		for _, s := range configSchema {
			m[s.Key] = s
		}
		return m
	}()
	envKeyRe = regexp.MustCompile(`^GATEWAY_[A-Z0-9_]{1,64}$`)
)

const (
	maxProposedSettings = 1024 // more keys than the gateway reads is never legitimate
	maxProposedValue    = 4096 // longest accepted value (cluster specs and JSON included)
)

// validateProposedConfig checks a proposed setting set without applying it.
//
// Body: {"env": {"GATEWAY_KEY": "value", ...}, "overlay"?: bool}. Empty values mean "use the
// default". base, when not nil, supplies every setting the proposal does not name (overlay mode:
// "would this gateway still start with these changes?"); a proposed key always wins, also when
// its value is empty, so a removal is checked as a removal.
// Returns {"valid": true} or {"valid": false, "error": "<message>", "key": "<GATEWAY_KEY>"}.
// A malformed body (unknown key, wrong JSON type, oversized value) is a 400 error instead.
//
// Security: allow-listed keys and bounded values (CWE-20); the message never includes a
// submitted value (CWE-532); no file system or network access (CWE-22, CWE-918).
func validateProposedConfig(b Map, base func(string) string) (Map, *apiErr) {
	raw, isMap := b["env"].(map[string]any)
	if !isMap {
		return nil, newErr(400, "env must be an object of GATEWAY_* strings", "invalid_request")
	}
	if len(raw) > maxProposedSettings {
		return nil, newErr(400, "too many settings", "invalid_request")
	}
	env := map[string]string{}
	keys := make([]string, 0, len(raw))
	for k, v := range raw {
		s, isStr := v.(string)
		if !envKeyRe.MatchString(k) || !isStr || len(s) > maxProposedValue {
			return nil, newErr(400, "settings must be known GATEWAY_* keys with string values", "invalid_request")
		}
		env[k] = strings.TrimSpace(s)
		keys = append(keys, k)
	}
	sort.Strings(keys) // deterministic: the first failing key is always the same one
	// A key is known when the page describes it or when the gateway's own parser asks for it, with this proposal or
	// with nothing set. The parser is the only complete list; the page's list covers the common settings. A few names are
	// read outside the parser: envReadElsewhere, and the files that secrets may come from (withSecretFiles).
	// SECURITY: still an allow-list (CWE-20); parseEnv reads no files and opens no connection.
	read := map[string]bool{}
	for _, from := range []map[string]string{{}, env} {
		_, _ = parseEnv(func(k string) string { read[k] = true; return from[k] })
	}
	files := ""
	for _, n := range secretFileVars {
		k := "GATEWAY_" + n + "_FILE"
		read[k] = true
		if env[k] != "" {
			files = "; a secret named by a _FILE setting is checked when the gateway starts (files are not read here)"
		}
	}
	for _, k := range keys {
		if _, described := configSchemaByKey[strings.TrimPrefix(k, "GATEWAY_")]; !described && !read[k] && !envReadElsewhere[k] {
			return nil, newErr(400, "unknown setting "+k, "invalid_request")
		}
	}
	// Schema checks first: types and wizard ranges, which are at least as strict as start-up.
	for _, k := range keys {
		v := env[k]
		if v == "" {
			continue
		}
		s, described := configSchemaByKey[strings.TrimPrefix(k, "GATEWAY_")]
		if !described {
			continue // the gateway's own parse and rules below judge it
		}
		if msg := checkSetting(s, v); msg != "" {
			return Map{"valid": false, "key": k, "error": k + " " + msg}, nil
		}
	}
	// Then the gateway's own parse and rules, exactly as at start-up minus the TLS file load.
	c, err := parseEnv(func(k string) string {
		if v, named := env[k]; named || base == nil {
			return v
		}
		return base(k)
	})
	if err == nil {
		err = c.validateRules()
	}
	if err != nil {
		return Map{"valid": false, "error": err.Error() + files}, nil
	}
	out, note := Map{"valid": true}, files
	if c.TLSCert != "" {
		note = "; TLS_CERT and TLS_KEY are checked when the gateway starts (files are not read here)" + files
	}
	if note != "" {
		out["note"] = strings.TrimPrefix(note, "; ")
	}
	return out, nil
}

// checkSetting returns "" when v fits s's type and range, otherwise a short reason.
func checkSetting(s configSetting, v string) string {
	switch s.Type {
	case "number", "integer":
		f, err := strconv.ParseFloat(v, 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return "must be a number"
		}
		if s.Type == "integer" && f != math.Trunc(f) {
			return "must be a whole number"
		}
		if s.Min != nil && f < *s.Min {
			return "must be at least " + strconv.FormatFloat(*s.Min, 'f', -1, 64)
		}
		if s.Max != nil && f > *s.Max {
			return "must be at most " + strconv.FormatFloat(*s.Max, 'f', -1, 64)
		}
	case "bool":
		switch strings.ToLower(v) {
		case "true", "false", "1", "0", "yes", "no", "on", "off":
		default:
			return "must be true or false"
		}
	case "enum":
		for _, o := range s.Options {
			if v == o {
				return ""
			}
		}
		return "must be one of " + strings.Join(s.Options, ", ")
	case "secret":
		if s.Min != nil && float64(len(v)) < *s.Min {
			return "must be at least " + strconv.Itoa(int(*s.Min)) + " characters"
		}
	}
	return ""
}
