// config_choices.go: ready-made values for the config wizard of the admin page (owner goal A-9, row UIX-30: pick instead of
// typing). GET /v1/admin/config/schema returns them beside the settings (admin_ui.go), so the admin page and the desktop
// app offer the same lists.
//
// Three kinds, all of them suggestions:
//   - choices: usual values of one setting, each with a few words on what it means. Sizes, times and token counts are
//     made from the setting's own unit and range, so a new setting gets a list by its name alone.
//   - words: the full set of words a comma-separated setting knows, shown as tick boxes.
//   - live: what kind of name the setting takes (a model, a node key, a project), so the page can list the ones this
//     gateway has right now. The names themselves are not in this answer.
//
// Inputs: none (constants and configSchema). Output: JSON for an admin only (adminGuard runs before the route).
//
// Security controls:
//   - A choice never widens what is accepted: config/validate and start-up check the value as before (CWE-20).
//     TestConfigChoicesPass runs every offered value through the wizard's own check.
//   - No list for a secret (CWE-522, CWE-798): there is no "usual" key or token. The same test refuses one.
//   - Paths are usual places, not files found on this host: nothing is read or listed (CWE-22, CWE-200).
//   - Choices that open the gateway to other computers say so in their words (CISA Secure by Design).
//
// Dependencies: standard library only.
package gateway

import (
	"path/filepath"
	"strconv"
	"strings"
)

// configChoice is one offered value and the words shown beside it (may be empty).
type configChoice struct {
	Value string `json:"value"`
	Label string `json:"label,omitempty"`
}

// cc builds a list from value, label pairs. It panics on an odd count, which can only be a mistake in this file and is
// caught by the first test run (the lists are built when the package loads).
func cc(pairs ...string) []configChoice {
	if len(pairs)%2 != 0 {
		panic("config_choices.go: a value without its label")
	}
	out := make([]configChoice, 0, len(pairs)/2)
	for i := 0; i < len(pairs); i += 2 {
		out = append(out, configChoice{pairs[i], pairs[i+1]})
	}
	return out
}

// configCommon lists the settings the wizard shows first; "All settings" shows the rest.
var configCommon = []string{
	"LISTEN", "ID", "TLS_CERT", "TLS_KEY", "ADMIN_KEY", "ENROLL_TOKEN", "OLLAMA_URL", "ROUTING_MODE", "LOCAL_VRAM_GB",
	"KEY_RATE_RPS", "MAX_CONCURRENT_PER_KEY", "MAX_OUTPUT_TOKENS", "DEFAULT_MONTHLY_TOKENS", "NODE_LISTEN", "NODE_KEY_FILE",
	"NODE_PUBKEY_FILE", "NODE_REQUIRE_APPROVAL", "NODE_APPROVALS_FILE", "NODE_TRUST", "DEFAULT_MIN_TRUST", "STATE_FILE",
	"ATTACHMENT_DIR", "WORKSPACE_DIR",
}

// configWords holds every word a comma-separated setting knows.
var configWords = map[string][]configChoice{
	"API_DIALECTS":          cc("anthropic", "Claude style, /v1/messages", "responses", "OpenAI Responses, /v1/responses"),
	"FLOW_COPY_KINDS":       cc("universal", "", "linux", "", "windows", "needs a Windows runner", "macos", "needs a macOS runner"),
	"FLOW_SYNC_METHODS":     cc("drafts", "", "shared-volume", "", "git", ""),
	"FLOW_LINUX_BACKENDS":   cc("container", "", "linux-native", "", "codex-linux", ""),
	"FLOW_WINDOWS_BACKENDS": cc("vm", "", "appcontainer", "", "codex-elevated", "", "windows-mxc", ""),
	"MEDIA_KINDS":           cc("image", "", "speech", "", "music", "clips of at most 30 seconds"),
	"OFFLINE_LAB_ENGINES":   cc("native", "", "artex", "a separate program"),
}

// configLive says which names of this gateway fit a setting: models, peers (node keys) or projects.
var configLive = map[string]string{
	"DISTRIBUTED_MODELS": "models", "FEDERATION_MODELS": "models", "AUTOPILOT_ASSIST_MODELS": "models",
	"CONTEXT_POOL_SUMMARY_MODEL": "models", "CONTEXT_POOL_EMBED_MODEL": "models", "A2A_DEFAULT_MODEL": "models",
	"LICENCE_ATTESTERS": "peers", "NODE_ALLOWED_PEERS": "peers", "LOCAL_TOOL_PEERS": "peers",
	"A2A_DEFAULT_PROJECT": "projects",
}

// configPaths: the usual place of each file or folder. /data is the gateway's own volume (it writes there), /keys and
// /certs hold key material, /etc/p2p-ai holds files the operator writes, /run/secrets is where Docker and Kubernetes put
// secrets.
var configPaths = map[string]string{
	"ADMIN_HISTORY_FILE": "/data/admin-history.json", "TLS_CERT": "/certs/tls.crt", "TLS_KEY": "/certs/tls.key",
	"MODEL_CATALOG_FILE": "/etc/p2p-ai/models.json", "NODE_KEY_FILE": "/keys/gateway_node_key",
	"NODE_PQ_KEY_FILE": "/keys/gateway_node_pq_key", "NODE_PUBKEY_FILE": "/keys/gateway_public_key_hex",
	"REPUTATION_FILE": "/data/reputation.json", "CANARY_FILE": "/data/canaries.json", "CREDITS_FILE": "/data/credits.json",
	"CONTRIBUTOR_ACCOUNTS_FILE": "/data/contributor-accounts.json", "NODE_APPROVALS_FILE": "/data/node_approvals.json",
	"STATE_FILE": "/data/state.json", "ATTACHMENT_DIR": "/data/attachments", "WORKSPACE_DIR": "/data/workspaces",
	"UPLOAD_DIR": "/data/attachments/staging", "SANDBOX_SOCKET": "/run/p2psandbox/runner.sock",
	"SANDBOX_DATA_DIR": "/data/sandbox-node", "SANDBOX_NODE_CA_FILE": "/sandbox-ca/ca.pem",
	"PLAN_KEY_FILE": "/data/plan-signing.key", "PLAN_JOURNAL_FILE": "/data/plan-journal.jsonl",
	"NEXUS_PARITY_LIST_FILE": "/data/parity-pass-list.json", "SHARDED_PIPELINES_FILE": "/etc/p2p-ai/pipelines.json",
	"CONNECTORS_FILE": "/etc/p2p-ai/connectors.json", "CONNECTOR_KEY_FILE": "/etc/p2p-ai/connector.key",
	"CONNECTOR_STORE_FILE": "/data/connector-store", "SCHEDULE_KEY_FILE": "/etc/p2p-ai/schedule.key",
	"CHAT_MEMORY_KEY_FILE": "/etc/p2p-ai/chat-memory.key", "PAY_QUOTE_KEY_FILE": "/data/pay-quote.key",
	"PAY_QUOTES_FILE": "/etc/p2p-ai/prices.json", "PAY_FACILITATOR_TOKEN_FILE": "/run/secrets/pay_facilitator_token",
	"PAY_LEDGER_FILE": "/data/pay-ledger.jsonl", "A2A_KEY_FILE": "/data/a2a.key",
	"FEDERATION_TOKEN_FILE": "/run/secrets/federation_token", "FEDERATION_KEY_FILE": "/data/fed-member.key",
	"FEDERATION_CA_FILE": "/certs/hub-ca.pem", "FEDERATION_CLIENT_CERT": "/certs/member.crt",
	"FEDERATION_CLIENT_KEY": "/certs/member.key", "FEDERATION_HUB_KEY_FILE": "/data/fed-hub.key",
	"FEDERATION_HUB_PUBKEY_FILE": "/data/fed-hub.pub", "FEDERATION_HUB_MEMBERS_FILE": "/data/fed-members.json",
	"DISCOVERY_KEY_FILE": "/data/discovery.key", "ORCH_BLOCKS_FILE": "/data/orch-blocks.json",
	"SETTINGS_SHARES_DIR": "/data/settings-shares", "REACH_SERVE_KEY_FILE": "/data/reach.key",
	"REACH_SERVE_CA_FILE": "/certs/relay-ca.pem", "REACH_SERVE_DIAL_ALLOW_FILE": "/etc/p2p-ai/dial-allow.txt",
	"REACH_SERVE_TURN_SECRET_FILE": "/run/secrets/turn_secret", "REACH_SERVE_TURN_CA_FILE": "/certs/turn-ca.pem",
	"REACH_RELAY_ALLOW_IDS_FILE": "/etc/p2p-ai/relay-allow.txt", "REACH_RELAY_STATE_DIR": "/data/relay",
	"DIRECTORY_FILE": "/data/provider-directory.json", "WEB_JOBS_DIR": "/data/web-jobs",
	"BUCKETS_DIR": "/data/buckets", "SPACES_FILE": "/data/spaces.json",
	"TOOLCHAIN_MANIFEST_FILE":        "/etc/p2p-ai/toolchain-manifest.json",
	"TOOLCHAIN_MANIFEST_BUNDLE_FILE": "/etc/p2p-ai/toolchain-manifest.sigstore.json",
	"TOOLCHAIN_MANIFEST_KEY_FILE":    "/etc/p2p-ai/cosign.pub",
}

// configFixed: usual values written by hand, for settings whose meaning is not in their unit.
var configFixed = map[string][]configChoice{
	"LISTEN": cc("127.0.0.1:8080", "this computer only", "0.0.0.0:8443", "other computers too, needs TLS_CERT and TLS_KEY"),
	"NODE_LISTEN": cc("127.0.0.1:8090", "nodes on this computer only",
		"0.0.0.0:8090", "nodes on other computers too"),
	"FEDERATION_HUB_LISTEN":  cc("127.0.0.1:8095", "this computer only", "0.0.0.0:8095", "members on other computers, needs TLS"),
	"REACH_RELAY_LISTEN":     cc(":8444", "every address, port 8444", "127.0.0.1:8444", "this computer only"),
	"REACH_SERVE_PUNCH_BIND": cc(":0", "any free port", ":41641", "one fixed port, for a firewall rule"),
	"ID":                     cc("gw-1", "", "home-gateway", "", "office-gateway", "", "lab-gateway", ""),
	"CLUSTERS": cc("edge:0,mid:16,apex:64", "three tiers: any, 16 GB and 64 GB", "small:0,big:24", "two tiers: any and 24 GB",
		"all:0", "one tier for every node", "edge:0,mid:16,large:48,apex:128", "four tiers, up to 128 GB"),
	"OLLAMA_URL": cc("http://127.0.0.1:11434", "Ollama on this computer",
		"http://host.docker.internal:11434", "Ollama on the computer that runs Docker"),
	"LOCAL_VRAM_GB":    cc("8", "8 GB", "12", "12 GB", "16", "16 GB", "24", "24 GB", "32", "32 GB", "48", "48 GB", "96", "96 GB"),
	"APEX_MIN_VRAM_GB": cc("24", "24 GB", "48", "48 GB", "64", "64 GB", "96", "96 GB", "128", "128 GB"),
	"MODEL_VRAM_GB":    cc(`{"llama3:70b":40}`, "an example to edit"),
	"ADMIN_ALLOW_CIDRS": cc("127.0.0.1,::1", "this computer only", "127.0.0.1,::1,192.168.0.0/16", "this computer and a home network",
		"127.0.0.1,::1,10.0.0.0/8", "this computer and a company network"),
	"TRUSTED_PROXIES":   cc("127.0.0.1", "a proxy or tunnel on this computer", "172.16.0.0/12", "a proxy in Docker"),
	"NET_ALLOWED_HOSTS": cc("docs.python.org,pkg.go.dev,docs.rs,developer.mozilla.org", "programming manuals"),
	"NET_SEARCH_URL": cc("https://html.duckduckgo.com/html/?q={query}", "DuckDuckGo",
		"https://searx.example.org/search?q={query}", "your own SearXNG: edit the name"),
	"NET_DOCS_URL":     cc("https://context7.com/api/v1/{library}?type=txt&topic={topic}", "Context7"),
	"TRACING_ENDPOINT": cc("http://127.0.0.1:4318", "a collector on this computer", "http://jaeger:4318", "a container named jaeger"),
	"TRACING_SAMPLE":   cc("1", "every request", "0.1", "one in ten", "0.01", "one in a hundred", "0", "none"),
	"SCAN_CLAMD_ADDR":  cc("unix:/run/clamav/clamd.ctl", "ClamAV on this computer", "tcp:clamav:3310", "a container named clamav"),
	"UPLOAD_ALLOWED_EXTENSIONS": cc("txt,md,csv,json", "plain text only", "txt,md,csv,json,pdf,docx,xlsx,pptx", "text and office files",
		"txt,md,csv,json,png,jpg,jpeg,webp", "text and pictures"),
	"TOOL_OUTPUT_REDUCERS": cc("off", "keep everything", "all", "every reducer", "go_test,pytest,build_log", "tests and builds only",
		"dedup", "repeated lines only"),
	"OFFLINE_LAB_APPROVABLE":    cc("all", "every such tool, each run still asks"),
	"REACH_SERVE_PORTMAP":       cc("off", "", "auto", "ask the router"),
	"REACH_SERVE_TURN_TTL":      cc("5m", "5 minutes", "10m", "10 minutes", "30m", "30 minutes", "1h", "1 hour"),
	"DISCOVERY_REGION":          cc("europe", "", "north-america", "", "south-america", "", "asia", "", "africa", "", "oceania", ""),
	"DISCOVERY_CLIENT_FEATURES": cc("chat,openai_api", "chat and the API", "openai_api", "the API only"),
	// Sizes and times with a rule of their own beside the range: only values that rule takes.
	"FILE_RETENTION_SEC":     cc("0", "until deleted", "86400", "1 day", "604800", "7 days", "2592000", "30 days", "31536000", "1 year"),
	"ARTIFACT_RETENTION_SEC": cc("0", "until deleted", "86400", "1 day", "604800", "7 days", "2592000", "30 days", "31536000", "1 year"),
	"UPLOAD_MAX_FILE_BYTES": cc("16777216", "16 MB", "104857600", "100 MB", "268435456", "256 MB", "1073741824", "1 GB",
		"5368709120", "5 GB", "10737418240", "10 GB"),
	"UPLOAD_OWNER_QUOTA_BYTES": cc("1073741824", "1 GB", "5368709120", "5 GB", "10737418240", "10 GB", "53687091200", "50 GB",
		"107374182400", "100 GB", "1099511627776", "1 TB"),
	"UPLOAD_STAGING_QUOTA_BYTES":  cc("1073741824", "1 GB", "10737418240", "10 GB", "21474836480", "20 GB", "107374182400", "100 GB"),
	"ORCH_SLOTS_TOOLS":            cc("3", "", "6", "", "12", "most"),
	"REPUTATION_QUARANTINE":       cc("0.1", "forgiving", "0.25", "usual", "0.4", "strict"),
	"DUPLICATE_SHARE":             cc("0", "off", "0.01", "1 in 100", "0.05", "1 in 20", "0.1", "1 in 10"),
	"DUPLICATE_MIN_SIMILARITY":    cc("0.3", "forgiving", "0.5", "usual", "0.8", "strict"),
	"CREDITS_SOLVED_BONUS_PCT":    cc("0", "off", "5", "5 percent", "10", "10 percent", "25", "25 percent"),
	"KV_CACHE_RATIO":              cc("0", "off", "0.025", "usual", "0.05", "careful"),
	"NODE_MAX_INFLIGHT":           cc("0", "no cap", "1", "one at a time", "2", "", "4", "", "8", ""),
	"JOB_FAILOVER_MAX_MOVES":      cc("0", "never move", "1", "once", "2", "twice"),
	"JOB_FAILOVER_STALL_SEC":      cc("0", "off", "60", "1 minute", "120", "2 minutes", "300", "5 minutes"),
	"AUTOPILOT_BEST_OF_N":         cc("1", "one run", "2", "", "3", "usual", "4", "most"),
	"REACH_RELAY_PUBLIC_PORT":     cc("0", "the listen port", "443", "the usual https port"),
	"FEDERATION_HUB_OPEN_CLUSTER": cc("volunteers", "", "community", "", "guests", ""),
	"CONTRIBUTOR_TERMS_VERSION":   cc("1.0", "the first version"),
	"A2A_NAME":                    cc("NEXUS P2P gateway", ""),
	"TRACING_SERVICE_NAME":        cc("p2p-ai-gateway", ""),
	"REDIS_PREFIX":                cc("p2pgw", "", "p2pgw-test", "a second gateway group on the same Redis"),
}

// unitChoices are the lists for settings whose name ends in a unit. The first suffix that fits is used; values outside
// the setting's range are left out, so one table serves every setting.
var unitChoices = []struct {
	suffixes []string
	list     []configChoice
}{
	{[]string{"_BYTES", "_BYTES_PER_SEC"}, cc("1024", "1 KB", "65536", "64 KB", "262144", "256 KB", "1048576", "1 MB", "4194304", "4 MB",
		"8388608", "8 MB", "16777216", "16 MB", "33554432", "32 MB", "67108864", "64 MB", "268435456", "256 MB", "1073741824", "1 GB",
		"5368709120", "5 GB", "10737418240", "10 GB", "21474836480", "20 GB", "107374182400", "100 GB", "1099511627776", "1 TB")},
	{[]string{"_SEC", "_S", "_QUOTE_TTL"}, cc("5", "5 seconds", "15", "15 seconds", "30", "30 seconds", "60", "1 minute", "120", "2 minutes",
		"300", "5 minutes", "600", "10 minutes", "900", "15 minutes", "1800", "30 minutes", "3600", "1 hour", "21600", "6 hours",
		"86400", "1 day", "604800", "7 days", "2592000", "30 days", "31536000", "1 year")},
	{[]string{"_MINUTES"}, cc("15", "", "30", "", "60", "1 hour", "120", "2 hours", "240", "4 hours", "480", "8 hours", "1440", "1 day")},
	{[]string{"_HOURS"}, cc("1", "", "4", "", "8", "", "12", "", "24", "1 day", "72", "3 days", "168", "7 days", "720", "30 days")},
	{[]string{"_DAYS"}, cc("1", "", "3", "", "7", "1 week", "14", "2 weeks", "30", "1 month", "60", "2 months", "90", "3 months", "365", "1 year")},
	{[]string{"_MONTHLY_TOKENS", "_TOKENS_PER_DAY"}, cc("0", "none", "100000", "100 thousand", "200000", "200 thousand", "1000000", "1 million",
		"2000000", "2 million", "10000000", "10 million", "100000000", "100 million")},
	{[]string{"_TOKENS"}, cc("1024", "1K", "2048", "2K", "4096", "4K", "8192", "8K", "16384", "16K", "32768", "32K", "65536", "64K", "131072", "128K",
		"262144", "256K")},
	// Counts and rates: everything else that is a number.
	{[]string{""}, cc("1", "", "2", "", "3", "", "5", "", "10", "", "20", "", "40", "", "50", "", "100", "", "250", "", "500", "", "1000", "", "5000", "",
		"10000", "")},
}

// hostPath turns a usual place into a path that this system takes. configPaths are written as the container's paths;
// on Windows "/data/x" is not absolute (it lacks a drive), and settings that must be absolute would refuse the value the
// list offers. The result names the same file: the current drive is added. On Linux and macOS nothing changes.
func hostPath(p string) string {
	if filepath.IsAbs(p) {
		return p
	}
	if abs, err := filepath.Abs(p); err == nil {
		return abs
	}
	return p
}

// choicesFor returns the values offered for one setting, or nil. The default is always in a list, marked as such, so a
// person can go back to it.
//
// Security: a secret, and a setting that is already a fixed list, gets nothing (CWE-522).
func choicesFor(s configSetting) []configChoice {
	if s.Type == "secret" || s.Type == "bool" || s.Type == "enum" {
		return nil
	}
	var from []configChoice
	switch {
	case configFixed[s.Key] != nil:
		from = configFixed[s.Key]
	case configPaths[s.Key] != "":
		from = cc(hostPath(configPaths[s.Key]), "the usual place")
	case s.Type == "integer" || s.Type == "number":
	unit:
		for _, u := range unitChoices {
			for _, suffix := range u.suffixes {
				if strings.HasSuffix(s.Key, suffix) {
					from = u.list
					break unit
				}
			}
		}
	default:
		return nil // an address, a name or a key only its owner knows
	}
	out, hasDefault := make([]configChoice, 0, len(from)+1), false
	for _, c := range from {
		if checkSetting(s, c.Value) != "" { // outside this setting's range
			continue
		}
		// 0 is offered only where 0 is the default or was written for this setting by hand: for the others it may mean "off".
		if c.Value == "0" && s.Default != "0" && configFixed[s.Key] == nil {
			continue
		}
		if c.Value == s.Default {
			hasDefault = true
			c.Label = strings.TrimPrefix(c.Label+", default", ", ")
		}
		out = append(out, c)
	}
	if !hasDefault && s.Default != "" {
		out = append([]configChoice{{s.Default, "default"}}, out...)
		if s.Type == "integer" || s.Type == "number" {
			sortChoices(out)
		}
	}
	return out
}

// sortChoices puts numbers in rising order (an insertion sort: a list has at most 17 entries).
func sortChoices(l []configChoice) {
	num := func(c configChoice) float64 { f, _ := strconv.ParseFloat(c.Value, 64); return f }
	for i := 1; i < len(l); i++ {
		for j := i; j > 0 && num(l[j]) < num(l[j-1]); j-- {
			l[j], l[j-1] = l[j-1], l[j]
		}
	}
}

// configChoices is every list by setting, built once from the schema.
var configChoices = func() map[string][]configChoice {
	m := map[string][]configChoice{}
	for _, s := range configSchema {
		if l := choicesFor(s); len(l) > 0 && configWords[s.Key] == nil {
			m[s.Key] = l
		}
	}
	return m
}()
