// supervise.go -- pure helpers the ARTEX lab driver (cmd/p2plab-artex) uses to launch ARTEX in the
// sealed, no-network, degraded configuration (ADR-063 section 8.3.3). The process launching itself
// lives in the command; these helpers (setup-token parsing, the hardened environment assembly) are
// kept here so they can be unit-tested without a real ARTEX.
//
// Security: ArtexEnv turns off every ARTEX feature that reaches the network or the Docker socket and
// points ARTEX only at the loopback inference bridge (CWE-918, NIST SC-7, AC-4). The setup token is
// read from ARTEX's own stderr (it mints one per run) and is never logged by the driver (CWE-532).
package labartex

import (
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// setupTokenRe matches the line ARTEX prints to stderr when no admin password is set:
//
//	... [auth] no admin password is set. Setup token for the /setup page: <32 hex>
//
// RE2, linear time (CWE-1333).
var setupTokenRe = regexp.MustCompile(`Setup token for the /setup page:\s*([0-9a-fA-F]{8,64})`)

// ParseSetupToken returns the setup token from an ARTEX stderr line, or "" if the line has none.
func ParseSetupToken(line string) string {
	m := setupTokenRe.FindStringSubmatch(line)
	if len(m) == 2 {
		return m[1]
	}
	return ""
}

// ArtexEnvInput is what ArtexEnv needs to build the sealed environment.
type ArtexEnvInput struct {
	Addr        string // ARTEX HTTP listen addr, always loopback, e.g. 127.0.0.1:8787
	BridgeURL   string // the broker->OpenAI bridge base URL, e.g. http://127.0.0.1:34567/v1
	BridgeToken string // bearer token the bridge requires
	Model       string // model label to report to ARTEX
	PGSocketDir string // directory of the local PostgreSQL unix socket (no TCP)
	PGDBName    string // database name
	PGUser      string // database role, the superuser initdb created (not the OS user)
	PGPassword  string // password for PGUser (scram-sha-256); empty only for a legacy trust setup
	StateDir    string // writable folder for ARTEX's key and skill folders, outside its data folder
	// AllowUnisolated, when true, sets ARTEX_ALLOW_UNISOLATED=1 so ARTEX runs without its own
	// root-based agent isolation (mode "B"). SECURITY-WARNING: this is a DEVELOPER-ONLY local-test
	// path. ARTEX labels it development-only; its in-process agents can then read ARTEX's own keys and
	// database inside the container. It is NEVER set from a gateway job or the public-network build —
	// only by a developer running the lab manually on their own machine (see cmd/p2plab-artex). The
	// core no-network seal + egress canaries still apply, so nothing can leave the sealed container.
	AllowUnisolated bool
}

// ArtexEnv returns the environment variables for the ARTEX process in the lab. SECURITY: this is the
// whole hardening surface — every value that disables a networked/Docker feature is set here, so a
// review of this one function shows the lab ARTEX can only reach the loopback bridge and the local
// socketed PostgreSQL.
func ArtexEnv(in ArtexEnvInput) []string {
	// A libpq DSN over the unix socket only (host=<dir>): no TCP, so ARTEX's DB never touches the
	// network even on loopback.
	// The role is named explicitly: without it the client uses the OS user, which has no role here.
	// SECURITY: the password is carried in the DSN userinfo. It authenticates to a scram-sha-256 role
	// (CWE-306); because the socket is unix-only and the DSN stays in ARTEX's own env, it is not
	// exposed on the network or the argv. userinfo is percent-encoded so a password byte cannot break
	// the DSN grammar (CWE-88). The whole DSN (including the secret) is never logged by the driver.
	dsn := "postgres://" + url.PathEscape(in.PGUser)
	if in.PGPassword != "" {
		dsn += ":" + url.PathEscape(in.PGPassword)
	}
	dsn += "@/" + in.PGDBName + "?host=" + in.PGSocketDir + "&sslmode=disable"
	env := []string{
		// Degraded single-process mode: no artex-runner, so no per-task worker container and no
		// Docker socket. Safe ONLY because the lab container has no egress + the canaries (section 8.3).
		"ARTEX_SANDBOX=off",
		// Inference goes only to the loopback bridge, as an OpenAI-compatible endpoint.
		"ARTEX_LLM_PROVIDER=openai",
		"ARTEX_LLM_BASE_URL=" + in.BridgeURL,
		// ARTEX's openai provider reads its key from OPENAI_API_KEY only (agent/provider.go FromEnv);
		// with no key it starts without any model. This is the per-run bridge token, not a real key.
		"OPENAI_API_KEY=" + in.BridgeToken,
		"ARTEX_LLM_MODEL=" + in.Model,
		// Allow the private loopback endpoint explicitly (ARTEX blocks private/loopback by default).
		"ARTEX_LLM_PRIVATE_ENDPOINTS=" + loopbackHostPort(in.BridgeURL),
		// The chat-only broker cannot stream; make ARTEX use non-streamed calls.
		"ARTEX_LLM_STREAM=false",
		// No outbound update check.
		"ARTEX_UPDATE_CHECK=0",
		// Local, socketed PostgreSQL only.
		"ARTEX_PG_DSN=" + dsn,
		// These default to the folder of the ARTEX binary, which is root-owned and read-only here.
		// SECURITY: the signing keys stay outside ARTEX's browsable data folder (CWE-552).
		"ARTEX_JWT_KEY_DIR=" + in.StateDir + "/keys",
		"ARTEX_SKILL_DIR=" + in.StateDir + "/skills",
		// Loopback HTTP listener; the traffic-recording proxy is disabled by the driver's -proxy "".
		"ARTEX_ADDR=" + in.Addr,
	}
	// Mode B (developer local test only): turn off ARTEX's own root-based agent isolation. Default A
	// never sets this, so ARTEX keeps its isolation and the lab provides the privileges it needs.
	// SECURITY-WARNING: dev-only; the sealed no-network container is the sole backstop here.
	if in.AllowUnisolated {
		env = append(env, "ARTEX_ALLOW_UNISOLATED=1")
	}
	return env
}

// loopbackHostPort extracts host:port from a base URL like http://127.0.0.1:34567/v1 for
// ARTEX_LLM_PRIVATE_ENDPOINTS. Falls back to 127.0.0.1 if it cannot parse.
func loopbackHostPort(baseURL string) string {
	s := baseURL
	s = strings.TrimPrefix(s, "http://")
	s = strings.TrimPrefix(s, "https://")
	if i := strings.IndexByte(s, '/'); i >= 0 {
		s = s[:i]
	}
	if s == "" {
		return "127.0.0.1"
	}
	return s
}

// LoopbackURL builds http://127.0.0.1:<port>/v1 for the bridge.
func LoopbackURL(port int) string {
	return "http://127.0.0.1:" + strconv.Itoa(port) + "/v1"
}
