// connectors.go -- remote MCP connectors, phase CN1 of ADR-058 (docs/features/chat-connectors-design.md):
// the operator's allow-list of connectors (GATEWAY_CONNECTORS_FILE), the GATEWAY_CONNECTORS gate and the
// start-up wiring of the token store and the OAuth client (connector_store.go, connector_oauth.go).
//
// Inputs: operator configuration (trusted, but checked so a typo fails closed). Outputs: the in-memory catalog.
// Trust boundaries: the catalog names remote services this gateway will talk to on behalf of key holders.
//
// Security controls:
//   - Deny by default: off unless GATEWAY_CONNECTORS is "admin" or "all"; only listed connectors exist, and a key
//     holder can never add an address (NIST CM-7, AC-3; OWASP API7 SSRF).
//   - Every address is https with a public host name or address, no user info, fragment or odd port use; the
//     resolved address is checked again at connect time (offerClient, CWE-918).
//   - The token key comes from a file of exactly 32 bytes (or 64 hex characters), never from the environment;
//     a client secret, when a service needs one, also comes from a file (NIST SC-12, IA-5; CWE-798).
//   - Ids, scopes and tool names follow closed patterns; sizes are capped (CWE-20, CWE-400).
//   - Any error stops start-up (fail closed, CWE-636).
//
// Dependencies: Go standard library, and netguard of this repository's Go node module (the shared address rule).
package gateway

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strings"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/netguard"
)

const (
	// connectorMaxCatalogBytes bounds the catalog file; connectorMaxEntries the connectors in it.
	connectorMaxCatalogBytes = 256 << 10
	connectorMaxEntries      = 64
	connectorMaxScopes       = 32
	connectorMaxTools        = 128
	// connectorDefaultResultBytes and connectorMaxResultBytes bound one tool result (CN2).
	connectorDefaultResultBytes = 64 << 10
	connectorMaxResultBytes     = 1 << 20
	connectorMaxSecretBytes     = 4 << 10
)

var (
	connectorIDRe    = regexp.MustCompile(`^[a-z][a-z0-9-]{1,31}$`)
	connectorScopeRe = regexp.MustCompile(`^[\x21\x23-\x5b\x5d-\x7e]{1,128}$`) // RFC 6749 scope-token
	connectorToolRe  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$`)
)

// connectorReservedIDs are path words of the connector routes (connectors_api.go), never connector ids.
var connectorReservedIDs = map[string]bool{"settings": true, "oauth": true}

// connector is one entry of the operator's allow-list.
type connector struct {
	ID   string // [a-z][a-z0-9-]{1,31}; tools are named <id>.<tool>
	Name string // shown to people
	// MCPURL is the canonical address of the remote MCP server (the OAuth "resource", RFC 8707).
	MCPURL string
	// ClientID is a client id registered with the service; ClientIDMetadataURL the https address of this
	// gateway's Client ID Metadata Document, used instead when the service supports it.
	ClientID, ClientIDMetadataURL string
	// clientSecret is read from ClientSecretFile when the service needs one (confidential client).
	clientSecret string
	Scopes       []string // scopes the operator allows; the request asks for the overlap with the service's
	Tools        []string // tools offered (CN2); empty = none
	ReadTools    []string // of those, the ones the operator classes as read-only
	ReadOnly     bool     // only ReadTools are offered (default true)
	MaxResult    int      // bytes of one tool result
}

// connectorFileEntry is the JSON shape of one catalog entry.
type connectorFileEntry struct {
	ID                  string   `json:"id"`
	Name                string   `json:"name"`
	MCPURL              string   `json:"mcp_url"`
	ClientID            string   `json:"client_id"`
	ClientIDMetadataURL string   `json:"client_id_metadata_url"`
	ClientSecretFile    string   `json:"client_secret_file"`
	Scopes              []string `json:"scopes"`
	Tools               []string `json:"tools"`
	ReadTools           []string `json:"read_tools"`
	ReadOnly            *bool    `json:"read_only"`
	MaxResultBytes      int      `json:"max_result_bytes"`
}

// validConnectorConfig checks the GATEWAY_CONNECTOR* settings (called from Config.Validate).
func validConnectorConfig(c *Config) error {
	switch c.Connectors {
	case "", "off":
		c.Connectors = "off"
		return nil
	case "admin", "all":
	default:
		return errors.New(`GATEWAY_CONNECTORS must be "off", "admin" or "all"`)
	}
	if c.ConnectorsFile == "" || c.ConnectorKeyFile == "" || c.ConnectorCallbackURL == "" {
		return errors.New("GATEWAY_CONNECTORS needs GATEWAY_CONNECTORS_FILE, GATEWAY_CONNECTOR_KEY_FILE and GATEWAY_CONNECTOR_CALLBACK_URL")
	}
	// SECURITY: OAuth state and tokens live in this process; with replicas a callback could reach a replica
	// that never started the sign-in. Refused until the store is shared (documented limitation).
	if c.RedisURL != "" {
		return errors.New("GATEWAY_CONNECTORS cannot be used with GATEWAY_REDIS_URL yet (sign-ins are kept per replica)")
	}
	if err := checkCallbackURL(c.ConnectorCallbackURL); err != nil {
		return fmt.Errorf("GATEWAY_CONNECTOR_CALLBACK_URL: %w", err)
	}
	return nil
}

// checkCallbackURL accepts https, or http on a loopback address (local tests), ending in the callback path.
func checkCallbackURL(s string) error {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" {
		return errors.New("must be an absolute address without user info, query or fragment")
	}
	if u.Path != "/v1/connectors/oauth/callback" {
		return errors.New("must end in /v1/connectors/oauth/callback")
	}
	if u.Scheme == "https" {
		return nil
	}
	if ip := net.ParseIP(u.Hostname()); u.Scheme == "http" && (u.Hostname() == "localhost" || ip != nil && ip.IsLoopback()) {
		return nil // SECURITY-WARNING: plain http only on loopback, for local tests (OAuth 2.1 loopback redirect).
	}
	return errors.New("must be https (http only on a loopback address)")
}

// checkServiceURL accepts the address of a remote service: https, a host name or public address, no user
// info or fragment, at most 2048 bytes. SECURITY: the resolved address is checked again at connect time.
func checkServiceURL(s string, allowPrivate bool) error {
	if len(s) > 2048 {
		return errors.New("address too long")
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" {
		return errors.New("must be an https address without user info or fragment")
	}
	if a, err := netip.ParseAddr(u.Hostname()); err == nil && !netguard.Allowed(a, allowPrivate) {
		return errors.New("must not be a private, loopback or link-local address")
	}
	return nil
}

// loadConnectorCatalog reads and checks the operator's allow-list. allowPrivate is for tests only.
func loadConnectorCatalog(path string, allowPrivate bool) (map[string]*connector, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("cannot open the file")
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, connectorMaxCatalogBytes+1))
	if err != nil || len(b) > connectorMaxCatalogBytes {
		return nil, errors.New("unreadable or larger than 256 KiB")
	}
	var doc struct {
		Connectors []connectorFileEntry `json:"connectors"`
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields() // SECURITY: a misspelt key (say "readonly") must not be silently ignored (CWE-20)
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("not valid JSON for this format: %v", err)
	}
	if len(doc.Connectors) == 0 || len(doc.Connectors) > connectorMaxEntries {
		return nil, fmt.Errorf("must list 1 to %d connectors", connectorMaxEntries)
	}
	out := map[string]*connector{}
	for i, e := range doc.Connectors {
		c, err := checkConnectorEntry(e, allowPrivate)
		if err != nil {
			return nil, fmt.Errorf("connector %d: %w", i+1, err)
		}
		if out[c.ID] != nil {
			return nil, fmt.Errorf("connector %d: id %q is listed twice", i+1, c.ID)
		}
		out[c.ID] = c
	}
	return out, nil
}

// checkConnectorEntry turns one file entry into a connector, or says what is wrong with it.
func checkConnectorEntry(e connectorFileEntry, allowPrivate bool) (*connector, error) {
	if !connectorIDRe.MatchString(e.ID) {
		return nil, errors.New("id must be 2-32 characters: a-z first, then a-z, 0-9 or -")
	}
	// The route names /v1/connectors/settings and /v1/connectors/oauth/... are not connector ids.
	if connectorReservedIDs[e.ID] {
		return nil, fmt.Errorf("id %q is reserved", e.ID)
	}
	name := strings.TrimSpace(e.Name)
	if name == "" || len(name) > 64 || strings.ContainsFunc(name, func(r rune) bool { return r < ' ' || r == 0x7f }) {
		return nil, errors.New("name must be 1-64 characters without control characters")
	}
	if err := checkServiceURL(e.MCPURL, allowPrivate); err != nil {
		return nil, fmt.Errorf("mcp_url %v", err)
	}
	if e.ClientIDMetadataURL != "" {
		if err := checkServiceURL(e.ClientIDMetadataURL, allowPrivate); err != nil {
			return nil, fmt.Errorf("client_id_metadata_url %v", err)
		}
		if u, _ := url.Parse(e.ClientIDMetadataURL); u.Path == "" || u.Path == "/" {
			return nil, errors.New("client_id_metadata_url must have a path (the metadata document)")
		}
	}
	if e.ClientID == "" && e.ClientIDMetadataURL == "" {
		return nil, errors.New("needs client_id or client_id_metadata_url")
	}
	if len(e.ClientID) > 256 || strings.ContainsFunc(e.ClientID, func(r rune) bool { return r <= ' ' || r == 0x7f }) {
		return nil, errors.New("client_id must be at most 256 visible characters")
	}
	c := &connector{ID: e.ID, Name: name, MCPURL: e.MCPURL, ClientID: e.ClientID, ClientIDMetadataURL: e.ClientIDMetadataURL,
		ReadOnly: e.ReadOnly == nil || *e.ReadOnly, MaxResult: connectorDefaultResultBytes}
	if e.ClientSecretFile != "" {
		s, err := readConnectorSecret(e.ClientSecretFile, connectorMaxSecretBytes)
		if err != nil {
			return nil, fmt.Errorf("client_secret_file: %v", err)
		}
		c.clientSecret = s
	}
	if len(e.Scopes) > connectorMaxScopes {
		return nil, fmt.Errorf("at most %d scopes", connectorMaxScopes)
	}
	for _, s := range e.Scopes {
		if !connectorScopeRe.MatchString(s) {
			return nil, fmt.Errorf("scope %q is not a valid OAuth scope", s)
		}
	}
	c.Scopes = append([]string(nil), e.Scopes...)
	if len(e.Tools) > connectorMaxTools {
		return nil, fmt.Errorf("at most %d tools", connectorMaxTools)
	}
	listed := map[string]bool{}
	for _, t := range e.Tools {
		if !connectorToolRe.MatchString(t) || listed[t] {
			return nil, fmt.Errorf("tool %q is not a valid, unique tool name", t)
		}
		listed[t] = true
	}
	for _, t := range e.ReadTools {
		if !listed[t] {
			return nil, fmt.Errorf("read tool %q is not in tools", t)
		}
	}
	c.Tools, c.ReadTools = append([]string(nil), e.Tools...), append([]string(nil), e.ReadTools...)
	switch {
	case e.MaxResultBytes == 0:
	case e.MaxResultBytes < 1024 || e.MaxResultBytes > connectorMaxResultBytes:
		return nil, fmt.Errorf("max_result_bytes must be 1024 to %d", connectorMaxResultBytes)
	default:
		c.MaxResult = e.MaxResultBytes
	}
	return c, nil
}

// readConnectorSecret reads a small secret file and trims one trailing newline. The value is never logged.
func readConnectorSecret(path string, max int64) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", errors.New("cannot open the file")
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || int64(len(b)) > max {
		return "", errors.New("unreadable or too large")
	}
	s := strings.TrimRight(string(b), "\r\n")
	if s == "" {
		return "", errors.New("is empty")
	}
	return s, nil
}

// loadConnectorKey reads the 32-byte token key: 32 raw bytes, or 64 hex characters (one trailing newline allowed).
func loadConnectorKey(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("cannot open the file")
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 129))
	if err != nil {
		return nil, errors.New("unreadable")
	}
	if len(b) == 32 {
		return b, nil
	}
	if h := strings.TrimRight(string(b), "\r\n"); len(h) == 64 {
		if k, err := hex.DecodeString(h); err == nil {
			return k, nil
		}
	}
	return nil, errors.New("must hold exactly 32 bytes or 64 hex characters")
}

// connectorsAllowed reports whether GATEWAY_CONNECTORS lets key k use connectors.
func (g *Gateway) connectorsAllowed(k *APIKey) bool {
	if g.conns == nil || k == nil {
		return false
	}
	switch g.Cfg.Connectors {
	case "all":
		return true
	case "admin":
		return k.Role == "admin"
	}
	return false
}

// initConnectors loads the catalog, the key and the store at start-up (server.go New). Errors stop start-up.
func (g *Gateway) initConnectors(cfg Config) error {
	if cfg.Connectors == "" || cfg.Connectors == "off" {
		return nil
	}
	cat, err := loadConnectorCatalog(cfg.ConnectorsFile, false)
	if err != nil {
		return fmt.Errorf("GATEWAY_CONNECTORS_FILE: %w", err)
	}
	key, err := loadConnectorKey(cfg.ConnectorKeyFile)
	if err != nil {
		return fmt.Errorf("GATEWAY_CONNECTOR_KEY_FILE: %w", err)
	}
	store, err := newConnectorStore(key, cfg.ConnectorStoreFile)
	if err != nil {
		return fmt.Errorf("GATEWAY_CONNECTOR_STORE_FILE: %w", err)
	}
	g.conns = newConnectorService(cat, store, cfg.ConnectorCallbackURL, offerClient(false, nil))
	// Tool calls may take longer than discovery: same guards, a longer overall timeout (connector_mcp.go).
	g.conns.mcp = offerClient(false, nil)
	g.conns.mcp.Timeout = connectorCallTimeout
	return nil
}
