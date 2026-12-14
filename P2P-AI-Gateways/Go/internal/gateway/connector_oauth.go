// connector_oauth.go -- the gateway as OAuth 2.1 client of remote MCP servers (ADR-058 phase CN1), following the
// MCP authorization specification (2025-11-25 and later): discovery of the authorization server from the MCP
// server's protected resource metadata (RFC 9728), authorization server metadata (RFC 8414 / OpenID Connect
// Discovery), the authorization code flow with PKCE S256, the resource indicator (RFC 8707), the issuer check of
// the authorization response (RFC 9207), refresh, and revocation (RFC 7009).
//
// Inputs: metadata, redirects and token answers from remote services (untrusted); the person's browser returning
// to the callback with code and state (untrusted). Outputs: an authorization address for the person, sealed tokens
// in connector_store.go.
//
// Security controls (RFC 9700 OAuth 2.0 Security BCP, OWASP API Security Top 10):
//   - PKCE S256 always; a service whose metadata does not list S256 is refused (MCP spec MUST; CWE-345).
//   - state: 32 random bytes, bound to the key id, connector, PKCE verifier and issuer; single use; 10 minutes;
//     bounded per key and in total (CWE-352, CWE-400).
//   - The token is asked for one resource only (the connector's MCP address, RFC 8707), so a token cannot be
//     replayed to another service; the gateway never forwards a token it did not get for that resource.
//   - The protected resource metadata must name the connector's own address as its resource, and the
//     authorization server metadata must name the issuer it was fetched for (mix-up defence, RFC 8414 s3.3).
//   - All requests go through offerClient: https only, resolved address must be public, no redirects, short
//     timeouts, bounded answers (CWE-918, CWE-400). Endpoints from metadata are checked like catalog addresses.
//   - Tokens and secrets never appear in logs, errors, API answers or URLs (CWE-532, CWE-598).
//
// Dependencies: Go standard library only.
package gateway

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	connectorStateTTL       = 10 * time.Minute
	connectorMaxPending     = 4096
	connectorMaxPendingKey  = 8
	connectorMaxMetaBytes   = 64 << 10
	connectorMetaTTL        = time.Hour
	connectorRefreshEarly   = 60 * time.Second
	connectorMaxTokenBytes  = 8 << 10
	connectorMCPProtocolVer = "2025-11-25"
)

// errConnector* are the plain refusals; their text is safe to show (no service details, no tokens).
var (
	errConnectorNotConnected = errors.New("connector not connected")
	errConnectorExpired      = errors.New("connector sign-in expired")
)

// connectorMeta is what discovery found for one connector.
type connectorMeta struct {
	resource      string
	issuer        string
	authEndpoint  string
	tokenEndpoint string
	revokeURL     string
	scopes        []string // scopes to ask for: the operator's list narrowed to what the service names
	cimd          bool     // client_id_metadata_document_supported
	issParam      bool     // authorization_response_iss_parameter_supported
	authMethods   []string // token_endpoint_auth_methods_supported
	fetched       time.Time
}

// connectorPending is one sign-in waiting for the callback.
type connectorPending struct {
	keyID, connID, verifier string
	meta                    *connectorMeta
	clientID                string
	expires                 time.Time
}

// connectorService is the connector part of the gateway (g.conns).
type connectorService struct {
	catalog  map[string]*connector
	store    *connectorStore
	callback string
	client   *http.Client
	now      func() time.Time
	// allowPrivate lets endpoints from metadata be private addresses (tests only).
	allowPrivate bool

	// mcp is the client of MCP requests (connector_mcp.go; nil = client); tools caches tool lists (CN2).
	mcp   *http.Client
	tools connectorToolCache

	mu      sync.Mutex
	pending map[string]*connectorPending // by state
	meta    map[string]*connectorMeta    // by connector id
	refresh map[connectorRecordKey]*sync.Mutex
}

func newConnectorService(cat map[string]*connector, store *connectorStore, callback string, client *http.Client) *connectorService {
	return &connectorService{catalog: cat, store: store, callback: callback, client: client, now: time.Now,
		pending: map[string]*connectorPending{}, meta: map[string]*connectorMeta{}, refresh: map[connectorRecordKey]*sync.Mutex{}}
}

// randToken returns n random bytes as unpadded base64url (CSPRNG, CWE-330).
func randToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand failed") // the platform's CSPRNG is broken: nothing safe can follow
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// pkceChallenge is the S256 code challenge of a verifier (RFC 7636 s4.2).
func pkceChallenge(verifier string) string {
	h := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// getJSON fetches a small JSON document over the guarded client.
func (cs *connectorService) getJSON(ctx context.Context, addr string, out any) (int, error) {
	if err := checkServiceURL(addr, cs.allowPrivate); err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, addr, nil)
	if err != nil {
		return 0, errors.New("bad address")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("MCP-Protocol-Version", connectorMCPProtocolVer)
	resp, err := cs.client.Do(req)
	if err != nil {
		return 0, errors.New("the service could not be reached")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, fmt.Errorf("status %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, connectorMaxMetaBytes+1))
	if err != nil || len(b) > connectorMaxMetaBytes {
		return resp.StatusCode, errors.New("answer too large or unreadable")
	}
	if err := json.Unmarshal(b, out); err != nil {
		return resp.StatusCode, errors.New("answer is not JSON")
	}
	return resp.StatusCode, nil
}

var wwwAuthParamRe = regexp.MustCompile(`([a-zA-Z_]+)="([^"]{0,1000})"`)

// challenge sends an unauthenticated MCP request and reads the Bearer challenge: the resource metadata address
// and the scope the server asks for (MCP spec "Protected Resource Metadata Discovery"). Both may be empty.
func (cs *connectorService) challenge(ctx context.Context, c *connector) (metaURL, scope string) {
	body := strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"` + connectorMCPProtocolVer +
		`","capabilities":{},"clientInfo":{"name":"p2p-ai-gateway","version":"1"}}}`)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.MCPURL, body)
	if err != nil {
		return "", ""
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := cs.client.Do(req)
	if err != nil {
		return "", ""
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, connectorMaxMetaBytes))
	if resp.StatusCode != http.StatusUnauthorized {
		return "", ""
	}
	for _, h := range resp.Header.Values("WWW-Authenticate") {
		if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(h)), "bearer") {
			continue
		}
		for _, m := range wwwAuthParamRe.FindAllStringSubmatch(h, -1) {
			switch strings.ToLower(m[1]) {
			case "resource_metadata":
				metaURL = m[2]
			case "scope":
				scope = m[2]
			}
		}
	}
	return metaURL, scope
}

// wellKnown builds an RFC 8414 / RFC 9728 well-known address: the suffix goes between host and path.
func wellKnown(base, suffix string) string {
	u, err := url.Parse(base)
	if err != nil {
		return ""
	}
	p := strings.TrimSuffix(u.EscapedPath(), "/")
	return u.Scheme + "://" + u.Host + "/.well-known/" + suffix + p
}

// discover finds (or reuses for an hour) the authorization server of connector c.
func (cs *connectorService) discover(ctx context.Context, c *connector) (*connectorMeta, error) {
	cs.mu.Lock()
	if m := cs.meta[c.ID]; m != nil && cs.now().Sub(m.fetched) < connectorMetaTTL {
		cs.mu.Unlock()
		return m, nil
	}
	cs.mu.Unlock()
	metaURL, challengeScope := cs.challenge(ctx, c)
	var prm struct {
		Resource             string   `json:"resource"`
		AuthorizationServers []string `json:"authorization_servers"`
		ScopesSupported      []string `json:"scopes_supported"`
	}
	tries := []string{}
	if metaURL != "" {
		tries = append(tries, metaURL)
	}
	tries = append(tries, wellKnown(c.MCPURL, "oauth-protected-resource"))
	if u, _ := url.Parse(c.MCPURL); u != nil && u.Path != "" && u.Path != "/" {
		tries = append(tries, u.Scheme+"://"+u.Host+"/.well-known/oauth-protected-resource")
	}
	var err error
	for _, t := range tries {
		if _, err = cs.getJSON(ctx, t, &prm); err == nil {
			break
		}
	}
	if err != nil {
		return nil, errors.New("the service did not return protected resource metadata")
	}
	// SECURITY: the metadata must be about this connector's own address (RFC 9728 s3.3), so another server's
	// document cannot point the sign-in elsewhere.
	if strings.TrimSuffix(prm.Resource, "/") != strings.TrimSuffix(c.MCPURL, "/") {
		return nil, errors.New("the service's metadata names another resource")
	}
	if len(prm.AuthorizationServers) == 0 {
		return nil, errors.New("the service names no authorization server")
	}
	issuer := prm.AuthorizationServers[0]
	if err := checkServiceURL(issuer, cs.allowPrivate); err != nil {
		return nil, errors.New("the authorization server address is not allowed")
	}
	var asm struct {
		Issuer                 string   `json:"issuer"`
		AuthorizationEndpoint  string   `json:"authorization_endpoint"`
		TokenEndpoint          string   `json:"token_endpoint"`
		RevocationEndpoint     string   `json:"revocation_endpoint"`
		CodeChallengeMethods   []string `json:"code_challenge_methods_supported"`
		ScopesSupported        []string `json:"scopes_supported"`
		CIMD                   bool     `json:"client_id_metadata_document_supported"`
		IssParam               bool     `json:"authorization_response_iss_parameter_supported"`
		TokenEndpointAuthMeths []string `json:"token_endpoint_auth_methods_supported"`
	}
	asTries := []string{wellKnown(issuer, "oauth-authorization-server"), wellKnown(issuer, "openid-configuration"),
		strings.TrimSuffix(issuer, "/") + "/.well-known/openid-configuration"}
	for _, t := range asTries {
		if _, err = cs.getJSON(ctx, t, &asm); err == nil && asm.Issuer != "" {
			break
		}
	}
	if err != nil || asm.Issuer == "" {
		return nil, errors.New("the authorization server did not return its metadata")
	}
	if strings.TrimSuffix(asm.Issuer, "/") != strings.TrimSuffix(issuer, "/") {
		return nil, errors.New("the authorization server's metadata names another issuer")
	}
	s256 := false
	for _, m := range asm.CodeChallengeMethods {
		s256 = s256 || m == "S256"
	}
	if !s256 {
		return nil, errors.New("the authorization server does not offer PKCE S256")
	}
	for _, e := range []string{asm.AuthorizationEndpoint, asm.TokenEndpoint} {
		if err := checkServiceURL(e, cs.allowPrivate); err != nil {
			return nil, errors.New("an authorization server endpoint is not allowed")
		}
	}
	revoke := ""
	if asm.RevocationEndpoint != "" && checkServiceURL(asm.RevocationEndpoint, cs.allowPrivate) == nil {
		revoke = asm.RevocationEndpoint
	}
	m := &connectorMeta{resource: c.MCPURL, issuer: asm.Issuer, authEndpoint: asm.AuthorizationEndpoint, tokenEndpoint: asm.TokenEndpoint,
		revokeURL: revoke, cimd: asm.CIMD, issParam: asm.IssParam, authMethods: asm.TokenEndpointAuthMeths, fetched: cs.now(),
		scopes: narrowScopes(c.Scopes, challengeScope, prm.ScopesSupported)}
	cs.mu.Lock()
	cs.meta[c.ID] = m
	cs.mu.Unlock()
	return m, nil
}

// narrowScopes is the operator's scope list narrowed to what the server asked for (challenge first, else its
// scopes_supported). SECURITY: never more than the operator allows (least privilege, NIST AC-6).
func narrowScopes(allowed []string, challenge string, supported []string) []string {
	want := strings.Fields(challenge)
	if len(want) == 0 {
		want = supported
	}
	if len(want) == 0 {
		return append([]string(nil), allowed...)
	}
	in := map[string]bool{}
	for _, w := range want {
		in[w] = true
	}
	out := []string{}
	for _, a := range allowed {
		if in[a] {
			out = append(out, a)
		}
	}
	return out
}

// begin starts a sign-in of keyID to connector c and returns the address to open in the person's browser.
func (cs *connectorService) begin(ctx context.Context, keyID string, c *connector) (string, error) {
	m, err := cs.discover(ctx, c)
	if err != nil {
		return "", err
	}
	clientID := c.ClientID
	if m.cimd && c.ClientIDMetadataURL != "" {
		clientID = c.ClientIDMetadataURL // MCP spec: Client ID Metadata Documents first
	}
	if clientID == "" {
		return "", errors.New("the service needs a registered client id (client_id in the connector file)")
	}
	state, verifier := randToken(32), randToken(48)
	now := cs.now()
	cs.mu.Lock()
	n := 0
	for s, p := range cs.pending {
		if now.After(p.expires) {
			delete(cs.pending, s)
			continue
		}
		if p.keyID == keyID {
			n++
		}
	}
	// SECURITY: bounded pending sign-ins, per key and in total (CWE-400).
	if n >= connectorMaxPendingKey || len(cs.pending) >= connectorMaxPending {
		cs.mu.Unlock()
		return "", errors.New("too many sign-ins in progress; finish or wait 10 minutes")
	}
	cs.pending[state] = &connectorPending{keyID: keyID, connID: c.ID, verifier: verifier, meta: m, clientID: clientID, expires: now.Add(connectorStateTTL)}
	cs.mu.Unlock()
	q := url.Values{}
	q.Set("response_type", "code")
	q.Set("client_id", clientID)
	q.Set("redirect_uri", cs.callback)
	q.Set("state", state)
	q.Set("code_challenge", pkceChallenge(verifier))
	q.Set("code_challenge_method", "S256")
	q.Set("resource", m.resource) // RFC 8707: the token is for this MCP server only
	if len(m.scopes) > 0 {
		q.Set("scope", strings.Join(m.scopes, " "))
	}
	sep := "?"
	if strings.Contains(m.authEndpoint, "?") {
		sep = "&"
	}
	return m.authEndpoint + sep + q.Encode(), nil
}

// takePending removes and returns the pending sign-in of state (single use); nil when unknown or expired.
func (cs *connectorService) takePending(state string) *connectorPending {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	p := cs.pending[state]
	delete(cs.pending, state)
	if p == nil || cs.now().After(p.expires) {
		return nil
	}
	return p
}

// tokenAnswer is a token endpoint answer.
type tokenAnswer struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
	Scope        string `json:"scope"`
}

// authMethodFor picks how the gateway authenticates at the token endpoint.
func authMethodFor(c *connector, methods []string) string {
	if c.clientSecret == "" {
		return "none"
	}
	for _, m := range methods {
		if m == "client_secret_basic" {
			return m
		}
	}
	for _, m := range methods {
		if m == "client_secret_post" {
			return m
		}
	}
	return "client_secret_basic" // RFC 8414 default when the list is absent
}

// postForm sends a form to a token or revocation endpoint with the client's authentication.
func (cs *connectorService) postForm(ctx context.Context, endpoint string, form url.Values, c *connector, clientID, method string) (*http.Response, error) {
	if err := checkServiceURL(endpoint, cs.allowPrivate); err != nil {
		return nil, err
	}
	form.Set("client_id", clientID)
	if method == "client_secret_post" {
		form.Set("client_secret", c.clientSecret)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, errors.New("bad address")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if method == "client_secret_basic" {
		req.SetBasicAuth(url.QueryEscape(clientID), url.QueryEscape(c.clientSecret)) // RFC 6749 s2.3.1 encoding
	}
	resp, err := cs.client.Do(req)
	if err != nil {
		return nil, errors.New("the service could not be reached")
	}
	return resp, nil
}

// exchange posts a grant and checks the answer. SECURITY: bounded answer; Bearer only; no token in errors.
func (cs *connectorService) exchange(ctx context.Context, endpoint string, form url.Values, c *connector, clientID, method string) (*tokenAnswer, error) {
	resp, err := cs.postForm(ctx, endpoint, form, c, clientID, method)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, connectorMaxTokenBytes+1))
	if err != nil || len(b) > connectorMaxTokenBytes {
		return nil, errors.New("the token answer is too large or unreadable")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the service refused the grant (status %d)", resp.StatusCode)
	}
	if mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); mt != "application/json" {
		return nil, errors.New("the token answer is not JSON")
	}
	var t tokenAnswer
	if err := json.Unmarshal(b, &t); err != nil || t.AccessToken == "" || !strings.EqualFold(t.TokenType, "bearer") {
		return nil, errors.New("the token answer is not a Bearer token")
	}
	if len(t.AccessToken) > 4096 || len(t.RefreshToken) > 4096 || t.ExpiresIn < 0 || t.ExpiresIn > 10*365*24*3600 {
		return nil, errors.New("the token answer is out of range")
	}
	return &t, nil
}

// finish completes a sign-in from the callback's code and iss values and stores the tokens.
func (cs *connectorService) finish(ctx context.Context, p *connectorPending, code, iss string) error {
	c := cs.catalog[p.connID]
	if c == nil {
		return errors.New("the connector is no longer listed")
	}
	// SECURITY: RFC 9207 mix-up defence. When the server sends iss it must be the issuer this sign-in was
	// started with; when its metadata says it always sends iss, a missing iss is refused too.
	if iss != "" && strings.TrimSuffix(iss, "/") != strings.TrimSuffix(p.meta.issuer, "/") {
		return errors.New("the answer came from another authorization server")
	}
	if iss == "" && p.meta.issParam {
		return errors.New("the answer did not name its authorization server")
	}
	if code == "" || len(code) > 2048 {
		return errors.New("the answer has no valid code")
	}
	method := authMethodFor(c, p.meta.authMethods)
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {cs.callback},
		"code_verifier": {p.verifier}, "resource": {p.meta.resource}}
	t, err := cs.exchange(ctx, p.meta.tokenEndpoint, form, c, p.clientID, method)
	if err != nil {
		return err
	}
	now := cs.now()
	rec := &connectorTokens{AccessToken: t.AccessToken, RefreshToken: t.RefreshToken, Scope: t.Scope, Issuer: p.meta.issuer,
		TokenEndpoint: p.meta.tokenEndpoint, RevocationEndpoint: p.meta.revokeURL, ClientID: p.clientID, AuthMethod: method, ConnectedAt: now}
	if t.ExpiresIn > 0 {
		rec.ExpiresAt = now.Add(time.Duration(t.ExpiresIn) * time.Second)
	}
	cs.forgetTools(p.keyID, p.connID) // a new sign-in may have other scopes, so other tools
	return cs.store.put(p.keyID, p.connID, rec)
}

// accessToken returns a usable access token for keyID's sign-in to connID, refreshing it first when it is
// about to expire. Used by connector tool calls (CN2). SECURITY: the token stays inside the gateway.
func (cs *connectorService) accessToken(ctx context.Context, keyID, connID string) (string, error) {
	k := connectorRecordKey{keyID, connID}
	cs.mu.Lock()
	lock := cs.refresh[k]
	if lock == nil {
		lock = &sync.Mutex{}
		cs.refresh[k] = lock
	}
	cs.mu.Unlock()
	lock.Lock() // one refresh at a time per sign-in (refresh tokens may rotate, CWE-362)
	defer lock.Unlock()
	t, err := cs.store.get(keyID, connID)
	if err != nil || t == nil {
		return "", errConnectorNotConnected
	}
	if t.Expired {
		return "", errConnectorExpired
	}
	if t.ExpiresAt.IsZero() || cs.now().Add(connectorRefreshEarly).Before(t.ExpiresAt) {
		return t.AccessToken, nil
	}
	c := cs.catalog[connID]
	if c == nil || t.RefreshToken == "" {
		return "", cs.markExpired(keyID, connID, t)
	}
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {t.RefreshToken}, "resource": {c.MCPURL}}
	a, err := cs.exchange(ctx, t.TokenEndpoint, form, c, t.ClientID, t.AuthMethod)
	if err != nil {
		log.Printf("connectors: refresh for connector %s failed; the key holder must sign in again", connID)
		return "", cs.markExpired(keyID, connID, t)
	}
	t.AccessToken = a.AccessToken
	if a.RefreshToken != "" {
		t.RefreshToken = a.RefreshToken // rotated refresh token (OAuth 2.1 s4.3.1)
	}
	if a.Scope != "" {
		t.Scope = a.Scope
	}
	t.ExpiresAt = time.Time{}
	if a.ExpiresIn > 0 {
		t.ExpiresAt = cs.now().Add(time.Duration(a.ExpiresIn) * time.Second)
	}
	if err := cs.store.put(keyID, connID, t); err != nil {
		return "", errors.New("the refreshed sign-in could not be stored")
	}
	return t.AccessToken, nil
}

func (cs *connectorService) markExpired(keyID, connID string, t *connectorTokens) error {
	t.Expired, t.AccessToken = true, ""
	_ = cs.store.put(keyID, connID, t)
	return errConnectorExpired
}

// revoke asks the service to revoke the sign-in's tokens (best effort, RFC 7009) and deletes it here.
func (cs *connectorService) revoke(ctx context.Context, keyID, connID string) (bool, error) {
	t, err := cs.store.get(keyID, connID)
	if err != nil || t == nil {
		cs.forgetTools(keyID, connID)
		return cs.store.remove(keyID, connID)
	}
	if c := cs.catalog[connID]; c != nil && t.RevocationEndpoint != "" {
		for _, pair := range [][2]string{{t.RefreshToken, "refresh_token"}, {t.AccessToken, "access_token"}} {
			if pair[0] == "" {
				continue
			}
			resp, err := cs.postForm(ctx, t.RevocationEndpoint, url.Values{"token": {pair[0]}, "token_type_hint": {pair[1]}}, c, t.ClientID, t.AuthMethod)
			if err != nil {
				log.Printf("connectors: revocation at the service for connector %s failed; deleted here anyway", connID)
				continue
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, connectorMaxMetaBytes))
			resp.Body.Close()
		}
	}
	cs.forgetTools(keyID, connID)
	return cs.store.remove(keyID, connID)
}

// view is the API form of keyID's state for connector c. SECURITY: no token, no client secret, no endpoint.
func (cs *connectorService) view(keyID string, c *connector) Map {
	m := Map{"object": "connector", "id": c.ID, "name": c.Name, "read_only": c.ReadOnly, "state": "not_connected"}
	t, err := cs.store.get(keyID, c.ID)
	switch {
	case err != nil:
		m["state"] = "error"
	case t == nil:
	case t.Expired:
		m["state"] = "expired"
	default:
		m["state"] = "connected"
		m["connected_at"] = t.ConnectedAt.Unix()
		if t.Scope != "" {
			m["scopes"] = grantedScopes(t.Scope)
		}
	}
	return m
}

// grantedScopes splits a token response's scope string for display. RFC 6749 3.3 says space-separated, but GitHub
// answers comma-separated ("read:org,repo"), so both separators are accepted (live GitHub sign-in, 2026-12-13).
// Display only: the gateway never grants or checks access from this list. Bounded by connectorMaxScopes.
func grantedScopes(s string) []string {
	out := strings.FieldsFunc(s, func(r rune) bool { return r == ' ' || r == ',' || r == '\t' })
	if len(out) > connectorMaxScopes {
		out = out[:connectorMaxScopes]
	}
	return out
}
