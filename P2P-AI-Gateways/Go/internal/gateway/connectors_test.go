// connectors_test.go -- tests of remote MCP connectors, phase CN1 (ADR-058): the operator catalog and settings
// fail closed, the sealed token store binds records to key and connector and refuses a wrong key, and the OAuth
// 2.1 sign-in against a fake MCP server and authorization server uses PKCE S256, the resource indicator, single-use
// state and the issuer check; refresh, revoke and the HTTP routes never show a token.
//
// Security: CWE-20, CWE-22, CWE-311/312, CWE-345, CWE-352, CWE-532, CWE-636, CWE-639, CWE-918; RFC 7636, 8707,
// 9207, 9728; NIST SC-13, SC-28, AC-3.
package gateway

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func writeTemp(t *testing.T, name string, b []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestConnectorConfig(t *testing.T) {
	good := func() *Config {
		return &Config{Connectors: "all", ConnectorsFile: "/x", ConnectorKeyFile: "/k", ConnectorCallbackURL: "https://gw.example.org/v1/connectors/oauth/callback"}
	}
	if err := validConnectorConfig(good()); err != nil {
		t.Fatalf("good config refused: %v", err)
	}
	if err := validConnectorConfig(&Config{}); err != nil {
		t.Fatalf("off must be fine: %v", err)
	}
	bad := []func(c *Config){
		func(c *Config) { c.Connectors = "yes" },
		func(c *Config) { c.ConnectorsFile = "" },
		func(c *Config) { c.ConnectorKeyFile = "" },
		func(c *Config) { c.ConnectorCallbackURL = "" },
		func(c *Config) { c.ConnectorCallbackURL = "http://gw.example.org/v1/connectors/oauth/callback" },
		func(c *Config) { c.ConnectorCallbackURL = "https://gw.example.org/other" },
		func(c *Config) { c.ConnectorCallbackURL = "https://gw.example.org/v1/connectors/oauth/callback?x=1" },
		func(c *Config) { c.ConnectorCallbackURL = "https://u:p@gw.example.org/v1/connectors/oauth/callback" },
		func(c *Config) { c.RedisURL = "redis://r:6379" },
	}
	for i, f := range bad {
		c := good()
		f(c)
		if err := validConnectorConfig(c); err == nil {
			t.Errorf("bad config %d accepted", i)
		}
	}
	c := good()
	c.ConnectorCallbackURL = "http://127.0.0.1:8080/v1/connectors/oauth/callback"
	if err := validConnectorConfig(c); err != nil {
		t.Errorf("loopback http callback refused: %v", err)
	}
}

func TestConnectorCatalog(t *testing.T) {
	secret := writeTemp(t, "secret", []byte("s3cret\n"))
	// Forward slashes keep a Windows temp path (C:\Users\...) valid inside the JSON string; Go opens both forms.
	ok := `{"connectors":[{"id":"github","name":"GitHub","mcp_url":"https://api.githubcopilot.com/mcp/","client_id":"Iv1.abc",
	  "client_secret_file":"` + filepath.ToSlash(secret) + `","scopes":["repo"],"tools":["get_issue","create_issue"],"read_tools":["get_issue"]}]}`
	cat, err := loadConnectorCatalog(writeTemp(t, "c.json", []byte(ok)), false)
	if err != nil {
		t.Fatal(err)
	}
	g := cat["github"]
	if g == nil || !g.ReadOnly || g.clientSecret != "s3cret" || g.MaxResult != connectorDefaultResultBytes {
		t.Fatalf("entry: %+v", g)
	}
	bad := map[string]string{
		"http":         `{"connectors":[{"id":"gh","name":"G","mcp_url":"http://api.example.com/mcp","client_id":"x"}]}`,
		"private":      `{"connectors":[{"id":"gh","name":"G","mcp_url":"https://10.0.0.5/mcp","client_id":"x"}]}`,
		"loopback":     `{"connectors":[{"id":"gh","name":"G","mcp_url":"https://127.0.0.1/mcp","client_id":"x"}]}`,
		"unknown key":  `{"connectors":[{"id":"gh","name":"G","mcp_url":"https://a.example.com/mcp","client_id":"x","readonly":false}]}`,
		"dup":          `{"connectors":[{"id":"gh","name":"G","mcp_url":"https://a.example.com/","client_id":"x"},{"id":"gh","name":"H","mcp_url":"https://b.example.com/","client_id":"y"}]}`,
		"bad id":       `{"connectors":[{"id":"../x","name":"G","mcp_url":"https://a.example.com/","client_id":"x"}]}`,
		"no client":    `{"connectors":[{"id":"gh","name":"G","mcp_url":"https://a.example.com/"}]}`,
		"read not in":  `{"connectors":[{"id":"gh","name":"G","mcp_url":"https://a.example.com/","client_id":"x","tools":["a"],"read_tools":["b"]}]}`,
		"bad scope":    `{"connectors":[{"id":"gh","name":"G","mcp_url":"https://a.example.com/","client_id":"x","scopes":["a b"]}]}`,
		"empty":        `{"connectors":[]}`,
		"cimd no path": `{"connectors":[{"id":"gh","name":"G","mcp_url":"https://a.example.com/","client_id_metadata_url":"https://gw.example.com/"}]}`,
		"user info":    `{"connectors":[{"id":"gh","name":"G","mcp_url":"https://u:p@a.example.com/","client_id":"x"}]}`,
	}
	for name, doc := range bad {
		if _, err := loadConnectorCatalog(writeTemp(t, "c.json", []byte(doc)), false); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestConnectorKeyAndStore(t *testing.T) {
	raw := bytes.Repeat([]byte{7}, 32)
	if k, err := loadConnectorKey(writeTemp(t, "k", raw)); err != nil || !bytes.Equal(k, raw) {
		t.Fatalf("raw key: %v", err)
	}
	if k, err := loadConnectorKey(writeTemp(t, "k", []byte(hex.EncodeToString(raw)+"\n"))); err != nil || !bytes.Equal(k, raw) {
		t.Fatalf("hex key: %v", err)
	}
	for _, b := range [][]byte{[]byte("short"), bytes.Repeat([]byte{1}, 33), []byte(strings.Repeat("zz", 32))} {
		if _, err := loadConnectorKey(writeTemp(t, "k", b)); err == nil {
			t.Errorf("bad key %q accepted", b)
		}
	}
	file := filepath.Join(t.TempDir(), "store.json")
	s, err := newConnectorStore(raw, file)
	if err != nil {
		t.Fatal(err)
	}
	tok := &connectorTokens{AccessToken: "AT-secret", RefreshToken: "RT-secret", ClientID: "c", ConnectedAt: time.Unix(10, 0)}
	if err := s.put("key1", "github", tok); err != nil {
		t.Fatal(err)
	}
	disk, _ := os.ReadFile(file)
	if bytes.Contains(disk, []byte("AT-secret")) || bytes.Contains(disk, []byte("RT-secret")) {
		t.Fatal("tokens in clear on disk")
	}
	if fi, _ := os.Stat(file); !isWindows() && fi.Mode().Perm() != 0o600 { // no Unix mode bits on Windows
		t.Fatalf("store file mode %v", fi.Mode().Perm())
	}
	// SECURITY: a record moved to another key does not open (additional data binds it).
	s.mu.Lock()
	s.recs[connectorRecordKey{"key2", "github"}] = s.recs[connectorRecordKey{"key1", "github"}]
	s.mu.Unlock()
	if _, err := s.get("key2", "github"); err == nil {
		t.Fatal("record opened under another key id")
	}
	s.remove("key2", "github")
	// Reload with the right key works; with a wrong key start-up fails instead of losing records.
	s2, err := newConnectorStore(raw, file)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := s2.get("key1", "github"); got == nil || got.AccessToken != "AT-secret" {
		t.Fatalf("reload: %+v", got)
	}
	if _, err := newConnectorStore(bytes.Repeat([]byte{8}, 32), file); err == nil {
		t.Fatal("wrong key accepted")
	}
	if had, _ := s2.remove("key1", "github"); !had {
		t.Fatal("remove")
	}
}

// fakeOAuth is a fake remote MCP server with its own authorization server (one TLS listener).
type fakeOAuth struct {
	srv                *httptest.Server
	mu                 sync.Mutex
	tokenForms         []url.Values
	revoked            []string
	noS256, wrongRes   bool
	issuer             string
	expiresIn          int
	refreshFails       bool
	codeChallenge      string
	authorizationCalls int
	// MCP side (CN2, connector_tools_test.go): mcp answers requests that carry a known access token.
	mcp *fakeMCP
}

func newFakeOAuth(t *testing.T) *fakeOAuth {
	f := &fakeOAuth{expiresIn: 3600}
	mux := http.NewServeMux()
	f.srv = httptest.NewTLSServer(mux)
	t.Cleanup(f.srv.Close)
	base := f.srv.URL
	f.issuer = base + "/as"
	f.mcp = &fakeMCP{version: "2025-11-25", result: "issue 7: crash on start"}
	mux.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) {
		if a := r.Header.Get("Authorization"); a == "Bearer AT-1" || a == "Bearer AT-2" {
			f.mcp.serve(w, r)
			return
		}
		w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+base+`/.well-known/oauth-protected-resource/mcp", scope="repo read:org"`)
		w.WriteHeader(401)
	})
	mux.HandleFunc("/.well-known/oauth-protected-resource/mcp", func(w http.ResponseWriter, r *http.Request) {
		res := base + "/mcp"
		if f.wrongRes {
			res = "https://evil.example.com/mcp"
		}
		json.NewEncoder(w).Encode(Map{"resource": res, "authorization_servers": []string{f.issuer}})
	})
	mux.HandleFunc("/.well-known/oauth-authorization-server/as", func(w http.ResponseWriter, r *http.Request) {
		m := []string{"S256"}
		if f.noS256 {
			m = []string{"plain"}
		}
		json.NewEncoder(w).Encode(Map{"issuer": f.issuer, "authorization_endpoint": base + "/as/authorize", "token_endpoint": base + "/as/token",
			"revocation_endpoint": base + "/as/revoke", "code_challenge_methods_supported": m, "authorization_response_iss_parameter_supported": true,
			"token_endpoint_auth_methods_supported": []string{"client_secret_post"}})
	})
	mux.HandleFunc("/as/token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		f.mu.Lock()
		f.tokenForms = append(f.tokenForms, r.PostForm)
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.PostForm.Get("grant_type") == "refresh_token" {
			if f.refreshFails {
				w.WriteHeader(400)
				io.WriteString(w, `{"error":"invalid_grant"}`)
				return
			}
			json.NewEncoder(w).Encode(Map{"access_token": "AT-2", "token_type": "Bearer", "expires_in": 3600, "refresh_token": "RT-2"})
			return
		}
		json.NewEncoder(w).Encode(Map{"access_token": "AT-1", "token_type": "bearer", "expires_in": f.expiresIn, "refresh_token": "RT-1", "scope": "repo"})
	})
	mux.HandleFunc("/as/revoke", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		f.mu.Lock()
		f.revoked = append(f.revoked, r.PostForm.Get("token_type_hint"))
		f.mu.Unlock()
	})
	return f
}

func (f *fakeOAuth) service(t *testing.T) *connectorService {
	store, err := newConnectorStore(bytes.Repeat([]byte{9}, 32), "")
	if err != nil {
		t.Fatal(err)
	}
	c := &connector{ID: "github", Name: "GitHub", MCPURL: f.srv.URL + "/mcp", ClientID: "client-1", clientSecret: "cs", Scopes: []string{"repo", "admin:org"}, ReadOnly: true}
	client := f.srv.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	cs := newConnectorService(map[string]*connector{"github": c}, store, "https://gw.example.org/v1/connectors/oauth/callback", client)
	cs.allowPrivate = true
	return cs
}

func TestConnectorSignIn(t *testing.T) {
	f := newFakeOAuth(t)
	cs := f.service(t)
	ctx := context.Background()
	addr, err := cs.begin(ctx, "key1", cs.catalog["github"])
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(addr)
	q := u.Query()
	if !strings.HasPrefix(addr, f.srv.URL+"/as/authorize?") || q.Get("code_challenge_method") != "S256" || q.Get("resource") != f.srv.URL+"/mcp" ||
		q.Get("client_id") != "client-1" || q.Get("response_type") != "code" || q.Get("redirect_uri") != cs.callback {
		t.Fatalf("authorize address: %s", addr)
	}
	// Least privilege: the operator allows repo and admin:org, the server asks for repo and read:org.
	if q.Get("scope") != "repo" {
		t.Fatalf("scope %q", q.Get("scope"))
	}
	state := q.Get("state")
	p := cs.takePending(state)
	if p == nil || len(state) != 43 {
		t.Fatal("pending sign-in")
	}
	// SECURITY: the state is single use.
	if cs.takePending(state) != nil {
		t.Fatal("state used twice")
	}
	// SECURITY: an answer naming another issuer is refused (RFC 9207), and so is a missing one here.
	if err := cs.finish(ctx, p, "code-1", "https://evil.example.com"); err == nil {
		t.Fatal("issuer mix-up accepted")
	}
	if err := cs.finish(ctx, p, "code-1", ""); err == nil {
		t.Fatal("missing iss accepted although the server always sends it")
	}
	if err := cs.finish(ctx, p, "code-1", f.issuer); err != nil {
		t.Fatal(err)
	}
	form := f.tokenForms[0]
	if form.Get("code_verifier") == "" || pkceChallenge(form.Get("code_verifier")) != q.Get("code_challenge") ||
		form.Get("resource") != f.srv.URL+"/mcp" || form.Get("client_secret") != "cs" || form.Get("grant_type") != "authorization_code" {
		t.Fatalf("token request: %v", form)
	}
	v := cs.view("key1", cs.catalog["github"])
	if v["state"] != "connected" {
		t.Fatalf("view %v", v)
	}
	b, _ := json.Marshal(v)
	if bytes.Contains(b, []byte("AT-1")) || bytes.Contains(b, []byte("RT-1")) || bytes.Contains(b, []byte("cs")) && bytes.Contains(b, []byte("client_secret")) {
		t.Fatal("view shows a secret")
	}
	if cs.view("key2", cs.catalog["github"])["state"] != "not_connected" {
		t.Fatal("another key sees the sign-in")
	}
	// Fresh token used as is; an expiring one is refreshed (rotation kept); a failed refresh expires the sign-in.
	if at, err := cs.accessToken(ctx, "key1", "github"); err != nil || at != "AT-1" {
		t.Fatalf("token %q %v", at, err)
	}
	cs.now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	if at, err := cs.accessToken(ctx, "key1", "github"); err != nil || at != "AT-2" {
		t.Fatalf("refreshed %q %v", at, err)
	}
	if rf := f.tokenForms[len(f.tokenForms)-1]; rf.Get("refresh_token") != "RT-1" || rf.Get("resource") != f.srv.URL+"/mcp" {
		t.Fatalf("refresh form %v", rf)
	}
	cs.now = func() time.Time { return time.Now().Add(4 * time.Hour) }
	f.refreshFails = true
	if _, err := cs.accessToken(ctx, "key1", "github"); err != errConnectorExpired {
		t.Fatalf("failed refresh: %v", err)
	}
	if cs.view("key1", cs.catalog["github"])["state"] != "expired" {
		t.Fatal("expired state")
	}
	had, err := cs.revoke(ctx, "key1", "github")
	if err != nil || !had || len(f.revoked) != 1 || f.revoked[0] != "refresh_token" {
		t.Fatalf("revoke %v %v %v", had, err, f.revoked)
	}
	if _, err := cs.accessToken(ctx, "key1", "github"); err != errConnectorNotConnected {
		t.Fatalf("after revoke: %v", err)
	}
}

func TestConnectorDiscoveryRefusals(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  func(f *fakeOAuth)
	}{
		{"no S256", func(f *fakeOAuth) { f.noS256 = true }},
		{"metadata for another resource", func(f *fakeOAuth) { f.wrongRes = true }},
	} {
		f := newFakeOAuth(t)
		tc.set(f)
		cs := f.service(t)
		if _, err := cs.begin(context.Background(), "key1", cs.catalog["github"]); err == nil {
			t.Errorf("%s: sign-in started", tc.name)
		}
	}
	f := newFakeOAuth(t)
	cs := f.service(t)
	for i := 0; i < connectorMaxPendingKey; i++ {
		if _, err := cs.begin(context.Background(), "key1", cs.catalog["github"]); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := cs.begin(context.Background(), "key1", cs.catalog["github"]); err == nil {
		t.Fatal("pending sign-ins not bounded per key")
	}
	// SECURITY: the real client refuses loopback services at connect time (CWE-918).
	cs.client = offerClient(false, nil)
	cs.meta = map[string]*connectorMeta{}
	if _, err := cs.discover(context.Background(), cs.catalog["github"]); err == nil {
		t.Fatal("loopback service reached")
	}
}

func TestConnectorRoutes(t *testing.T) {
	f := newFakeOAuth(t)
	e := setup(t, nil)
	_, user, _ := e.gw.Keys.Create("u", "user", nil, nil)
	_, other, _ := e.gw.Keys.Create("o", "user", nil, nil)
	if r := e.call("GET", "/v1/connectors", user, nil); r.status != 403 {
		t.Fatalf("connectors off: %d", r.status)
	}
	e.gw.conns = f.service(t)
	e.gw.Cfg.Connectors = "admin"
	if r := e.call("GET", "/v1/connectors", user, nil); r.status != 403 {
		t.Fatalf("admin only: %d", r.status)
	}
	e.gw.Cfg.Connectors = "all"
	if r := e.call("GET", "/v1/connectors", "", nil); r.status != 401 {
		t.Fatalf("no key: %d", r.status)
	}
	r := e.call("GET", "/v1/connectors", user, nil)
	if r.status != 200 || !strings.Contains(r.text, `"state":"not_connected"`) {
		t.Fatalf("list: %d %s", r.status, r.text)
	}
	if r := e.call("POST", "/v1/connectors/nope/connect", user, nil); r.status != 404 {
		t.Fatalf("unknown connector: %d", r.status)
	}
	r = e.call("POST", "/v1/connectors/github/connect", user, nil)
	addr, _ := r.json["authorize_url"].(string)
	if r.status != 200 || addr == "" {
		t.Fatalf("connect: %d %s", r.status, r.text)
	}
	u, _ := url.Parse(addr)
	state := u.Query().Get("state")
	// The browser comes back with code, state and iss; no key needed.
	cb := func(q string) resp { return e.call("GET", "/v1/connectors/oauth/callback?"+q, "", nil) }
	if r := cb("state=" + strings.Repeat("A", 43) + "&code=x"); r.status != 400 || strings.Contains(r.text, "AAAA") {
		t.Fatalf("unknown state: %d %s", r.status, r.text)
	}
	r = cb("state=" + url.QueryEscape(state) + "&code=authcode-Q7z&iss=" + url.QueryEscape(f.issuer))
	if r.status != 200 || !strings.Contains(r.text, "Connected.") || strings.Contains(r.text, "authcode-Q7z") ||
		!strings.Contains(r.h.Get("Content-Security-Policy"), "default-src 'none'") || r.h.Get("Cache-Control") != "no-store" {
		t.Fatalf("callback: %d %s %v", r.status, r.text, r.h)
	}
	if r := cb("state=" + url.QueryEscape(state) + "&code=authcode-Q7z&iss=" + url.QueryEscape(f.issuer)); r.status != 400 {
		t.Fatalf("replayed callback: %d", r.status)
	}
	r = e.call("GET", "/v1/connectors", user, nil)
	if !strings.Contains(r.text, `"state":"connected"`) || strings.Contains(r.text, "AT-1") || strings.Contains(r.text, "RT-1") {
		t.Fatalf("after sign-in: %s", r.text)
	}
	if r := e.call("GET", "/v1/connectors/github", other, nil); !strings.Contains(r.text, `"state":"not_connected"`) {
		t.Fatalf("other key sees it: %s", r.text)
	}
	// An error answer from the service stores nothing and does not echo its text.
	r = e.call("POST", "/v1/connectors/github/connect", other, nil)
	u, _ = url.Parse(r.json["authorize_url"].(string))
	r = cb("state=" + url.QueryEscape(u.Query().Get("state")) + "&error=access_denied&error_description=%3Cscript%3E")
	if strings.Contains(r.text, "<script>") || strings.Contains(r.text, "access_denied") {
		t.Fatalf("error echoed: %s", r.text)
	}
	if r := e.call("DELETE", "/v1/connectors/github", user, nil); r.status != 200 || r.json["deleted"] != true {
		t.Fatalf("delete: %d %s", r.status, r.text)
	}
	found := 0
	for _, ev := range e.gw.audit.view(50) {
		if strings.HasPrefix(ev.Path, "/v1/connectors/github") {
			found++
			if strings.Contains(fmt.Sprint(ev), "authcode-Q7z") {
				t.Fatal("code in audit")
			}
		}
	}
	if found != 3 { // connected, refused (error), revoked
		t.Fatalf("audit events: %d", found)
	}
}

// TestGrantedScopes: GitHub's token response separates scopes with commas, RFC 6749 with spaces; both display as a list.
func TestGrantedScopes(t *testing.T) {
	for in, want := range map[string]string{
		"read:org,repo":      "read:org|repo",
		"repo read:org":      "repo|read:org",
		" repo , read:org  ": "repo|read:org",
		"":                   "",
	} {
		if got := strings.Join(grantedScopes(in), "|"); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
	if n := len(grantedScopes(strings.Repeat("a,", 100))); n != connectorMaxScopes {
		t.Errorf("not capped: %d", n)
	}
}
