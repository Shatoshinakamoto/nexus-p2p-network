// File: accounts_accept_test.go — tests for universal account tokens at the Go gateway (ADR-030
// phase A2a): settings, tokens issued by a real accounts.Service, forged, expired, foreign and
// wrong-audience tokens, per-route scopes, admin routes, and the per-account user key.
package gateway

import (
	"encoding/base64"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/accounts"
)

const (
	acctGW      = "gw-accounts-test"
	acctHomeURL = "https://home.example"
	acctKey     = "accounts-key-0123456789abcdefghijklmnopqrstu"
)

type acctFixture struct {
	*env
	svc  *accounts.Service
	keys *accounts.Keys
}

func setupAccounts(t *testing.T, mod func(*Config)) *acctFixture {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "home")
	st, err := accounts.OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	k, err := accounts.LoadOrCreateKeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := accounts.Config{Issuer: acctHomeURL, MaxAccounts: 10, SessionDays: 1, AccessTTL: 5 * time.Minute}
	svc := accounts.NewService(cfg, st, k, slog.New(slog.NewTextHandler(io.Discard, nil)))
	pubKey := k.PublicKeys()[k.KeyID]
	e := setup(t, func(c *Config) {
		c.AccountsAccept, c.GatewayID, c.AccountsKey = "on", acctGW, acctKey
		c.AccountsHomes = []string{acctHomeURL + "|" + base64.RawURLEncoding.EncodeToString(pubKey)}
		if mod != nil {
			mod(c)
		}
	})
	return &acctFixture{env: e, svc: svc, keys: k}
}

// token signs in a new account at the home and returns an access token for audience.
func (f *acctFixture) token(email, audience string, scopes ...string) string {
	f.t.Helper()
	a, _, aerr := f.svc.AdminCreate(email, "", "127.0.0.1")
	if aerr != nil {
		f.t.Fatal(aerr)
	}
	all := append(append([]string{}, accounts.DefaultScopes...), "account")
	_, x, serr := f.svc.NewSession(a, "p2p-ai-ide", "test", all, "127.0.0.1")
	if serr != nil {
		f.t.Fatal(serr)
	}
	tok, _, ierr := f.svc.IssueAccess(x, audience, scopes)
	if ierr != nil {
		f.t.Fatal(ierr)
	}
	return tok
}

func TestAccountsConfig(t *testing.T) {
	base := func() Config {
		c := DefaultConfig()
		c.AdminKey, c.EnrollToken, c.SigningKey = adminKey, enroll, signKey
		c.AccountsAccept, c.GatewayID, c.AccountsKey = "on", acctGW, acctKey
		c.AccountsHomes = []string{acctHomeURL + "|" + base64.RawURLEncoding.EncodeToString(make([]byte, 32))}
		return c
	}
	c := base()
	if err := c.Validate(); err != nil {
		t.Fatalf("valid settings refused: %v", err)
	}
	for name, mod := range map[string]func(*Config){
		"bad switch":        func(c *Config) { c.AccountsAccept = "yes" },
		"no homes":          func(c *Config) { c.AccountsHomes = nil },
		"short key":         func(c *Config) { c.AccountsKey = "short" },
		"key = admin key":   func(c *Config) { c.AccountsKey = c.AdminKey },
		"default id":        func(c *Config) { c.GatewayID = DefaultConfig().GatewayID },
		"bad id":            func(c *Config) { c.GatewayID = "Gateway One" },
		"http remote home":  func(c *Config) { c.AccountsHomes = []string{"http://home.example|" + strings.Repeat("A", 43)} },
		"short public key":  func(c *Config) { c.AccountsHomes = []string{acctHomeURL + "|AAAA"} },
		"no separator":      func(c *Config) { c.AccountsHomes = []string{acctHomeURL} },
		"duplicate home":    func(c *Config) { c.AccountsHomes = append(c.AccountsHomes, c.AccountsHomes[0]) },
		"query in home url": func(c *Config) { c.AccountsHomes = []string{acctHomeURL + "/?x=1|" + strings.Repeat("A", 43)} },
	} {
		c := base()
		mod(&c)
		if err := c.Validate(); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
	c = base()
	c.AccountsHomes = []string{"http://127.0.0.1:8095|" + strings.Repeat("A", 43)}
	if err := c.Validate(); err != nil {
		t.Fatalf("loopback http home (dev) refused: %v", err)
	}
	// Off: nothing else is required.
	c = DefaultConfig()
	c.AdminKey, c.EnrollToken, c.SigningKey = adminKey, enroll, signKey
	if err := c.Validate(); err != nil || c.AccountsAccept != "off" {
		t.Fatalf("default must be off and valid: %v", err)
	}
	// The secret can come from a file, like the other secrets.
	f := filepath.Join(t.TempDir(), "acct.key")
	_ = os.WriteFile(f, []byte(acctKey+"\n"), 0o600)
	env := map[string]string{"GATEWAY_ADMIN_KEY": adminKey, "GATEWAY_ACCOUNTS_KEY_FILE": f}
	got, err := parseEnvWithSecrets(func(k string) string { return env[k] })
	if err != nil || got.AccountsKey != acctKey {
		t.Fatalf("ACCOUNTS_KEY_FILE: %v", err)
	}
}

// parseEnvWithSecrets runs the secret-file step and the parser without Validate.
func parseEnvWithSecrets(get func(string) string) (Config, error) {
	g, err := withSecretFiles(get)
	if err != nil {
		return Config{}, err
	}
	return parseEnv(g)
}

func TestAccountTokenChat(t *testing.T) {
	f := setupAccounts(t, nil)
	f.addNode("n1", 24, nil)
	tok := f.token("ann@example.org", acctGW, "chat")
	r := f.call("POST", "/v1/chat/completions", tok, chat("hi", nil))
	eq(t, r.status, 200, "chat with an account token: "+r.text)
	r = f.call("GET", "/v1/models", tok, nil)
	eq(t, r.status, 200, "models")
	// One account, one user key, reused by later tokens (usage and caps add up).
	tok2, _, _ := f.svc.IssueAccess(firstSession(t, f.svc), acctGW, []string{"chat"})
	eq(t, f.call("POST", "/v1/chat/completions", tok2, chat("again", nil)).status, 200, "second token")
	keys := f.call("GET", "/v1/admin/keys", adminKey, nil).text
	if n := strings.Count(keys, `"acct u_`); n != 1 {
		t.Fatalf("want one account key, got %d: %s", n, keys)
	}
	if !strings.Contains(keys, `"role":"user"`) {
		t.Fatalf("account key must be role user: %s", keys)
	}
	if u := f.call("GET", "/v1/usage", tok, nil); u.status != 200 || !strings.Contains(u.text, "prompt") {
		t.Fatalf("usage for the account: %d %s", u.status, u.text)
	}
	// A second person gets a separate key.
	other := f.token("bob@example.org", acctGW, "chat")
	eq(t, f.call("POST", "/v1/chat/completions", other, chat("hi", nil)).status, 200, "second account")
	if n := strings.Count(f.call("GET", "/v1/admin/keys", adminKey, nil).text, `"acct u_`); n != 2 {
		t.Fatalf("want two account keys, got %d", n)
	}
}

func firstSession(t *testing.T, svc *accounts.Service) *accounts.Session {
	t.Helper()
	for _, a := range svc.List() {
		for _, x := range svc.Sessions(a.ID) {
			if s, _ := svc.SessionFor(a.ID, x.ID); s != nil {
				return s
			}
		}
	}
	t.Fatal("no session")
	return nil
}

func TestAccountTokenRefusals(t *testing.T) {
	f := setupAccounts(t, nil)
	f.addNode("n1", 24, nil)
	good := f.token("cat@example.org", acctGW, "chat")
	cases := map[string]string{
		"other gateway": f.token("dan@example.org", "gw-someone-else", "chat"),
		"tampered":      good[:len(good)-3] + "AAA",
		"not a token":   "eyJhbGciOiJub25lIn0.e30.",
		"alg none":      base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"at+jwt","kid":"x"}`)) + "." + strings.Split(good, ".")[1] + ".",
		"oversized":     "eyJ" + strings.Repeat("a", accounts.MaxTokenBytes) + ".a.a",
		"own api token": f.token("eve@example.org", acctHomeURL, "account"),
		"foreign home":  foreignToken(t),
		"expired":       expiredToken(t, f.keys),
	}
	for name, tok := range cases {
		r := f.call("POST", "/v1/chat/completions", tok, chat("hi", nil))
		if r.status != 401 {
			t.Fatalf("%s: got %d %s", name, r.status, r.text)
		}
	}
	// Scopes per route.
	projOnly := f.token("fay@example.org", acctGW, "projects:read")
	eq(t, f.call("POST", "/v1/chat/completions", projOnly, chat("hi", nil)).status, 403, "chat without chat scope")
	if r := f.call("GET", "/v1/projects", projOnly, nil); r.status == 401 || r.status == 403 {
		t.Fatalf("projects:read on GET /v1/projects: %d %s", r.status, r.text)
	}
	eq(t, f.call("POST", "/v1/projects", projOnly, Map{"name": "p"}).status, 403, "write without projects:write")
	// Route table (the agent-runs routes answer 503 here before auth because runs are off).
	for _, c := range []struct{ m, p, want string }{
		{"POST", "/v1/chat/completions", "chat"}, {"POST", "/api/generate", "chat"}, {"GET", "/v1/models/m", "chat"}, {"GET", "/v1/tiers", "chat"}, {"GET", "/v1/combos", "chat"}, {"POST", "/v1/tiers", ""},
		{"POST", "/v1/agents/runs", "missions"}, {"GET", "/v1/agents/runs/r1", "missions"}, {"POST", "/v1/runs", "missions"},
		{"GET", "/v1/projects/p1", "projects:read"}, {"DELETE", "/v1/projects/p1", "projects:write"}, {"POST", "/v1/uploads", "projects:write"},
		{"POST", "/v1/models", ""}, {"GET", "/v1/admin/keys", ""}, {"POST", "/v1/nodes/register", ""}, {"GET", "/v1/status", ""},
		{"POST", "/api/pull", ""}, {"GET", "/v1/admin/federation", ""}, {"POST", "/v1/reach/register", ""}, {"GET", "/", ""},
	} {
		if got := accountRouteScope(c.m, c.p); got != c.want {
			t.Fatalf("%s %s: scope %q, want %q", c.m, c.p, got, c.want)
		}
	}
	// Admin, node and unlisted routes never take account tokens, whatever the scopes.
	all := f.token("gus@example.org", acctGW)
	for _, rt := range [][2]string{{"GET", "/v1/admin/keys"}, {"POST", "/v1/admin/keys"}, {"GET", "/v1/admin/nodes/attached"}, {"POST", "/v1/nodes/register"}, {"GET", "/v1/status"}} {
		r := f.call(rt[0], rt[1], all, Map{"name": "x"})
		if r.status != 401 && r.status != 403 {
			t.Fatalf("%s %s with an account token: %d %s", rt[0], rt[1], r.status, r.text)
		}
	}
}

func TestAccountTokensOff(t *testing.T) {
	f := setupAccounts(t, nil)
	tok := f.token("hal@example.org", acctGW, "chat")
	off := setup(t, func(c *Config) { c.GatewayID = acctGW })
	off.addNode("n1", 24, nil)
	eq(t, off.call("POST", "/v1/chat/completions", tok, chat("hi", nil)).status, 401, "accounts off: token refused")
}

func foreignToken(t *testing.T) string {
	k, err := accounts.LoadOrCreateKeys(filepath.Join(t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tok, _ := k.Sign(accounts.Claims{Iss: acctHomeURL, Sub: "u_x", Aud: acctGW, Iat: now.Unix(), Exp: now.Unix() + 300, Jti: "j", Scope: "chat", ClientID: "p2p-ai-ide"})
	return tok
}

func expiredToken(t *testing.T, k *accounts.Keys) string {
	now := time.Now().Add(-10 * time.Minute)
	tok, _ := k.Sign(accounts.Claims{Iss: acctHomeURL, Sub: "u_x", Aud: acctGW, Iat: now.Unix(), Exp: now.Unix() + 300, Jti: "j", Scope: "chat", ClientID: "p2p-ai-ide"})
	return tok
}

// NSR-8: an app finds the account service and the gateway id without a credential; a gateway that takes no sign-ins says
// nothing, and no secret is in the answer.
func TestSignInInfo(t *testing.T) {
	f := setupAccounts(t, nil)
	r := f.call("GET", "/v1/sign-in", "", nil)
	eq(t, r.status, 200, "status")
	eq(t, r.json["gateway_id"], any(acctGW), "gateway id")
	list, _ := r.json["account_services"].([]any)
	if len(list) != 1 || list[0] != any(acctHomeURL) {
		t.Fatalf("account services: %v", r.json["account_services"])
	}
	if len(r.json) != 4 { // object, gateway_id, account_services, scopes: a new field needs a look at what it reveals
		t.Fatalf("unexpected fields: %v", r.json)
	}
	eq(t, f.call("POST", "/v1/sign-in", "", Map{}).status == 200, false, "read only")

	off := setup(t, nil)
	eq(t, off.call("GET", "/v1/sign-in", "", nil).status, 404, "accounts off")
}
