// File: federation_hub_accounts_test.go — tests for ADR-030 phase A2b (federation_hub_accounts.go and
// acceptAccounts in federation_member.go): a real account service (accounts.Server over loopback
// HTTP), a real hub over TLS and a real member gateway. Covers the home announcement, the audience
// list (tokens only for listed gateways), revocation within one sync and one heartbeat, the hub's own
// sign-ins, audience binding attacks, and hostile fed_accounts commands.
package gateway

import (
	"context"
	"encoding/base64"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/accounts"
)

const hubAcctSecret = "hub-api-key-0123456789abcdefghijklmnopqrstuv"

// acctHomeSrv is a real account service on loopback HTTP with the hub API on and ACCOUNTS_AUDIENCES=hub.
type acctHomeSrv struct {
	svc  *accounts.Service
	keys *accounts.Keys
	srv  *httptest.Server
}

func newAcctHomeSrv(t *testing.T) *acctHomeSrv {
	t.Helper()
	var h http.Handler
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.ServeHTTP(w, r) }))
	t.Cleanup(srv.Close)
	dir := filepath.Join(t.TempDir(), "home")
	st, err := accounts.OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	k, err := accounts.LoadOrCreateKeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := accounts.Config{Issuer: srv.URL, MaxAccounts: 10, SessionDays: 1, AccessTTL: 5 * time.Minute, AudiencesHub: true}
	svc := accounts.NewService(cfg, st, k, slog.New(slog.NewTextHandler(io.Discard, nil)))
	s := accounts.NewServer(svc, "admin-key-for-the-home-0123456789abcdef")
	s.EnableHub(hubAcctSecret)
	h = s
	return &acctHomeSrv{svc: svc, keys: k, srv: srv}
}

func (a *acctHomeSrv) homeSetting() string {
	return a.srv.URL + "|" + base64.RawURLEncoding.EncodeToString(a.keys.PublicKeys()[a.keys.KeyID])
}

// session creates an account with a session holding every scope.
func (a *acctHomeSrv) session(t *testing.T, email string) (*accounts.Account, *accounts.Session) {
	t.Helper()
	acc, _, err := a.svc.AdminCreate(email, "", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	_, x, serr := a.svc.NewSession(acc, "p2p-ai-ide", "test", append(append([]string{}, accounts.DefaultScopes...), "account"), "127.0.0.1")
	if serr != nil {
		t.Fatal(serr)
	}
	return acc, x
}

func hubWithAccounts(home *acctHomeSrv) func(*Config) {
	return func(c *Config) {
		c.FederationHubAccountsHome, c.FederationHubAccountsKey = home.homeSetting(), hubAcctSecret
		c.AccountsAccept, c.AccountsKey = "on", acctKey // the hub accepts sign-ins itself too
	}
}

func memberAccounts(c *Config) {
	c.GatewayID, c.AccountsAccept, c.AccountsKey = "member-gw", "on", acctKey
}

func TestHubAccountsEndToEnd(t *testing.T) {
	home := newAcctHomeSrv(t)
	he := newHubEnv(t, hubWithAccounts(home))
	mg := he.realMemberWith(t, he.token(t, "accounts"), memberAccounts)
	ctx := context.Background()
	if err := mg.m.connect(ctx); err != nil {
		t.Fatal(err)
	}
	if err := mg.m.heartbeat(ctx); err != nil {
		t.Fatal(err)
	}
	if b := he.member(t, mg.m.memberID); b["accounts_audience"] != nil {
		t.Fatalf("a pending member bound an audience: %v", b)
	}
	acc, x := home.session(t, "a2b@example.org")
	// Fail closed: the home issues no gateway token before the hub listed its gateways.
	if _, _, e := home.svc.IssueAccess(x, "member-gw", nil); e == nil || e.Code != "invalid_target" {
		t.Fatalf("token issued before the hub listed gateways: %v", e)
	}
	he.approve(t, mg.m.memberID, "trusted")
	if err := mg.m.heartbeat(ctx); err != nil { // binds the audience and delivers the announcement
		t.Fatal(err)
	}
	if b := he.member(t, mg.m.memberID); b["accounts_audience"] != "member-gw" {
		t.Fatalf("audience not bound: %v", b)
	}
	if hs := mg.gw.accountHomes(); len(hs) != 1 || hs[0].issuer != home.srv.URL {
		t.Fatalf("member did not learn the home from the hub: %v", hs)
	}
	he.h.acctSync(ctx)
	if st, _ := he.h.status()["accounts"].(Map); st["last_error"] != nil || st["last_sync"] == nil {
		t.Fatalf("sync: %v", st)
	}
	tok, _, e := home.svc.IssueAccess(x, "member-gw", nil)
	if e != nil {
		t.Fatalf("listed gateway refused: %v", e)
	}
	if _, _, e := home.svc.IssueAccess(x, "gw-not-in-the-hub", nil); e == nil {
		t.Fatal("token issued for a gateway the hub does not list")
	}
	if r := mg.call("GET", "/v1/models", tok, nil); r.status != 200 {
		t.Fatalf("member refused a token from the hub's home: %d %s", r.status, r.text)
	}
	hubTok, _, e := home.svc.IssueAccess(x, "hub-1", nil)
	if e != nil {
		t.Fatalf("hub's own id refused: %v", e)
	}
	if r := he.call("GET", "/v1/models", hubTok, nil); r.status != 200 {
		t.Fatalf("hub refused its home's token: %d %s", r.status, r.text)
	}
	// Revocation: the operator disables the account; one sync and one heartbeat later the same,
	// still unexpired, tokens are refused at the member and at the hub.
	time.Sleep(1100 * time.Millisecond) // the revocation must be later than the tokens' iat (whole seconds)
	if e := home.svc.SetDisabled(acc.ID, true, "127.0.0.1"); e != nil {
		t.Fatal(e)
	}
	he.h.acctSync(ctx)
	if r := he.call("GET", "/v1/models", hubTok, nil); r.status != 401 {
		t.Fatalf("hub still accepts a revoked account: %d", r.status)
	}
	if r := mg.call("GET", "/v1/models", tok, nil); r.status != 200 {
		t.Fatalf("revocation reached the member before its heartbeat: %d", r.status)
	}
	if err := mg.m.heartbeat(ctx); err != nil {
		t.Fatal(err)
	}
	if r := mg.call("GET", "/v1/models", tok, nil); r.status != 401 {
		t.Fatalf("member still accepts a revoked account: %d %s", r.status, r.text)
	}
	// A second sync does not send the same revocation again.
	he.h.acctSync(ctx)
	he.h.mu.Lock()
	waiting := len(he.h.links[mg.m.memberID].acctRevs)
	he.h.mu.Unlock()
	if waiting != 0 {
		t.Fatalf("revocation queued twice: %d", waiting)
	}
	// A new sign-in after the account is enabled again works (tokens after the revocation).
	time.Sleep(1100 * time.Millisecond)
	if e := home.svc.SetDisabled(acc.ID, false, "127.0.0.1"); e != nil {
		t.Fatal(e)
	}
	_, x2, serr := home.svc.NewSession(acc, "p2p-ai-ide", "test", accounts.DefaultScopes, "127.0.0.1")
	if serr != nil {
		t.Fatal(serr)
	}
	tok2, _, e := home.svc.IssueAccess(x2, "member-gw", nil)
	if e != nil {
		t.Fatal(e)
	}
	if r := mg.call("GET", "/v1/models", tok2, nil); r.status != 200 {
		t.Fatalf("a token issued after the revocation is refused: %d", r.status)
	}
}

func TestHubAccountsAudienceBinding(t *testing.T) {
	home := newAcctHomeSrv(t)
	he := newHubEnv(t, hubWithAccounts(home))
	nodes := Map{"trusted": 1}
	a := he.joinedRaw(t, "trusted", nodes)
	b := he.joinedRaw(t, "trusted", nodes)
	// The hub's own id cannot be claimed.
	if st, _ := a.beat(capRec(nodes, Map{"accounts_audience": "hub-1"})); st != 200 {
		t.Fatalf("beat: %d", st)
	}
	if m := he.member(t, a.id); m["accounts_audience"] != nil {
		t.Fatalf("member bound the hub's id: %v", m)
	}
	// First claim wins; the announcement comes in the same answer and verifies with the hub key.
	_, cmds := a.beat(capRec(nodes, Map{"accounts_audience": "gw-a"}))
	if len(cmds) != 1 || cmds[0]["type"] != "fed_accounts" {
		t.Fatalf("no fed_accounts announcement: %v", cmds)
	}
	body := cmds[0]["fed_accounts"].(Map)
	if body["home"].(Map)["issuer"] != home.srv.URL || len(body) != 2 {
		t.Fatalf("announcement: %v", body)
	}
	// Another member cannot take the same id (it would collect a's revocations).
	if _, cmds := b.beat(capRec(nodes, Map{"accounts_audience": "gw-a"})); len(cmds) != 0 || he.member(t, b.id)["accounts_audience"] != nil {
		t.Fatalf("second member took a bound audience: %v", cmds)
	}
	// An approved member cannot switch ids on its own.
	_, _ = a.beat(capRec(nodes, Map{"accounts_audience": "gw-other"}))
	if m := he.member(t, a.id); m["accounts_audience"] != "gw-a" {
		t.Fatalf("audience switched without approval: %v", m)
	}
	// A malformed audience makes the whole record invalid.
	if st, _ := a.beat(capRec(nodes, Map{"accounts_audience": "Bad Id!"})); st != 400 {
		t.Fatalf("malformed audience accepted: %d", st)
	}
	// A new approval frees the binding.
	he.approve(t, a.id, "public")
	_, _ = a.beat(capRec(nodes, Map{"accounts_audience": "gw-other"}))
	if m := he.member(t, a.id); m["accounts_audience"] != "gw-other" {
		t.Fatalf("re-approval did not free the audience: %v", m)
	}
	// The hub lists exactly the bound audiences (and its own id) at the home.
	he.h.acctSync(context.Background())
	_, x := home.session(t, "bind@example.org")
	for aud, want := range map[string]bool{"gw-other": true, "hub-1": true, "gw-a": false} {
		_, _, e := home.svc.IssueAccess(x, aud, nil)
		if (e == nil) != want {
			t.Fatalf("audience %s: issued=%v want %v (%v)", aud, e == nil, want, e)
		}
	}
}

func TestHubAccountsSyncFailures(t *testing.T) {
	home := newAcctHomeSrv(t)
	he := newHubEnv(t, func(c *Config) {
		hubWithAccounts(home)(c)
		c.FederationHubAccountsKey = "a-wrong-hub-key-0123456789abcdefghijklmn"
	})
	he.h.acctSync(context.Background())
	st, _ := he.h.status()["accounts"].(Map)
	if !strings.Contains(st["last_error"].(string), "401") {
		t.Fatalf("wrong hub key not reported: %v", st)
	}
	// SECURITY: the admin view never shows the hub key.
	if r := he.call("GET", "/v1/admin/federation/hub", adminKey, nil); strings.Contains(r.text, hubAcctSecret) || strings.Contains(r.text, "a-wrong-hub-key") {
		t.Fatal("hub key in the admin view")
	}
	home.srv.Close()
	he.h.acctSync(context.Background())
	if st, _ := he.h.status()["accounts"].(Map); st["last_error"] != "account service unreachable" {
		t.Fatalf("unreachable home: %v", st)
	}
}

func TestHubAccountsConfig(t *testing.T) {
	base := func() Config {
		c := DefaultConfig()
		c.AdminKey, c.EnrollToken, c.SigningKey = adminKey, enroll, signKey
		c.GatewayID = "hub-1"
		c.FederationHub, c.FederationHubListen = "on", "127.0.0.1:0"
		c.TLSCert, c.TLSKey = testCertFile, testKeyFile
		c.FederationHubKeyFile, c.FederationHubMembersFile = "/tmp/x-key", "/tmp/x-members"
		c.FederationHubAccountsHome = "https://accounts.example|" + strings.Repeat("A", 43)
		c.FederationHubAccountsKey = hubAcctSecret
		return c
	}
	c := base()
	if err := c.Validate(); err != nil {
		t.Fatalf("valid hub account settings refused: %v", err)
	}
	for name, mod := range map[string]func(*Config){
		"not a hub":         func(c *Config) { c.FederationHub = "off" },
		"home without key":  func(c *Config) { c.FederationHubAccountsKey = "" },
		"key without home":  func(c *Config) { c.FederationHubAccountsHome = "" },
		"short key":         func(c *Config) { c.FederationHubAccountsKey = "short" },
		"key = admin key":   func(c *Config) { c.FederationHubAccountsKey = c.AdminKey },
		"key = account key": func(c *Config) { c.AccountsAccept, c.AccountsKey = "on", hubAcctSecret },
		"http remote home":  func(c *Config) { c.FederationHubAccountsHome = "http://accounts.example|" + strings.Repeat("A", 43) },
		"two homes":         func(c *Config) { c.FederationHubAccountsHome += ",https://b.example|" + strings.Repeat("A", 43) },
	} {
		c := base()
		mod(&c)
		if err := c.Validate(); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
	// A member accepting sign-ins needs no GATEWAY_ACCOUNTS_HOMES: the hub announces the home.
	m := DefaultConfig()
	m.AdminKey, m.EnrollToken, m.SigningKey = adminKey, enroll, signKey
	m.GatewayID, m.AccountsAccept, m.AccountsKey = "member-gw", "on", acctKey
	memberAndHub(&m, t.TempDir())
	if err := validAccountsConfig(&m); err != nil {
		t.Fatalf("member without homes refused: %v", err)
	}
	m.Federation = "off"
	if err := validAccountsConfig(&m); err == nil {
		t.Fatal("no homes and no hub accepted")
	}
}

func TestMemberFedAccountsHostile(t *testing.T) {
	key := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	good := func() Map {
		return Map{"home": Map{"issuer": "https://accounts.example", "key": key},
			"revoked": []any{Map{"sub": "u_" + strings.Repeat("a", 26), "at": float64(time.Now().Unix())}}}
	}
	cmd := func(cid string, body any) Map {
		return Map{"command_id": cid, "type": "fed_accounts", "fed_accounts": body}
	}

	// Accounts off: refused, nothing learned.
	off := newFedEnv(t, nil)
	off.join(t)
	off.hub.push(off.hub.envelope(cmd("c0", good())))
	off.beat(t)
	if r := off.hub.result(t); refusedCode(r) != "accounts_off" {
		t.Fatalf("accounts off: %v", r)
	}
	if len(off.gw.accountHomes()) != 0 {
		t.Fatal("home learned with accounts off")
	}

	fe := newFedEnv(t, memberAccounts)
	fe.join(t)
	bad := map[string]func(Map){
		"extra field":      func(b Map) { b["x"] = 1 },
		"http remote home": func(b Map) { b["home"].(Map)["issuer"] = "http://accounts.example" },
		"short key":        func(b Map) { b["home"].(Map)["key"] = "AAAA" },
		"separator in url": func(b Map) { b["home"].(Map)["issuer"] = "https://a.example|x" },
		"bad subject":      func(b Map) { b["revoked"] = []any{Map{"sub": "acct_123", "at": float64(1)}} },
		"fraction time":    func(b Map) { b["revoked"] = []any{Map{"sub": "u_" + strings.Repeat("a", 26), "at": 1.5}} },
		"future time": func(b Map) {
			b["revoked"] = []any{Map{"sub": "u_" + strings.Repeat("a", 26), "at": float64(time.Now().Add(time.Hour).Unix())}}
		},
		"too many":          func(b Map) { b["revoked"] = make([]any, hubAcctPerCommand+1) },
		"extra in revoked":  func(b Map) { b["revoked"].([]any)[0].(Map)["aud"] = "x" },
		"home not a map":    func(b Map) { b["home"] = "https://accounts.example" },
		"missing revoked":   func(b Map) { delete(b, "revoked") },
		"extra in the home": func(b Map) { b["home"].(Map)["kid"] = "x" },
	}
	i := 0
	for name, mut := range bad {
		b := good()
		mut(b)
		i++
		fe.hub.push(fe.hub.envelope(cmd("c"+strings.Repeat("1", i), b)))
		fe.beat(t)
		if r := fe.hub.result(t); refusedCode(r) != "invalid_request" {
			t.Fatalf("%s: %v", name, r)
		}
		if len(fe.gw.accountHomes()) != 0 {
			t.Fatalf("%s: home learned from a refused command", name)
		}
	}
	// A valid command: learned, and nothing is answered.
	fe.hub.push(fe.hub.envelope(cmd("cok", good())))
	fe.beat(t)
	fe.hub.noResult(t)
	if hs := fe.gw.accountHomes(); len(hs) != 1 || hs[0].issuer != "https://accounts.example" {
		t.Fatalf("home: %v", hs)
	}
	if !fe.gw.accountRevoked("https://accounts.example", "u_"+strings.Repeat("a", 26), "", time.Now().Unix()-5) {
		t.Fatal("revocation not applied")
	}
	if fe.gw.accountRevoked("https://accounts.example", "u_"+strings.Repeat("a", 26), "", time.Now().Unix()+5) {
		t.Fatal("a token issued after the revocation is refused")
	}
}

func TestMemberAccountHomePinWins(t *testing.T) {
	pinned := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	g := New(func() Config {
		c := DefaultConfig()
		c.AccountsAccept, c.AccountsHomes = "on", []string{"https://accounts.example|" + pinned}
		return c
	}())
	other := make([]byte, 32)
	other[0] = 1
	hs, _ := parseAccountHomes([]string{"https://accounts.example|" + base64.RawURLEncoding.EncodeToString(other)})
	if g.setHubAccountHome(hs[0]) {
		t.Fatal("hub replaced the key of an operator-pinned home")
	}
	if got := g.accountHomes(); len(got) != 1 || !sameKeys(got[0].keys, g.acctHomes[0].keys) {
		t.Fatalf("homes: %v", got)
	}
	// The revocation table stays bounded.
	now := time.Now()
	for i := 0; i < maxAcctRevoked+10; i++ {
		g.revokeAccount("https://accounts.example", "u_"+strings.Repeat("b", 20)+base64.RawURLEncoding.EncodeToString([]byte{byte(i >> 8), byte(i), 0, 0})[:6], now.Unix(), now)
	}
	if n := len(g.acct.revoked); n > maxAcctRevoked {
		t.Fatalf("revocations unbounded: %d", n)
	}
}
