// File: accounts_feed_test.go — tests of PRC-B-39 at the gateway: the revocation feed from a pinned home (no hub),
// fail-closed when the feed is stale, one ended session refused while the account's other sessions keep working,
// the feed settings, and session revocations carried by a hub (fed_acct_sessions), valid and hostile.
package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/accounts"
)

const feedGW = "gw-feed-test"
const feedKey = "gateway-feed-key-0123456789abcdefghijklmn"

type feedHome struct {
	svc  *accounts.Service
	keys *accounts.Keys
	srv  *httptest.Server
	down bool
}

// newFeedHome runs a real account service on loopback HTTP with the revocation feed on for feedGW.
func newFeedHome(t *testing.T) *feedHome {
	t.Helper()
	fh := &feedHome{}
	var h http.Handler
	fh.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fh.down {
			http.Error(w, "down", 503)
			return
		}
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(fh.srv.Close)
	dir := filepath.Join(t.TempDir(), "home")
	st, err := accounts.OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if fh.keys, err = accounts.LoadOrCreateKeys(dir); err != nil {
		t.Fatal(err)
	}
	cfg := accounts.Config{Issuer: fh.srv.URL, MaxAccounts: 10, SessionDays: 1, AccessTTL: 5 * time.Minute}
	fh.svc = accounts.NewService(cfg, st, fh.keys, slog.New(slog.NewTextHandler(io.Discard, nil)))
	s := accounts.NewServer(fh.svc, "admin-key-for-the-home-0123456789abcdef")
	sum := sha256.Sum256([]byte(feedKey))
	p := filepath.Join(t.TempDir(), "feed-keys")
	if err := os.WriteFile(p, []byte(feedGW+" "+hex.EncodeToString(sum[:])+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	keys, err := accounts.LoadFeedKeys(p, fh.srv.URL, "admin-key-for-the-home-0123456789abcdef", "")
	if err != nil {
		t.Fatal(err)
	}
	s.EnableFeed(keys)
	h = s
	return fh
}

func (fh *feedHome) homeSetting() string {
	return fh.srv.URL + "|" + base64.RawURLEncoding.EncodeToString(fh.keys.PublicKeys()[fh.keys.KeyID])
}

func feedGateway(t *testing.T, fh *feedHome, mod func(*Config)) *env {
	return setup(t, func(c *Config) {
		c.AccountsAccept, c.GatewayID, c.AccountsKey = "on", feedGW, acctKey
		c.AccountsHomes = []string{fh.homeSetting()}
		c.AccountsFeedKey = feedKey
		if mod != nil {
			mod(c)
		}
	})
}

func TestAccountsFeedConfig(t *testing.T) {
	fh := newFeedHome(t)
	base := func() Config {
		c := DefaultConfig()
		c.AdminKey, c.EnrollToken, c.SigningKey = adminKey, enroll, signKey
		c.AccountsAccept, c.GatewayID, c.AccountsKey = "on", feedGW, acctKey
		c.AccountsHomes = []string{fh.homeSetting()}
		c.AccountsFeedKey = feedKey
		return c
	}
	if c := base(); c.Validate() != nil || c.AccountsFeedPollSec != 30 || c.AccountsFeedMaxStaleSec != 600 {
		t.Fatalf("good feed settings: %v %+v", c.Validate(), c.AccountsFeedPollSec)
	}
	for name, mut := range map[string]func(*Config){
		"short key":        func(c *Config) { c.AccountsFeedKey = "short" },
		"key is admin key": func(c *Config) { c.AccountsFeedKey = adminKey },
		"key is acct key":  func(c *Config) { c.AccountsFeedKey = acctKey },
		"no pinned home":   func(c *Config) { c.AccountsHomes = nil },
		"poll too fast":    func(c *Config) { c.AccountsFeedPollSec = 1 },
		"poll too slow":    func(c *Config) { c.AccountsFeedPollSec = 601 },
		"stale too small":  func(c *Config) { c.AccountsFeedMaxStaleSec = 10 },
		"stale too big":    func(c *Config) { c.AccountsFeedMaxStaleSec = 90000 },
		"accounts off":     func(c *Config) { c.AccountsAccept = "off" },
	} {
		c := base()
		mut(&c)
		if c.Validate() == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
	c := base()
	c.AccountsFeedMaxStaleSec = 0 // 0 = never refuse for staleness (documented trade-off)
	if err := c.Validate(); err != nil {
		t.Fatalf("stale 0: %v", err)
	}
}

func TestAccountsFeedEndToEnd(t *testing.T) {
	fh := newFeedHome(t)
	e := feedGateway(t, fh, nil)
	acc, _, aerr := fh.svc.AdminCreate("feed@example.org", "", "127.0.0.1")
	if aerr != nil {
		t.Fatal(aerr)
	}
	_, x1, _ := fh.svc.NewSession(acc, "p2p-ai-ide", "laptop", accounts.DefaultScopes, "127.0.0.1")
	_, x2, _ := fh.svc.NewSession(acc, "tandemforge", "desktop", accounts.DefaultScopes, "127.0.0.1")
	tok1, _, _ := fh.svc.IssueAccess(x1, feedGW, nil)
	tok2, _, _ := fh.svc.IssueAccess(x2, feedGW, nil)

	// Fail closed: no good feed answer yet, so the pinned home's tokens are refused (503, retry).
	if r := e.call("GET", "/v1/models", tok1, nil); r.status != 503 {
		t.Fatalf("token accepted before the first feed answer: %d", r.status)
	}
	e.gw.acctFeedPollAll()
	for _, tok := range []string{tok1, tok2} {
		if r := e.call("GET", "/v1/models", tok, nil); r.status != 200 {
			t.Fatalf("token refused after a good feed answer: %d", r.status)
		}
	}
	if r := e.call("GET", "/v1/admin/accounts/feed", adminKey, nil); r.status != 200 || r.json["enabled"] != true {
		t.Fatalf("feed view: %d %v", r.status, r.json)
	}
	if r := e.call("GET", "/v1/admin/accounts/feed", tok1, nil); r.status == 200 {
		t.Fatal("feed view open to an account token")
	}

	// One session signs out: only its tokens stop working, the other device keeps going.
	time.Sleep(1100 * time.Millisecond) // the revocation must be later than the tokens' iat (whole seconds)
	if !fh.svc.EndSession(acc.ID, x1.ID, "127.0.0.1") {
		t.Fatal("end session")
	}
	if r := e.call("GET", "/v1/models", tok1, nil); r.status != 200 {
		t.Fatalf("revocation applied before the poll: %d", r.status)
	}
	e.gw.acctFeedPollAll()
	if r := e.call("GET", "/v1/models", tok1, nil); r.status != 401 {
		t.Fatalf("ended session still accepted: %d", r.status)
	}
	if r := e.call("GET", "/v1/models", tok2, nil); r.status != 200 {
		t.Fatalf("the account's other session was refused: %d", r.status)
	}

	// The home goes down: tokens keep working until the stale limit, then fail closed.
	fh.down = true
	e.gw.acctFeedPollAll()
	if st := e.gw.acctFeedStatus(); len(st) != 1 || st[0]["last_error"] == nil || st[0]["applied"].(int64) < 1 {
		t.Fatalf("status after an outage: %v", st)
	}
	if e.gw.acctFeedStale(fh.srv.URL, time.Now()) {
		t.Fatal("stale right after a good answer")
	}
	if !e.gw.acctFeedStale(fh.srv.URL, time.Now().Add(11*time.Minute)) {
		t.Fatal("not stale after the limit")
	}
	fh.down = false

	// The account is disabled: every session's tokens are refused.
	time.Sleep(1100 * time.Millisecond)
	if err := fh.svc.SetDisabled(acc.ID, true, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	e.gw.acctFeedPollAll()
	if r := e.call("GET", "/v1/models", tok2, nil); r.status != 401 {
		t.Fatalf("disabled account still accepted: %d", r.status)
	}
	// A wrong feed key gets nothing and records an error.
	e2 := feedGateway(t, fh, func(c *Config) { c.AccountsFeedKey = "another-feed-key-0123456789abcdefghijklm" })
	e2.gw.acctFeedPollAll()
	if st := e2.gw.acctFeedStatus(); len(st) != 1 || !strings.Contains(st[0]["last_error"].(string), "401") {
		t.Fatalf("wrong key status: %v", st)
	}
}

func TestAccountsFeedStaleOff(t *testing.T) {
	fh := newFeedHome(t)
	fh.down = true
	e := feedGateway(t, fh, func(c *Config) { c.AccountsFeedMaxStaleSec = 0 })
	acc, _, _ := fh.svc.AdminCreate("nofeed@example.org", "", "127.0.0.1")
	_, x, _ := fh.svc.NewSession(acc, "p2p-ai-ide", "t", accounts.DefaultScopes, "127.0.0.1")
	tok, _, _ := fh.svc.IssueAccess(x, feedGW, nil)
	e.gw.acctFeedPollAll()
	if r := e.call("GET", "/v1/models", tok, nil); r.status != 200 {
		t.Fatalf("stale 0 must not refuse: %d", r.status)
	}
}

func TestMemberFedAcctSessions(t *testing.T) {
	key := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	sub, sid := "u_"+strings.Repeat("a", 26), "s_"+strings.Repeat("b", 26)
	home := Map{"home": Map{"issuer": "https://accounts.example", "key": key}, "revoked": []any{}}
	good := func() Map {
		return Map{"issuer": "https://accounts.example", "revoked": []any{Map{"sub": sub, "sid": sid, "at": float64(time.Now().Unix())}}}
	}
	cmd := func(cid string, body any) Map {
		return Map{"command_id": cid, "type": "fed_acct_sessions", "fed_acct_sessions": body}
	}
	off := newFedEnv(t, nil)
	off.join(t)
	off.hub.push(off.hub.envelope(cmd("c0", good())))
	off.beat(t)
	if r := off.hub.result(t); refusedCode(r) != "accounts_off" {
		t.Fatalf("accounts off: %v", r)
	}

	fe := newFedEnv(t, memberAccounts)
	fe.join(t)
	// Before the hub announced the home, the issuer is unknown: refused.
	fe.hub.push(fe.hub.envelope(cmd("c1", good())))
	fe.beat(t)
	if r := fe.hub.result(t); refusedCode(r) != "invalid_request" {
		t.Fatalf("unknown issuer: %v", r)
	}
	fe.hub.push(fe.hub.envelope(Map{"command_id": "ch", "type": "fed_accounts", "fed_accounts": home}))
	fe.beat(t)
	fe.hub.noResult(t)
	bad := map[string]func(Map){
		"extra field":    func(b Map) { b["x"] = 1 },
		"other issuer":   func(b Map) { b["issuer"] = "https://evil.example" },
		"bad sid":        func(b Map) { b["revoked"].([]any)[0].(Map)["sid"] = "sess_123" },
		"bad subject":    func(b Map) { b["revoked"].([]any)[0].(Map)["sub"] = "acct_1" },
		"missing sid":    func(b Map) { delete(b["revoked"].([]any)[0].(Map), "sid") },
		"extra in entry": func(b Map) { b["revoked"].([]any)[0].(Map)["aud"] = "x" },
		"fraction time":  func(b Map) { b["revoked"].([]any)[0].(Map)["at"] = 1.5 },
		"future time": func(b Map) {
			b["revoked"].([]any)[0].(Map)["at"] = float64(time.Now().Add(time.Hour).Unix())
		},
		"too many":        func(b Map) { b["revoked"] = make([]any, hubAcctPerCommand+1) },
		"missing revoked": func(b Map) { delete(b, "revoked") },
	}
	i := 0
	for name, mut := range bad {
		b := good()
		mut(b)
		i++
		fe.hub.push(fe.hub.envelope(cmd("cb"+strings.Repeat("1", i), b)))
		fe.beat(t)
		if r := fe.hub.result(t); refusedCode(r) != "invalid_request" {
			t.Fatalf("%s: %v", name, r)
		}
		if fe.gw.accountRevoked("https://accounts.example", sub, sid, 0) {
			t.Fatalf("%s: revocation applied from a refused command", name)
		}
	}
	fe.hub.push(fe.hub.envelope(cmd("cok", good())))
	fe.beat(t)
	fe.hub.noResult(t)
	if !fe.gw.accountRevoked("https://accounts.example", sub, sid, 0) {
		t.Fatal("valid session revocation not applied")
	}
	if fe.gw.accountRevoked("https://accounts.example", sub, "s_"+strings.Repeat("c", 26), 0) {
		t.Fatal("a session revocation hit another session")
	}
	if fe.gw.accountRevoked("https://accounts.example", sub, "", 0) {
		t.Fatal("a session revocation hit the whole account")
	}
}

func TestHubAccountsSessionRevocation(t *testing.T) {
	home := newAcctHomeSrv(t)
	he := newHubEnv(t, hubWithAccounts(home))
	mg := he.realMemberWith(t, he.token(t, "accounts"), memberAccounts)
	ctx := context.Background()
	if err := mg.m.connect(ctx); err != nil {
		t.Fatal(err)
	}
	he.approve(t, mg.m.memberID, "trusted")
	if err := mg.m.heartbeat(ctx); err != nil {
		t.Fatal(err)
	}
	he.h.acctSync(ctx)
	acc, x1 := home.session(t, "sess@example.org")
	_, x2, serr := home.svc.NewSession(acc, "tandemforge", "test", accounts.DefaultScopes, "127.0.0.1")
	if serr != nil {
		t.Fatal(serr)
	}
	tok1, _, e1 := home.svc.IssueAccess(x1, "member-gw", nil)
	tok2, _, e2 := home.svc.IssueAccess(x2, "member-gw", nil)
	if e1 != nil || e2 != nil {
		t.Fatal(e1, e2)
	}
	for _, tok := range []string{tok1, tok2} {
		if r := mg.call("GET", "/v1/models", tok, nil); r.status != 200 {
			t.Fatalf("member refused: %d %s", r.status, r.text)
		}
	}
	time.Sleep(1100 * time.Millisecond)
	if !home.svc.EndSession(acc.ID, x1.ID, "127.0.0.1") {
		t.Fatal("end session")
	}
	he.h.acctSync(ctx)
	if err := mg.m.heartbeat(ctx); err != nil {
		t.Fatal(err)
	}
	if r := mg.call("GET", "/v1/models", tok1, nil); r.status != 401 {
		t.Fatalf("member still accepts an ended session: %d", r.status)
	}
	if r := mg.call("GET", "/v1/models", tok2, nil); r.status != 200 {
		t.Fatalf("member refused the account's other session: %d", r.status)
	}
}
