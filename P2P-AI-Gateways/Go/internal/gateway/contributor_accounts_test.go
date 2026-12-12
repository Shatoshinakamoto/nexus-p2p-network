// File: contributor_accounts_test.go — tests for contributor accounts bound to node keys (PRC-B-31), the combined
// score (PRC-B-33) and the shared contribution ledger for replicas (PRC-B-32).
//
// Security cases covered: only an account token with the MFA-only "contribute" scope reaches the contributor routes
// (plain keys, admin keys and tokens without the scope get 403; NIST IA-2(1)); the node proof must be a signature by
// the node's own key over a single-use challenge of the same account and this gateway id (CWE-287, CWE-294, CWE-347);
// one node, one account (CWE-639); per-account cap; quarantined nodes cannot be shed nor new ones bound (Sybil, design
// 5); approvals cannot book a bound node's credits to another key and "require" refuses unbound public nodes (NIST
// AC-3); a damaged bindings file stops start-up (CWE-636); the shared ledger spends a balance once across replicas
// (CWE-362) and refuses tampered records (CWE-345).
package gateway

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/accounts"
)

// contribEnv is an attach gateway with approvals, reputation, credits, account sign-ins and contributor accounts on,
// plus the account service ("home") that issues the tokens.
type contribEnv struct {
	*attachEnv
	svc *accounts.Service
}

func setupContrib(t *testing.T, mod func(*Config)) *contribEnv {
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
	svc := accounts.NewService(accounts.Config{Issuer: acctHomeURL, MaxAccounts: 10, SessionDays: 1, AccessTTL: 5 * time.Minute},
		st, k, slog.New(slog.NewTextHandler(io.Discard, nil)))
	pub := k.PublicKeys()[k.KeyID]
	ae := setupAttach(t, func(c *Config) {
		c.NodeRequireApproval, c.Reputation, c.Credits, c.CreditsHoldDays = true, true, true, 1
		c.DefaultMinTrust = "public"
		c.AccountsAccept, c.GatewayID, c.AccountsKey = "on", acctGW, acctKey
		c.AccountsHomes = []string{acctHomeURL + "|" + base64.RawURLEncoding.EncodeToString(pub)}
		c.ContributorAccounts, c.ContributorMaxNodes = "on", 8
		c.KeyRateRPS, c.KeyRateBurst = 1000, 1000 // many calls per account key in one test
		if mod != nil {
			mod(c)
		}
	})
	return &contribEnv{attachEnv: ae, svc: svc}
}

// token makes an account and returns a token for this gateway with scopes (the session is granted them all).
func (ce *contribEnv) token(email string, scopes ...string) string {
	ce.t.Helper()
	a, _, aerr := ce.svc.AdminCreate(email, "", "127.0.0.1")
	if aerr != nil {
		ce.t.Fatal(aerr)
	}
	all := append(append([]string{}, accounts.DefaultScopes...), accounts.ContributeScope)
	_, x, serr := ce.svc.NewSession(a, "p2p-desktop", "test", all, "127.0.0.1")
	if serr != nil {
		ce.t.Fatal(serr)
	}
	tok, _, ierr := ce.svc.IssueAccess(x, acctGW, scopes)
	if ierr != nil {
		ce.t.Fatal(ierr)
	}
	return tok
}

// proof signs the bind message for challenge ch with a node key, as `p2pnode --contributor-proof` does.
func contribProof(priv ed25519.PrivateKey, gwID, ch string) Map {
	pub := priv.Public().(ed25519.PublicKey)
	pid := sha256Hex(pub)[:40]
	sig := ed25519.Sign(priv, []byte("P2P-AI-CONTRIBUTOR-BIND-v1\x00"+gwID+"\x00"+ch+"\x00"+pid))
	return Map{"challenge": ch, "peer_id": pid, "public_key_hex": hex.EncodeToString(pub), "signature_hex": hex.EncodeToString(sig)}
}

func (ce *contribEnv) challenge(tok string) string {
	ce.t.Helper()
	r := ce.call("POST", "/v1/contributor/challenge", tok, Map{})
	eq(ce.t, r.status, 200, r.text)
	return r.json["challenge"].(string)
}

func TestContributorAccountsConfig(t *testing.T) {
	base := func() Config {
		c := DefaultConfig()
		c.AdminKey, c.EnrollToken, c.SigningKey = adminKey, enroll, signKey
		c.AccountsAccept, c.GatewayID, c.AccountsKey = "on", acctGW, acctKey
		c.AccountsHomes = []string{acctHomeURL + "|" + base64.RawURLEncoding.EncodeToString(make([]byte, 32))}
		c.NodeRequireApproval = true
		c.NodeListen, c.NodeKeyFile = "127.0.0.1:0", "/tmp/unused-node.key"
		c.ContributorAccounts = "on"
		return c
	}
	if c := base(); c.Validate() != nil {
		t.Fatalf("valid config refused: %v", c.Validate())
	}
	for name, mod := range map[string]func(*Config){
		"bad mode":        func(c *Config) { c.ContributorAccounts = "yes" },
		"no accounts":     func(c *Config) { c.AccountsAccept = "off" },
		"no approval":     func(c *Config) { c.NodeRequireApproval = false },
		"file when off":   func(c *Config) { c.ContributorAccounts, c.ContributorAccountsFile = "off", "/tmp/x" },
		"file with redis": func(c *Config) { c.ContributorAccountsFile, c.RedisURL = "/tmp/x", "redis://127.0.0.1:6379" },
		"max 0":           func(c *Config) { c.ContributorMaxNodes = 0 },
		"max 1001":        func(c *Config) { c.ContributorMaxNodes = 1001 },
	} {
		c := base()
		mod(&c)
		if c.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// PRC-B-32: credits with Redis are allowed now; a credits file with Redis is not.
	c := base()
	c.Reputation, c.Credits, c.RedisURL, c.RedisPrefix = true, true, "redis://127.0.0.1:6379", "p2pgw"
	if err := c.Validate(); err != nil {
		t.Fatalf("credits with Redis refused: %v", err)
	}
	c.CreditsFile = "/tmp/credits.json"
	if c.Validate() == nil {
		t.Fatal("credits file with Redis accepted")
	}
}

func TestContributorAccountsEndToEnd(t *testing.T) {
	ce := setupContrib(t, nil)
	g := ce.gw
	f := newFakeNode(t, ce.attachEnv)
	f.attach(enroll)
	f.run()
	defer f.shutdown()

	alice := ce.token("alice@example.org", accounts.ContributeScope)
	// SECURITY: plain keys (even admin), and account tokens without "contribute", are refused (NIST IA-2(1)).
	for _, cred := range []string{adminKey, ce.userKey(-1), ce.token("nocontrib@example.org")} {
		if r := ce.call("POST", "/v1/contributor/challenge", cred, Map{}); r.status != 403 {
			t.Fatalf("challenge without the contribute scope: %d %s", r.status, r.text)
		}
	}
	// SECURITY: a contribute token reaches only the contributor routes, not chat or admin.
	eq(t, ce.call("POST", "/api/chat", alice, chat("hi", nil)).status, 403, "contribute token on chat")
	eq(t, ce.call("GET", "/v1/admin/contributors", alice, nil).status, 403, "contribute token on admin")

	// A proof for another gateway id fails, and its challenge is used up (CWE-294).
	ch := ce.challenge(alice)
	bad := contribProof(f.priv, "gw-other", ch)
	eq(t, ce.call("POST", "/v1/contributor/nodes", alice, bad).status, 400, "proof for another gateway")
	eq(t, ce.call("POST", "/v1/contributor/nodes", alice, contribProof(f.priv, acctGW, ch)).status, 400, "challenge reused")
	g.fails.Success("127.0.0.1")
	// A proof by another key for this peer id fails (peer id = sha256(public key)).
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	forged := contribProof(other, acctGW, ce.challenge(alice))
	forged["peer_id"] = f.peer
	eq(t, ce.call("POST", "/v1/contributor/nodes", alice, forged).status, 400, "proof by another key")
	// Malformed bodies.
	for _, b := range []Map{{}, {"challenge": "x", "peer_id": f.peer}, {"challenge": ce.challenge(alice), "peer_id": "ZZ", "public_key_hex": "00", "signature_hex": "00"}} {
		eq(t, ce.call("POST", "/v1/contributor/nodes", alice, b).status, 400, "malformed")
	}
	g.fails.Success("127.0.0.1")
	// Bob cannot use Alice's challenge.
	bob := ce.token("bob@example.org", accounts.ContributeScope)
	chA := ce.challenge(alice)
	eq(t, ce.call("POST", "/v1/contributor/nodes", bob, contribProof(f.priv, acctGW, chA)).status, 400, "another account's challenge")

	// The real proof binds.
	r := ce.call("POST", "/v1/contributor/nodes", alice, contribProof(f.priv, acctGW, ce.challenge(alice)))
	eq(t, r.status, 200, r.text)
	// Bound again by the same account: fine, "already".
	r = ce.call("POST", "/v1/contributor/nodes", alice, contribProof(f.priv, acctGW, ce.challenge(alice)))
	if r.status != 200 || r.json["already"] != true {
		t.Fatalf("rebind: %d %s", r.status, r.text)
	}
	// One node, one account (CWE-639).
	eq(t, ce.call("POST", "/v1/contributor/nodes", bob, contribProof(f.priv, acctGW, ce.challenge(bob))).status, 409, "node of another account")
	eq(t, ce.call("DELETE", "/v1/contributor/nodes/"+f.peer, bob, nil).status, 404, "bob unbinds alice's node")

	// The admin list names alice's account key.
	adm := ce.call("GET", "/v1/admin/contributors", adminKey, nil)
	eq(t, adm.status, 200, adm.text)
	list := adm.json["contributors"].([]any)
	if len(list) != 1 {
		t.Fatalf("admin list: %s", adm.text)
	}
	aliceKey := list[0].(Map)["key_id"].(string)

	// Approval: another key for a bound node is refused; none named books to the account (NIST AC-3).
	other1 := ce.call("POST", "/v1/admin/keys", adminKey, Map{"name": "other"}).json["id"].(string)
	eq(t, ce.call("POST", "/v1/admin/nodes/approve", adminKey, Map{"peer_id": f.peer, "trust": "public", "contributor_key": other1}).status, 409, "another contributor key")
	a := ce.call("POST", "/v1/admin/nodes/approve", adminKey, Map{"peer_id": f.peer, "trust": "public"})
	eq(t, a.status, 200, a.text)
	if a.json["approved"].(Map)["contributor_key"] != aliceKey {
		t.Fatalf("approval did not book to the account: %s", a.text)
	}

	// Served work becomes pending credit of the account; the score shows the node and the credits.
	eq(t, ce.call("POST", "/api/chat", ce.userKey(-1), chat("hi", Map{"stream": false})).status, 200, "chat")
	sc := ce.call("GET", "/v1/contributor/score", alice, nil)
	eq(t, sc.status, 200, sc.text)
	if sc.json["node_count"].(float64) != 1 || sc.json["credits"] == nil || sc.json["credits"].(Map)["pending"].(float64) <= 0 {
		t.Fatalf("score: %s", sc.text)
	}
	score := sc.json["score"].(Map)
	if score["combined"].(float64) <= 0 || score["combined"].(float64) >= 1 {
		t.Fatalf("combined score: %s", sc.text)
	}
	// Bob sees none of it (CWE-359).
	if b := ce.call("GET", "/v1/contributor/nodes", bob, nil); b.json["node_count"].(float64) != 0 {
		t.Fatalf("bob sees nodes: %s", b.text)
	}

	// A quarantined node cannot be shed and blocks new bindings (Sybil, design 5).
	n := attachedNodes(g)[0]
	if !g.Reg.Strike(n.Name, 1, "digest_mismatch", true) {
		t.Fatal("strike not applied")
	}
	eq(t, ce.call("DELETE", "/v1/contributor/nodes/"+f.peer, alice, nil).status, 409, "unbind a quarantined node")
	_, fresh, _ := ed25519.GenerateKey(rand.Reader)
	eq(t, ce.call("POST", "/v1/contributor/nodes", alice, contribProof(fresh, acctGW, ce.challenge(alice))).status, 409, "bind while quarantined")
	sc = ce.call("GET", "/v1/contributor/score", alice, nil)
	if q := sc.json["score"].(Map); q["quarantined_nodes"].(float64) != 1 || q["combined"].(float64) >= g.Cfg.ReputationQuarantine {
		t.Fatalf("score with a quarantined node: %s", sc.text)
	}
	// Only an admin unbinds it.
	eq(t, ce.call("DELETE", "/v1/admin/contributors/nodes/"+f.peer, adminKey, nil).status, 200, "admin unbind")
	eq(t, ce.call("DELETE", "/v1/admin/contributors/nodes/"+f.peer, adminKey, nil).status, 404, "admin unbind twice")
}

func TestContributorAccountsRequireAndCap(t *testing.T) {
	ce := setupContrib(t, func(c *Config) { c.ContributorAccounts, c.ContributorMaxNodes = "require", 1 })
	f := newFakeNode(t, ce.attachEnv)
	f.attach(enroll)
	f.run()
	defer f.shutdown()
	// "require": an unbound public node cannot be approved; a trusted one can (the admin knows that contributor).
	eq(t, ce.call("POST", "/v1/admin/nodes/approve", adminKey, Map{"peer_id": f.peer, "trust": "public"}).status, 409, "unbound public")
	eq(t, ce.call("POST", "/v1/admin/nodes/approve", adminKey, Map{"peer_id": f.peer, "trust": "trusted"}).status, 200, "unbound trusted")
	carol := ce.token("carol@example.org", accounts.ContributeScope)
	eq(t, ce.call("POST", "/v1/contributor/nodes", carol, contribProof(f.priv, acctGW, ce.challenge(carol))).status, 200, "bind")
	eq(t, ce.call("POST", "/v1/admin/nodes/approve", adminKey, Map{"peer_id": f.peer, "trust": "public"}).status, 200, "bound public")
	// Per-account cap (1 here).
	_, second, _ := ed25519.GenerateKey(rand.Reader)
	eq(t, ce.call("POST", "/v1/contributor/nodes", carol, contribProof(second, acctGW, ce.challenge(carol))).status, 409, "over the cap")
	// Unbind, then the second fits.
	eq(t, ce.call("DELETE", "/v1/contributor/nodes/"+f.peer, carol, nil).status, 200, "unbind")
	eq(t, ce.call("POST", "/v1/contributor/nodes", carol, contribProof(second, acctGW, ce.challenge(carol))).status, 200, "bind after unbind")
	// With "require" the unbound public node now earns nothing.
	appr, _ := ce.gw.attach.approvals.get(f.peer)
	if k := ce.gw.contribCreditKey(f.peer, appr, TrustPublic); k != "" {
		t.Fatalf("unbound public node earns for %q", k)
	}
}

func TestContributorBindingsFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "bindings.json")
	s := newContribStore(p)
	if err := s.load(); err != nil {
		t.Fatalf("missing file: %v", err)
	}
	pid := strings.Repeat("ab", 20)
	if n, err := s.bind(contribBinding{PeerID: pid, KeyID: "k1", BoundAt: 1}, 8); n != 1 || err != nil {
		t.Fatalf("bind: %d %v", n, err)
	}
	s2 := newContribStore(p)
	if err := s2.load(); err != nil {
		t.Fatal(err)
	}
	if b, ok, _ := s2.get(pid); !ok || b.KeyID != "k1" {
		t.Fatal("binding not kept across restart")
	}
	if fi, err := os.Stat(p); err == nil && !isWindows() && fi.Mode().Perm() != 0o600 {
		t.Fatalf("file mode %v", fi.Mode().Perm())
	}
	// SECURITY: damaged files stop start-up (CWE-636).
	for name, body := range map[string]string{
		"not json":  "{",
		"version":   `{"version":2,"bindings":[]}`,
		"bad peer":  `{"version":1,"bindings":[{"peer_id":"xyz","key_id":"k","bound_at":1}]}`,
		"bad key":   `{"version":1,"bindings":[{"peer_id":"` + pid + `","key_id":"a b","bound_at":1}]}`,
		"duplicate": `{"version":1,"bindings":[{"peer_id":"` + pid + `","key_id":"k","bound_at":1},{"peer_id":"` + pid + `","key_id":"j","bound_at":1}]}`,
	} {
		_ = os.WriteFile(p, []byte(body), 0o600)
		if err := newContribStore(p).load(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Challenges: single use, bound to the key, expire.
	cs := newContribStore("")
	ch, _, _ := cs.newChallenge("k1")
	if ok, _ := cs.takeChallenge(ch, "k2"); ok {
		t.Fatal("challenge taken by another key")
	}
	if ok, _ := cs.takeChallenge(ch, "k1"); ok {
		t.Fatal("challenge usable after a failed take")
	}
	ch, _, _ = cs.newChallenge("k1")
	cs.now = func() time.Time { return time.Now().Add(11 * time.Minute) }
	if ok, _ := cs.takeChallenge(ch, "k1"); ok {
		t.Fatal("expired challenge taken")
	}
}

// PRC-B-31 + PRC-B-32 across replicas: bindings, challenges and the ledger are shared through Redis.
func TestContributorSharedAcrossReplicas(t *testing.T) {
	mr := miniredis.RunT(t)
	a, b := newContribStore(""), newContribStore("")
	a.useShared(sharedClient(t, mr))
	b.useShared(sharedClient(t, mr))
	pid := strings.Repeat("cd", 20)
	ch, _, err := a.newChallenge("k1")
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := b.takeChallenge(ch, "k1"); !ok || err != nil {
		t.Fatalf("challenge from replica a not usable on b: %v %v", ok, err)
	}
	if ok, _ := a.takeChallenge(ch, "k1"); ok {
		t.Fatal("challenge used twice across replicas")
	}
	if n, err := a.bind(contribBinding{PeerID: pid, KeyID: "k1", BoundAt: 1}, 1); n != 1 || err != nil {
		t.Fatalf("bind: %d %v", n, err)
	}
	if n, _ := b.bind(contribBinding{PeerID: pid, KeyID: "k2", BoundAt: 1}, 1); n != -1 {
		t.Fatalf("other account on replica b: %d", n)
	}
	if n, _ := b.bind(contribBinding{PeerID: strings.Repeat("ef", 20), KeyID: "k1", BoundAt: 1}, 1); n != -2 {
		t.Fatalf("per-account cap across replicas: %d", n)
	}
	if got, ok, _ := b.get(pid); !ok || got.KeyID != "k1" {
		t.Fatal("binding not visible on replica b")
	}
	if done, _ := b.unbind(pid, "k2"); done {
		t.Fatal("another key unbound")
	}
	if done, _ := b.unbind(pid, "k1"); !done {
		t.Fatal("owner could not unbind")
	}
	// SECURITY: a tampered binding read back is refused (CWE-345).
	mr.HSet("test:contrib:bind", pid, `{"peer_id":"`+pid+`","key_id":"x y","bound_at":1}`)
	if _, _, err := a.get(pid); err == nil {
		t.Fatal("tampered binding accepted")
	}
}

func TestCreditLedgerShared(t *testing.T) {
	mr := miniredis.RunT(t)
	now := time.Now()
	clock := func() time.Time { return now }
	mk := func() *creditLedger {
		l := newCreditLedger(1, "")
		l.now = clock
		if err := l.useShared(sharedClient(t, mr)); err != nil {
			t.Fatal(err)
		}
		return l
	}
	a, b := mk(), mk()
	a.served("k1", "node-a", 100)
	b.served("k1", "node-b", 50)
	if v := a.view("k1"); v["pending"] != int64(150) {
		t.Fatalf("pending across replicas: %v", v)
	}
	// A strike of node-b (on replica a) voids only node-b's pending credit.
	a.void("node-b")
	if v := b.view("k1"); v["pending"] != int64(100) || v["voided"] != int64(50) {
		t.Fatalf("void across replicas: %v", v)
	}
	now = now.Add(25 * time.Hour)
	if v := b.view("k1"); v["balance"] != int64(100) {
		t.Fatalf("matured balance: %v", v)
	}
	// SECURITY (CWE-362): both replicas race to cover overage; the balance is taken once.
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(l *creditLedger, over int64) {
			defer wg.Done()
			l.cover("k1", over)
		}([]*creditLedger{a, b}[i%2], int64(10+i*3))
	}
	wg.Wait()
	v := a.view("k1")
	if v["balance"].(int64)+v["spent"].(int64) != 100 || v["spent"].(int64) > 100 || v["balance"].(int64) < 0 {
		t.Fatalf("balance not conserved: %v", v)
	}
	// Unknown key: no record, cap applies.
	if a.cover("nobody", 5) {
		t.Fatal("cover for a key with no record")
	}
	// A local ledger with records cannot switch to Redis.
	l := newCreditLedger(1, "")
	l.served("k9", "n", 5)
	if err := l.useShared(sharedClient(t, mr)); err == nil {
		t.Fatal("local records + Redis accepted")
	}
	// SECURITY: a tampered record is neither trusted nor overwritten (CWE-345); the cap applies (fail closed).
	sh := sharedClient(t, mr)
	_ = mr.Set(sh.creditRecKey("k1"), `{"balance":-5}`)
	if a.view("k1") != nil || a.cover("k1", 1) {
		t.Fatal("tampered record trusted")
	}
	a.served("k1", "node-a", 10)
	if got, _ := mr.Get(sh.creditRecKey("k1")); got != `{"balance":-5}` {
		t.Fatal("tampered record overwritten")
	}
	// Redis down: no credit is booked, cover answers false.
	mr.Close()
	b.served("k2", "node-a", 10)
	if b.cover("k2", 1) {
		t.Fatal("cover with Redis down")
	}
}

// TestContributorRoutesOnNodePort: `p2pnode --contributor` (desktop contributor screen) calls the gateway_url in
// node.json, which is the attachment port. The contributor's own routes work there with the same token checks; the
// admin contributor routes and every other API route stay off that port.
func TestContributorRoutesOnNodePort(t *testing.T) {
	ce := setupContrib(t, nil)
	alice := ce.token("alice-np@example.org", accounts.ContributeScope)
	do := func(method, path, cred string, body any) (int, string) {
		var rd io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rd = bytes.NewReader(b)
		}
		req, _ := http.NewRequest(method, ce.node.URL+path, rd)
		if cred != "" {
			req.Header.Set("Authorization", "Bearer "+cred)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	st, body := do("GET", "/v1/contributor/score", alice, nil)
	eq(t, st, 200, "score on the node port: "+body)
	st, body = do("POST", "/v1/contributor/challenge", alice, Map{})
	eq(t, st, 200, "challenge on the node port: "+body)
	var ch struct{ Challenge string }
	_ = json.Unmarshal([]byte(body), &ch)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	st, body = do("POST", "/v1/contributor/nodes", alice, contribProof(priv, acctGW, ch.Challenge))
	eq(t, st, 200, "bind on the node port: "+body)
	// SECURITY: no token, or a token without contribute, is refused there too (NIST IA-2, AC-3).
	st, _ = do("GET", "/v1/contributor/score", "", nil)
	eq(t, st, 401, "no token on the node port")
	st, _ = do("GET", "/v1/contributor/score", ce.token("nocontrib-np@example.org"), nil)
	eq(t, st, 403, "token without contribute on the node port")
	ce.gw.fails.Success("127.0.0.1")
	// SECURITY: admin contributor routes and other API routes are not served on the node port (AC-6).
	for _, p := range []string{"/v1/admin/contributors", "/v1/models"} {
		if st, _ := do("GET", p, adminKey, nil); st == 200 {
			t.Fatalf("%s served on the node port", p)
		}
	}
}
