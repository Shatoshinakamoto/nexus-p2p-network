// federation_hub_operator_test.go - tests for operator identity on open hub joins (federation_hub_operator.go).
//
// Covers: settings validation; an open hello without X-P2P-Operator, with a forged, wrong-audience, wrong-scope or
// replayed token is refused; a good token joins and binds the member to the person's pairwise subject; the
// per-person cap; a bound member cannot be taken over by another person; enrollment-token members are unaffected;
// and a real member gateway fetches its token from an account service and joins (end to end, TLS on both links).
package gateway

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/accounts"
)

const testOpIssuer, testOpAudience = "https://accounts.example", "p2p-ai-hub"

// opKeys makes an account-service key pair for the tests.
func opKeys(t *testing.T) *accounts.Keys {
	t.Helper()
	k, err := accounts.LoadOrCreateKeys(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func opKeyB64(k *accounts.Keys) string {
	return base64.RawURLEncoding.EncodeToString(k.Signing.Public().(ed25519.PublicKey))
}

// opToken signs an access token like the account service does.
func opToken(t *testing.T, k *accounts.Keys, sub, aud, scope string) string {
	t.Helper()
	now := time.Now().Unix()
	tok, err := k.Sign(accounts.Claims{Iss: testOpIssuer, Sub: sub, Aud: aud, Iat: now, Exp: now + 300,
		Jti: randHex(16), Scope: scope, ClientID: "p2p-desktop"})
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func operatorHub(k *accounts.Keys, max int) func(*Config) {
	return func(c *Config) {
		c.FederationHubOpen, c.FederationHubOpenMax = true, 10
		c.FederationHubOperator, c.FederationHubOperatorIssuer = "on", testOpIssuer
		c.FederationHubOperatorAudience, c.FederationHubOperatorKeys = testOpAudience, []string{opKeyB64(k)}
		c.FederationHubOperatorMax = max
	}
}

// opJoin runs hello (with the operator header) and auth for a raw member; it returns the first failing status and
// the error code.
func opJoin(t *testing.T, he *hubEnv, priv ed25519.PrivateKey, opTok string) (int, string) {
	t.Helper()
	post := func(path, op string, body any) (int, Map) {
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest("POST", he.srv.URL+path, bytes.NewReader(b))
		if op != "" {
			req.Header.Set("X-P2P-Operator", op)
		}
		r, err := he.srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		raw, _ := io.ReadAll(r.Body)
		var m Map
		_ = json.Unmarshal(raw, &m)
		return r.StatusCode, m
	}
	code := func(m Map) string {
		e, _ := m["error"].(Map)
		if e == nil {
			if em, ok := m["error"].(map[string]any); ok {
				e = em
			}
		}
		s, _ := e["code"].(string)
		return s
	}
	pub := priv.Public().(ed25519.PublicKey)
	mid := sha256Hex(pub)[:40]
	cn := make([]byte, 32)
	_, _ = rand.Read(cn)
	st, out := post("/v1/member/hello", opTok, Map{"protocol_version": 1, "client_nonce_hex": hex.EncodeToString(cn),
		"identity": Map{"member_id": mid, "public_key_hex": hex.EncodeToString(pub), "key_algorithm": "ed25519"}})
	if st != 200 {
		return st, code(out)
	}
	sn, _ := hex.DecodeString(out["server_nonce_hex"].(string))
	sig := ed25519.Sign(priv, fedAuthBytes(cn, sn, out["hub_id"].(string)))
	st, out = post("/v1/member/auth", "", Map{"member_id": mid, "signature_hex": hex.EncodeToString(sig)})
	if st != 200 {
		return st, code(out)
	}
	return 200, ""
}

func newMemberKey() ed25519.PrivateKey {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	return priv
}

func TestHubOperatorSettings(t *testing.T) {
	k := opKeys(t)
	good := func() Config {
		c := Config{FederationHub: "on"}
		operatorHub(k, 3)(&c)
		return c
	}
	c := good()
	if err := validHubOperatorConfig(&c); err != nil {
		t.Fatalf("good hub settings: %v", err)
	}
	if err := validHubOperatorConfig(&Config{}); err != nil {
		t.Fatalf("off needs nothing: %v", err)
	}
	for name, mod := range map[string]func(*Config){
		"bad mode":          func(c *Config) { c.FederationHubOperator = "yes" },
		"hub not open":      func(c *Config) { c.FederationHubOpen = false },
		"http issuer":       func(c *Config) { c.FederationHubOperatorIssuer = "http://accounts.example" },
		"bad audience":      func(c *Config) { c.FederationHubOperatorAudience = "A" },
		"audience = issuer": func(c *Config) { c.FederationHubOperatorAudience = "https://accounts.example" },
		"no keys":           func(c *Config) { c.FederationHubOperatorKeys = nil },
		"short key":         func(c *Config) { c.FederationHubOperatorKeys = []string{"AAAA"} },
		"nine keys": func(c *Config) {
			c.FederationHubOperatorKeys = strings.Split(strings.Repeat(opKeyB64(k)+",", 9), ",")[:9]
		},
		"max 0":   func(c *Config) { c.FederationHubOperatorMax = 0 },
		"max 101": func(c *Config) { c.FederationHubOperatorMax = 101 },
	} {
		c := good()
		mod(&c)
		if validHubOperatorConfig(&c) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Member side: needs open federation and the shared sign-in settings.
	member := func() Config {
		c := Config{Federation: "on", FederationOpen: true, FederationOperator: "on", FederationOperatorAudience: testOpAudience,
			DiscoveryOperatorIssuer: testOpIssuer, DiscoveryOperatorClient: "p2p-desktop", DiscoveryOperatorRefreshFile: "/x/rt"}
		return c
	}
	m := member()
	if err := validHubOperatorConfig(&m); err != nil {
		t.Fatalf("good member settings: %v", err)
	}
	for name, mod := range map[string]func(*Config){
		"bad mode":     func(c *Config) { c.FederationOperator = "1" },
		"token member": func(c *Config) { c.FederationOpen = false },
		"bad audience": func(c *Config) { c.FederationOperatorAudience = "" },
		"no issuer":    func(c *Config) { c.DiscoveryOperatorIssuer = "" },
		"no client":    func(c *Config) { c.DiscoveryOperatorClient = "" },
		"no file":      func(c *Config) { c.DiscoveryOperatorRefreshFile = "" },
	} {
		c := member()
		mod(&c)
		if validHubOperatorConfig(&c) == nil {
			t.Errorf("member %s: accepted", name)
		}
	}
}

func TestHubOperatorOpenJoins(t *testing.T) {
	k := opKeys(t)
	other := opKeys(t) // a key the hub does not pin
	he := newHubEnv(t, operatorHub(k, 2))
	alice, bob := "u_alice000000000000000000000", "u_bob00000000000000000000000"

	// SECURITY: no header, a forged key, the wrong audience and the wrong scope are all refused (CWE-287, CWE-345).
	if st, code := opJoin(t, he, newMemberKey(), ""); st != 401 || code != "operator_required" {
		t.Fatalf("no header: %d %s", st, code)
	}
	for name, tok := range map[string]string{
		"forged":         opToken(t, other, alice, testOpAudience, "operate"),
		"wrong audience": opToken(t, k, alice, "p2p-ai-directory", "operate"),
		"chat scope":     opToken(t, k, alice, testOpAudience, "chat"),
		"garbage":        "a.b.c",
	} {
		if st, _ := opJoin(t, he, newMemberKey(), tok); st != 401 {
			t.Fatalf("%s: %d", name, st)
		}
	}
	he.gw.fails.Success("127.0.0.1") // the refusals above counted towards the lockout; start clean

	// A good token joins; the member is bound to alice's pairwise subject.
	m1 := newMemberKey()
	tok := opToken(t, k, alice, testOpAudience, "operate")
	if st, code := opJoin(t, he, m1, tok); st != 200 {
		t.Fatalf("alice member 1: %d %s", st, code)
	}
	mid1 := sha256Hex(m1.Public().(ed25519.PublicKey))[:40]
	he.h.mu.Lock()
	rec := he.h.members[mid1]
	he.h.mu.Unlock()
	if rec.Operator != alice || rec.Status != "approved" || rec.Trust != "public" {
		t.Fatalf("record: %+v", rec)
	}
	// SECURITY: the same token cannot be used twice (CWE-294).
	if st, _ := opJoin(t, he, newMemberKey(), tok); st != 401 {
		t.Fatalf("replayed token: %d", st)
	}
	he.gw.fails.Success("127.0.0.1")
	// Re-joining the same member with a fresh token works and does not use another place.
	if st, code := opJoin(t, he, m1, opToken(t, k, alice, testOpAudience, "operate")); st != 200 {
		t.Fatalf("alice re-join: %d %s", st, code)
	}
	if st, code := opJoin(t, he, newMemberKey(), opToken(t, k, alice, testOpAudience, "operate")); st != 200 {
		t.Fatalf("alice member 2: %d %s", st, code)
	}
	// SECURITY: the per-person cap (CWE-770).
	if st, code := opJoin(t, he, newMemberKey(), opToken(t, k, alice, testOpAudience, "operate")); st != 403 || code != "operator_limit" {
		t.Fatalf("alice member 3: %d %s", st, code)
	}
	// SECURITY: bob cannot take over alice's member key (CWE-639), but joins with his own.
	if st, _ := opJoin(t, he, m1, opToken(t, k, bob, testOpAudience, "operate")); st != 403 {
		t.Fatalf("bob takes alice's member: %d", st)
	}
	if st, code := opJoin(t, he, newMemberKey(), opToken(t, k, bob, testOpAudience, "operate")); st != 200 {
		t.Fatalf("bob member: %d %s", st, code)
	}
	// Revoking one of alice's members frees a place.
	he.h.mu.Lock()
	r := he.h.members[mid1]
	r.Status = "revoked"
	he.h.members[mid1] = r
	he.h.mu.Unlock()
	if st, code := opJoin(t, he, newMemberKey(), opToken(t, k, alice, testOpAudience, "operate")); st != 200 {
		t.Fatalf("alice after revoke: %d %s", st, code)
	}
	// Enrollment-token members are unaffected: the hub operator vouched for them.
	if st := he.rawMember(t, he.token(t, "invited")).join(); st != 200 {
		t.Fatalf("token member: %d", st)
	}
	// The token is never logged.
	if strings.Contains(he.logs.String(), tok) {
		t.Fatal("operator token in the logs")
	}
}

func TestHubOperatorSeenListRefusesWhenFull(t *testing.T) {
	k := opKeys(t)
	c := Config{FederationHub: "on"}
	operatorHub(k, 3)(&c)
	o, err := newHubOperatorGate(&c)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for i := 0; i < hubOperatorMaxSeen; i++ {
		o.seen.SetExpiry(randHex(8), now.Unix()+300) // unexpired ids
	}
	req := httptest.NewRequest("POST", "/v1/member/hello", nil)
	req.Header.Set("X-P2P-Operator", opToken(t, k, "u_x", testOpAudience, "operate"))
	// SECURITY: refuse, never forget unexpired ids (ADR-053).
	if _, e, _ := o.check(req, now); e == nil || e.status != 503 {
		t.Fatalf("full list: %v", e)
	}
	// Expired ids are pruned first, so the next hello goes through.
	o.seen.SetAllExpiry(now.Unix() - 1)
	req.Header.Set("X-P2P-Operator", opToken(t, k, "u_x", testOpAudience, "operate"))
	if sub, e, _ := o.check(req, now); e != nil || sub != "u_x" {
		t.Fatalf("after expiry: %v %q", e, sub)
	}
	if o.seen.Len() != 1 {
		t.Fatalf("seen list not pruned: %d", o.seen.Len())
	}
}

// A real member gateway with GATEWAY_FEDERATION_OPERATOR=on trades its refresh token at the account service for a hub
// token and joins; without a sign-in it does not join (fail closed).
func TestHubOperatorMemberEndToEnd(t *testing.T) {
	k := opKeys(t)
	he := newHubEnv(t, operatorHub(k, 3))
	var gotAudience string
	acct := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		gotAudience = r.PostForm.Get("resource")
		if r.PostForm.Get("scope") != "operate" || !strings.HasPrefix(r.PostForm.Get("refresh_token"), "p2prt_") {
			w.WriteHeader(400)
			_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(Map{"access_token": opToken(t, k, "u_carol", gotAudience, "operate"),
			"refresh_token": "p2prt_" + strings.Repeat("R", 40), "scope": "operate"})
	}))
	t.Cleanup(acct.Close)
	rtFile := filepath.Join(t.TempDir(), "operator.rt")
	mg := he.realMemberWith(t, "", func(c *Config) {
		c.FederationOpen, c.FederationTokenFile, c.FederationMinNodeTrust = true, "", "public"
		c.FederationOperator, c.FederationOperatorAudience = "on", testOpAudience
		c.DiscoveryOperatorIssuer, c.DiscoveryOperatorClient, c.DiscoveryOperatorRefreshFile = testOpIssuer, "p2p-desktop", rtFile
	})
	if mg.m.op == nil {
		t.Fatal("member has no operator signer")
	}
	// The test account service runs on loopback with its own certificate: trust it and point the issuer there.
	mg.m.op.client = acct.Client()
	mg.m.op.cfg.DiscoveryOperatorIssuer = acct.URL

	// Not signed in yet: no hello is sent.
	if err := mg.m.connect(context.Background()); err == nil || err.Error() != "operator_sign_in" {
		t.Fatalf("connect without sign-in: %v", err)
	}
	writeFile0600(t, filepath.Dir(rtFile), "operator.rt", "p2prt_"+strings.Repeat("S", 40)+"\n")
	if err := mg.m.connect(context.Background()); err != nil {
		t.Fatalf("connect: %v", err)
	}
	if gotAudience != testOpAudience {
		t.Fatalf("token asked for audience %q", gotAudience)
	}
	he.h.mu.Lock()
	rec := he.h.members[mg.m.memberID]
	he.h.mu.Unlock()
	if rec.Operator != "u_carol" {
		t.Fatalf("member record: %+v", rec)
	}
	// The rotated refresh token was saved.
	if b, _ := readSecretFile(rtFile, "rt"); b != "p2prt_"+strings.Repeat("R", 40) {
		t.Fatalf("refresh token not rotated: %q", b)
	}
}
