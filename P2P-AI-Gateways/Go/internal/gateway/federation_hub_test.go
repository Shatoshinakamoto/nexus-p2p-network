package gateway

// federation_hub_test.go -- tests of the federation hub (federation_hub.go).
//
// Two kinds of member talk to a real hub served over TLS with httptest:
//   - real member gateways (federation_member.go) with a mock node behind them, for the end-to-end
//     path: token, join, approval, routing, the answer and the audit trail;
//   - a raw member written here, which speaks the protocol directly so the tests can send
//     hostile hellos, capacity records and results, and read the hub's signed commands.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// testCertFile and testKeyFile are the repository's self-signed TLS test fixture.
var (
	testCertFile = filepath.Join("..", "..", "..", "..", "decentralized", "gateway-core", "tests", "fixtures", "tls-test-cert.pem")
	testKeyFile  = filepath.Join("..", "..", "..", "..", "decentralized", "gateway-core", "tests", "fixtures", "tls-test-key.pem")
)

// hubEnv is a gateway with the federation hub on and its member listener served over TLS.
type hubEnv struct {
	*env
	h    *fedHub
	srv  *httptest.Server
	dir  string
	logs *syncBuf
}

func hubConfig(dir string) func(*Config) {
	return func(c *Config) {
		c.GatewayID = "hub-1"
		c.FederationHub, c.FederationHubListen = "on", "127.0.0.1:0"
		// The member listener needs a certificate: the test fixture (CN localhost, SAN 127.0.0.1).
		// Most tests serve the handler with httptest's own TLS server instead.
		c.TLSCert, c.TLSKey = testCertFile, testKeyFile
		c.FederationHubKeyFile = filepath.Join(dir, "hub-key")
		c.FederationHubMembersFile = filepath.Join(dir, "members.json")
	}
}

func newHubEnv(t *testing.T, mod func(*Config)) *hubEnv {
	t.Helper()
	dir := t.TempDir()
	e := setup(t, func(c *Config) {
		hubConfig(dir)(c)
		// A short node timeout bounds how long a test request can wait on a raw member.
		c.NodeTimeoutSec = 5
		if mod != nil {
			mod(c)
		}
	})
	if err := e.gw.InitErr(); err != nil {
		t.Fatal(err)
	}
	logs := &syncBuf{}
	e.gw.log = slog.New(slog.NewJSONHandler(logs, nil))
	srv := httptest.NewTLSServer(e.gw.FederationHubHandler())
	t.Cleanup(srv.Close)
	return &hubEnv{env: e, h: e.gw.hub, srv: srv, dir: dir, logs: logs}
}

func (he *hubEnv) pubHex() string { return hex.EncodeToString(he.h.pub) }

// token issues an enrollment token through the admin API.
func (he *hubEnv) token(t *testing.T, label string) string {
	t.Helper()
	r := he.call("POST", "/v1/admin/federation/tokens", adminKey, Map{"label": label})
	tok, _ := r.json["token"].(string)
	if r.status != 201 || !strings.HasPrefix(tok, hubTokenPrefix) || r.h.Get("Cache-Control") != "no-store" {
		t.Fatalf("token: %d %s", r.status, r.text)
	}
	return tok
}

func (he *hubEnv) approve(t *testing.T, mid, trust string) {
	t.Helper()
	if r := he.call("POST", "/v1/admin/federation/members/approve", adminKey, Map{"member_id": mid, "trust": trust}); r.status != 200 {
		t.Fatalf("approve: %d %s", r.status, r.text)
	}
}

// member returns the admin view of one member.
func (he *hubEnv) member(t *testing.T, mid string) Map {
	t.Helper()
	r := he.call("GET", "/v1/admin/federation/members", adminKey, nil)
	list, _ := r.json["members"].([]any)
	for _, x := range list {
		if m, _ := x.(Map); m["member_id"] == mid {
			return m
		}
	}
	return nil
}

// keyWithTrust creates a user key whose requests need at least lvl.
func (he *hubEnv) keyWithTrust(t *testing.T, lvl string) string {
	t.Helper()
	r := he.call("POST", "/v1/admin/keys", adminKey, Map{"name": "u", "min_trust": lvl})
	k, _ := r.json["key"].(string)
	if r.status != 201 || k == "" {
		t.Fatalf("key: %d %s", r.status, r.text)
	}
	return k
}

// memberGW is a real member gateway joined to the hub, with one trusted mock node serving "m".
type memberGW struct {
	*env
	m    *fedMember
	node *mockNode
}

func (he *hubEnv) realMember(t *testing.T, tok string) *memberGW {
	return he.realMemberWith(t, tok, nil)
}

// realMemberWith is realMember with a change to the member's configuration (for example its quota).
func (he *hubEnv) realMemberWith(t *testing.T, tok string, mod func(*Config)) *memberGW {
	t.Helper()
	dir := t.TempDir()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: he.srv.Certificate().Raw})
	caFile := writeFile0600(t, dir, "hub-ca.pem", string(ca))
	tokFile := writeFile0600(t, dir, "fed-token", tok+"\n")
	e := setup(t, func(c *Config) {
		c.GatewayID = "member-gw"
		c.Federation, c.FederationURL, c.FederationHubKeys = "on", he.srv.URL, []string{he.pubHex()}
		c.FederationTokenFile, c.FederationKeyFile, c.FederationCAFile = tokFile, filepath.Join(dir, "fed-key"), caFile
		if mod != nil {
			mod(c)
		}
	})
	if err := e.gw.InitErr(); err != nil {
		t.Fatal(err)
	}
	mg := &memberGW{env: e, m: e.gw.fed}
	mg.node = e.addNode("n1", 24, nil)
	return mg
}

// drive heartbeats the member until ch has an answer (at most 3 s).
func (mg *memberGW) drive(t *testing.T, ch <-chan resp) resp {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case r := <-ch:
			return r
		default:
		}
		if err := mg.m.heartbeat(context.Background()); err != nil {
			t.Fatalf("member heartbeat: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timed out waiting for the federated answer")
	return resp{}
}

// rawMember speaks the member protocol directly.
type rawMember struct {
	t       *testing.T
	he      *hubEnv
	priv    ed25519.PrivateKey
	id      string
	token   string
	session string
}

func (he *hubEnv) rawMember(t *testing.T, tok string) *rawMember {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	return &rawMember{t: t, he: he, priv: priv, id: sha256Hex(priv.Public().(ed25519.PublicKey))[:40], token: tok}
}

func (rm *rawMember) post(path, bearer string, body any) (int, Map) {
	rm.t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", rm.he.srv.URL+path, bytes.NewReader(b))
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	r, err := rm.he.srv.Client().Do(req)
	if err != nil {
		rm.t.Fatal(err)
	}
	defer r.Body.Close()
	raw, _ := io.ReadAll(r.Body)
	var m Map
	_ = json.Unmarshal(raw, &m)
	return r.StatusCode, m
}

func (rm *rawMember) hello(extra func(Map)) (int, Map, []byte) {
	cn := make([]byte, 32)
	_, _ = rand.Read(cn)
	body := Map{"protocol_version": 1, "client_nonce_hex": hex.EncodeToString(cn), "software": "raw-member",
		"identity": Map{"member_id": rm.id, "public_key_hex": hex.EncodeToString(rm.priv.Public().(ed25519.PublicKey)), "key_algorithm": "ed25519"}}
	if extra != nil {
		extra(body)
	}
	st, out := rm.post("/v1/member/hello", rm.token, body)
	return st, out, cn
}

// join runs hello and auth and keeps the session token; it returns the first failing status.
func (rm *rawMember) join() int {
	st, out, cn := rm.hello(nil)
	if st != 200 {
		return st
	}
	sn, _ := hex.DecodeString(out["server_nonce_hex"].(string))
	sig := ed25519.Sign(rm.priv, fedAuthBytes(cn, sn, out["hub_id"].(string)))
	st, out = rm.post("/v1/member/auth", "", Map{"member_id": rm.id, "signature_hex": hex.EncodeToString(sig)})
	if st != 200 {
		return st
	}
	rm.session = out["session_token"].(string)
	return 200
}

// beat sends a capacity record and returns the verified command payloads.
func (rm *rawMember) beat(rec Map) (int, []Map) {
	rm.t.Helper()
	st, out := rm.post("/v1/member/heartbeat", rm.session, Map{"capacity": rec})
	if st != 200 {
		return st, nil
	}
	v, _ := newFedVerifier([]string{rm.he.pubHex()}, 8<<20)
	var cmds []Map
	list, _ := out["commands"].([]any)
	for _, x := range list {
		raw, _ := json.Marshal(x)
		// SECURITY check of the hub side: every command verifies with the member's own strict
		// verifier and the pinned hub key.
		cmd, code := v.verify(raw, rm.he.h.hubID, time.Now().Unix())
		if code != "" {
			rm.t.Fatalf("hub command does not verify: %s", code)
		}
		cmds = append(cmds, cmd)
	}
	return st, cmds
}

func (rm *rawMember) result(body Map) int {
	st, _ := rm.post("/v1/member/command_result", rm.session, body)
	return st
}

// capRec is a capacity record offering model m with the given node counts.
func capRec(nodes Map, extra Map) Map {
	rec := Map{"version": 1, "models": []any{Map{"name": "m", "digests": []any{}, "nodes": nodes}}, "free_slots": 2,
		"max_concurrent": 2, "quota_remaining_tokens": 1000000, "min_node_trust": "trusted"}
	for k, v := range extra {
		if v == nil {
			delete(rec, k)
		} else {
			rec[k] = v
		}
	}
	return rec
}

// okResult is a valid fed_infer result for the command cmd.
func okResult(cmd Map, content string, p, k int) Map {
	body := cmd["fed_infer"].(Map)
	return Map{"command_id": cmd["command_id"], "request_id": body["request_id"], "status": "ok",
		"result": Map{"model": "m", "message": Map{"role": "assistant", "content": content}, "done_reason": "stop",
			"truncated": false, "usage": Map{"prompt_tokens": p, "completion_tokens": k}}}
}

// joinedRaw returns a raw member that joined, was approved at lvl and sent one record.
func (he *hubEnv) joinedRaw(t *testing.T, lvl string, nodes Map) *rawMember {
	t.Helper()
	rm := he.rawMember(t, he.token(t, "raw"))
	if st := rm.join(); st != 200 {
		t.Fatalf("join: %d", st)
	}
	if st, _ := rm.beat(capRec(nodes, nil)); st != 200 {
		t.Fatalf("beat: %d", st)
	}
	he.approve(t, rm.id, lvl)
	return rm
}

// nextCommand heartbeats until the hub hands out a command.
func (rm *rawMember) nextCommand(rec Map) Map {
	rm.t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, cmds := rm.beat(rec); len(cmds) > 0 {
			return cmds[0]
		}
		time.Sleep(10 * time.Millisecond)
	}
	rm.t.Fatal("no command from the hub")
	return nil
}

// memberAndHub turns on the member side of a hub configuration (nested hubs, slice 7g).
func memberAndHub(c *Config, dir string) {
	c.Federation, c.FederationURL, c.FederationHubKeys = "on", "https://hub.example", []string{strings.Repeat("ab", 32)}
	c.FederationTokenFile, c.FederationKeyFile = filepath.Join(dir, "t"), filepath.Join(dir, "k")
}

func TestFederationHubConfigValidation(t *testing.T) {
	dir := t.TempDir()
	base := func(mod func(*Config)) error {
		c := DefaultConfig()
		c.AdminKey, c.EnrollToken, c.SigningKey = adminKey, enroll, signKey
		hubConfig(dir)(&c)
		if mod != nil {
			mod(&c)
		}
		return c.Validate()
	}
	if err := base(nil); err != nil {
		t.Fatalf("valid hub config refused: %v", err)
	}
	if err := base(func(c *Config) { memberAndHub(c, dir) }); err != nil {
		t.Fatalf("hub and member (nested hubs) refused: %v", err)
	}
	bad := map[string]func(*Config){
		"bad switch":         func(c *Config) { c.FederationHub = "yes" },
		"no listen":          func(c *Config) { c.FederationHubListen = "" },
		"bad listen":         func(c *Config) { c.FederationHubListen = "8443" },
		"listen = api":       func(c *Config) { c.FederationHubListen = c.Listen },
		"no tls":             func(c *Config) { c.TLSCert, c.TLSKey, c.AllowInsecureHTTP = "", "", true },
		"no key file":        func(c *Config) { c.FederationHubKeyFile = "" },
		"no members file":    func(c *Config) { c.FederationHubMembersFile = "" },
		"key = members file": func(c *Config) { c.FederationHubMembersFile = c.FederationHubKeyFile },
		"key = plan key":     func(c *Config) { c.PlanKeyFile = c.FederationHubKeyFile },
		// Slice 7g: a hub may be a member too, but never with a shared key or token file.
		"member key = hub key": func(c *Config) {
			memberAndHub(c, dir)
			c.FederationKeyFile = c.FederationHubKeyFile
		},
		"member token = hub members file": func(c *Config) {
			memberAndHub(c, dir)
			c.FederationTokenFile = c.FederationHubMembersFile
		},
		"redis": func(c *Config) { c.RedisURL = "redis://127.0.0.1:6379" },
	}
	for name, mod := range bad {
		if err := base(mod); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Off is valid without any other hub setting.
	c := DefaultConfig()
	c.AdminKey, c.EnrollToken, c.SigningKey = adminKey, enroll, signKey
	if err := c.Validate(); err != nil || c.FederationHub != "off" {
		t.Fatalf("default: %v %q", err, c.FederationHub)
	}
	// The environment names reach the config.
	env := map[string]string{"GATEWAY_FEDERATION_HUB": "ON", "GATEWAY_FEDERATION_HUB_LISTEN": "0.0.0.0:8443",
		"GATEWAY_FEDERATION_HUB_KEY_FILE": "/k", "GATEWAY_FEDERATION_HUB_PUBKEY_FILE": "/p", "GATEWAY_FEDERATION_HUB_MEMBERS_FILE": "/m"}
	cfg, _ := ConfigFromEnv(func(k string) string { return env[k] })
	if cfg.FederationHub != "on" || cfg.FederationHubListen != "0.0.0.0:8443" || cfg.FederationHubKeyFile != "/k" ||
		cfg.FederationHubPubKeyFile != "/p" || cfg.FederationHubMembersFile != "/m" {
		t.Fatalf("env: %+v", cfg)
	}
}

func TestFederationHubEndToEnd(t *testing.T) {
	he := newHubEnv(t, nil)
	user := he.userKey(-1)
	// No member yet: the model is not served.
	if r := he.call("POST", "/v1/chat/completions", user, chat("hello fed", nil)); r.status != 503 {
		t.Fatalf("before members: %d %s", r.status, r.text)
	}
	mg := he.realMember(t, he.token(t, "network A"))
	if err := mg.m.connect(context.Background()); err != nil {
		t.Fatalf("member connect: %v", err)
	}
	if err := mg.m.heartbeat(context.Background()); err != nil {
		t.Fatalf("member heartbeat: %v", err)
	}
	// Pending until approved: no routing entry, no work.
	if m := he.member(t, mg.m.memberID); m == nil || m["status"] != "pending" || m["connected"] != true || m["label"] != "network A" {
		t.Fatalf("pending member: %v", m)
	}
	if e, _ := he.member(t, mg.m.memberID)["entries"].([]any); len(e) != 0 {
		t.Fatalf("a pending member has routing entries: %v", e)
	}
	for _, k := range []string{user, he.keyWithTrust(t, "public")} {
		if r := he.call("POST", "/v1/chat/completions", k, chat("hello fed", nil)); r.status != 503 {
			t.Fatalf("pending member served: %d", r.status)
		}
	}
	mg.node.mu.Lock()
	hits := mg.node.hits
	mg.node.mu.Unlock()
	if hits != 0 {
		t.Fatal("a pending member got work")
	}
	he.approve(t, mg.m.memberID, "trusted")
	m := he.member(t, mg.m.memberID)
	entries, _ := m["entries"].([]any)
	if m["status"] != "approved" || m["trust"] != "trusted" || len(entries) != 1 || entries[0] != hubEntryName(mg.m.memberID, TrustTrusted) ||
		m["verification"] != "self_reported" {
		t.Fatalf("approved member: %v", m)
	}
	// A hub user's request runs on the member's node and comes back.
	r := mg.drive(t, he.chatAsync(user, chat("hello fed", nil)))
	if r.status != 200 {
		t.Fatalf("federated chat: %d %s", r.status, r.text)
	}
	ch, _ := r.json["choices"].([]any)
	msg := ch[0].(Map)["message"].(Map)
	if msg["content"] != "mock:hello fed" {
		t.Fatalf("answer: %s", r.text)
	}
	if u, _ := r.json["usage"].(Map); u["prompt_tokens"] != float64(10) || u["completion_tokens"] != float64(5) {
		t.Fatalf("usage: %v", r.json["usage"])
	}
	mg.node.mu.Lock()
	called := mg.node.lastBody != nil
	mg.node.mu.Unlock()
	if !called {
		t.Fatal("member node not called")
	}
	// Streaming works too (the member answers whole; the hub streams it).
	sr := mg.drive(t, he.chatAsync(user, chat("hello again", Map{"stream": true})))
	if sr.status != 200 || !strings.Contains(sr.text, "mock:hello again") || !strings.Contains(sr.text, "[DONE]") {
		t.Fatalf("stream: %d %s", sr.status, sr.text)
	}
	m = he.member(t, mg.m.memberID)
	stats, _ := m["stats"].(Map)
	if stats["ok"] != float64(2) || stats["requests"] != float64(2) || stats["completion_tokens"] != float64(10) {
		t.Fatalf("stats: %v", m)
	}
	logs := he.logs.String()
	if !strings.Contains(logs, `"event":"federated_request"`) || !strings.Contains(logs, `"outcome":"ok"`) ||
		!strings.Contains(logs, `"event":"member_joined"`) || !strings.Contains(logs, `"event":"member_approved"`) {
		t.Fatalf("audit log: %s", logs)
	}
	members := he.call("GET", "/v1/admin/federation/members", adminKey, nil).text
	for _, secret := range []string{"hello fed", "mock:hello", mg.m.session} {
		if strings.Contains(logs, secret) || strings.Contains(members, secret) {
			t.Fatalf("prompt, answer or session leaked: %q", secret)
		}
	}
	// The hub status and the public identity route.
	if st := he.call("GET", "/v1/admin/federation/hub", adminKey, nil); st.status != 200 || st.json["hub_public_key_hex"] != he.pubHex() ||
		st.json["connected"] != float64(1) {
		t.Fatalf("hub status: %s", st.text)
	}
	resp, err := he.srv.Client().Get(he.srv.URL + "/v1/member/identity")
	if err != nil {
		t.Fatal(err)
	}
	var id Map
	_ = json.NewDecoder(resp.Body).Decode(&id)
	resp.Body.Close()
	if id["hub_id"] != "hub-1" || id["hub_public_key_hex"] != he.pubHex() {
		t.Fatalf("identity: %v", id)
	}
	// The member leaves: its entry leaves routing at once.
	if _, e := mg.m.leave("admin"); e != nil {
		t.Fatalf("leave: %v", e)
	}
	if m := he.member(t, mg.m.memberID); m["connected"] != false {
		t.Fatalf("after leave: %v", m)
	}
	if r := he.call("POST", "/v1/chat/completions", user, chat("after leave", nil)); r.status != 503 {
		t.Fatalf("served after leave: %d", r.status)
	}
}

func TestFederationHubCommandShape(t *testing.T) {
	he := newHubEnv(t, nil)
	rm := he.joinedRaw(t, "trusted", Map{"trusted": 1, "private": 0})
	user := he.userKey(-1)
	ch := he.chatAsync(user, chat("shape check", Map{"temperature": 0.3, "user": "alice@example.org"}))
	cmd := rm.nextCommand(capRec(Map{"trusted": 1}, nil))
	if cmd["type"] != "fed_infer" || len(cmd) != 3 {
		t.Fatalf("command: %v", cmd)
	}
	body := cmd["fed_infer"].(Map)
	for k := range body {
		switch k {
		case "request_id", "model", "messages", "min_trust", "stream", "user", "options":
		default:
			t.Fatalf("unexpected field %q sent to a member: %v", k, body)
		}
	}
	userID, _ := body["user"].(string)
	if body["min_trust"] != "trusted" || body["stream"] != false || !fedIDRe.MatchString(userID) || strings.Contains(userID, user) ||
		strings.Contains(mustJSONString(cmd), "alice") ||
		!fedIDRe.MatchString(body["request_id"].(string)) {
		t.Fatalf("fed_infer: %v", body)
	}
	if opts, _ := body["options"].(Map); opts["temperature"] != 0.3 || opts["num_predict"] == nil {
		t.Fatalf("options: %v", body["options"])
	}
	msgs, _ := body["messages"].([]any)
	if len(msgs) != 1 || len(msgs[0].(Map)) != 2 || msgs[0].(Map)["content"] != "shape check" {
		t.Fatalf("messages: %v", msgs)
	}
	// The same hub user gets the same pseudonym; another user another one.
	if he.h.pseudonym("k1") != he.h.pseudonym("k1") || he.h.pseudonym("k1") == he.h.pseudonym("k2") {
		t.Fatal("pseudonyms are not stable per user")
	}
	if st := rm.result(okResult(cmd, "fine", 3, 2)); st != 200 {
		t.Fatalf("result: %d", st)
	}
	r := within(t, ch, func() {}, "federated answer")
	if r.status != 200 || !strings.Contains(r.text, "fine") {
		t.Fatalf("answer: %d %s", r.status, r.text)
	}
}

func TestFederationHubEffectiveTrust(t *testing.T) {
	he := newHubEnv(t, nil)
	rm := he.joinedRaw(t, "public", Map{"trusted": 2, "private": 0})
	// The hub's default level is trusted: a public member is not eligible.
	r := he.call("POST", "/v1/chat/completions", he.userKey(-1), chat("x", nil))
	if r.status != 503 || !strings.Contains(r.text, "no_eligible_node") {
		t.Fatalf("trusted request on a public member: %d %s", r.status, r.text)
	}
	// A key that accepts public nodes is served, and the member is told "public".
	ch := he.chatAsync(he.keyWithTrust(t, "public"), chat("x", nil))
	cmd := rm.nextCommand(capRec(Map{"trusted": 2}, nil))
	if cmd["fed_infer"].(Map)["min_trust"] != "public" {
		t.Fatalf("level sent: %v", cmd)
	}
	rm.result(okResult(cmd, "ok", 1, 1))
	if r := within(t, ch, func() {}, "public answer"); r.status != 200 {
		t.Fatalf("public request: %d %s", r.status, r.text)
	}
	// A private request never leaves the hub, whatever the member's level.
	he.approve(t, rm.id, "trusted")
	r = he.call("POST", "/v1/chat/completions", he.keyWithTrust(t, "private"), chat("x", nil))
	if r.status != 503 {
		t.Fatalf("private request federated: %d %s", r.status, r.text)
	}

	// The entry rules.
	c := func(models ...hubCapModel) *hubCapacity {
		return &hubCapacity{models: models, maxConc: 2, quota: 10, minNode: TrustTrusted}
	}
	mk := func(name string, p, tr, pub int) hubCapModel {
		return hubCapModel{name: name, nodes: map[Trust]int{TrustPrivate: p, TrustTrusted: tr, TrustPublic: pub}}
	}
	got := hubEntries(TrustTrusted, c(mk("a", 0, 1, 0), mk("b", 0, 0, 3), mk("c", 1, 0, 1), mk("d", 0, 0, 0)))
	if len(got[TrustTrusted].models) != 2 || got[TrustTrusted].models[0] != "a" || got[TrustTrusted].models[1] != "c" ||
		len(got[TrustPublic].models) != 1 || got[TrustPublic].models[0] != "b" || len(got) != 2 {
		t.Fatalf("trusted member entries: %+v", got)
	}
	got = hubEntries(TrustPublic, c(mk("a", 0, 1, 0), mk("b", 0, 0, 3)))
	if len(got) != 1 || len(got[TrustPublic].models) != 2 {
		t.Fatalf("public member entries: %+v", got)
	}
	for name, cc := range map[string]*hubCapacity{
		"no quota":          {models: []hubCapModel{mk("a", 0, 1, 0)}, maxConc: 2, quota: 0},
		"usage unavailable": {models: []hubCapModel{mk("a", 0, 1, 0)}, maxConc: 2, quota: 5, usageUnavailable: true},
		"no slots":          {models: []hubCapModel{mk("a", 0, 1, 0)}, maxConc: 0, quota: 5},
		"no record":         nil,
	} {
		if got := hubEntries(TrustTrusted, cc); len(got) != 0 {
			t.Errorf("%s: entries %+v", name, got)
		}
	}
	// Digests pin the catalog check only when the member reports exactly one.
	one := hubCapModel{name: "a", digests: []string{strings.Repeat("a", 64)}, nodes: map[Trust]int{TrustTrusted: 1}}
	two := hubCapModel{name: "b", digests: []string{strings.Repeat("a", 64), strings.Repeat("b", 64)}, nodes: map[Trust]int{TrustTrusted: 1}}
	got = hubEntries(TrustTrusted, c(one, two))
	if got[TrustTrusted].digests["a"] != strings.Repeat("a", 64) || got[TrustTrusted].digests["b"] != "" {
		t.Fatalf("digests: %+v", got[TrustTrusted].digests)
	}
}

func TestFederationHubHostileJoin(t *testing.T) {
	he := newHubEnv(t, nil)
	tok := he.token(t, "a")
	rm := he.rawMember(t, tok)
	// Unknown token.
	bad := he.rawMember(t, hubTokenPrefix+strings.Repeat("0", 64))
	if st := bad.join(); st != 401 {
		t.Fatalf("unknown token: %d", st)
	}
	// member_id that does not match the key; unknown algorithm; wrong protocol version.
	for name, f := range map[string]func(Map){
		"id mismatch": func(b Map) { b["identity"].(Map)["member_id"] = strings.Repeat("0", 40) },
		"algorithm":   func(b Map) { b["identity"].(Map)["key_algorithm"] = "rsa" },
		"version":     func(b Map) { b["protocol_version"] = 2 },
		"nonce":       func(b Map) { b["client_nonce_hex"] = "00" },
		"software":    func(b Map) { b["software"] = "bad\nlog line" },
	} {
		if st, _, _ := rm.hello(f); st != 400 {
			t.Errorf("%s: %d", name, st)
		}
	}
	// A bad signature is refused, and the nonce pair cannot be used twice.
	st, out, _ := rm.hello(nil)
	if st != 200 {
		t.Fatalf("hello: %d", st)
	}
	if st, _ := rm.post("/v1/member/auth", "", Map{"member_id": rm.id, "signature_hex": strings.Repeat("00", 64)}); st != 401 {
		t.Fatalf("bad signature: %d", st)
	}
	_ = out
	if st, _ := rm.post("/v1/member/auth", "", Map{"member_id": rm.id, "signature_hex": strings.Repeat("00", 64)}); st != 401 {
		t.Fatalf("auth without a pending hello: %d", st)
	}
	// A good join binds the token to this member; another key cannot use the same token.
	if st := rm.join(); st != 200 {
		t.Fatalf("join: %d", st)
	}
	thief := he.rawMember(t, tok)
	if st := thief.join(); st != 403 {
		t.Fatalf("token reuse by another key: %d", st)
	}
	// No session, no heartbeat.
	if st, _ := rm.post("/v1/member/heartbeat", "not-a-session-token", Map{"capacity": capRec(Map{"trusted": 1}, nil)}); st != 401 {
		t.Fatalf("heartbeat without a session: %d", st)
	}
	// Approving is admin only, and private is not a member level.
	if r := he.call("POST", "/v1/admin/federation/members/approve", he.userKey(-1), Map{"member_id": rm.id}); r.status != 401 && r.status != 403 {
		t.Fatalf("user approves: %d", r.status)
	}
	if r := he.call("POST", "/v1/admin/federation/members/approve", adminKey, Map{"member_id": rm.id, "trust": "private"}); r.status != 400 {
		t.Fatalf("private member: %d", r.status)
	}
	if r := he.call("POST", "/v1/admin/federation/members/approve", adminKey, Map{"member_id": strings.Repeat("1", 40)}); r.status != 404 {
		t.Fatalf("unknown member: %d", r.status)
	}
	// The token list never shows a token or its digest.
	list := he.call("GET", "/v1/admin/federation/tokens", adminKey, nil)
	if list.status != 200 || strings.Contains(list.text, tok) || strings.Contains(list.text, sha256Hex([]byte(tok))) ||
		!strings.Contains(list.text, rm.id) {
		t.Fatalf("token list: %s", list.text)
	}
	if r := he.call("GET", "/v1/admin/federation/tokens", he.userKey(-1), nil); r.status != 401 && r.status != 403 {
		t.Fatalf("user lists tokens: %d", r.status)
	}
}

func TestFederationHubHostileRecords(t *testing.T) {
	he := newHubEnv(t, nil)
	rm := he.joinedRaw(t, "trusted", Map{"trusted": 1})
	many := []any{}
	for i := 0; i < fedMaxModels+1; i++ {
		many = append(many, Map{"name": "m" + strings.Repeat("x", i%5) + string(rune('a'+i%26)) + hex.EncodeToString([]byte{byte(i)}), "digests": []any{}, "nodes": Map{"trusted": 1}})
	}
	for name, rec := range map[string]Map{
		"unknown field":   capRec(Map{"trusted": 1}, Map{"node_ids": []any{"n1"}}),
		"version 2":       capRec(Map{"trusted": 1}, Map{"version": 2}),
		"negative slots":  capRec(Map{"trusted": 1}, Map{"free_slots": -1}),
		"fraction":        capRec(Map{"trusted": 1}, Map{"max_concurrent": 1.5}),
		"quota string":    capRec(Map{"trusted": 1}, Map{"quota_remaining_tokens": "lots"}),
		"bad level":       capRec(Map{"admin": 1}, nil),
		"negative count":  capRec(Map{"trusted": -1}, nil),
		"bad min trust":   capRec(Map{"trusted": 1}, Map{"min_node_trust": "root"}),
		"no models":       capRec(Map{"trusted": 1}, Map{"models": nil}),
		"too many models": capRec(Map{"trusted": 1}, Map{"models": many}),
		"bad name":        capRec(Map{"trusted": 1}, Map{"models": []any{Map{"name": "../x", "digests": []any{}, "nodes": Map{}}}}),
		"bad digest":      capRec(Map{"trusted": 1}, Map{"models": []any{Map{"name": "m", "digests": []any{"md5:1"}, "nodes": Map{}}}}),
		"extra model key": capRec(Map{"trusted": 1}, Map{"models": []any{Map{"name": "m", "digests": []any{}, "nodes": Map{}, "host": "10.0.0.1"}}}),
		"duplicate":       capRec(Map{"trusted": 1}, Map{"models": []any{Map{"name": "m", "digests": []any{}, "nodes": Map{}}, Map{"name": "m:latest", "digests": []any{}, "nodes": Map{}}}}),
	} {
		if st, _ := rm.beat(rec); st != 400 {
			t.Errorf("%s: %d", name, st)
		}
	}
	if st, _ := rm.post("/v1/member/heartbeat", rm.session, Map{"capacity": capRec(Map{"trusted": 1}, nil), "extra": 1}); st != 400 {
		t.Fatalf("extra heartbeat field: %d", st)
	}
	if s, _ := he.member(t, rm.id)["stats"].(Map); s["invalid_records"] != float64(15) {
		t.Fatalf("invalid record count: %v", s)
	}
	// A record with no quota left takes the member out of routing.
	if st, _ := rm.beat(capRec(Map{"trusted": 1}, Map{"quota_remaining_tokens": 0})); st != 200 {
		t.Fatalf("beat: %d", st)
	}
	if e, _ := he.member(t, rm.id)["entries"].([]any); len(e) != 0 {
		t.Fatalf("member without quota still routed: %v", e)
	}
}

func TestFederationHubHostileResults(t *testing.T) {
	he := newHubEnv(t, nil)
	rm := he.joinedRaw(t, "trusted", Map{"trusted": 1})
	user := he.userKey(-1)
	rec := capRec(Map{"trusted": 1}, nil)
	bad := map[string]func(cmd Map) Map{
		"content not text": func(cmd Map) Map {
			r := okResult(cmd, "", 1, 1)
			r["result"].(Map)["message"] = Map{"role": "assistant", "content": []any{"x"}}
			return r
		},
		"wrong role": func(cmd Map) Map {
			r := okResult(cmd, "x", 1, 1)
			r["result"].(Map)["message"].(Map)["role"] = "system"
			return r
		},
		"bad done reason": func(cmd Map) Map {
			r := okResult(cmd, "x", 1, 1)
			r["result"].(Map)["done_reason"] = "<script>"
			return r
		},
		"no usage": func(cmd Map) Map {
			r := okResult(cmd, "x", 1, 1)
			delete(r["result"].(Map), "usage")
			return r
		},
		"oversized": func(cmd Map) Map { return okResult(cmd, strings.Repeat("a", fedMaxAnswerBytes+1), 1, 1) },
		"other request id": func(cmd Map) Map {
			r := okResult(cmd, "x", 1, 1)
			r["request_id"] = "someone-else"
			return r
		},
		"unknown status": func(cmd Map) Map { return Map{"command_id": cmd["command_id"], "status": "pwned"} },
	}
	n := 0
	for name, mk := range bad {
		ch := he.chatAsync(user, chat("q", nil))
		cmd := rm.nextCommand(rec)
		if st := rm.result(mk(cmd)); st != 200 {
			t.Fatalf("%s: result post %d", name, st)
		}
		// The gateway answers 502 when every candidate failed with a node error.
		if r := within(t, ch, func() {}, name); r.status != 502 {
			t.Errorf("%s: user got %d %s", name, r.status, r.text)
		}
		n++
		// The scheduler quarantines a member that keeps failing; lift it between cases.
		he.gw.Reg.mu.Lock()
		for _, node := range he.gw.Reg.Nodes {
			node.sched.QuarantinedUntil, node.Failures = 0, 0
		}
		he.gw.Reg.mu.Unlock()
	}
	s, _ := he.member(t, rm.id)["stats"].(Map)
	if s["invalid_results"] != float64(n) || s["ok"] != float64(0) {
		t.Fatalf("stats: %v", s)
	}
	// A member cannot overcharge: token counts are capped by the request.
	ch := he.chatAsync(user, chat("q", Map{"max_tokens": 7}))
	cmd := rm.nextCommand(rec)
	rm.result(okResult(cmd, "x", 1e9, 1e9))
	r := within(t, ch, func() {}, "capped usage")
	if u, _ := r.json["usage"].(Map); r.status != 200 || u["completion_tokens"] != float64(7) || u["prompt_tokens"] != float64(1+64) {
		t.Fatalf("usage not capped: %d %v", r.status, r.json["usage"])
	}
	// A refused or failed request fails over (here: no other candidate, so 503).
	ch = he.chatAsync(user, chat("q", nil))
	cmd = rm.nextCommand(rec)
	rm.result(Map{"command_id": cmd["command_id"], "status": "refused", "error": Map{"code": "busy", "message": "full"}})
	if r := within(t, ch, func() {}, "refused"); r.status != 502 {
		t.Fatalf("refused: %d", r.status)
	}
}

func TestFederationHubPlainChatOnly(t *testing.T) {
	he := newHubEnv(t, nil)
	rm := he.joinedRaw(t, "trusted", Map{"trusted": 1})
	user := he.userKey(-1)
	tools := []any{Map{"type": "function", "function": Map{"name": "get_weather", "parameters": Map{"type": "object"}}}}
	r := he.call("POST", "/v1/chat/completions", user, chat("weather?", Map{"tools": tools}))
	if r.status != 503 {
		t.Fatalf("tools request routed to a member: %d %s", r.status, r.text)
	}
	if _, cmds := rm.beat(capRec(Map{"trusted": 1}, nil)); len(cmds) != 0 {
		t.Fatalf("a command was queued for a tools request: %v", cmds)
	}
	// Defense in depth: dispatch itself refuses a body with tools.
	he.h.mu.Lock()
	var n *Node
	for _, x := range he.h.links[rm.id].nodes {
		n = x
	}
	he.h.mu.Unlock()
	res, _ := he.h.dispatch(context.Background(), n, Map{"model": "m", "messages": []Map{{"role": "user", "content": "x"}}, "tools": tools},
		&job{ID: "job-1", Owner: "k1"})
	if res.StatusCode != 503 {
		t.Fatalf("dispatch with tools: %d", res.StatusCode)
	}
	res, _ = he.h.dispatch(context.Background(), n, Map{"model": "m", "messages": []Map{{"role": "user", "content": "x", "images": []any{"aGk="}}}},
		&job{ID: "job-2", Owner: "k1"})
	if res.StatusCode != 503 {
		t.Fatalf("dispatch with images: %d", res.StatusCode)
	}
	// Embeddings never go to a member.
	if r := he.call("POST", "/v1/embeddings", user, Map{"model": "m", "input": "x"}); r.status != 503 {
		t.Fatalf("embeddings: %d %s", r.status, r.text)
	}
}

func TestFederationHubCancelBusyAndQuarantine(t *testing.T) {
	he := newHubEnv(t, nil)
	rm := he.joinedRaw(t, "trusted", Map{"trusted": 1})
	rec := capRec(Map{"trusted": 1}, Map{"max_concurrent": 1})
	rm.beat(rec)
	user := he.userKey(-1)
	// A hub user who goes away gets the member a fed_cancel.
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		b, _ := json.Marshal(chat("long", nil))
		req, _ := http.NewRequestWithContext(ctx, "POST", he.srv2URL()+"/v1/chat/completions", bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+user)
		if r, err := http.DefaultClient.Do(req); err == nil {
			r.Body.Close()
		}
	}()
	cmd := rm.nextCommand(rec)
	rid := cmd["fed_infer"].(Map)["request_id"]
	// While it runs, a second request finds the member at its max_concurrent of 1 and is
	// refused at once (not after the pickup timeout).
	began := time.Now()
	if r := he.call("POST", "/v1/chat/completions", user, chat("second", nil)); r.status != 502 || time.Since(began) > 2*time.Second {
		t.Fatalf("over max_concurrent: %d after %v", r.status, time.Since(began))
	}
	cancel()
	<-done
	c := rm.nextCommand(rec)
	if c["type"] != "fed_cancel" || c["fed_cancel"].(Map)["request_id"] != rid || len(c["fed_cancel"].(Map)) != 1 {
		t.Fatalf("cancel: %v", c)
	}
	// Failures quarantine the member, and a changed record does not lift it.
	he.gw.Reg.mu.Lock()
	for _, n := range he.gw.Reg.Nodes {
		if n.fedMember != "" {
			n.sched.QuarantinedUntil = he.gw.Reg.clock() + 60
		}
	}
	he.gw.Reg.mu.Unlock()
	rm.beat(capRec(Map{"trusted": 3}, Map{"max_concurrent": 2}))
	quarantined := false
	he.gw.Reg.mu.Lock()
	for _, n := range he.gw.Reg.Nodes {
		if n.fedMember != "" {
			quarantined = he.gw.Reg.stateLocked(n, he.gw.Reg.clock()) == StateQuarantined
		}
	}
	he.gw.Reg.mu.Unlock()
	if !quarantined {
		t.Fatal("a new capacity record lifted the quarantine")
	}
}

func mustJSONString(v any) string { return string(mustJSON(v)) }

// srv2URL is the hub's API address (the env's plain test server).
func (he *hubEnv) srv2URL() string { return he.env.srv.URL }

func TestFederationHubRevoke(t *testing.T) {
	he := newHubEnv(t, nil)
	rm := he.joinedRaw(t, "trusted", Map{"trusted": 1})
	user := he.userKey(-1)
	rec := capRec(Map{"trusted": 1}, nil)
	ch := he.chatAsync(user, chat("q", nil))
	rm.nextCommand(rec)
	// Revoking the member ends its session, takes it out of routing and fails what waits on it.
	if r := he.call("DELETE", "/v1/admin/federation/members/"+rm.id, adminKey, nil); r.status != 200 || r.json["status"] != "revoked" {
		t.Fatalf("revoke: %d %s", r.status, r.text)
	}
	if r := within(t, ch, func() {}, "request on a revoked member"); r.status != 502 {
		t.Fatalf("waiting request: %d", r.status)
	}
	if st, _ := rm.beat(rec); st != 401 {
		t.Fatalf("revoked session still beats: %d", st)
	}
	if st := rm.join(); st != 401 {
		t.Fatalf("revoked token joins: %d", st)
	}
	if r := he.call("POST", "/v1/admin/federation/members/approve", adminKey, Map{"member_id": rm.id, "trust": "trusted"}); r.status != 409 {
		t.Fatalf("re-approve a revoked member: %d", r.status)
	}
	if !strings.Contains(he.logs.String(), `"event":"member_revoked"`) {
		t.Fatalf("audit: %s", he.logs.String())
	}
	// The admin trail has the member's join and the administrator's revoke (admin_observe.go).
	if a := he.call("GET", "/v1/admin/audit", adminKey, nil); !strings.Contains(a.text, `"kind":"federation"`) ||
		!strings.Contains(a.text, `"path":"member_joined"`) || !strings.Contains(a.text, `"subject":"`+rm.id+`"`) ||
		!strings.Contains(a.text, `"path":"/v1/admin/federation/members/`+rm.id+`"`) {
		t.Fatalf("admin trail lacks the federation events: %s", a.text)
	}
	// An unused token can be revoked on its own.
	tok := he.token(t, "spare")
	var tid string
	for _, x := range he.call("GET", "/v1/admin/federation/tokens", adminKey, nil).json["tokens"].([]any) {
		if x.(Map)["label"] == "spare" {
			tid = x.(Map)["token_id"].(string)
		}
	}
	if r := he.call("DELETE", "/v1/admin/federation/tokens/"+tid, adminKey, nil); r.status != 200 {
		t.Fatalf("revoke token: %d", r.status)
	}
	if st := he.rawMember(t, tok).join(); st != 401 {
		t.Fatalf("revoked spare token joins: %d", st)
	}
}

func TestFederationHubMembersFile(t *testing.T) {
	he := newHubEnv(t, nil)
	tok := he.token(t, "a")
	rm := he.rawMember(t, tok)
	if st := rm.join(); st != 200 {
		t.Fatalf("join: %d", st)
	}
	he.approve(t, rm.id, "trusted")
	path := filepath.Join(he.dir, "members.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), tok) || !strings.Contains(string(raw), sha256Hex([]byte(tok))) {
		t.Fatal("the members file must hold the token digest, never the token")
	}
	if st, _ := os.Stat(path); runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 { // no Unix mode bits on Windows
		t.Fatalf("members file mode %v", st.Mode().Perm())
	}
	// A restart keeps the approval and the pseudonym key.
	before := he.h.pseudonym("k1")
	cfg := he.gw.Cfg
	g2 := New(cfg)
	t.Cleanup(g2.Close)
	if err := g2.InitErr(); err != nil {
		t.Fatal(err)
	}
	if g2.hub.members[rm.id].Status != "approved" || g2.hub.pseudonym("k1") != before {
		t.Fatal("approval or pseudonym key lost across a restart")
	}
	// Unsafe or invalid files stop start-up.
	for name, prep := range map[string]func(p string){
		"group readable": func(p string) { _ = os.Chmod(p, 0o640) },
		"invalid record": func(p string) {
			_ = os.WriteFile(p, []byte(`{"version":1,"pseudonym_key_hex":"`+strings.Repeat("ab", 32)+`","tokens":[],"members":[{"member_id":"x","status":"approved","trust":"private"}]}`), 0o600)
		},
		"unknown field": func(p string) {
			_ = os.WriteFile(p, []byte(`{"version":1,"pseudonym_key_hex":"`+strings.Repeat("ab", 32)+`","tokens":[],"members":[],"admins":[]}`), 0o600)
		},
		"bad key": func(p string) {
			_ = os.WriteFile(p, []byte(`{"version":1,"pseudonym_key_hex":"00","tokens":[],"members":[]}`), 0o600)
		},
	} {
		if name == "group readable" && runtime.GOOS == "windows" {
			continue // Windows has no Unix mode bits; the folder's ACL protects the file there
		}
		dir := t.TempDir()
		c := cfg
		c.FederationHubKeyFile, c.FederationHubMembersFile = filepath.Join(dir, "k"), filepath.Join(dir, "m.json")
		_ = os.WriteFile(c.FederationHubMembersFile, raw, 0o600)
		prep(c.FederationHubMembersFile)
		g := New(c)
		if g.InitErr() == nil {
			t.Errorf("%s: start-up not refused", name)
		}
		g.Close()
	}
	// The hub key must differ from the node key (key separation).
	dir := t.TempDir()
	c := cfg
	c.NodeListen, c.NodeKeyFile = "127.0.0.1:0", filepath.Join(dir, "same-key")
	c.FederationHubKeyFile, c.FederationHubMembersFile = c.NodeKeyFile, filepath.Join(dir, "m.json")
	g := New(c)
	if g.InitErr() == nil {
		t.Error("hub key = node key accepted")
	}
	g.Close()
}

func TestFederationHubListenerRules(t *testing.T) {
	he := newHubEnv(t, nil)
	// Unknown paths and methods are 404; the health route counts connected members only.
	for _, p := range []string{"/v1/node/hello", "/v1/admin/keys", "/"} {
		resp, err := he.srv.Client().Post(he.srv.URL+p, "application/json", strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 404 {
			t.Errorf("%s: %d", p, resp.StatusCode)
		}
	}
	// The member listener refuses to start without TLS.
	dir := t.TempDir()
	c := he.gw.Cfg
	c.TLSCert, c.TLSKey = "", ""
	c.FederationHubKeyFile, c.FederationHubMembersFile = filepath.Join(dir, "k"), filepath.Join(dir, "m.json")
	g := New(c)
	t.Cleanup(g.Close)
	if err := g.InitErr(); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if err := g.ServeFederationHub(ln); err == nil || !strings.Contains(err.Error(), "TLS") {
		t.Fatalf("hub listener without TLS: %v", err)
	}
	// With the certificate it serves HTTPS, verified against the fixture as the only CA.
	g2 := New(he.gw.Cfg)
	t.Cleanup(g2.Close)
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() { served <- g2.ServeFederationHub(ln2) }()
	pemCA, err := os.ReadFile(testCertFile)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pemCA)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
	var resp *http.Response
	waitUntil(t, "hub listener", func() bool {
		var e error
		resp, e = client.Get("https://" + ln2.Addr().String() + "/health")
		return e == nil
	})
	resp.Body.Close()
	if resp.StatusCode != 200 || resp.TLS == nil {
		t.Fatalf("hub health over TLS: %d", resp.StatusCode)
	}
	// Plain HTTP on the member listener is not served.
	if r, err := http.Get("http://" + ln2.Addr().String() + "/health"); err == nil {
		r.Body.Close()
		if r.StatusCode == 200 {
			t.Fatal("plaintext HTTP served on the member listener")
		}
	}
	g2.Close()
	if err := <-served; err != nil && !errors.Is(err, http.ErrServerClosed) {
		t.Fatalf("serve: %v", err)
	}
	// Hub admin routes answer 404 when the hub is off.
	e := setup(t, nil)
	if r := e.call("GET", "/v1/admin/federation/members", adminKey, nil); r.status != 404 {
		t.Fatalf("hub off: %d", r.status)
	}
	if e.gw.FederationHubHandler() != nil {
		t.Fatal("handler with the hub off")
	}
}
