package gateway

// federation_member_test.go -- tests of the federation member client against a fake hub.
//
// The fake hub speaks the member protocol (hello, auth, heartbeat, command_result, leave) over
// TLS and signs commands with its own Ed25519 key, so these tests cover the security controls of
// federation_member.go end to end: hostile and forged commands, replays, effective trust, quota,
// concurrency, cancel, leave and the TLS settings. The node behind the member is the HMAC-checking
// mock node of gateway_test.go.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

const fedToken = "hub-enroll-token-0123456789"

// fakeHub is a minimal hub: one member session, a command queue and a result channel.
type fakeHub struct {
	t       *testing.T
	srv     *httptest.Server
	priv    ed25519.PrivateKey
	hubID   string
	mu      sync.Mutex
	cn, sn  []byte
	pub     []byte
	session string
	queue   []any
	beats   []Map
	results chan Map
	left    bool
	hellos  int
}

func newFakeHub(t *testing.T) *fakeHub {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	h := &fakeHub{t: t, priv: priv, hubID: "hub-test", results: make(chan Map, 128)}
	h.srv = httptest.NewTLSServer(http.HandlerFunc(h.serve))
	t.Cleanup(h.srv.Close)
	return h
}

func (h *fakeHub) pubHex() string { return hex.EncodeToString(h.priv.Public().(ed25519.PublicKey)) }

func (h *fakeHub) serve(w http.ResponseWriter, r *http.Request) {
	var b Map
	_ = json.NewDecoder(r.Body).Decode(&b)
	h.mu.Lock()
	defer h.mu.Unlock()
	reply := func(v any) { w.Header().Set("Content-Type", "application/json"); _ = json.NewEncoder(w).Encode(v) }
	authed := h.session != "" && r.Header.Get("Authorization") == "Bearer "+h.session
	switch r.URL.Path {
	case "/v1/member/hello":
		h.hellos++
		if r.Header.Get("Authorization") != "Bearer "+fedToken {
			w.WriteHeader(401)
			return
		}
		id, _ := b["identity"].(Map)
		h.pub, _ = hex.DecodeString(id["public_key_hex"].(string))
		h.cn, _ = hex.DecodeString(b["client_nonce_hex"].(string))
		if sha256Hex(h.pub)[:40] != id["member_id"] {
			w.WriteHeader(400)
			return
		}
		h.sn = make([]byte, 32)
		_, _ = rand.Read(h.sn)
		reply(Map{"hub_id": h.hubID, "server_nonce_hex": hex.EncodeToString(h.sn)})
	case "/v1/member/auth":
		sig, _ := hex.DecodeString(b["signature_hex"].(string))
		if !ed25519.Verify(h.pub, fedAuthBytes(h.cn, h.sn, h.hubID), sig) {
			w.WriteHeader(401)
			return
		}
		h.session = "sess-" + randHex(16)
		reply(Map{"session_token": h.session})
	case "/v1/member/heartbeat":
		if !authed {
			w.WriteHeader(401)
			return
		}
		c, _ := b["capacity"].(Map)
		h.beats = append(h.beats, c)
		q := h.queue
		h.queue = nil
		if q == nil {
			q = []any{}
		}
		reply(Map{"commands": q})
	case "/v1/member/command_result":
		if !authed {
			w.WriteHeader(401)
			return
		}
		h.results <- b
		reply(Map{})
	case "/v1/member/leave":
		h.left = authed
		reply(Map{})
	default:
		w.WriteHeader(404)
	}
}

// envParts are the fields of one envelope; options change them to build hostile envelopes.
type envParts struct {
	hubID           string
	issued, expires int64
	nonce           []byte
	key             ed25519.PrivateKey
	payload         []byte
	mutate          func(Map)
}

// envelope signs cmd as the hub would.
func (h *fakeHub) envelope(cmd Map, opts ...func(*envParts)) Map {
	now := time.Now().Unix()
	p := &envParts{hubID: h.hubID, issued: now, expires: now + 60, nonce: make([]byte, 16), key: h.priv}
	_, _ = rand.Read(p.nonce)
	p.payload, _ = json.Marshal(cmd)
	for _, o := range opts {
		o(p)
	}
	sig := ed25519.Sign(p.key, taggedEnvelopeBytes(fedCmdTag, p.hubID, p.issued, p.expires, p.nonce, p.payload))
	env := Map{"payload_b64": base64.StdEncoding.EncodeToString(p.payload), "signature_hex": hex.EncodeToString(sig),
		"gateway_id": p.hubID, "issued_at_unix": p.issued, "expires_at_unix": p.expires, "nonce_hex": hex.EncodeToString(p.nonce)}
	if cid, ok := cmd["command_id"]; ok {
		env["command_id"] = cid
	}
	if p.mutate != nil {
		p.mutate(env)
	}
	return env
}

// lastBeat is the newest capacity record the hub received.
func (h *fakeHub) lastBeat() Map {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.beats) == 0 {
		return nil
	}
	return h.beats[len(h.beats)-1]
}

func (h *fakeHub) helloCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.hellos
}

// counts reads the member's counters under its lock.
func (fe *fedEnv) counts() fedCounts {
	fe.m.mu.Lock()
	defer fe.m.mu.Unlock()
	return fe.m.counts
}

// nodeHits and nodeBody read the mock node under its lock.
func (fe *fedEnv) nodeHits() int {
	fe.node.mu.Lock()
	defer fe.node.mu.Unlock()
	return fe.node.hits
}

func (fe *fedEnv) nodeBody() Map {
	fe.node.mu.Lock()
	defer fe.node.mu.Unlock()
	return fe.node.lastBody
}

func (h *fakeHub) push(envs ...any) {
	h.mu.Lock()
	h.queue = append(h.queue, envs...)
	h.mu.Unlock()
}

// result waits for the next command result.
func (h *fakeHub) result(t *testing.T) Map {
	t.Helper()
	select {
	case r := <-h.results:
		return r
	case <-time.After(10 * time.Second):
		t.Fatal("no command result from the member")
		return nil
	}
}

// noResult checks that no result arrives within a short time.
func (h *fakeHub) noResult(t *testing.T) {
	t.Helper()
	select {
	case r := <-h.results:
		t.Fatalf("unexpected command result: %v", r)
	case <-time.After(150 * time.Millisecond):
	}
}

func inferCmd(cid, rid string, extra Map) Map {
	body := Map{"request_id": rid, "model": "m", "messages": []any{Map{"role": "user", "content": "hi"}},
		"min_trust": "trusted", "stream": false}
	for k, v := range extra {
		if v == nil {
			delete(body, k)
		} else {
			body[k] = v
		}
	}
	return Map{"command_id": cid, "type": "fed_infer", "fed_infer": body}
}

// writeFile0600 writes an owner-only file in dir.
func writeFile0600(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// fedConfig turns federation on against hub, with the hub's certificate as the private CA.
func fedConfig(t *testing.T, h *fakeHub, dir string) func(*Config) {
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: h.srv.Certificate().Raw})
	caFile := writeFile0600(t, dir, "hub-ca.pem", string(ca))
	tokFile := writeFile0600(t, dir, "fed-token", fedToken+"\n")
	return func(c *Config) {
		c.Federation, c.FederationURL, c.FederationHubKeys = "on", h.srv.URL, []string{h.pubHex()}
		c.FederationTokenFile, c.FederationKeyFile, c.FederationCAFile = tokFile, filepath.Join(dir, "fed-key"), caFile
	}
}

// fedEnv is a gateway with federation on, one trusted node serving model "m", and a log sink.
type fedEnv struct {
	*env
	hub  *fakeHub
	m    *fedMember
	node *mockNode
	logs *syncBuf
	dir  string
}

func newFedEnv(t *testing.T, mod func(*Config)) *fedEnv {
	h := newFakeHub(t)
	dir := t.TempDir()
	base := fedConfig(t, h, dir)
	e := setup(t, func(c *Config) {
		base(c)
		if mod != nil {
			mod(c)
		}
	})
	if err := e.gw.InitErr(); err != nil {
		t.Fatal(err)
	}
	logs := &syncBuf{}
	e.gw.log = slog.New(slog.NewJSONHandler(logs, nil))
	fe := &fedEnv{env: e, hub: h, m: e.gw.fed, logs: logs, dir: dir}
	fe.node = e.addNode("n1", 24, nil)
	return fe
}

func (fe *fedEnv) join(t *testing.T) {
	t.Helper()
	if err := fe.m.connect(context.Background()); err != nil {
		t.Fatalf("connect: %v", err)
	}
}

func (fe *fedEnv) beat(t *testing.T) {
	t.Helper()
	if err := fe.m.heartbeat(context.Background()); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
}

func refusedCode(r Map) string {
	if r["status"] != "refused" && r["status"] != "error" {
		return ""
	}
	e, _ := r["error"].(Map)
	s, _ := e["code"].(string)
	return s
}

func TestFederationConfigValidation(t *testing.T) {
	good := func() Config {
		c := DefaultConfig()
		c.AdminKey = adminKey
		c.Federation, c.FederationURL = "on", "https://hub.example.org:8443"
		c.FederationHubKeys = []string{strings.Repeat("ab", 32)}
		c.FederationTokenFile, c.FederationKeyFile = "/run/secrets/fed_token", "/keys/fed_key"
		return c
	}
	c := good()
	if err := c.validateRules(); err != nil {
		t.Fatalf("good config refused: %v", err)
	}
	cases := map[string]func(*Config){
		"unknown mode":         func(c *Config) { c.Federation = "maybe" },
		"http hub":             func(c *Config) { c.FederationURL = "http://hub.example.org" },
		"http even if allowed": func(c *Config) { c.FederationURL, c.AllowInsecureHTTP = "http://127.0.0.1:1", true },
		"no url":               func(c *Config) { c.FederationURL = "" },
		"user info":            func(c *Config) { c.FederationURL = "https://user:pw@hub.example.org" },
		"query":                func(c *Config) { c.FederationURL = "https://hub.example.org/?x=1" },
		"fragment":             func(c *Config) { c.FederationURL = "https://hub.example.org/#x" },
		"no host":              func(c *Config) { c.FederationURL = "https:///path" },
		"no hub key":           func(c *Config) { c.FederationHubKeys = nil },
		"three hub keys": func(c *Config) {
			c.FederationHubKeys = []string{strings.Repeat("ab", 32), strings.Repeat("cd", 32), strings.Repeat("ef", 32)}
		},
		"short hub key":    func(c *Config) { c.FederationHubKeys = []string{"abcd"} },
		"non-hex hub key":  func(c *Config) { c.FederationHubKeys = []string{strings.Repeat("zz", 32)} },
		"same key twice":   func(c *Config) { c.FederationHubKeys = []string{strings.Repeat("ab", 32), strings.Repeat("ab", 32)} },
		"no token file":    func(c *Config) { c.FederationTokenFile = "" },
		"no key file":      func(c *Config) { c.FederationKeyFile = "" },
		"key is node key":  func(c *Config) { c.NodeKeyFile = "/keys/../keys/fed_key" },
		"key is plan key":  func(c *Config) { c.PlanKeyFile = "/keys/fed_key" },
		"key is token":     func(c *Config) { c.FederationTokenFile = "/keys/fed_key" },
		"bad pin":          func(c *Config) { c.FederationTLSPin = "abc" },
		"cert without key": func(c *Config) { c.FederationClientCert = "/certs/c.pem" },
		"key without cert": func(c *Config) { c.FederationClientKey = "/certs/k.pem" },
		"zero concurrency": func(c *Config) { c.FederationMaxConcurrent = 0 },
		"over per-key cap": func(c *Config) { c.FederationMaxConcurrent = c.MaxConcurrentPerKey + 1 },
		"zero tokens":      func(c *Config) { c.FederationMonthlyTokens = 0 },
		"bad level":        func(c *Config) { c.FederationMinNodeTrust = "Trusted" },
		"bad model":        func(c *Config) { c.FederationModels = []string{"bad model"} },
		"proxy https":      func(c *Config) { c.FederationProxy = "https://reach:3128" },
		"proxy no port":    func(c *Config) { c.FederationProxy = "http://reach" },
		"proxy user info":  func(c *Config) { c.FederationProxy = "http://u:p@reach:3128" },
		"proxy path":       func(c *Config) { c.FederationProxy = "http://reach:3128/x" },
		"proxy query":      func(c *Config) { c.FederationProxy = "http://reach:3128?x=1" },
		"proxy port 0":     func(c *Config) { c.FederationProxy = "http://reach:0" },
		"proxy space":      func(c *Config) { c.FederationProxy = "http://reach:3128 " + "x" },
	}
	for name, mod := range cases {
		c := good()
		mod(&c)
		if err := c.validateRules(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Off: the other settings are not checked, so "off" plus a restart always leaves.
	c = good()
	c.Federation, c.FederationURL = "off", "http://not-checked"
	if err := c.validateRules(); err != nil {
		t.Errorf("federation off refused: %v", err)
	}
	// The environment parser reads every setting, and the pin is normalised.
	env := map[string]string{"GATEWAY_ADMIN_KEY": adminKey, "GATEWAY_FEDERATION": "ON",
		"GATEWAY_FEDERATION_URL": "https://hub.example.org", "GATEWAY_FEDERATION_HUB_KEYS": strings.Repeat("AB", 32) + ", " + strings.Repeat("cd", 32),
		"GATEWAY_FEDERATION_TOKEN_FILE": "/t", "GATEWAY_FEDERATION_KEY_FILE": "/k",
		"GATEWAY_FEDERATION_TLS_PIN_SHA256": strings.Repeat("AA:", 31) + "AA", "GATEWAY_FEDERATION_MAX_CONCURRENT": "3",
		"GATEWAY_FEDERATION_MONTHLY_TOKENS": "500", "GATEWAY_FEDERATION_MIN_NODE_TRUST": "public", "GATEWAY_FEDERATION_MODELS": "m, llama3",
		"GATEWAY_FEDERATION_PROXY": "http://reach-egress:3128"}
	pc, err := parseEnv(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	if pc.Federation != "on" || len(pc.FederationHubKeys) != 2 || pc.FederationHubKeys[0] != strings.Repeat("ab", 32) ||
		pc.FederationTLSPin != strings.Repeat("aa", 32) || pc.FederationMaxConcurrent != 3 || pc.FederationMonthlyTokens != 500 ||
		pc.FederationMinNodeTrust != "public" || len(pc.FederationModels) != 2 || pc.FederationProxy != "http://reach-egress:3128" {
		t.Fatalf("parsed: %+v", pc)
	}
	if err := pc.validateRules(); err != nil {
		t.Fatalf("parsed config refused: %v", err)
	}
}

func TestFederationStartupChecks(t *testing.T) {
	h := newFakeHub(t)
	start := func(mod func(c *Config, dir string)) error {
		dir := t.TempDir()
		cfg := DefaultConfig()
		cfg.AdminKey = adminKey
		tmp := t.TempDir()
		cfg.AttachmentDir, cfg.WorkspaceDir = filepath.Join(tmp, "a"), filepath.Join(tmp, "w")
		fedConfig(t, h, dir)(&cfg)
		mod(&cfg, dir)
		if err := cfg.Validate(); err != nil {
			return err
		}
		g := New(cfg)
		defer g.Close()
		return g.InitErr()
	}
	if err := start(func(*Config, string) {}); err != nil {
		t.Fatalf("good start refused: %v", err)
	}
	bad := map[string]func(c *Config, dir string){
		"token readable by others": func(c *Config, dir string) {
			_ = os.Chmod(c.FederationTokenFile, 0o644)
		},
		"token too short": func(c *Config, dir string) {
			c.FederationTokenFile = writeFile0600(t, dir, "short", "abc")
		},
		"token with a space": func(c *Config, dir string) {
			c.FederationTokenFile = writeFile0600(t, dir, "space", "token with spaces inside")
		},
		"missing token": func(c *Config, dir string) { c.FederationTokenFile = filepath.Join(dir, "none") },
		"key readable by others": func(c *Config, dir string) {
			c.FederationKeyFile = writeFile0600(t, dir, "k2", strings.Repeat("11", 32))
			_ = os.Chmod(c.FederationKeyFile, 0o640)
		},
		"same seed as the node key": func(c *Config, dir string) {
			seed := strings.Repeat("22", 32)
			c.FederationKeyFile = writeFile0600(t, dir, "k3", seed)
			c.NodeListen, c.EnrollToken = "127.0.0.1:0", enroll
			c.NodeKeyFile = writeFile0600(t, dir, "node-key", seed)
		},
		"bad CA file": func(c *Config, dir string) {
			c.FederationCAFile = writeFile0600(t, dir, "ca.pem", "not pem")
		},
		"bad client cert": func(c *Config, dir string) {
			c.FederationClientCert, c.FederationClientKey = filepath.Join(dir, "c"), filepath.Join(dir, "k")
		},
	}
	for name, mod := range bad {
		if runtime.GOOS == "windows" && (name == "token readable by others" || name == "key readable by others") {
			continue // Windows has no Unix mode bits; the folder's ACL protects these files there
		}
		if err := start(mod); err == nil {
			t.Errorf("%s: started", name)
		} else if strings.Contains(err.Error(), fedToken) || strings.Contains(err.Error(), strings.Repeat("22", 32)) {
			t.Errorf("%s: error shows a secret: %v", name, err)
		}
	}
}

func TestFederationJoinInferAndStatus(t *testing.T) {
	fe := newFedEnv(t, nil)
	// Before joining, the admin route shows the link is not up yet.
	r := fe.call("GET", "/v1/admin/federation", adminKey, nil)
	if r.status != 200 || r.json["state"] != "starting" || r.json["member_id"] != fe.m.memberID {
		t.Fatalf("status: %d %s", r.status, r.text)
	}
	fe.join(t)
	fe.beat(t)
	// The capacity record: model m, one trusted node, counts only.
	rec := fe.hub.lastBeat()
	models, _ := rec["models"].([]any)
	if len(models) != 1 {
		t.Fatalf("capacity: %v", rec)
	}
	m0 := models[0].(Map)
	nodes, _ := m0["nodes"].(Map)
	if m0["name"] != "m" || nodes["trusted"] != float64(1) || nodes["private"] != float64(0) || nodes["public"] != nil {
		t.Fatalf("capacity model: %v", m0)
	}
	if rec["free_slots"] != float64(2) || rec["quota_remaining_tokens"] != float64(1000000) || rec["min_node_trust"] != "trusted" {
		t.Fatalf("capacity: %v", rec)
	}
	raw, _ := json.Marshal(rec)
	if strings.Contains(string(raw), "n1") || strings.Contains(string(raw), fe.node.srv.URL) || strings.Contains(string(raw), "127.0.0.1") {
		t.Fatalf("capacity record names a node: %s", raw)
	}
	// A federated request runs on the node and comes back rebuilt.
	fe.hub.push(fe.hub.envelope(inferCmd("c1", "r1", Map{"messages": []any{Map{"role": "user", "content": "secret prompt"}},
		"user": "u-1", "options": Map{"temperature": 0.5}})))
	fe.beat(t)
	res := fe.hub.result(t)
	out, _ := res["result"].(Map)
	msg, _ := out["message"].(Map)
	if res["status"] != "ok" || res["command_id"] != "c1" || res["request_id"] != "r1" || msg["content"] != "mock:secret prompt" ||
		out["done_reason"] != "stop" || out["model"] != "m" {
		t.Fatalf("result: %v", res)
	}
	if u, _ := out["usage"].(Map); u["prompt_tokens"] != float64(10) || u["completion_tokens"] != float64(5) {
		t.Fatalf("usage: %v", out)
	}
	if opts, _ := fe.nodeBody()["options"].(Map); opts["temperature"] != 0.5 {
		t.Fatalf("options not forwarded: %v", fe.nodeBody())
	}
	if p, c, n := fe.gw.Keys.Used(fedKeyID); p != 10 || c != 5 || n != 1 {
		t.Fatalf("federation key usage: %d %d %d", p, c, n)
	}
	waitUntil(t, "request cleanup", func() bool { fe.m.mu.Lock(); defer fe.m.mu.Unlock(); return len(fe.m.running) == 0 })
	r = fe.call("GET", "/v1/admin/federation", adminKey, nil)
	counts, _ := r.json["counts"].(Map)
	if r.json["state"] != "connected" || r.json["hub_id"] != "hub-test" || counts["completed"] != float64(1) ||
		r.json["last_capacity"] == nil {
		t.Fatalf("status: %s", r.text)
	}
	for _, secret := range []string{fedToken, fe.hub.session, "secret prompt", "mock:secret"} {
		if strings.Contains(r.text, secret) || strings.Contains(fe.logs.String(), secret) {
			t.Fatalf("a secret or the prompt leaked into the status or the log: %q", secret)
		}
	}
	if !strings.Contains(fe.logs.String(), `"event":"fed_infer"`) || !strings.Contains(fe.logs.String(), `"request_id":"r1"`) ||
		!strings.Contains(fe.logs.String(), `"event":"joined"`) {
		t.Fatalf("audit log: %s", fe.logs.String())
	}
	// Only admins see the route.
	if r := fe.call("GET", "/v1/admin/federation", fe.userKey(-1), nil); r.status != 403 && r.status != 401 {
		t.Fatalf("user key: %d", r.status)
	}
}

func TestFederationHostileCommands(t *testing.T) {
	fe := newFedEnv(t, func(c *Config) { c.FederationModels = []string{"m"} })
	fe.join(t)
	h := fe.hub
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now().Unix()
	ok := inferCmd("c0", "r0", nil)
	// Envelopes that must be rejected without any answer or node call.
	rejected := map[string]Map{
		"signed by another key": h.envelope(ok, func(p *envParts) { p.key = other }),
		"node command tag": h.envelope(ok, func(p *envParts) {
			p.mutate = func(m Map) {
				m["signature_hex"] = hex.EncodeToString(ed25519.Sign(h.priv, envelopeBytes(p.hubID, p.issued, p.expires, p.nonce, p.payload)))
			}
		}),
		"other hub id":    h.envelope(ok, func(p *envParts) { p.hubID = "hub-other" }),
		"expired":         h.envelope(ok, func(p *envParts) { p.issued, p.expires = now-120, now-60 }),
		"ttl too long":    h.envelope(ok, func(p *envParts) { p.expires = p.issued + 301 }),
		"from the future": h.envelope(ok, func(p *envParts) { p.issued, p.expires = now+120, now+180 }),
		"wrapping ttl":    h.envelope(ok, func(p *envParts) { p.issued = -1 << 63 }),
		"short nonce":     h.envelope(ok, func(p *envParts) { p.nonce = p.nonce[:8] }),
		"missing field":   h.envelope(ok, func(p *envParts) { p.mutate = func(m Map) { delete(m, "nonce_hex") } }),
		"null field":      h.envelope(ok, func(p *envParts) { p.mutate = func(m Map) { m["signature_hex"] = nil } }),
		"unknown field":   h.envelope(ok, func(p *envParts) { p.mutate = func(m Map) { m["admin"] = true } }),
		"string time":     h.envelope(ok, func(p *envParts) { p.mutate = func(m Map) { m["issued_at_unix"] = fmt.Sprint(p.issued) } }),
		"newline in b64": h.envelope(ok, func(p *envParts) {
			p.mutate = func(m Map) { s := m["payload_b64"].(string); m["payload_b64"] = s[:4] + "\n" + s[4:] }
		}),
		"outer id differs": h.envelope(ok, func(p *envParts) { p.mutate = func(m Map) { m["command_id"] = "c-other" } }),
		"too large":        h.envelope(inferCmd("c0", "r0", Map{"messages": []any{Map{"role": "user", "content": strings.Repeat("x", 5<<20)}}})),
		"not json payload": h.envelope(nil, func(p *envParts) { p.payload = []byte("not json") }),
		"bad command id":   h.envelope(inferCmd("bad id!", "r0", nil)),
	}
	for name, env := range rejected {
		before := fe.counts().Rejected
		h.push(env)
		fe.beat(t)
		h.noResult(t)
		if after := fe.counts().Rejected; after != before+1 {
			t.Errorf("%s: not rejected (rejected %d -> %d)", name, before, after)
		}
	}
	// A replay of a good envelope, also with the nonce re-cased, runs once.
	good := h.envelope(inferCmd("c1", "r1", nil))
	recased := Map{}
	for k, v := range good {
		recased[k] = v
	}
	recased["nonce_hex"] = strings.ToUpper(good["nonce_hex"].(string))
	h.push(good, good, recased)
	fe.beat(t)
	if r := h.result(t); r["status"] != "ok" {
		t.Fatalf("good command: %v", r)
	}
	h.noResult(t)
	// Verified commands the member will not run are answered "refused".
	refused := map[string]struct {
		cmd  Map
		code string
	}{
		"unknown type":        {Map{"command_id": "c2", "type": "set_key", "set_key": Map{"id": "x"}}, "unsupported_command"},
		"admin command":       {Map{"command_id": "c3", "type": "run_job", "run_job": Map{}}, "unsupported_command"},
		"extra payload field": {Map{"command_id": "c4", "type": "fed_infer", "fed_infer": inferCmd("", "r4", nil)["fed_infer"], "x": 1}, "invalid_request"},
		"body missing":        {Map{"command_id": "c5", "type": "fed_infer", "other": 1}, "invalid_request"},
		"unknown infer field": {inferCmd("c6", "r6", Map{"tools": []any{}}), "invalid_request"},
		"private request":     {inferCmd("c7", "r7", Map{"min_trust": "private"}), "private_not_federated"},
		"no level":            {inferCmd("c8", "r8", Map{"min_trust": nil}), "invalid_request"},
		"streaming":           {inferCmd("c9", "r9", Map{"stream": true}), "unsupported"},
		"bad model":           {inferCmd("c10", "r10", Map{"model": "../etc"}), "invalid_request"},
		"tool message":        {inferCmd("c11", "r11", Map{"messages": []any{Map{"role": "tool", "content": "x"}}}), "invalid_request"},
		"extra message field": {inferCmd("c12", "r12", Map{"messages": []any{Map{"role": "user", "content": "x", "images": []any{"aGk="}}}}), "invalid_request"},
		"no messages":         {inferCmd("c13", "r13", Map{"messages": []any{}}), "invalid_request"},
		"unknown option":      {inferCmd("c14", "r14", Map{"options": Map{"num_gpu": 99}}), "invalid_request"},
		"option out of range": {inferCmd("c15", "r15", Map{"options": Map{"temperature": 9}}), "invalid_request"},
		"bad request id":      {inferCmd("c16", "r 16", nil), "invalid_request"},
		"bad user":            {inferCmd("c17", "r17", Map{"user": "a b"}), "invalid_request"},
		"cancel without id":   {Map{"command_id": "c18", "type": "fed_cancel", "fed_cancel": Map{}}, "invalid_request"},
		"cancel extra field":  {Map{"command_id": "c19", "type": "fed_cancel", "fed_cancel": Map{"request_id": "r1", "x": 1}}, "invalid_request"},
		"too many messages":   {inferCmd("c20", "r20", Map{"messages": manyMessages(257)}), "invalid_request"},
	}
	hits := fe.nodeHits()
	for name, c := range refused {
		h.push(h.envelope(c.cmd))
		fe.beat(t)
		r := h.result(t)
		if r["status"] != "refused" || refusedCode(r) != c.code || r["command_id"] != c.cmd["command_id"] {
			t.Errorf("%s: %v", name, r)
		}
	}
	// A model outside GATEWAY_FEDERATION_MODELS is not found, like for any scoped key.
	h.push(h.envelope(inferCmd("c21", "r21", Map{"model": "other"})))
	fe.beat(t)
	if r := h.result(t); r["status"] != "error" || refusedCode(r) != "model_not_found" {
		t.Fatalf("model outside the federation scope: %v", r)
	}
	if n := fe.nodeHits(); n != hits {
		t.Fatalf("a refused command reached the node (%d -> %d)", hits, n)
	}
	// More than 32 commands in one heartbeat: the first 32 are handled, the rest are not run.
	var batch []any
	for i := 0; i < fedCommandsPerHeartbeat+3; i++ {
		batch = append(batch, h.envelope(Map{"command_id": fmt.Sprintf("cx%d", i), "type": "fed_cancel", "fed_cancel": Map{"request_id": "none"}}))
	}
	before := fe.counts().Rejected
	h.push(batch...)
	fe.beat(t)
	for i := 0; i < fedCommandsPerHeartbeat; i++ {
		h.result(t)
	}
	h.noResult(t)
	if after := fe.counts().Rejected; after != before+3 {
		t.Fatalf("overflow commands: rejected %d -> %d", before, after)
	}
	// Rejections are logged with a code only.
	if !strings.Contains(fe.logs.String(), `"code":"bad_signature"`) || !strings.Contains(fe.logs.String(), `"code":"replay"`) {
		t.Fatalf("rejections not logged: %s", fe.logs.String())
	}
}

func manyMessages(n int) []any {
	out := make([]any, n)
	for i := range out {
		out[i] = Map{"role": "user", "content": "x"}
	}
	return out
}

func TestFederationVerifierReplayCache(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	v, _ := newFedVerifier([]string{hex.EncodeToString(priv.Public().(ed25519.PublicKey))}, 1<<20)
	h := &fakeHub{priv: priv, hubID: "hub-test"}
	sign := func(issued, expires int64) []byte {
		b, _ := json.Marshal(h.envelope(Map{"command_id": "c", "type": "fed_cancel", "fed_cancel": Map{"request_id": "r"}},
			func(p *envParts) { p.issued, p.expires = issued, expires }))
		return b
	}
	now := time.Now().Unix()
	// Fill the cache with live nonces: the next command is refused, not let through.
	for i := 0; i < fedReplayCap; i++ {
		v.SetSeenExpiry(fmt.Sprintf("%032x", i), now+100)
	}
	if _, code := v.verify(sign(now, now+60), "hub-test", now); code != "replay_cache_full" {
		t.Fatalf("full cache: %q", code)
	}
	// Expired entries are pruned to make room.
	v.SetAllSeenExpiry(now - 1)
	if _, code := v.verify(sign(now, now+60), "hub-test", now); code != "" {
		t.Fatalf("after expiry: %q", code)
	}
	if n := v.SeenCount(); n != 1 {
		t.Fatalf("cache not pruned: %d", n)
	}
	// Two pinned keys (a rotation): either verifies; an empty hub id never does.
	_, priv2, _ := ed25519.GenerateKey(rand.Reader)
	v2, _ := newFedVerifier([]string{hex.EncodeToString(priv.Public().(ed25519.PublicKey)), hex.EncodeToString(priv2.Public().(ed25519.PublicKey))}, 1<<20)
	h.priv = priv2
	if _, code := v2.verify(sign(now, now+60), "hub-test", now); code != "" {
		t.Fatalf("second key: %q", code)
	}
	if _, code := v2.verify(sign(now, now+60), "", now); code != "untrusted_hub" {
		t.Fatalf("no hub id: %q", code)
	}
}

func TestFederationEffectiveTrust(t *testing.T) {
	// The only node is public. Federated work needs trusted nodes by default.
	fe := newFedEnv(t, func(c *Config) { c.NodeTrust = "public" })
	fe.join(t)
	fe.beat(t)
	if models, _ := fe.hub.lastBeat()["models"].([]any); len(models) != 0 {
		t.Fatalf("a public node was offered to the federation: %v", fe.hub.lastBeat())
	}
	for i, lvl := range []string{"public", "trusted"} {
		fe.hub.push(fe.hub.envelope(inferCmd(fmt.Sprintf("c%d", i), fmt.Sprintf("r%d", i), Map{"min_trust": lvl})))
		fe.beat(t)
		if r := fe.hub.result(t); r["status"] != "error" || refusedCode(r) != "no_eligible_node" {
			t.Fatalf("%s request on a public node: %v", lvl, r)
		}
	}
	if fe.nodeHits() != 0 {
		t.Fatal("the public node was used")
	}
	// The operator lowers the minimum: public requests may now use it, trusted ones still not.
	fe2 := newFedEnv(t, func(c *Config) { c.NodeTrust, c.FederationMinNodeTrust = "public", "public" })
	fe2.join(t)
	fe2.beat(t)
	m0 := fe2.hub.lastBeat()["models"].([]any)[0].(Map)
	if nodes := m0["nodes"].(Map); nodes["public"] != float64(1) || nodes["trusted"] != float64(0) {
		t.Fatalf("capacity: %v", m0)
	}
	fe2.hub.push(fe2.hub.envelope(inferCmd("c1", "r1", Map{"min_trust": "public"})))
	fe2.beat(t)
	if r := fe2.hub.result(t); r["status"] != "ok" {
		t.Fatalf("public request: %v", r)
	}
	fe2.hub.push(fe2.hub.envelope(inferCmd("c2", "r2", Map{"min_trust": "trusted"})))
	fe2.beat(t)
	if r := fe2.hub.result(t); refusedCode(r) != "no_eligible_node" {
		t.Fatalf("trusted request on a public node: %v", r)
	}
}

func TestFederationQuotaAndConcurrency(t *testing.T) {
	fe := newFedEnv(t, func(c *Config) { c.FederationMonthlyTokens = 15 })
	fe.join(t)
	fe.hub.push(fe.hub.envelope(inferCmd("c1", "r1", nil)))
	fe.beat(t)
	if r := fe.hub.result(t); r["status"] != "ok" { // 15 tokens, charged after the answer
		t.Fatalf("first: %v", r)
	}
	waitUntil(t, "cleanup", func() bool { fe.m.mu.Lock(); defer fe.m.mu.Unlock(); return len(fe.m.running) == 0 })
	fe.hub.push(fe.hub.envelope(inferCmd("c2", "r2", nil)))
	fe.beat(t)
	if r := fe.hub.result(t); refusedCode(r) != "quota_exceeded" {
		t.Fatalf("second: %v", r)
	}
	fe.beat(t)
	if last := fe.hub.lastBeat(); last["quota_remaining_tokens"] != float64(0) {
		t.Fatalf("quota in the capacity record: %v", last)
	}

	// Concurrency: two slots, at most one per hub user; a duplicate request id is refused.
	fc := newFedEnv(t, func(c *Config) { c.KeyRateRPS, c.KeyRateBurst = 1000, 1000 })
	fc.join(t)
	release := fc.node.hold()
	fc.hub.push(fc.hub.envelope(inferCmd("c1", "r1", Map{"user": "alice"})))
	fc.beat(t)
	<-fc.node.arrived
	fc.hub.push(fc.hub.envelope(inferCmd("c2", "r2", Map{"user": "alice"})), fc.hub.envelope(inferCmd("c3", "r1", nil)),
		fc.hub.envelope(inferCmd("c4", "r4", Map{"user": "bob"})))
	fc.beat(t)
	got := map[string]string{}
	for i := 0; i < 2; i++ {
		r := fc.hub.result(t)
		got[r["command_id"].(string)] = refusedCode(r)
	}
	if got["c2"] != "busy" || got["c3"] != "duplicate_request" {
		t.Fatalf("refusals: %v", got)
	}
	<-fc.node.arrived // bob's request took the second slot
	fc.beat(t)
	if last := fc.hub.lastBeat(); last["free_slots"] != float64(0) {
		t.Fatalf("free slots: %v", last)
	}
	fc.hub.push(fc.hub.envelope(inferCmd("c5", "r5", Map{"user": "carol"})))
	fc.beat(t)
	if r := fc.hub.result(t); refusedCode(r) != "busy" {
		t.Fatalf("third request: %v", r)
	}
	release()
	for i := 0; i < 2; i++ {
		if r := fc.hub.result(t); r["status"] != "ok" {
			t.Fatalf("held request: %v", r)
		}
	}
}

func TestFederationCancel(t *testing.T) {
	fe := newFedEnv(t, nil)
	fe.join(t)
	release := fe.node.hold()
	defer release()
	fe.hub.push(fe.hub.envelope(inferCmd("c1", "r1", nil)))
	fe.beat(t)
	<-fe.node.arrived
	fe.hub.push(fe.hub.envelope(Map{"command_id": "c2", "type": "fed_cancel", "fed_cancel": Map{"request_id": "r1"}}),
		fe.hub.envelope(Map{"command_id": "c3", "type": "fed_cancel", "fed_cancel": Map{"request_id": "unknown"}}))
	fe.beat(t)
	got := map[string]Map{}
	for i := 0; i < 3; i++ {
		r := fe.hub.result(t)
		got[r["command_id"].(string)] = r
	}
	if r := got["c2"]; r["status"] != "ok" || r["result"].(Map)["cancelled"] != true {
		t.Fatalf("cancel: %v", r)
	}
	if r := got["c3"]; r["result"].(Map)["cancelled"] != false {
		t.Fatalf("cancel of an unknown request: %v", r)
	}
	if r := got["c1"]; r["status"] != "cancelled" || r["request_id"] != "r1" {
		t.Fatalf("cancelled request: %v", r)
	}
	waitUntil(t, "cancel counted", func() bool { return fe.counts().Cancelled == 1 })
}

func TestFederationLeave(t *testing.T) {
	fe := newFedEnv(t, nil)
	fe.join(t)
	release := fe.node.hold()
	defer release()
	fe.hub.push(fe.hub.envelope(inferCmd("c1", "r1", nil)))
	fe.beat(t)
	<-fe.node.arrived
	if r := fe.call("POST", "/v1/admin/federation/leave", fe.userKey(-1), nil); r.status != 403 && r.status != 401 {
		t.Fatalf("user key may leave: %d", r.status)
	}
	r := fe.call("POST", "/v1/admin/federation/leave", adminKey, nil)
	if r.status != 200 || r.json["left"] != true {
		t.Fatalf("leave: %d %s", r.status, r.text)
	}
	fe.hub.mu.Lock()
	told := fe.hub.left
	fe.hub.mu.Unlock()
	if !told {
		t.Fatal("the hub was not told")
	}
	if _, err := os.Stat(fe.m.leftFile); err != nil {
		t.Fatalf("leave not recorded: %v", err)
	}
	// The cancelled request is not reported after leaving, and no command runs any more.
	fe.m.handle(mustJSON(fe.hub.envelope(inferCmd("c2", "r2", nil))), "hub-test")
	fe.hub.noResult(t)
	if err := fe.m.heartbeat(context.Background()); err == nil {
		t.Fatal("heartbeat after leave")
	}
	if r := fe.call("POST", "/v1/admin/federation/leave", adminKey, nil); r.status != 200 {
		t.Fatalf("second leave: %d", r.status)
	}
	if r := fe.call("GET", "/v1/admin/federation", adminKey, nil); r.json["state"] != "left" || r.json["left_at"] == nil {
		t.Fatalf("status after leave: %s", r.text)
	}
	// A restart with the same settings stays out until the marker is removed.
	cfg := fe.gw.Cfg
	g := New(cfg)
	defer g.Close()
	if g.InitErr() != nil || g.fed == nil || g.fed.state != "left" {
		t.Fatalf("restart: %v %+v", g.InitErr(), g.fed)
	}
	hellos := fe.hub.helloCount()
	g.fed.start()
	time.Sleep(100 * time.Millisecond)
	if fe.hub.helloCount() != hellos {
		t.Fatal("a gateway that left connected again")
	}
	// Federation off: the routes answer 404.
	off := setup(t, nil)
	if r := off.call("GET", "/v1/admin/federation", adminKey, nil); r.status != 404 {
		t.Fatalf("off: %d", r.status)
	}
	if r := off.call("POST", "/v1/admin/federation/leave", adminKey, nil); r.status != 404 {
		t.Fatalf("off leave: %d", r.status)
	}
}

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }

func TestFederationLinkErrors(t *testing.T) {
	fe := newFedEnv(t, nil)
	// A wrong enrollment token is refused by the hub.
	fe.m.token = "wrong-token-0123456789"
	if err := fe.m.connect(context.Background()); err == nil || err.Error() != "enrollment_refused" {
		t.Fatalf("wrong token: %v", err)
	}
	fe.m.token = fedToken
	fe.join(t)
	// The hub forgets the session: the heartbeat asks for a reconnect, which works.
	fe.hub.mu.Lock()
	fe.hub.session = "other"
	fe.hub.mu.Unlock()
	if err := fe.m.heartbeat(context.Background()); err != errFedSession {
		t.Fatalf("expired session: %v", err)
	}
	fe.join(t)
	fe.beat(t)
	// A different hub id on a reconnect stops the link (fail closed).
	fe.hub.mu.Lock()
	fe.hub.hubID = "hub-imposter"
	fe.hub.mu.Unlock()
	if err := fe.m.connect(context.Background()); err == nil || err.Error() != "hub_id_changed" {
		t.Fatalf("changed hub id: %v", err)
	}
}

func TestFederationTLSSettings(t *testing.T) {
	h := newFakeHub(t)
	dir := t.TempDir()
	try := func(mod func(*Config)) error {
		cfg := DefaultConfig()
		cfg.AdminKey = adminKey
		tmp := t.TempDir()
		cfg.AttachmentDir, cfg.WorkspaceDir = filepath.Join(tmp, "a"), filepath.Join(tmp, "w")
		fedConfig(t, h, dir)(&cfg)
		cfg.FederationKeyFile = filepath.Join(tmp, "k")
		mod(&cfg)
		g := New(cfg)
		defer g.Close()
		if g.InitErr() != nil {
			return g.InitErr()
		}
		return g.fed.connect(context.Background())
	}
	pin := sha256.Sum256(h.srv.Certificate().Raw)
	if err := try(func(c *Config) { c.FederationTLSPin = hex.EncodeToString(pin[:]) }); err != nil {
		t.Fatalf("matching pin: %v", err)
	}
	if err := try(func(c *Config) { c.FederationTLSPin = strings.Repeat("00", 32) }); err == nil {
		t.Fatal("pin mismatch accepted")
	}
	// Without the private CA the self-signed hub certificate is not trusted (verification on).
	if err := try(func(c *Config) { c.FederationCAFile = "" }); err == nil {
		t.Fatal("untrusted certificate accepted")
	}
	// Redirects are not followed: the token never goes to another URL.
	redir := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, h.srv.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer redir.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: redir.Certificate().Raw})
	if err := try(func(c *Config) {
		c.FederationURL, c.FederationCAFile = redir.URL, writeFile0600(t, dir, "redir-ca.pem", string(ca))
	}); err == nil || err.Error() != "bad_hub_answer" {
		t.Fatalf("redirect: %v", err)
	}
}

// TestFederationProxy: with GATEWAY_FEDERATION_PROXY every hub request goes through the CONNECT proxy (the reach
// sidecar of ADR-026 phase 3) and TLS is still verified for the hub URL's own name inside the tunnel.
func TestFederationProxy(t *testing.T) {
	h := newFakeHub(t)
	dir := t.TempDir()
	hubAddr := h.srv.Listener.Addr().String()
	_, port, _ := net.SplitHostPort(hubAddr)
	var mu sync.Mutex
	var targets []string
	// A minimal CONNECT proxy: it records the asked target and always connects to the fake hub, like the reach
	// sidecar carrying <id>.reach.p2p-ai.invalid through a relay. The name never reaches DNS.
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "connect only", http.StatusMethodNotAllowed)
			return
		}
		mu.Lock()
		targets = append(targets, r.Host)
		mu.Unlock()
		up, err := net.Dial("tcp", hubAddr)
		if err != nil {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		hj, _ := w.(http.Hijacker)
		c, rw, err := hj.Hijack()
		if err != nil {
			_ = up.Close()
			return
		}
		_, _ = c.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
		go func() { _, _ = io.Copy(up, rw); _ = up.Close() }()
		_, _ = io.Copy(c, up)
		_ = c.Close()
	}))
	defer proxy.Close()
	try := func(hubURL string) error {
		cfg := DefaultConfig()
		cfg.AdminKey = adminKey
		tmp := t.TempDir()
		cfg.AttachmentDir, cfg.WorkspaceDir = filepath.Join(tmp, "a"), filepath.Join(tmp, "w")
		fedConfig(t, h, dir)(&cfg)
		cfg.FederationKeyFile = filepath.Join(tmp, "k")
		cfg.FederationURL, cfg.FederationProxy = hubURL, proxy.URL
		g := New(cfg)
		defer g.Close()
		if g.InitErr() != nil {
			return g.InitErr()
		}
		return g.fed.connect(context.Background())
	}
	// example.com is in the test certificate and never resolves here: the link works only through the proxy.
	if err := try("https://example.com:" + port); err != nil {
		t.Fatalf("join through the proxy: %v", err)
	}
	mu.Lock()
	got := append([]string(nil), targets...)
	mu.Unlock()
	if len(got) == 0 || got[0] != "example.com:"+port {
		t.Fatalf("proxy targets: %v", got)
	}
	// SECURITY: a name the hub certificate does not hold is refused inside the tunnel (CWE-295).
	if err := try("https://hub-test.reach.p2p-ai.invalid:" + port); err == nil {
		t.Fatal("certificate for another name accepted through the proxy")
	}
}

func TestFederationLoop(t *testing.T) {
	fe := newFedEnv(t, nil)
	fe.m.start()
	waitUntil(t, "first heartbeat", func() bool { return fe.hub.lastBeat() != nil })
	fe.hub.push(fe.hub.envelope(inferCmd("c1", "r1", nil)))
	if r := fe.hub.result(t); r["status"] != "ok" {
		t.Fatalf("result through the loop: %v", r)
	}
}
