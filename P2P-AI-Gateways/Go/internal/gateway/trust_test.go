package gateway

// trust_test.go -- tests for trust levels (trust.go, docs/features/gateway-trust-levels.md).
//
// Security coverage:
//   - the exact allow-lists for the header, min_trust, approvals and the two settings (CWE-20);
//     GATEWAY_NODE_TRUST=private is refused (NIST AC-6);
//   - a public node never serves a trusted key, on the OpenAI and Ollama routes, and is never
//     sent a byte of the request (NIST AC-4); 503 no_eligible_node, never a fallback (CWE-636);
//   - the header raises the level and never lowers it; unknown or repeated values are 400;
//   - a "trust" field in a node's registration is ignored (CWE-807);
//   - only an admin changes a node's level (401/403/400/404), lowering is immediate, and a
//     re-registration starts again from GATEWAY_NODE_TRUST; the change is logged;
//   - the static GATEWAY_OLLAMA_URL node is private;
//   - tiered drafts, failover targets, the distributed cluster, embeddings and workspace copies
//     stay at or above the level;
//   - model lists show only models that nodes at the key's level serve; the job shows the level
//     and never the node (CWE-200);
//   - shared mode: the node level and admin changes reach every replica through Redis, a
//     re-registration clears the change, and an unknown stored level takes the node out of
//     routing; key min_trust is stored in Redis;
//   - state files: a key without a level or with an unknown one gets the default (CWE-1188);
//   - approvals carry a level, and an unknown level in the request is refused.

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// regNode enrolls a mock node like env.addNode and also returns its node id.
func regNode(t *testing.T, e *env, name string, vram float64, extra Map) (*mockNode, string) {
	t.Helper()
	m := newMock(t)
	body := Map{"name": name, "kind": "gpu", "vram_gb": vram, "endpoint": m.srv.URL, "models": []string{"m"}}
	for k, v := range extra {
		body[k] = v
	}
	r := e.call("POST", "/v1/nodes/register", enroll, body)
	if r.status != 201 {
		t.Fatalf("register %s: %d %s", name, r.status, r.text)
	}
	return m, r.json["node_id"].(string)
}

// trustKey creates a user key with the given min_trust ("" for the default).
func trustKey(t *testing.T, e *env, minTrust string) string {
	t.Helper()
	body := Map{"name": "t"}
	if minTrust != "" {
		body["min_trust"] = minTrust
	}
	r := e.call("POST", "/v1/admin/keys", adminKey, body)
	if r.status != 201 {
		t.Fatalf("create key (min_trust %q): %d %s", minTrust, r.status, r.text)
	}
	return r.json["key"].(string)
}

// setTrust calls the admin endpoint and returns the status.
func setTrust(e *env, key, id, level string) resp {
	return e.call("POST", "/v1/admin/nodes/"+id+"/trust", key, Map{"trust": level})
}

func hitsOf(m *mockNode) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.hits
}

func wantNoEligible(t *testing.T, r resp, what string) {
	t.Helper()
	// OpenAI-style bodies carry the code; Ollama-style bodies carry only the message.
	if r.status != 503 || r.json["error"] == nil ||
		(!strings.Contains(r.text, "no_eligible_node") && !strings.Contains(r.text, "no node at the required trust level")) {
		t.Fatalf("%s: got %d %s, want 503 no_eligible_node", what, r.status, r.text)
	}
	eq(t, r.h.Get("Retry-After"), "2", what+": Retry-After")
}

func TestTrustLevelNames(t *testing.T) {
	for in, want := range map[string]Trust{"private": TrustPrivate, "trusted": TrustTrusted, "public": TrustPublic} {
		got, ok := ParseTrust(in)
		if !ok || got != want || got.String() != in {
			t.Fatalf("ParseTrust(%q) = %v %v", in, got, ok)
		}
	}
	// SECURITY: exact allow-list, no case folding or trimming (CWE-20).
	for _, bad := range []string{"", "Private", "PUBLIC", " trusted", "trusted ", "admin", "privat", "private\n"} {
		if _, ok := ParseTrust(bad); ok {
			t.Fatalf("ParseTrust(%q) accepted", bad)
		}
	}
	if !TrustPrivate.Meets(TrustTrusted) || !TrustTrusted.Meets(TrustTrusted) || TrustPublic.Meets(TrustTrusted) || TrustTrusted.Meets(TrustPrivate) {
		t.Fatal("Meets order")
	}
	eq(t, stricterTrust(TrustTrusted, TrustPrivate), TrustPrivate, "header raises")
	eq(t, stricterTrust(TrustTrusted, TrustPublic), TrustTrusted, "header never lowers")
	// Out-of-range values behave as public everywhere (fail closed).
	eq(t, Trust(9).Meets(TrustTrusted), false, "out-of-range level meets trusted")
	eq(t, Trust(9).String(), "public", "out-of-range name")
	n := &Node{}
	eq(t, n.Trust(), TrustPublic, "zero value is public")
	n.SetTrust(Trust(7))
	eq(t, n.Trust(), TrustPublic, "SetTrust clamps")
}

func TestTrustConfig(t *testing.T) {
	base := func() Config {
		c := DefaultConfig()
		c.AdminKey, c.EnrollToken = adminKey, enroll
		return c
	}
	c := base()
	if err := c.Validate(); err != nil {
		t.Fatalf("defaults: %v", err)
	}
	eq(t, c.nodeTrustLevel(), TrustTrusted, "default node trust")
	eq(t, c.defaultMinTrustLevel(), TrustTrusted, "default key trust")
	for _, v := range []string{"private", "Public", "nobody"} {
		c := base()
		c.NodeTrust = v
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "GATEWAY_NODE_TRUST") {
			t.Fatalf("GATEWAY_NODE_TRUST=%q accepted (%v)", v, err)
		}
	}
	for _, v := range []string{"Trusted", "none"} {
		c := base()
		c.DefaultMinTrust = v
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "GATEWAY_DEFAULT_MIN_TRUST") {
			t.Fatalf("GATEWAY_DEFAULT_MIN_TRUST=%q accepted (%v)", v, err)
		}
	}
	env := map[string]string{"GATEWAY_ADMIN_KEY": adminKey, "GATEWAY_NODE_TRUST": "public", "GATEWAY_DEFAULT_MIN_TRUST": "private"}
	cfg, err := parseEnv(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	eq(t, cfg.nodeTrustLevel(), TrustPublic, "GATEWAY_NODE_TRUST read")
	eq(t, cfg.defaultMinTrustLevel(), TrustPrivate, "GATEWAY_DEFAULT_MIN_TRUST read")
	// Values that skipped Validate still fail safe.
	eq(t, Config{NodeTrust: "private"}.nodeTrustLevel(), TrustTrusted, "private never given to enrolled nodes")
	eq(t, Config{DefaultMinTrust: "junk"}.defaultMinTrustLevel(), TrustPrivate, "junk key default is the strictest level")
}

func TestTrustPublicNodeNeverServesTrustedKey(t *testing.T) {
	e := setup(t, func(c *Config) { c.NodeTrust = "public" })
	// SECURITY: the node asks for "private" in its own registration; the field is ignored.
	pub, _ := regNode(t, e, "stranger", 24, Map{"trust": "private"})
	trusted := trustKey(t, e, "")
	r0 := e.call("POST", "/v1/chat/completions", trusted, chat("secret", nil))
	wantNoEligible(t, r0, "openai route")
	if code, _ := r0.json["error"].(Map)["code"].(string); code != "no_eligible_node" {
		t.Fatalf("openai error code: %s", r0.text)
	}
	wantNoEligible(t, e.call("POST", "/api/chat", trusted, chat("secret", Map{"stream": false})), "ollama route")
	wantNoEligible(t, e.call("POST", "/api/generate", trusted, Map{"model": "m", "prompt": "secret", "stream": false}), "generate route")
	wantNoEligible(t, e.call("POST", "/v1/completions", trusted, Map{"model": "m", "prompt": "secret"}), "completions route")
	eq(t, hitsOf(pub), 0, "public node received a trusted key's request")
	// Nothing can serve this model at any level: no_capacity, not no_eligible_node.
	b := chat("x", nil)
	b["model"] = "nope:1b"
	if r := e.call("POST", "/v1/chat/completions", trusted, b); r.status != 503 || !strings.Contains(r.text, "no_capacity") {
		t.Fatalf("unknown model: %d %s", r.status, r.text)
	}
	// A key an admin created for public nodes is served.
	open := trustKey(t, e, "public")
	r := e.call("POST", "/v1/chat/completions", open, chat("hi", nil))
	eq(t, r.status, 200, r.text)
	eq(t, hitsOf(pub), 1, "public key served by the public node")
	// The job shows the required level and never the node (CWE-200).
	j := e.call("GET", "/v1/jobs/"+r.h.Get("X-P2P-Job-Id"), open, nil)
	eq(t, j.json["trust"], "public", "job trust")
	if strings.Contains(j.text, "stranger") || strings.Contains(j.text, pub.srv.URL) {
		t.Fatalf("job names the node: %s", j.text)
	}
	// min_trust is allow-listed at key creation.
	for _, bad := range []any{"Public", "", 3, true} {
		if r := e.call("POST", "/v1/admin/keys", adminKey, Map{"name": "bad", "min_trust": bad}); r.status != 400 {
			t.Fatalf("min_trust %v accepted: %d", bad, r.status)
		}
	}
	keys := e.call("GET", "/v1/admin/keys", adminKey, nil).text
	if !strings.Contains(keys, `"min_trust":"public"`) || !strings.Contains(keys, `"min_trust":"trusted"`) {
		t.Fatalf("key list without min_trust: %s", keys)
	}
}

func TestTrustHeaderRaisesNeverLowers(t *testing.T) {
	e := setup(t, func(c *Config) { c.NodeTrust = "public" })
	pub, _ := regNode(t, e, "stranger", 24, nil)
	trusted, open := trustKey(t, e, "trusted"), trustKey(t, e, "public")
	// Lower than the key's level: ignored, so still no public node.
	wantNoEligible(t, e.call("POST", "/v1/chat/completions", trusted, chat("x", nil), "X-P2P-Trust", "public"), "header lowered the level")
	// Raising works: a public key asking for trusted cannot use the public node.
	wantNoEligible(t, e.call("POST", "/v1/chat/completions", open, chat("x", nil), "X-P2P-Trust", "trusted"), "header did not raise")
	eq(t, hitsOf(pub), 0, "public node reached")
	eq(t, e.call("POST", "/v1/chat/completions", open, chat("x", nil), "X-P2P-Trust", "public").status, 200, "same level")
	for _, bad := range []string{"Private", "secret", "private,public"} {
		r := e.call("POST", "/v1/chat/completions", open, chat("x", nil), "X-P2P-Trust", bad)
		if r.status != 400 || strings.Contains(r.text, bad) {
			t.Fatalf("header %q: %d %s (want 400 without echo)", bad, r.status, r.text)
		}
	}
	// A repeated header is refused, so a proxy-appended second value cannot change routing.
	raw, _ := json.Marshal(chat("x", nil))
	req, _ := http.NewRequest("POST", e.srv.URL+"/v1/chat/completions", bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer "+open)
	req.Header.Add("X-P2P-Trust", "public")
	req.Header.Add("X-P2P-Trust", "private")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	eq(t, res.StatusCode, 400, "repeated header")
	eq(t, hitsOf(pub), 1, "only the one valid public request reached the node")
	// Embeddings take the same header.
	r := e.call("POST", "/v1/embeddings", open, Map{"model": "m", "input": "x"}, "X-P2P-Trust", "PRIVATE")
	eq(t, r.status, 400, "embeddings header allow-list")
}

func TestTrustAdminSetsNodeLevel(t *testing.T) {
	var logBuf bytes.Buffer
	log.SetOutput(&logBuf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	e := setup(t, func(c *Config) { c.NodeTrust = "public" })
	m, id := regNode(t, e, "known", 24, nil)
	trusted := trustKey(t, e, "")
	user := e.userKey(-1)
	eq(t, setTrust(e, "", id, "trusted").status, 401, "no key")
	eq(t, setTrust(e, user, id, "trusted").status, 403, "user key")
	eq(t, setTrust(e, adminKey, id, "Trusted").status, 400, "bad level")
	eq(t, e.call("POST", "/v1/admin/nodes/"+id+"/trust", adminKey, Map{"trust": 2}).status, 400, "non-string level")
	eq(t, setTrust(e, adminKey, strings.Repeat("0", 16), "trusted").status, 404, "unknown node")
	eq(t, setTrust(e, adminKey, "../etc", "trusted").status, 404, "path is not a node id")
	wantNoEligible(t, e.call("POST", "/v1/chat/completions", trusted, chat("x", nil)), "before raise")

	r := setTrust(e, adminKey, id, "trusted")
	eq(t, r.status, 200, r.text)
	eq(t, r.json["id"], id, "answer id")
	eq(t, r.json["name"], "known", "answer name")
	eq(t, r.json["trust"], "trusted", "answer trust")
	if !strings.Contains(logBuf.String(), "node trust changed: node_id="+id+` name="known" from=public to=trusted by=admin-root`) {
		t.Fatalf("change not logged: %s", logBuf.String())
	}
	eq(t, e.call("POST", "/v1/chat/completions", trusted, chat("x", nil)).status, 200, "served after raise")
	eq(t, hitsOf(m), 1, "raised node served")

	st := e.call("GET", "/v1/status", adminKey, nil).json
	gw := st["gateway"].(Map)
	eq(t, gw["node_trust"], "public", "status node_trust")
	eq(t, gw["default_min_trust"], "trusted", "status default_min_trust")
	eq(t, st["nodes"].([]any)[0].(Map)["trust"], "trusted", "status node trust")

	// Lowering applies to the very next request.
	eq(t, setTrust(e, adminKey, id, "public").status, 200, "lower")
	wantNoEligible(t, e.call("POST", "/v1/chat/completions", trusted, chat("x", nil)), "after lower")
	// A raise does not outlive the registration: the same name registering again starts public.
	eq(t, setTrust(e, adminKey, id, "trusted").status, 200, "raise again")
	m2, id2 := regNode(t, e, "known", 24, nil)
	if id2 == id {
		t.Fatal("re-registration kept the node id")
	}
	wantNoEligible(t, e.call("POST", "/v1/chat/completions", trusted, chat("x", nil)), "after re-registration")
	eq(t, hitsOf(m2), 0, "re-registered node reached at its old level")
	// The scheduler explain view shows levels and says why a node was left out.
	ex := e.call("POST", "/v1/admin/scheduler/explain", adminKey, Map{"model": "m", "trust": "trusted"})
	eq(t, ex.status, 200, ex.text)
	if !strings.Contains(ex.text, "below trusted") {
		t.Fatalf("explain does not give the trust reason: %s", ex.text)
	}
	eq(t, e.call("POST", "/v1/admin/scheduler/explain", adminKey, Map{"model": "m", "trust": "x"}).status, 400, "explain trust allow-list")
}

// chatAndTagsMock is a node that also answers /api/tags (for the static GATEWAY_OLLAMA_URL node).
func chatAndTagsMock(t *testing.T) *mockNode {
	m := newMock(t)
	chatHandler := m.srv.Config.Handler
	m.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/tags" {
			_ = json.NewEncoder(w).Encode(Map{"models": []Map{{"name": "m"}}})
			return
		}
		chatHandler.ServeHTTP(w, r)
	})
	return m
}

func TestTrustStaticNodeIsPrivate(t *testing.T) {
	local := chatAndTagsMock(t)
	e := setup(t, func(c *Config) { c.OllamaURL = local.srv.URL })
	e.gw.RefreshLocal()
	remote := e.addNode("remote", 24, nil) // GATEWAY_NODE_TRUST default: trusted
	k := trustKey(t, e, "")
	for i := 0; i < 3; i++ {
		r := e.call("POST", "/v1/chat/completions", k, chat("sensitive", nil), "X-P2P-Trust", "private")
		eq(t, r.status, 200, r.text)
	}
	eq(t, hitsOf(local), 3, "private requests on the static node")
	eq(t, hitsOf(remote), 0, "private request on a trusted node")
	var static *Node
	e.gw.Reg.mu.Lock()
	for _, n := range e.gw.Reg.Nodes {
		if n.IsStatic {
			static = n
		}
	}
	e.gw.Reg.mu.Unlock()
	eq(t, static.Trust(), TrustPrivate, "static node level")
	// A key whose own min_trust is private gets the same routing without a header.
	pk := trustKey(t, e, "private")
	eq(t, e.call("POST", "/v1/chat/completions", pk, chat("x", nil)).status, 200, "private key")
	eq(t, hitsOf(remote), 0, "private key reached a trusted node")
}

func TestTrustTieredDraftsAndFailover(t *testing.T) {
	e := setup(t, func(c *Config) { c.RoutingMode = "tiered"; c.NodeTrust = "public" })
	low, _ := regNode(t, e, "low", 4, nil)
	top, topID := regNode(t, e, "top", 80, nil)
	eq(t, setTrust(e, adminKey, topID, "trusted").status, 200, "raise top")
	k := trustKey(t, e, "")
	r := e.call("POST", "/v1/chat/completions", k, chat("question "+strings.Repeat("pad ", 200), nil))
	eq(t, r.status, 200, r.text)
	eq(t, hitsOf(top), 1, "final on the trusted node")
	eq(t, hitsOf(low), 0, "tiered draft sent to a public node")

	// Failover: the only trusted node fails; the public node with the same model is never tried.
	top.mu.Lock()
	top.fail = true
	top.mu.Unlock()
	r = e.call("POST", "/v1/chat/completions", k, chat("again", nil), "X-P2P-Mode", "climb")
	if r.status < 500 {
		t.Fatalf("failing trusted node: %d %s", r.status, r.text)
	}
	eq(t, hitsOf(low), 0, "failover reached a public node")
}

func TestTrustDistributedCluster(t *testing.T) {
	e := setup(t, func(c *Config) { c.DistributedModels = []string{"dist:405b"}; c.NodeTrust = "public" })
	d, id := regNode(t, e, "dist", 0, Map{"kind": "distributed", "models": []string{"dist:405b"}})
	k := trustKey(t, e, "")
	b := chat("hi", nil)
	b["model"] = "dist:405b"
	wantNoEligible(t, e.call("POST", "/v1/chat/completions", k, b), "public distributed node")
	eq(t, hitsOf(d), 0, "public distributed node reached")
	eq(t, setTrust(e, adminKey, id, "trusted").status, 200, "raise")
	eq(t, e.call("POST", "/v1/chat/completions", k, b).status, 200, "trusted distributed node")
	eq(t, hitsOf(d), 1, "served")
}

func TestTrustModelListsFiltered(t *testing.T) {
	e := setup(t, func(c *Config) { c.NodeTrust = "public" })
	regNode(t, e, "stranger", 24, Map{"models": []string{"public-only:1b"}})
	trusted, open := trustKey(t, e, ""), trustKey(t, e, "public")
	for _, path := range []string{"/v1/models", "/api/tags"} {
		if r := e.call("GET", path, trusted, nil); r.status != 200 || strings.Contains(r.text, "public-only") {
			t.Fatalf("%s for a trusted key lists a public-only model: %d %s", path, r.status, r.text)
		}
		if r := e.call("GET", path, open, nil); !strings.Contains(r.text, "public-only:1b") {
			t.Fatalf("%s for a public key misses the model: %s", path, r.text)
		}
	}
	eq(t, e.call("GET", "/v1/models/public-only:1b", trusted, nil).status, 404, "model detail for a trusted key")
	eq(t, e.call("POST", "/api/show", trusted, Map{"model": "public-only:1b"}).status, 404, "show for a trusted key")
	eq(t, e.call("GET", "/v1/models/public-only:1b", open, nil).status, 200, "model detail for a public key")
}

func TestTrustEmbeddings(t *testing.T) {
	e := setup(t, func(c *Config) { c.NodeTrust = "public" })
	o := newOllamaMock(t)
	e.registerOllama(o, "emb", "nomic-embed-text")
	trusted, open := trustKey(t, e, ""), trustKey(t, e, "public")
	wantNoEligible(t, e.call("POST", "/v1/embeddings", trusted, Map{"model": "nomic-embed-text", "input": "secret"}), "embeddings")
	o.mu.Lock()
	eq(t, o.embedHits, 0, "public embeddings node reached")
	o.mu.Unlock()
	eq(t, e.call("POST", "/v1/embeddings", open, Map{"model": "nomic-embed-text", "input": "x"}).status, 200, "public key")
}

func TestTrustStateFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	h := func(c string) string { return strings.Repeat(c, 64) }
	data, _ := json.Marshal(Map{"keys": []Map{
		{"ID": "kold000000a", "Name": "old", "Role": "user", "Hash": h("a")},                         // before trust levels
		{"ID": "kbad000000b", "Name": "bad", "Role": "user", "Hash": h("b"), "MinTrust": "everyone"}, // damaged
		{"ID": "kpub000000c", "Name": "pub", "Role": "user", "Hash": h("c"), "MinTrust": "public"},   // explicit
		{"ID": "kpri000000d", "Name": "pri", "Role": "user", "Hash": h("d"), "MinTrust": "private"},  // explicit
	}})
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	ks := NewKeyStore(adminKey, 100, path)
	if ks.loadErr != nil {
		t.Fatal(ks.loadErr)
	}
	ks.SetDefaultMinTrust(TrustTrusted)
	eq(t, ks.TrustOf(ks.lookup("kold000000a")), TrustTrusted, "key without a level gets the default")
	eq(t, ks.TrustOf(ks.lookup("kbad000000b")), TrustTrusted, "unknown level gets the default, never public")
	eq(t, ks.TrustOf(ks.lookup("kpub000000c")), TrustPublic, "explicit public kept")
	eq(t, ks.TrustOf(ks.lookup("kpri000000d")), TrustPrivate, "explicit private kept")
	eq(t, ks.TrustOf(ks.lookup("admin-root")), TrustTrusted, "root key gets the default")
	eq(t, ks.TrustOf(nil), TrustPrivate, "no key: strictest level")
	ks.SetDefaultMinTrust(TrustPrivate)
	eq(t, ks.TrustOf(ks.lookup("kold000000a")), TrustPrivate, "default follows GATEWAY_DEFAULT_MIN_TRUST")

	// A created level survives a save and a reload.
	key, _, err := ks.CreateWithTrust("new", "user", nil, nil, "public")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ks.CreateWithTrust("x", "user", nil, nil, "Public"); err == nil {
		t.Fatal("CreateWithTrust accepted Public")
	}
	ks.Save()
	again := NewKeyStore(adminKey, 100, path)
	eq(t, again.TrustOf(again.lookup(key.ID)), TrustPublic, "min_trust persisted")
}

func TestTrustSharedRegistry(t *testing.T) {
	mr, a, b := sharedPair(t, func(c *Config) { c.NodeTrust = "public" })
	mock := newMock(t)
	id, _ := registerNode(t, a, "n1", mock.srv.URL)
	k := trustKey(t, a, "")
	eq(t, b.gw.Reg.Sync(), nil, "sync B")
	wantNoEligible(t, b.call("POST", "/v1/chat/completions", k, chat("x", nil)), "public node via B")

	// The admin raises the node on A; B routes by the new level after its next sync.
	eq(t, setTrust(a, adminKey, id, "trusted").status, 200, "raise on A")
	eq(t, b.gw.Reg.Sync(), nil, "sync B")
	eq(t, b.call("POST", "/v1/chat/completions", k, chat("x", nil)).status, 200, "B uses the raised level")
	eq(t, hitsOf(mock), 1, "served")

	// Re-registering through B clears the admin level everywhere.
	registerNode(t, b, "n1", mock.srv.URL)
	eq(t, mr.Exists("test:nodetrust"), false, "override removed with the old node")
	eq(t, a.gw.Reg.Sync(), nil, "sync A")
	wantNoEligible(t, a.call("POST", "/v1/chat/completions", k, chat("x", nil)), "re-registered node via A")

	// SECURITY: an unknown stored level takes the node out of routing (fail closed).
	newID := ""
	b.gw.Reg.mu.Lock()
	for nid, n := range b.gw.Reg.Nodes {
		if !n.IsStatic {
			newID = nid
		}
	}
	b.gw.Reg.mu.Unlock()
	mr.HSet("test:nodetrust", newID, "Private")
	eq(t, a.gw.Reg.Sync(), nil, "sync A")
	eq(t, cachedNodes(a.gw), 0, "node with an unknown level is not routed")

	// Key levels are stored with the key in Redis.
	trustKey(t, a, "public")
	if !strings.Contains(b.call("GET", "/v1/admin/keys", adminKey, nil).text, `"min_trust":"public"`) {
		t.Fatal("B does not see the key's min_trust")
	}
}

func TestTrustDecodeSharedNode(t *testing.T) {
	rec := func(trust string) string {
		b, _ := json.Marshal(nodeRecord{ID: "0123456789abcdef", Name: "n", Kind: "gpu", Endpoint: "http://10.0.0.1:1", TokenHash: strings.Repeat("a", 64), Trust: trust})
		return string(b)
	}
	if sn, err := decodeSharedNode("0123456789abcdef", rec(""), "", 1, "", nodeAddrRule{allowPrivate: true}); err != nil || sn.trust != "" {
		t.Fatalf("legacy record: %v %v", sn, err)
	}
	if sn, err := decodeSharedNode("0123456789abcdef", rec("public"), "", 1, "trusted", nodeAddrRule{allowPrivate: true}); err != nil || sn.trust != "trusted" {
		t.Fatalf("override: %v %v", sn, err)
	}
	for _, c := range [][2]string{{"Public", ""}, {"root", ""}, {"public", "PRIVATE"}, {"public", " trusted"}} {
		if _, err := decodeSharedNode("0123456789abcdef", rec(c[0]), "", 1, c[1], nodeAddrRule{allowPrivate: true}); err == nil {
			t.Fatalf("record trust %q override %q accepted", c[0], c[1])
		}
	}
}

func TestTrustNodeApproval(t *testing.T) {
	ae := setupAttach(t, func(c *Config) { approvalOn("")(c); c.NodeTrust = "public" })
	f := newFakeNode(t, ae)
	f.attach(enroll)
	f.run()
	defer f.shutdown()
	k := trustKey(t, ae.env, "")
	eq(t, ae.call("POST", "/v1/admin/nodes/approve", adminKey, Map{"peer_id": f.peer, "trust": "Private"}).status, 400, "bad level")
	eq(t, ae.call("POST", "/v1/admin/nodes/approve", adminKey, Map{"peer_id": f.peer, "trust": 1}).status, 400, "non-string level")

	// Approved without a level: GATEWAY_NODE_TRUST (public), so a trusted key is not served.
	eq(t, ae.call("POST", "/v1/admin/nodes/approve", adminKey, Map{"peer_id": f.peer}).status, 200, "approve")
	nodes := attachedNodes(ae.gw)
	if len(nodes) != 1 || nodes[0].Trust() != TrustPublic {
		t.Fatalf("approved node level: %+v", nodes)
	}
	wantNoEligible(t, ae.call("POST", "/api/chat", k, chat("secret", Map{"stream": false})), "public attached node")
	f.mu.Lock()
	eq(t, len(f.runs), 0, "public attached node received a trusted request")
	f.mu.Unlock()

	// Approved again with a level: the node is re-routed at that level.
	r := ae.call("POST", "/v1/admin/nodes/approve", adminKey, Map{"peer_id": f.peer, "trust": "trusted"})
	eq(t, r.status, 200, r.text)
	eq(t, r.json["approved"].(Map)["trust"], "trusted", "approval stores the level")
	nodes = attachedNodes(ae.gw)
	if len(nodes) != 1 || nodes[0].Trust() != TrustTrusted {
		t.Fatalf("re-approved node level: %+v", nodes)
	}
	r = ae.call("POST", "/api/chat", k, chat("hi", Map{"stream": false}))
	eq(t, r.status, 200, r.text)
}

func TestTrustApprovalFileLevel(t *testing.T) {
	ok := nodeApproval{PeerID: strings.Repeat("ab", 20), MaxRAMGB: 1, Trust: "private"}
	eq(t, validApproval(ok), true, "valid level")
	ok.Trust = ""
	eq(t, validApproval(ok), true, "no level")
	ok.Trust = "Private"
	eq(t, validApproval(ok), false, "unknown level in an approval")
}

func TestTrustWorkspaceCopy(t *testing.T) {
	ae := syncEnv(t, func(c *Config) { c.NodeTrust = "public" })
	_, m := newSyncNode(t, ae, wsCaps(100))
	owner, _ := projectKey(t, ae.env)
	pid := newProject(t, ae.env, owner, "Private files")
	a := simpleUpload(t, ae.env, owner, "a.txt", []byte("secret\n"))
	mustStatus(t, commitTo(ae.env, owner, pid, 0, Map{"path": "a.txt", "file_id": a}), 200, "commit")
	wantNoEligible(t, ae.call("POST", "/v1/projects/"+pid+"/workspace/sync", owner, nil), "copy to a public node")
	eq(t, m.count(), 0, "public node received the project files")

	nodes := attachedNodes(ae.gw)
	if len(nodes) != 1 {
		t.Fatalf("attached nodes: %d", len(nodes))
	}
	eq(t, setTrust(ae.env, adminKey, nodes[0].ID, "trusted").status, 200, "raise")
	mustStatus(t, ae.call("POST", "/v1/projects/"+pid+"/workspace/sync", owner, nil), 202, "copy to a trusted node")
	if st := waitSync(t, ae, owner, pid); st["state"] != "ready" {
		t.Fatalf("copy: %v", st)
	}
	// Lowered again: the "already there" shortcut must not report success on a node below the level.
	eq(t, setTrust(ae.env, adminKey, nodes[0].ID, "public").status, 200, "lower")
	wantNoEligible(t, ae.call("POST", "/v1/projects/"+pid+"/workspace/sync", owner, nil), "copy after lowering")
	eq(t, m.count(), 1, "no new copy to the lowered node")
}

func TestTrustWorkspaceTools(t *testing.T) {
	// SECURITY: a tool call's arguments go only to a node at or above the caller's level,
	// checked at every call: a header that raises the level, a node an admin lowered after the
	// copy was made, and a bad header all stop the call before the node sees it (NIST AC-4).
	ae := toolsEnv(t, nil) // enrolled nodes are trusted, keys need trusted
	_, tn := newToolNode(t, ae, toolCaps(false))
	owner, viewer, pid := copiedProject(t, ae)
	mustStatus(t, ae.call("POST", toolPath(pid, "list_files"), viewer, Map{}), 200, "trusted node, trusted key")
	eq(t, tn.count(), 1, "calls")

	// The header raises the level for one call; the node never sees the call.
	wantNoEligible(t, ae.call("POST", toolPath(pid, "list_files"), viewer, Map{}, "X-P2P-Trust", "private"), "header raised to private")
	eq(t, ae.call("POST", toolPath(pid, "list_files"), viewer, Map{}, "X-P2P-Trust", "public").status, 200, "header cannot lower")
	for _, bad := range []string{"secret", "PRIVATE"} {
		r := ae.call("POST", toolPath(pid, "list_files"), viewer, Map{}, "X-P2P-Trust", bad)
		eq(t, r.status, 400, "bad header "+bad)
		if strings.Contains(r.text, bad) {
			t.Fatalf("bad header echoed: %s", r.text)
		}
	}
	eq(t, tn.count(), 2, "calls after header checks")

	// An admin lowers the node: the copy is still there, but gets no more calls, and the list
	// stops offering its tools to this caller.
	nodes := attachedNodes(ae.gw)
	if len(nodes) != 1 {
		t.Fatalf("attached nodes: %d", len(nodes))
	}
	eq(t, setTrust(ae.env, adminKey, nodes[0].ID, "public").status, 200, "lower")
	wantNoEligible(t, ae.call("POST", toolPath(pid, "write_file"), owner, Map{"arguments": Map{"path": "b.txt", "text": "x"}}), "write on a lowered node")
	for _, x := range mustStatus(t, ae.call("GET", "/v1/projects/"+pid+"/workspace/tools", owner, nil), 200, "list").json["data"].([]any) {
		if x.(map[string]any)["available"] != false {
			t.Fatalf("offered by a node below the level: %v", x)
		}
	}
	eq(t, tn.count(), 2, "calls reached the lowered node")

	// Raised again: calls flow.
	eq(t, setTrust(ae.env, adminKey, nodes[0].ID, "trusted").status, 200, "raise")
	mustStatus(t, ae.call("POST", toolPath(pid, "list_files"), owner, Map{}), 200, "raised again")
	eq(t, tn.count(), 3, "calls after raising")
}

// Automatic provisioning only loads a model onto a node at the request's level: a private
// request never starts a download onto a trusted node it could not use (NIST AC-4, CWE-770),
// and a request at the node's level still provisions it.
func TestTrustAutoProvision(t *testing.T) {
	cat := writeCatalog(t, `{"version":1,"models":[{"name":"new:1b","digest":"`+digC+`","auto_provision":true}]}`)
	ae := setupAttach(t, func(c *Config) { c.ModelCatalogFile, c.ModelAutoProvision = cat, true })
	pn := &provisioningNode{fakeNode: newFakeNode(t, ae), allow: map[string]bool{"new:1b": true}}
	pn.attach(enroll) // GATEWAY_NODE_TRUST default: trusted
	pn.run(t)
	defer pn.shutdown()
	k := ae.userKey(-1)
	b := chat("hi", nil)
	b["model"] = "new:1b"

	r := ae.call("POST", "/v1/chat/completions", k, b, "X-P2P-Trust", "private")
	eq(t, r.status, 503, r.text)
	eq(t, r.json["error"].(Map)["code"], "no_capacity", "no node at the private level to load it")
	time.Sleep(50 * time.Millisecond)
	pn.mu2.Lock()
	eq(t, len(pn.loads), 0, "a private request sent no load_model to a trusted node")
	pn.mu2.Unlock()

	r = ae.call("POST", "/v1/chat/completions", k, b)
	eq(t, r.json["error"].(Map)["code"], "model_provisioning", "a trusted request provisions the trusted node: "+r.text)
	deadline := time.Now().Add(3 * time.Second)
	for {
		if r = ae.call("POST", "/v1/chat/completions", k, b); r.status == 200 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("provisioned model never became routable: %d %s", r.status, r.text)
		}
		time.Sleep(20 * time.Millisecond)
	}
	// Loaded now, but still below private: the request is refused, never routed down.
	wantNoEligible(t, ae.call("POST", "/v1/chat/completions", k, b, "X-P2P-Trust", "private"), "private after provisioning")
	pn.mu2.Lock()
	eq(t, len(pn.loads), 1, "one load_model in all")
	pn.mu2.Unlock()
}

func TestTrustWorkspaceToolsFailClosed(t *testing.T) {
	// SECURITY: a runner call that does not set need (as a future caller such as an agent run
	// might forget to) still needs the calling key's min_trust, and a key that is gone counts as
	// private (NIST AC-4, SC-24).
	ae := toolsEnv(t, nil) // enrolled nodes are trusted, keys need trusted
	_, tn := newToolNode(t, ae, toolCaps(false))
	owner, _, pid := copiedProject(t, ae)
	k := ae.gw.Keys.Authenticate(owner)
	pr, _, err := ae.gw.projects.Get(k.ID, pid)
	if err != nil {
		t.Fatal(err)
	}
	call := func(keyID string) *apiErr {
		_, e := runHostTool(ae.gw.attach, &toolCall{ctx: context.Background(), pr: pr, keyID: keyID,
			tool: workspaceTools["list_files"], args: Map{}, timeout: 5 * time.Second})
		return e
	}
	if e := call(k.ID); e != nil {
		t.Fatalf("trusted key on a trusted node: %v", e)
	}
	nodes := attachedNodes(ae.gw)
	eq(t, setTrust(ae.env, adminKey, nodes[0].ID, "public").status, 200, "lower")
	if e := call(k.ID); e == nil || e.code != "no_eligible_node" {
		t.Fatalf("unset need on a lowered node: %v", e)
	}
	eq(t, setTrust(ae.env, adminKey, nodes[0].ID, "trusted").status, 200, "raise")
	if e := call("no-such-key"); e == nil || e.code != "no_eligible_node" {
		t.Fatalf("unknown key not treated as private: %v", e)
	}
	eq(t, tn.count(), 1, "calls that reached the node")
}
