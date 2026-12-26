package gateway

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLicenceHeadersAndConflicts(t *testing.T) {
	facts := writeFacts(t, `{"version":1,"models":{
		"m-ok":{"licence":"apache-2.0","source":"x","verified":true},
		"m-nc":{"licence":"qwen-research","source":"x","verified":true},
		"m-gemma":{"licence":"gemma","source":"x","verified":true}
	}}`)
	routingPath := filepath.Join(t.TempDir(), "routing.json")
	rsBytes, _ := json.Marshal(basicSetup(combo("mix", "m-mnpl", "m-ok")))
	if err := os.WriteFile(routingPath, rsBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	e := setup(t, func(c *Config) {
		c.LicenceFacts.File = facts
		c.LicenceFacts.SharedNetwork = true
		c.LicenceFacts.Receipts = true
		c.Fabric = defaultFabric()
		c.Fabric.RoutingSetupFile = routingPath
	})
	m := newMock(t)
	for _, nm := range []string{"m-ok", "m-nc", "m-gemma"} {
		eq(t, e.call("POST", "/v1/nodes/register", enroll, Map{
			"name": "n-" + nm, "kind": "gpu", "vram_gb": 24, "endpoint": m.srv.URL, "models": []string{nm},
		}).status, 201, "register "+nm)
	}
	k := e.userKey(-1)

	// 1. X-P2P-Project-License: MIT defaults commercial -> allows apache-2.0, refuses qwen-research with 403 licence_conflict.
	r := e.call("POST", "/v1/chat/completions", k, Map{"model": "m-ok", "messages": []Map{{"role": "user", "content": "hi"}}},
		"X-P2P-Project-License", "MIT")
	eq(t, r.status, 200, r.text)
	eq(t, r.h.Get("X-P2P-Model-License"), "Apache-2.0", "receipt on chat")

	r = e.call("POST", "/v1/chat/completions", k, Map{"model": "m-nc", "messages": []Map{{"role": "user", "content": "hi"}}},
		"X-P2P-Project-License", "MIT")
	eq(t, r.status, 403, r.text)
	if !strings.Contains(r.text, "licence_conflict") {
		t.Fatalf("expected licence_conflict, got %s", r.text)
	}

	// 2. X-P2P-License-Use: train blocks gemma (FlagDistillDeriv), allows apache-2.0.
	r = e.call("POST", "/v1/chat/completions", k, Map{"model": "m-gemma", "messages": []Map{{"role": "user", "content": "hi"}}},
		"X-P2P-Accept-Licenses", "permissive,open-weights-policy", "X-P2P-License-Use", "commercial,train")
	eq(t, r.status, 503, r.text)
	if !strings.Contains(r.text, "licence_denied") {
		t.Fatalf("expected licence_denied for train on gemma, got %s", r.text)
	}

	// 3. Malformed headers -> 400 invalid_request.
	for name, hdr := range map[string][]string{
		"bad project": {"X-P2P-Project-License", "MIT;evil"},
		"bad accept":  {"X-P2P-Accept-Licenses", "unknown"},
		"bad use":     {"X-P2P-License-Use", "mine-crypto"},
		"conflict":    {"X-P2P-License-Use", "commercial,non-commercial"},
	} {
		r := e.call("POST", "/v1/chat/completions", k, Map{"model": "m-ok", "messages": []Map{{"role": "user", "content": "hi"}}}, hdr...)
		eq(t, r.status, 400, name+": "+r.text)
	}
}

func TestP2PLicenseBodyAndDialects(t *testing.T) {
	facts := writeFacts(t, `{"version":1,"models":{
		"m-ok":{"licence":"mit","source":"x","verified":true},
		"m-nc":{"licence":"cc-by-nc-4.0","source":"x","verified":true}
	}}`)
	e := setup(t, func(c *Config) {
		c.LicenceFacts.File = facts
		c.APIDialects = []string{"anthropic", "responses"}
	})
	m := newMock(t)
	eq(t, e.call("POST", "/v1/nodes/register", enroll, Map{
		"name": "n1", "kind": "gpu", "vram_gb": 24, "endpoint": m.srv.URL, "models": []string{"m-ok", "m-nc"},
	}).status, 201, "register")
	k := e.userKey(-1)

	// OpenAI chat with only p2p.license runs normal chat inference (not chatWithTools).
	r := e.call("POST", "/v1/chat/completions", k, Map{
		"model":    "m-ok",
		"messages": []Map{{"role": "user", "content": "hi"}},
		"p2p":      Map{"license": Map{"accept": []string{"permissive"}, "use": "commercial"}},
	})
	eq(t, r.status, 200, r.text)

	r = e.call("POST", "/v1/chat/completions", k, Map{
		"model":    "m-nc",
		"messages": []Map{{"role": "user", "content": "hi"}},
		"p2p":      Map{"license": Map{"project": "Apache-2.0"}},
	})
	eq(t, r.status, 403, r.text)

	// Legacy /v1/completions + Anthropic /v1/messages + OpenAI /v1/responses obey p2p.license / headers.
	eq(t, e.call("POST", "/v1/completions", k, Map{
		"model": "m-nc", "prompt": "hi", "p2p": Map{"license": Map{"use": []string{"commercial"}}},
	}).status, 403, "completions p2p.license conflict")
	eq(t, e.call("POST", "/v1/messages", k, Map{
		"model": "m-nc", "max_tokens": 16, "messages": []Map{{"role": "user", "content": "hi"}},
	}, "X-P2P-License-Use", "commercial").status, 403, "anthropic messages header conflict")
	eq(t, e.call("POST", "/v1/responses", k, Map{
		"model": "m-ok", "input": "hi", "p2p": Map{"license": Map{"accept": "permissive"}},
	}).status, 200, "responses p2p.license allow")
}

func TestKeyLicenceCeilingNarrowOnlyAndPersistence(t *testing.T) {
	facts := writeFacts(t, `{"version":1,"models":{
		"m-mit":{"licence":"mit","source":"x","verified":true},
		"m-apache":{"licence":"apache-2.0","source":"x","verified":true},
		"m-gpl":{"licence":"gpl-3.0","source":"x","verified":true}
	}}`)
	state := filepath.Join(t.TempDir(), "state.json")
	e := setup(t, func(c *Config) {
		c.LicenceFacts.File = facts
		c.StateFile = state
	})
	m := newMock(t)
	eq(t, e.call("POST", "/v1/nodes/register", enroll, Map{
		"name": "n1", "kind": "gpu", "vram_gb": 24, "endpoint": m.srv.URL, "models": []string{"m-mit", "m-apache", "m-gpl"},
	}).status, 201, "register")

	// Create user key with ceiling: accepted ["mit", "apache-2.0"].
	made := e.call("POST", "/v1/admin/keys", adminKey, Map{
		"name": "scoped", "licence": Map{"accepted": []string{"mit", "apache-2.0"}, "unknown": "stop"},
	})
	eq(t, made.status, 201, made.text)
	keyID, secret := made.json["id"].(string), made.json["key"].(string)

	// Request tries to widen via X-P2P-Accept-Licenses: gpl-3.0 -> intersection empty -> 403 licence_conflict!
	r := e.call("POST", "/v1/chat/completions", secret, Map{"model": "m-gpl", "messages": []Map{{"role": "user", "content": "hi"}}},
		"X-P2P-Accept-Licenses", "gpl-3.0")
	eq(t, r.status, 403, r.text)

	// Even with empty headers/body, key ceiling denies m-gpl.
	r = e.call("POST", "/v1/chat/completions", secret, Map{"model": "m-gpl", "messages": []Map{{"role": "user", "content": "hi"}}})
	eq(t, r.status, 503, r.text)

	// Request narrows ceiling from [mit, apache-2.0] to [apache-2.0]: m-mit denied, m-apache ok.
	eq(t, e.call("POST", "/v1/chat/completions", secret, Map{"model": "m-mit", "messages": []Map{{"role": "user", "content": "hi"}}},
		"X-P2P-Accept-Licenses", "apache-2.0").status, 503, "narrowed mit denied")
	eq(t, e.call("POST", "/v1/chat/completions", secret, Map{"model": "m-apache", "messages": []Map{{"role": "user", "content": "hi"}}},
		"X-P2P-Accept-Licenses", "apache-2.0").status, 200, "narrowed apache ok")

	// Save state, reload KeyStore, confirm ceiling persisted!
	e.gw.Keys.Save()
	ks2 := NewKeyStore(adminKey, 1000, state)
	if ks2.loadErr != nil {
		t.Fatalf("reload failed: %v", ks2.loadErr)
	}
	reloaded := ks2.Authenticate(secret)
	if reloaded == nil || reloaded.Licence == nil || len(reloaded.Licence.Accepted) != 2 {
		t.Fatalf("reloaded key missing licence ceiling: %+v", reloaded)
	}

	// PATCH /v1/admin/keys/{id} with licence: null clears the ceiling.
	pRes := e.call("PATCH", "/v1/admin/keys/"+keyID, adminKey, Map{"licence": nil})
	eq(t, pRes.status, 200, pRes.text)
	eq(t, e.call("POST", "/v1/chat/completions", secret, Map{"model": "m-gpl", "messages": []Map{{"role": "user", "content": "hi"}}}).status, 200, "after clear")
}

func TestEmbeddingsCombosAndFailoverLicence(t *testing.T) {
	facts := writeFacts(t, `{"version":1,"models":{
		"e-nc":{"licence":"cc-by-nc-4.0","source":"x","verified":true},
		"e-ok":{"licence":"apache-2.0","source":"x","verified":true},
		"m-mnpl":{"licence":"mnpl-0.1","source":"x","verified":true},
		"m-ok":{"licence":"apache-2.0","source":"x","verified":true}
	}}`)
	routingPath := filepath.Join(t.TempDir(), "routing.json")
	rsBytes, _ := json.Marshal(basicSetup(combo("mix", "m-mnpl", "m-ok")))
	if err := os.WriteFile(routingPath, rsBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	e := setup(t, func(c *Config) {
		c.LicenceFacts.File = facts
		c.LicenceFacts.SharedNetwork = true
		c.LicenceFacts.Receipts = true
		c.Fabric = defaultFabric()
		c.Fabric.RoutingSetupFile = routingPath
	})

	embHits := 0
	emNode := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		embHits++
		_ = json.NewEncoder(w).Encode(Map{"embeddings": [][]float64{{0.1, 0.2}}})
	}))
	defer emNode.Close()
	eq(t, e.call("POST", "/v1/nodes/register", enroll, Map{
		"name": "n-emb", "kind": "gpu", "vram_gb": 24, "endpoint": emNode.URL, "models": []string{"e-nc", "e-ok"},
	}).status, 201, "register embed node")

	k := e.userKey(-1)
	// Refused embedding stage MUST NEVER contact emNode.
	er := e.call("POST", "/v1/embeddings", k, Map{"model": "e-nc", "input": "hi"}, "X-P2P-License-Use", "commercial")
	eq(t, er.status, 403, er.text)
	if embHits != 0 {
		t.Fatalf("refused embedding dialed node %d times", embHits)
	}
	er = e.call("POST", "/v1/embeddings", k, Map{"model": "e-ok", "input": "hi"}, "X-P2P-License-Use", "commercial")
	eq(t, er.status, 200, er.text)
	eq(t, er.h.Get("X-P2P-Model-License"), "Apache-2.0", "embedding receipt")

	// Combo skips disallowed first model (m-mnpl) without calling it, routes to m-ok!
	comboHitsMNPL, comboHitsOK := 0, 0
	mnplNode := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		comboHitsMNPL++
		_ = json.NewEncoder(w).Encode(Map{"message": Map{"role": "assistant", "content": "bad"}, "done": true})
	}))
	defer mnplNode.Close()
	okNode := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		comboHitsOK++
		_ = json.NewEncoder(w).Encode(Map{"message": Map{"role": "assistant", "content": "good"}, "done": true})
	}))
	defer okNode.Close()
	eq(t, e.call("POST", "/v1/nodes/register", enroll, Map{"name": "n-mnpl", "kind": "gpu", "vram_gb": 24, "endpoint": mnplNode.URL, "models": []string{"m-mnpl"}}).status, 201, "reg mnpl")
	eq(t, e.call("POST", "/v1/nodes/register", enroll, Map{"name": "n-ok", "kind": "gpu", "vram_gb": 24, "endpoint": okNode.URL, "models": []string{"m-ok"}}).status, 201, "reg ok")

	cr := e.call("POST", "/v1/chat/completions", k, Map{"model": "combo:mix", "messages": []Map{{"role": "user", "content": "hi"}}})
	eq(t, cr.status, 200, cr.text)
	if comboHitsMNPL != 0 || comboHitsOK != 1 {
		t.Fatalf("combo called disallowed model: mnpl=%d ok=%d", comboHitsMNPL, comboHitsOK)
	}

	dr := e.call("POST", routingDryRunRoute, adminKey, Map{"model": "combo:mix", "messages": []Map{{"role": "user", "content": "hi"}}})
	eq(t, dr.status, 200, dr.text)
	chain, _ := dr.json["chain"].([]any)
	if len(chain) == 0 {
		t.Fatalf("dry run missing chain: %v", dr.json)
	}
	modelsList, _ := chain[0].(map[string]any)["models"].([]any)
	if len(modelsList) < 1 || modelsList[0].(map[string]any)["licence_refused"] != "licence_conflict" {
		t.Fatalf("dry run did not mark disallowed model licence_refused: %v", modelsList)
	}

	// Failover replanner filters out saturated NC node rather than waiting failoverWait!
	oldWait := failoverWait
	failoverWait = 400 * time.Millisecond
	defer func() { failoverWait = oldWait }()
	e.gw.Reg.mu.Lock()
	for _, n := range e.gw.Reg.Nodes {
		if n.Name == "n-mnpl" {
			n.Inflight = 100
		}
	}
	e.gw.Reg.mu.Unlock()
	t0 := time.Now()
	fr := e.call("POST", "/v1/chat/completions", k, Map{"model": "m-mnpl", "messages": []Map{{"role": "user", "content": "hi"}}})
	eq(t, fr.status, 403, fr.text)
	if time.Since(t0) > 250*time.Millisecond {
		t.Fatalf("failover waited on disallowed node (%v)", time.Since(t0))
	}
}
