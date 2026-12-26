// nexus_swarm_test.go -- tests for ADR-038 E10 / E9d gateway-signed NEXUS swarm grants (nexus_swarm.go).
//
// Covers: the canonical grant text against the shared Rust test vector (nexus-engine crates/nexus-swarm grant.rs
// shared_vector_matches_go_issuer), the stage plan, hostile request bodies, node capability parsing, training groups,
// and the POST /v1/nexus/swarm route end to end with two attached fake nodes (grant -> run on head -> revoke).
//
// Security: checks that the route is off by default (NIST CM-7), that grants are signed with the domain prefix and
// only name the chosen members (CWE-347, CWE-863), and that refused models read as missing (CWE-639).
package gateway

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func seedKey(b byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(make32(b))
}

func make32(b byte) []byte {
	s := make([]byte, 32)
	for i := range s {
		s[i] = b
	}
	return s
}

func pubHex(k ed25519.PrivateKey) string { return hex.EncodeToString(k.Public().(ed25519.PublicKey)) }

// TestSwarmGrantMatchesRustVector checks the Go issuer writes byte for byte what NEXUS's canonical() writes for the
// same fields (ring and Go both derive Ed25519 keys from a 32-byte seed per RFC 8032).
func TestSwarmGrantMatchesRustVector(t *testing.T) {
	iss, head, stage := seedKey(1), seedKey(2), seedKey(3)
	sg := &swarmGrant{Kind: "inference", GrantID: strings.Repeat("01", 16), GatewayID: "gw-1", IssuerKey: pubHex(iss),
		ModelSHA256: strings.Repeat("02", 32), SwarmID: strings.Repeat("03", 32), Trust: "public", Nonce: strings.Repeat("04", 16),
		NotBefore: 1000, Expires: 2000, SingleUse: true,
		Members: []swarmMember{{Key: pubHex(head), Role: "head", Layers: &[2]int{0, 12}}, {Key: pubHex(stage), Role: "stage", Layers: &[2]int{12, 24}}}}
	want := `{"expires":2000,"gateway_id":"gw-1","grant_id":"` + strings.Repeat("01", 16) + `","issuer_key":"` + pubHex(iss) +
		`","kind":"inference","members":[{"key":"` + pubHex(head) + `","layers":[0,12],"role":"head"},{"key":"` + pubHex(stage) +
		`","layers":[12,24],"role":"stage"}],"model_sha256":"` + strings.Repeat("02", 32) + `","nonce":"` + strings.Repeat("04", 16) +
		`","not_before":1000,"single_use":true,"swarm_id":"` + strings.Repeat("03", 32) + `","trust":"public","v":1}`
	text, sig, err := signSwarmGrant(iss, sg)
	if err != nil || text != want {
		t.Fatalf("canonical text differs from the NEXUS vector:\n got %s\nwant %s (%v)", text, want, err)
	}
	raw, _ := hex.DecodeString(sig)
	if !ed25519.Verify(iss.Public().(ed25519.PublicKey), append([]byte(swarmGrantDomain), text...), raw) {
		t.Fatal("signature does not verify over the domain-prefixed text")
	}
	if ed25519.Verify(iss.Public().(ed25519.PublicKey), []byte(text), raw) {
		t.Fatal("signature verifies without the domain prefix")
	}
	// A training grant has no swarm_id, peers without layers and single_use false.
	tg := &swarmGrant{Kind: "training", GrantID: sg.GrantID, GatewayID: "gw-1", IssuerKey: pubHex(iss), ModelSHA256: sg.ModelSHA256,
		Trust: "public", Nonce: sg.Nonce, NotBefore: 1000, Expires: 2000, Members: []swarmMember{{Key: pubHex(head), Role: "peer"}}}
	if tt := tg.canonical(); strings.Contains(tt, "swarm_id") || !strings.Contains(tt, `{"key":"`+pubHex(head)+`","role":"peer"}`) ||
		!strings.Contains(tt, `"single_use":false`) {
		t.Fatalf("training text: %s", tt)
	}
	// Values that would need escaping are never signed.
	for _, bad := range []*swarmGrant{{GatewayID: `gw"1`, Trust: "public"}, {GatewayID: "gw-1", Trust: "Pub lic"}} {
		if _, _, err := signSwarmGrant(iss, bad); err == nil {
			t.Fatalf("signed %+v", bad)
		}
	}
}

// TestSwarmGrantV2Hybrid checks v2 hybrid Ed25519 + ML-DSA-65 grant signing matches
// nexus-engine crates/nexus-pq-sign/src/hybrid.rs (domain "p2p-ai-nexus-grant") and refuses downgrade/tamper.
func TestSwarmGrantV2Hybrid(t *testing.T) {
	iss := seedKey(1)
	pq, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), make32(9))
	if err != nil {
		t.Fatalf("NewPrivateKey: %v", err)
	}
	sg := &swarmGrant{
		Kind: "inference", GrantID: strings.Repeat("01", 16), GatewayID: "gw-1", IssuerKey: pubHex(iss),
		ModelSHA256: strings.Repeat("02", 32), SwarmID: strings.Repeat("03", 32), Trust: "public", Nonce: strings.Repeat("04", 16),
		NotBefore: 1000, Expires: 2000, SingleUse: true,
		Members: []swarmMember{
			{Key: pubHex(seedKey(2)), Role: "head", Layers: &[2]int{0, 12}},
			{Key: pubHex(seedKey(3)), Role: "stage", Layers: &[2]int{12, 24}},
		},
	}
	env, err := signSwarmGrantEnvelope(iss, pq, sg)
	if err != nil {
		t.Fatalf("signSwarmGrantEnvelope v2: %v", err)
	}
	grantText, _ := env["grant"].(string)
	edSigHex, _ := env["sig"].(string)
	pqAlg, _ := env["pq_alg"].(string)
	pqPubHex, _ := env["pq_issuer_key"].(string)
	pqSigHex, _ := env["pq_sig"].(string)
	if pqAlg != swarmGrantPQAlg || len(pqPubHex) != swarmPQPubHexLen || len(pqSigHex) != swarmPQSigHexLen {
		t.Fatalf("bad v2 envelope field lengths: alg=%q pub=%d sig=%d", pqAlg, len(pqPubHex), len(pqSigHex))
	}
	msg := []byte("NEXUS-HYBRID-SIG-V2\np2p-ai-nexus-grant\n" + pubHex(iss) + "\nml-dsa-65\n" + pqPubHex + "\nP2P-AI-NEXUS-GRANT-V1\n" + grantText)
	edSig, _ := hex.DecodeString(edSigHex)
	if !ed25519.Verify(iss.Public().(ed25519.PublicKey), msg, edSig) {
		t.Fatal("v2 Ed25519 signature failed")
	}
	pqSig, _ := hex.DecodeString(pqSigHex)
	if err := mldsa.Verify(pq.PublicKey(), msg, pqSig, nil); err != nil {
		t.Fatalf("v2 ML-DSA-65 signature failed: %v", err)
	}
	// Downgrade resistance: stripping pq fields must NOT verify as a v1 grant.
	if ed25519.Verify(iss.Public().(ed25519.PublicKey), append([]byte(swarmGrantDomain), grantText...), edSig) {
		t.Fatal("v2 Ed25519 signature downgraded to v1")
	}
	// Tampering a single byte fails ML-DSA-65 verification.
	badSig := append([]byte(nil), pqSig...)
	badSig[0] ^= 1
	if err := mldsa.Verify(pq.PublicKey(), msg, badSig, nil); err == nil {
		t.Fatal("tampered ML-DSA-65 signature verified")
	}
	// Nil PQ key emits v1 envelope without pq_* fields.
	v1, err := signSwarmGrantEnvelope(iss, nil, sg)
	if err != nil {
		t.Fatalf("v1 envelope: %v", err)
	}
	if _, ok := v1["pq_alg"]; ok || len(v1) != 2 {
		t.Fatalf("unexpected v1 fields: %v", v1)
	}
}

func TestLoadOrCreateNodePQKeyAndKeyID(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "node-pq.seed")
	priv1, err := LoadOrCreateNodePQKey(p)
	if err != nil {
		t.Fatalf("create PQ key: %v", err)
	}
	priv2, err := LoadOrCreateNodePQKey(p)
	if err != nil {
		t.Fatalf("reload PQ key: %v", err)
	}
	pub1, pub2 := priv1.PublicKey(), priv2.PublicKey()
	if !priv1.Equal(priv2) || hex.EncodeToString(pub1.Bytes()) != hex.EncodeToString(pub2.Bytes()) {
		t.Fatal("reloaded PQ key mismatch")
	}
	id := &NodeIdentity{priv: seedKey(1), Pub: seedKey(1).Public().(ed25519.PublicKey)}
	id.SetPQKey(priv1)
	sum := sha256.Sum256(pub1.Bytes())
	if got, want := id.PQKeyIDHex(), hex.EncodeToString(sum[:])[:16]; got != want {
		t.Fatalf("PQKeyIDHex = %q, want %q", got, want)
	}
	bad := filepath.Join(dir, "bad.seed")
	_ = os.WriteFile(bad, []byte("not-hex"), 0o600)
	if _, err := LoadOrCreateNodePQKey(bad); err == nil {
		t.Fatal("bad PQ seed accepted")
	}
}

func TestSwarmStagePlan(t *testing.T) {
	cases := []struct {
		total, stages, local, wantLocal int
		want                            [][2]int
		ok                              bool
	}{
		{24, 1, -1, 12, [][2]int{{12, 24}}, true},
		{24, 2, -1, 8, [][2]int{{8, 16}, {16, 24}}, true},
		{25, 2, 0, 0, [][2]int{{0, 13}, {13, 25}}, true},
		{24, 1, 23, 23, [][2]int{{23, 24}}, true},
		{24, 1, 24, 0, nil, false},
		{2, 3, -1, 0, nil, false},
	}
	for _, c := range cases {
		local, got, err := swarmStagePlan(c.total, c.stages, c.local)
		if (err == nil) != c.ok {
			t.Fatalf("%+v: err %v", c, err)
		}
		if !c.ok {
			continue
		}
		if local != c.wantLocal || len(got) != len(c.want) {
			t.Fatalf("%+v: got %d %v", c, local, got)
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Fatalf("%+v: got %v", c, got)
			}
		}
	}
}

func TestParseSwarmReqRefusesHostileBodies(t *testing.T) {
	ok := Map{"model": "qwen.gguf", "prompt": "hi"}
	if q, e := parseSwarmReq(ok); e != nil || q.Stages != 1 || q.MaxTokens != 64 || q.LocalLayers != -1 {
		t.Fatalf("defaults: %+v %v", q, e)
	}
	bad := []Map{
		{"model": "../x.gguf", "prompt": "hi"},
		{"model": "x.bin", "prompt": "hi"},
		{"model": "x.gguf"},
		{"model": "x.gguf", "prompt": "hi", "messages": []any{Map{"role": "user", "content": "x"}}},
		{"model": "x.gguf", "prompt": "hi", "stages": 5.0},
		{"model": "x.gguf", "prompt": "hi", "stages": 1.5},
		{"model": "x.gguf", "prompt": "hi", "max_tokens": 257.0},
		{"model": "x.gguf", "prompt": "hi", "temperature": 3.0},
		{"model": "x.gguf", "prompt": "hi", "extra": true},
		{"model": "x.gguf", "messages": []any{Map{"role": "tool", "content": "x"}}},
		{"model": "x.gguf", "prompt": strings.Repeat("a", swarmMaxTextBytes+1)},
	}
	for _, b := range bad {
		if _, e := parseSwarmReq(b); e == nil {
			t.Fatalf("accepted %v", b)
		}
	}
}

func swarmCaps(key string, models ...Map) Map {
	ml := []any{}
	for _, m := range models {
		ml = append(ml, m)
	}
	return Map{"nexus_native": Map{"swarm": Map{"grants_v1": true, "key": key, "inference": true,
		"training": []any{strings.Repeat("b", 64)}, "models": ml}}}
}

func TestParseSwarmCaps(t *testing.T) {
	key := strings.Repeat("c", 64)
	good := Map{"swarm_id": strings.Repeat("d", 64), "base_sha256": strings.Repeat("e", 64), "name": "m.gguf", "layers": 24.0}
	r := parseSwarmCaps(swarmCaps(key, good, Map{"swarm_id": "x", "base_sha256": strings.Repeat("e", 64), "name": "m.gguf"},
		Map{"swarm_id": strings.Repeat("d", 64), "base_sha256": strings.Repeat("e", 64), "name": "../m.gguf", "layers": 24.0}))
	if r == nil || r.Key != key || !r.Inference || len(r.Models) != 1 || r.Models[0].Layers != 24 || len(r.Training) != 1 {
		t.Fatalf("parsed %+v", r)
	}
	for _, c := range []Map{{}, {"nexus_native": Map{"swarm": Map{"key": key}}}, swarmCaps("short")} {
		if parseSwarmCaps(c) != nil {
			t.Fatalf("accepted %v", c)
		}
	}
}

func TestTrainingGroups(t *testing.T) {
	mk := func(n int, prefix string) []trainingMember {
		var l []trainingMember
		for i := 0; i < n; i++ {
			l = append(l, trainingMember{peerID: prefix + string(rune('a'+i%26)) + string(rune('a'+i/26)), key: "k"})
		}
		return l
	}
	got := trainingGroups(map[string][]trainingMember{"b1|public": mk(17, "p"), "b2|verified": mk(1, "q"), "b3|public": mk(2, "r")})
	if len(got) != 3 || len(got[0].members) != 15 || len(got[1].members) != 2 || got[2].base != "b3" || got[0].trust != "public" {
		t.Fatalf("groups: %+v", got)
	}
	for _, g := range got {
		if len(g.members) < 2 || len(g.members) > swarmMaxGroup {
			t.Fatalf("group size %d", len(g.members))
		}
	}
}

// swarmFake attaches a fake node that answers grant and revoke commands and records them.
type swarmFake struct {
	*fakeNode
	key    ed25519.PrivateKey
	mu     sync.Mutex
	grants []Map
	revoke []Map
	refuse bool
}

func newSwarmFake(t *testing.T, ae *attachEnv, layers float64) *swarmFake {
	return newSwarmFakeOpt(t, ae, layers, false)
}

// newSwarmFakeOpt is newSwarmFake whose record says own_peering (ADR-039 M6 option B) when own is true.
func newSwarmFakeOpt(t *testing.T, ae *attachEnv, layers float64, own bool) *swarmFake {
	sf := &swarmFake{fakeNode: newFakeNode(t, ae)}
	_, sf.key, _ = ed25519.GenerateKey(nil)
	sf.extraCaps = swarmCaps(pubHex(sf.key), Map{"swarm_id": strings.Repeat("d", 64), "base_sha256": strings.Repeat("e", 64),
		"name": "m.gguf", "layers": layers})
	if own {
		sf.extraCaps["nexus_native"].(Map)["swarm"].(Map)["own_peering"] = true
	}
	sf.onCmd = func(cmd Map) {
		cid := cmd["command_id"].(string)
		sf.mu.Lock()
		defer sf.mu.Unlock()
		switch cmd["type"] {
		case swarmGrantCommand:
			sf.grants = append(sf.grants, cmd[swarmGrantCommand].(Map))
			if sf.refuse {
				go sf.post("/v1/node/command_result", sf.token, Map{"command_id": cid, "ok": false, "error": Map{"code": "not_member"}})
				return
			}
			go sf.post("/v1/node/command_result", sf.token, Map{"command_id": cid, "ok": true})
		case swarmRevokeCommand:
			sf.revoke = append(sf.revoke, cmd[swarmRevokeCommand].(Map))
			go sf.post("/v1/node/command_result", sf.token, Map{"command_id": cid, "ok": true})
		}
	}
	sf.attach(enroll)
	sf.run()
	t.Cleanup(sf.shutdown)
	return sf
}

func TestNexusSwarmRoute(t *testing.T) {
	off := setupAttach(t, nil)
	eq(t, off.call("POST", "/v1/nexus/swarm", off.userKey(-1), Map{"model": "m.gguf", "prompt": "hi"}).status, 404, "swarm off")

	ae := setupAttach(t, func(c *Config) { c.Fabric.NexusSwarm = "on" })
	user := ae.userKey(-1)
	body := Map{"model": "m.gguf", "prompt": "hi", "max_tokens": 8.0}
	// One node is not enough for one stage.
	a := newSwarmFake(t, ae, 24)
	if r := ae.call("POST", "/v1/nexus/swarm", user, body); r.status != 503 {
		t.Fatalf("one node: %d %s", r.status, r.text)
	}
	b := newSwarmFake(t, ae, 24)
	eq(t, ae.call("POST", "/v1/nexus/swarm", "", body).status, 401, "no key")
	r := ae.call("POST", "/v1/nexus/swarm", user, body)
	if r.status != 200 || r.json["text"] != "hello world" || r.json["untrusted"] != true || r.json["members"] != float64(2) {
		t.Fatalf("swarm: %d %s", r.status, r.text)
	}
	plan := r.json["plan"].([]any)
	if len(plan) != 2 || plan[0].(Map)["role"] != "head" || plan[1].(Map)["role"] != "stage" {
		t.Fatalf("plan: %v", plan)
	}
	gid := r.json["grant_id"].(string)
	// Both nodes got the same signed grant, naming both keys, verifiable with the gateway's node key.
	var head *swarmFake
	for _, f := range []*swarmFake{a, b} {
		f.mu.Lock()
		if len(f.grants) != 1 {
			f.mu.Unlock()
			t.Fatalf("node got %d grants", len(f.grants))
		}
		g := f.grants[0]
		f.mu.Unlock()
		text, _ := g["grant"].(string)
		sig, _ := hex.DecodeString(g["sig"].(string))
		if !ed25519.Verify(ae.pub, append([]byte(swarmGrantDomain), text...), sig) {
			t.Fatal("grant signature does not verify with the gateway node key")
		}
		if !strings.Contains(text, `"grant_id":"`+gid+`"`) || !strings.Contains(text, pubHex(a.key)) || !strings.Contains(text, pubHex(b.key)) ||
			!strings.Contains(text, `"single_use":true`) || !strings.Contains(text, `"layers":[0,12],"role":"head"`) {
			t.Fatalf("grant text: %s", text)
		}
		f.fakeNode.mu.Lock()
		if len(f.runs) == 1 {
			head = f
			sw := f.runs[0][swarmRunField].(Map)
			if sw["model"] != "m.gguf" || sw["stages"] != float64(1) || sw["local_layers"] != float64(12) {
				t.Fatalf("run body: %v", f.runs[0])
			}
		}
		f.fakeNode.mu.Unlock()
	}
	if head == nil {
		t.Fatal("no node ran the head")
	}
	// The grant is revoked after the run (queued; delivered on the next heartbeat).
	deadline := time.Now().Add(3 * time.Second)
	for {
		a.mu.Lock()
		n := len(a.revoke)
		a.mu.Unlock()
		b.mu.Lock()
		n += len(b.revoke)
		b.mu.Unlock()
		if n == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("revokes delivered: %d", n)
		}
		time.Sleep(20 * time.Millisecond)
	}
	// A refused grant fails closed and runs nothing.
	b.mu.Lock()
	b.refuse = true
	b.mu.Unlock()
	runsBefore := len(a.runs) + len(b.runs)
	if r := ae.call("POST", "/v1/nexus/swarm", user, body); r.status != 503 || r.json["error"].(Map)["code"] != "swarm_grant_refused" {
		t.Fatalf("refused grant: %d %s", r.status, r.text)
	}
	a.fakeNode.mu.Lock()
	b.fakeNode.mu.Lock()
	if len(a.runs)+len(b.runs) != runsBefore {
		t.Fatal("ran after a refused grant")
	}
	b.fakeNode.mu.Unlock()
	a.fakeNode.mu.Unlock()
	// Too many stages for the nodes at hand; a key scoped to other models sees the model as missing.
	eq(t, ae.call("POST", "/v1/nexus/swarm", user, Map{"model": "m.gguf", "prompt": "hi", "stages": 2.0}).status, 503, "two stages")
	scoped := mustStatus(t, ae.call("POST", "/v1/admin/keys", adminKey, Map{"name": "scoped", "models": []any{"other"}}), 201, "scoped key")
	eq(t, ae.call("POST", "/v1/nexus/swarm", scoped.json["key"].(string), body).status, 404, "scoped key")
}

func TestTrainingGrantRound(t *testing.T) {
	ae := setupAttach(t, func(c *Config) { c.Fabric.NexusTrainingGrants = "on" })
	a, b := newSwarmFake(t, ae, 24), newSwarmFake(t, ae, 24)
	if n := ae.gw.trainingGrantRound(time.Now()); n != 1 {
		t.Fatalf("issued %d groups", n)
	}
	deadline := time.Now().Add(3 * time.Second)
	for _, f := range []*swarmFake{a, b} {
		for {
			f.mu.Lock()
			n := len(f.grants)
			var text string
			if n > 0 {
				text, _ = f.grants[0]["grant"].(string)
			}
			f.mu.Unlock()
			if n == 1 {
				if !strings.Contains(text, `"kind":"training"`) || !strings.Contains(text, `"model_sha256":"`+strings.Repeat("b", 64)+`"`) ||
					strings.Contains(text, "swarm_id") || !strings.Contains(text, pubHex(a.key)) || !strings.Contains(text, pubHex(b.key)) {
					t.Fatalf("training grant: %s", text)
				}
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("training grant not delivered")
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	off := setupAttach(t, nil)
	off.gw.trainingGrantTick(time.Now()) // no-op when off; must not panic
}
