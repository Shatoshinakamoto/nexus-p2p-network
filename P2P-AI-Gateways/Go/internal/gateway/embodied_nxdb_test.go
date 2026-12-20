package gateway

// embodied_nxdb_test.go -- NXDB-58.40 (nexus-database plan section 2.16): the gateway's commons and federation read
// packs written by an NXDB body, Ed25519-only (envelope v1) and hybrid (Ed25519 + ML-DSA-65, envelope v2). The
// vectors are P2P-AI-Nodes/Go/embodiedpack/testdata/nxdb-pack-vectors.json, written by nexus-database
// crates/nxdb/tests/body_pack.rs (which checks the same file on the Rust side).
//
// Security tests: served copies and subsets still verify with both signatures (CWE-347); a federated hybrid head
// travels with its post-quantum fields and verifies at the hub and the receiver; a head missing one post-quantum
// field is refused (no downgrade, CWE-757).

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedpack"
)

// nxdbVector returns the NXDB pack vector named `name` ("ed25519" or "hybrid").
func nxdbVector(t *testing.T, name string) json.RawMessage {
	t.Helper()
	b, err := os.ReadFile("../../../../P2P-AI-Nodes/Go/embodiedpack/testdata/nxdb-pack-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(b, &doc); err != nil || doc[name] == nil {
		t.Fatalf("vector %s: %v", name, err)
	}
	return doc[name]
}

func TestCommonsServesNXDBPacks(t *testing.T) {
	e := commonsEnv(t, "")
	other := e.userKey(-1)
	for i, name := range []string{"ed25519", "hybrid"} {
		k := e.userKey(-1) // one key per publish (publish rate limit)
		r := e.call("POST", "/v1/embodied/packs", k, Map{"pack": nxdbVector(t, name), "app_version": "1.0"})
		if r.status != 201 {
			t.Fatalf("%s publish: %d %s", name, r.status, r.text)
		}
		id := r.json["id"].(string)
		d := e.call("GET", "/v1/embodied/packs/"+id+"/pack", other, nil)
		v, err := embodiedpack.Parse([]byte(d.text), 0, time.Now())
		if d.status != 200 || err != nil || "pk_"+v.ID != id || v.Hybrid != (i == 1) {
			t.Fatalf("%s served copy: %d %v", name, d.status, err)
		}
		s := e.call("GET", "/v1/embodied/packs/"+id+"/pack?segments=skills", other, nil)
		sv, err := embodiedpack.Parse([]byte(s.text), 0, time.Now())
		if err != nil || len(sv.Pack.Segments) != 1 || sv.Hybrid != (i == 1) {
			t.Fatalf("%s subset: %v", name, err)
		}
	}
	l := e.call("GET", "/v1/embodied/packs?app=ed", other, nil)
	if l.status != 200 || len(l.json["data"].([]any)) != 2 {
		t.Fatalf("list: %s", l.text)
	}
}

func TestFedHybridHeadNeedsAllPostQuantumFields(t *testing.T) {
	var m map[string]any
	if err := json.Unmarshal(nxdbVector(t, "hybrid"), &m); err != nil {
		t.Fatal(err)
	}
	head := Map{"head": m["head"], "public_key": m["public_key"], "signature": m["signature"],
		"pq_alg": m["pq_alg"], "pq_public_key": m["pq_public_key"], "pq_signature": m["pq_signature"]}
	vp, _, w, ok := parseFedHead(head, time.Now())
	if !ok || !vp.Hybrid || w["pq_signature"] != m["pq_signature"] {
		t.Fatal("a hybrid head with its three post-quantum fields must verify and keep them")
	}
	withSrc := Map{"source": "https://gw.example.org"}
	for k, v := range head {
		withSrc[k] = v
	}
	if _, _, _, ok := parseFedHead(withSrc, time.Now()); !ok {
		t.Fatal("hybrid head with a source must verify")
	}
	for _, drop := range []string{"pq_alg", "pq_public_key", "pq_signature"} {
		c := Map{}
		for k, v := range head {
			if k != drop {
				c[k] = v
			}
		}
		if _, _, _, ok := parseFedHead(c, time.Now()); ok {
			t.Fatalf("missing %s must be refused (no downgrade)", drop)
		}
	}
	stripped := Map{"head": m["head"], "public_key": m["public_key"], "signature": m["signature"]}
	if _, _, _, ok := parseFedHead(stripped, time.Now()); ok {
		t.Fatal("hybrid head without its post-quantum fields must be refused")
	}
	bad := Map{}
	for k, v := range head {
		bad[k] = v
	}
	bad["pq_signature"] = strings.Repeat("0", len(m["pq_signature"].(string)))
	if _, _, _, ok := parseFedHead(bad, time.Now()); ok {
		t.Fatal("a zeroed ML-DSA signature must be refused")
	}
}

func TestEmbodiedFedRelaysNXDBHybridHead(t *testing.T) {
	he := newHubEnv(t, func(c *Config) { c.Fabric.EmbodiedFederationHub = "on" })
	sender := embFedMember(t, he, "gw-a", "share")
	receiver := embFedMember(t, he, "gw-b", "accept")
	k := sender.userKey(-1)
	if r := sender.call("POST", "/v1/embodied/packs", k, Map{"pack": nxdbVector(t, "hybrid"), "app_version": "1.0"}); r.status != 201 {
		t.Fatalf("publish: %d %s", r.status, r.text)
	}
	embFedNow(t, he, receiver)
	embFedNow(t, he, sender)
	beatMember(t, receiver)
	got := federated(t, receiver)
	if len(got) != 1 {
		t.Fatalf("receiver must hold the hybrid head, got %v", got)
	}
	h := got[0].(map[string]any)
	if vp, _, _, ok := parseFedHead(h["head"], time.Now()); !ok || !vp.Hybrid {
		t.Fatalf("relayed hybrid head must verify with both signatures: %v", h["head"])
	}
}
