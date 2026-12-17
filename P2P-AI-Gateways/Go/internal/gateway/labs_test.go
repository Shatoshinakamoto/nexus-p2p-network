package gateway

// labs_test.go -- the offline-lab API (ADR-063): the schema rejects any address field, the engine
// allow-list is enforced, lab caps parse and the attestation check binds to the pinned key.

import (
	"crypto/ed25519"
	"encoding/hex"
	"testing"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/labattest"
)

func labGateway() *Gateway {
	return &Gateway{Cfg: Config{Exec: "all", OfflineLab: "on", OfflineLabEngines: []string{"native"}, OfflineLabMaxWallS: 1800, OfflineLabPerKeyDay: 10}, labs: newLabStore()}
}

func TestParseLabRequestRejectsAddressFields(t *testing.T) {
	g := labGateway()
	for _, bad := range []Map{
		{"engine": "native", "url": "http://example.com", "inputs": []any{}},
		{"engine": "native", "host": "10.0.0.1", "inputs": []any{}},
		{"engine": "native", "ip": "1.2.3.4", "inputs": []any{}},
	} {
		if _, _, _, e := g.parseLabRequest(bad); e == nil || e.msg == "" {
			t.Fatalf("accepted address field: %v", bad)
		}
	}
}

func TestParseLabRequestEngineAllowList(t *testing.T) {
	g := labGateway()
	in := []any{Map{"file_id": "x", "name": "a.py"}}
	if _, _, _, e := g.parseLabRequest(Map{"engine": "artex", "inputs": in, "authorization": Map{"statement": "own_code"}}); e == nil {
		t.Fatal("artex accepted though not in the allow-list")
	}
	if _, _, _, e := g.parseLabRequest(Map{"engine": "decepticon", "inputs": in, "authorization": Map{"statement": "own_code"}}); e == nil {
		t.Fatal("decepticon accepted though not in the allow-list")
	}
	// When decepticon is explicitly opted into OfflineLabEngines, it parses with authorization.
	gd := labGateway()
	gd.Cfg.OfflineLabEngines = []string{"native", "artex", "decepticon"}
	if rr, eng, auth, e := gd.parseLabRequest(Map{"engine": "decepticon", "inputs": in, "authorization": Map{"statement": "authorized", "note": "RoE-2026-12"}}); e != nil || eng != "decepticon" || rr.labEngine != "decepticon" || auth.Statement != "authorized" {
		t.Fatalf("decepticon opted-in: %v %v", e, rr)
	}
	rr, eng, auth, e := g.parseLabRequest(Map{"engine": "native", "inputs": in, "authorization": Map{"statement": "own_code"}})
	if e != nil || eng != "native" || rr.labEngine != "native" || auth.Statement != "own_code" || len(rr.inputs) != 1 {
		t.Fatalf("native: %v %v", e, rr)
	}
	// Missing authorization statement is refused.
	if _, _, _, e := g.parseLabRequest(Map{"engine": "native", "inputs": in}); e == nil {
		t.Fatal("no authorization accepted")
	}
	// file_id and project_id together is refused.
	if _, e := parseLabInputs(Map{"inputs": []any{Map{"file_id": "x", "project_id": "p", "path": "a"}}}); e == nil {
		t.Fatal("file_id+project_id accepted")
	}
}

func TestVerifyLabAttestationBinding(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	pubHex := hex.EncodeToString(pub)
	g := &Gateway{attach: &nodeAttach{peers: map[string]*attachedPeer{
		"peer1": {peerID: "peer1", sandbox: &sandboxCaps{Lab: &labCaps{Pubkey: pubHex}}},
	}}}
	good := labattest.Sign(priv, labattest.Attestation{V: 1, JobID: "lab-1", Engine: "native", PreOK: true, PostOK: true, Pubkey: pubHex})
	res := Map{"result": Map{"lab_attestation": Map(good)}}
	if _, e := g.verifyLabAttestation("peer1", "lab-1", "native", nil, nil, res); e != nil {
		t.Fatalf("good attestation refused: %v", e)
	}
	// Wrong job id.
	if _, e := g.verifyLabAttestation("peer1", "lab-OTHER", "native", nil, nil, res); e == nil {
		t.Fatal("job id mismatch accepted")
	}
	// A different signer.
	_, other, _ := ed25519.GenerateKey(nil)
	bad := labattest.Sign(other, labattest.Attestation{V: 1, JobID: "lab-1", Engine: "native", PreOK: true, PostOK: true})
	if _, e := g.verifyLabAttestation("peer1", "lab-1", "native", nil, nil, Map{"result": Map{"lab_attestation": Map(bad)}}); e == nil {
		t.Fatal("forged attestation accepted")
	}
	// No attestation at all.
	if _, e := g.verifyLabAttestation("peer1", "lab-1", "native", nil, nil, Map{"result": Map{}}); e == nil {
		t.Fatal("missing attestation accepted")
	}
}
