package node

// job_attest_test.go -- tests for the node's paid-job attestation (job_attest.go, NSR-33b): it signs only when the
// signed command carries a well-formed nonce, the signature verifies over the documented string, hostile or missing
// fields give no signature (never a failed job), and the shared vector testdata/job-attest-vector.json (copied to the
// gateway's testdata) pins the bytes. UPDATE_VECTOR=1 rewrites the vector from its fixed test-only seed.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type jobAttestVector struct {
	SeedHex      string `json:"seed_hex"` // test-only seed, never used outside tests
	PublicKeyHex string `json:"public_key_hex"`
	JobID        string `json:"job_id"`
	Nonce        string `json:"attest_nonce"`
	Digest       string `json:"model_digest"`
	Tokens       int    `json:"tokens"`
	ResultSHA256 string `json:"result_sha256"`
	CanonicalHex string `json:"canonical_hex"`
	SignatureHex string `json:"signature_hex"`
}

func testAttestIdentity(t *testing.T) *Identity {
	t.Helper()
	id, err := NewIdentity(bytes.Repeat([]byte{0x42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func attestBody() map[string]any {
	return map[string]any{"job_id": "a1b2c3d4e5f60708", "attest_nonce": "00112233445566778899aabbccddeeff",
		"model_digest": "sha256:" + string(bytes.Repeat([]byte("ab"), 32))}
}

func attestEvent() map[string]any {
	return map[string]any{"type": "completed", "tokens": 42,
		"result_sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"}
}

func TestJobAttestSignsAndVerifies(t *testing.T) {
	id := testAttestIdentity(t)
	ev, body := attestEvent(), attestBody()
	addJobAttestation(ev, id, body)
	sigHex, _ := ev[jobAttestField].(string)
	sig, err := hex.DecodeString(sigHex)
	if err != nil || len(sig) != ed25519.SignatureSize {
		t.Fatalf("no signature: %v", ev)
	}
	msg := JobAttestCanonical(body["job_id"].(string), body["attest_nonce"].(string), body["model_digest"].(string), 42, ev["result_sha256"].(string))
	if !ed25519.Verify(id.Pub, msg, sig) {
		t.Fatal("signature does not verify")
	}
	// Any changed field breaks it.
	for _, m := range [][]byte{
		JobAttestCanonical("other", body["attest_nonce"].(string), body["model_digest"].(string), 42, ev["result_sha256"].(string)),
		JobAttestCanonical(body["job_id"].(string), "ffeeddccbbaa99887766554433221100", body["model_digest"].(string), 42, ev["result_sha256"].(string)),
		JobAttestCanonical(body["job_id"].(string), body["attest_nonce"].(string), body["model_digest"].(string), 43, ev["result_sha256"].(string)),
	} {
		if ed25519.Verify(id.Pub, m, sig) {
			t.Fatal("signature covers too little")
		}
	}
}

func TestJobAttestOnlyWhenAskedAndWellFormed(t *testing.T) {
	id := testAttestIdentity(t)
	cases := map[string]func(ev, body map[string]any){
		"no nonce (free job)": func(ev, body map[string]any) { delete(body, "attest_nonce") },
		"short nonce":         func(ev, body map[string]any) { body["attest_nonce"] = "0011" },
		"upper-case nonce":    func(ev, body map[string]any) { body["attest_nonce"] = "00112233445566778899AABBCCDDEEFF" },
		"newline in job id":   func(ev, body map[string]any) { body["job_id"] = "a\nb" },
		"newline in digest":   func(ev, body map[string]any) { body["model_digest"] = "sha256:x\ny" },
		"nonce not a string":  func(ev, body map[string]any) { body["attest_nonce"] = 7 },
		"bad result hash":     func(ev, body map[string]any) { ev["result_sha256"] = "abc" },
		"tokens missing":      func(ev, body map[string]any) { delete(ev, "tokens") },
	}
	for name, mut := range cases {
		ev, body := attestEvent(), attestBody()
		mut(ev, body)
		addJobAttestation(ev, id, body)
		if _, signed := ev[jobAttestField]; signed {
			t.Fatalf("%s: signed", name)
		}
	}
	ev := attestEvent()
	addJobAttestation(ev, nil, attestBody())
	if _, signed := ev[jobAttestField]; signed {
		t.Fatal("signed without an identity")
	}
}

func TestJobAttestVector(t *testing.T) {
	path := filepath.Join("testdata", "job-attest-vector.json")
	id := testAttestIdentity(t)
	ev, body := attestEvent(), attestBody()
	addJobAttestation(ev, id, body)
	v := jobAttestVector{
		SeedHex: hex.EncodeToString(bytes.Repeat([]byte{0x42}, 32)), PublicKeyHex: hex.EncodeToString(id.Pub),
		JobID: body["job_id"].(string), Nonce: body["attest_nonce"].(string), Digest: body["model_digest"].(string),
		Tokens: 42, ResultSHA256: ev["result_sha256"].(string),
		CanonicalHex: hex.EncodeToString(JobAttestCanonical(body["job_id"].(string), body["attest_nonce"].(string), body["model_digest"].(string), 42, ev["result_sha256"].(string))),
		SignatureHex: ev[jobAttestField].(string),
	}
	if os.Getenv("UPDATE_VECTOR") == "1" {
		b, _ := json.MarshalIndent(v, "", "  ")
		if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("vector: %v (run with UPDATE_VECTOR=1 once)", err)
	}
	var want jobAttestVector
	if err := json.Unmarshal(raw, &want); err != nil || want != v {
		t.Fatalf("vector differs:\nwant %+v\n got %+v", want, v)
	}
}

func TestJobAttestFeatureListed(t *testing.T) {
	n := &Node{Ident: testAttestIdentity(t), Ol: &Ollama{}}
	found := false
	for _, f := range n.featuresWire() {
		found = found || f == jobAttestFeature
	}
	if !found {
		t.Fatal("job_attest_v1 not listed")
	}
}
