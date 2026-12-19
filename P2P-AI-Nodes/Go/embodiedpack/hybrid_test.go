// hybrid_test.go — tests of the hybrid (Ed25519 + ML-DSA-65) envelope reader (hybrid.go + ParseWithPolicy, NTI-106).
//
// Covers: a Go-written hybrid pack round-trips (both v1 and v2 pack content); the result reports Hybrid and the
// ML-DSA-65 publisher key; the require-post-quantum policy refuses v1 and accepts v2; tampering with either
// signature, swapping the ML-DSA key, a wrong algorithm label, an upper-case v2 Ed25519 key or a wrong-length pq
// field is refused (CWE-347, CWE-20); stripping some pq fields is malformed and stripping all of them does NOT
// downgrade to a valid v1 pack (CWE-757); the NEXUS_REQUIRE_PQ environment switch drives Parse; and existing v1
// packs still verify by default.
//
// Cross-library note: these tests sign and verify with Go's own crypto/mldsa, so they prove the reader's logic but
// not interop with the Rust writer's aws-lc-rs ML-DSA-65. That interop was verified separately (Go crypto/mldsa
// accepts an aws-lc-rs signature, pure/empty-context) and archived in HistoryTest; the two libraries both implement
// FIPS 204 ML-DSA-65 in pure mode with an empty context.
package embodiedpack

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// keys returns a fresh Ed25519 key pair and an ML-DSA-65 key for a test.
func keys(t *testing.T) (ed25519.PrivateKey, *mldsa.PrivateKey) {
	t.Helper()
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	q, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	return ed, q
}

// hybridPack signs a v1-content hybrid pack (atlas + skills) at the test's fixed time.
func hybridPack(t *testing.T, ed ed25519.PrivateKey, q *mldsa.PrivateKey) []byte {
	t.Helper()
	segs := map[string]string{"atlas": `{"a":1}`, "skills": `{"skills":[]}`}
	b, err := SignHybrid(ed, q, now.Add(-time.Hour).UnixMilli(), []string{"notepad"}, nil, segs)
	if err != nil {
		t.Fatalf("SignHybrid: %v", err)
	}
	return b
}

func TestHybridRoundTrip(t *testing.T) {
	ed, q := keys(t)
	edHex := hex.EncodeToString(ed.Public().(ed25519.PublicKey))
	pqHex := hex.EncodeToString(q.PublicKey().Bytes())

	v, err := ParseWithPolicy(hybridPack(t, ed, q), 0, now, Policy{RequirePQ: true})
	if err != nil {
		t.Fatalf("hybrid pack refused: %v", err)
	}
	if !v.Hybrid {
		t.Error("Hybrid flag not set on a v2 pack")
	}
	if v.Publisher != edHex {
		t.Errorf("Publisher = %s, want %s", v.Publisher, edHex)
	}
	if v.PqPublicKey != pqHex {
		t.Errorf("PqPublicKey = %s..., want %s...", v.PqPublicKey[:16], pqHex[:16])
	}
	if err := v.Trusted([]string{edHex}); err != nil {
		t.Errorf("Trusted(own key): %v", err)
	}
	if err := v.Trusted(nil); !errors.Is(err, ErrUntrusted) {
		t.Errorf("Trusted(nil) = %v, want ErrUntrusted", err)
	}

	// A hybrid pack with v2 content (app fingerprints) round-trips too.
	fps := []AppFP{{App: "notepad", VersionLabel: "1.0", Kind: "sha256-main-binary", Value: strings.Repeat("5f", 32)}}
	segs := map[string]string{"atlas": `{"a":1}`, "skills": `{"skills":[]}`}
	b, err := SignHybrid(ed, q, now.Add(-time.Hour).UnixMilli(), []string{"notepad"}, fps, segs)
	if err != nil {
		t.Fatalf("SignHybrid v2 content: %v", err)
	}
	v2, err := ParseWithPolicy(b, 0, now, Policy{RequirePQ: true})
	if err != nil {
		t.Fatalf("v2-content hybrid pack refused: %v", err)
	}
	if v2.Head.Format != FormatV2 || len(v2.Head.AppFPs) != 1 {
		t.Errorf("v2 head not parsed: format=%s fps=%d", v2.Head.Format, len(v2.Head.AppFPs))
	}
}

func TestHybridRequirePQRefusesV1(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	v1, err := Sign(priv, now.Add(-time.Hour).UnixMilli(), []string{"notepad"}, map[string]string{"skills": `{"skills":[]}`})
	if err != nil {
		t.Fatal(err)
	}
	// Default policy: a v1 pack is still accepted (backward compatible).
	if _, err := ParseWithPolicy(v1, 0, now, Policy{}); err != nil {
		t.Fatalf("v1 pack refused under default policy: %v", err)
	}
	// Require-PQ: a v1 pack is refused with the distinct ErrPQRequired (not ErrBad).
	_, err = ParseWithPolicy(v1, 0, now, Policy{RequirePQ: true})
	if !errors.Is(err, ErrPQRequired) {
		t.Fatalf("v1 under require-pq = %v, want ErrPQRequired", err)
	}
}

func TestHybridTamperRefused(t *testing.T) {
	ed, q := keys(t)
	good := hybridPack(t, ed, q)

	// Another ML-DSA key, for the key-substitution case.
	_, other := keys(t)
	otherPqHex := hex.EncodeToString(other.PublicKey().Bytes())

	cases := map[string]func(m map[string]json.RawMessage){
		"flip ed signature":  func(m map[string]json.RawMessage) { flipHexField(t, m, "signature") },
		"flip pq signature":  func(m map[string]json.RawMessage) { flipHexField(t, m, "pq_signature") },
		"swap pq public key": func(m map[string]json.RawMessage) { setStr(t, m, "pq_public_key", otherPqHex) },
		"wrong pq alg":       func(m map[string]json.RawMessage) { setStr(t, m, "pq_alg", "ml-dsa-87") },
		"uppercase ed key": func(m map[string]json.RawMessage) {
			setStr(t, m, "public_key", strings.ToUpper(getStr(t, m, "public_key")))
		},
		"short pq public key": func(m map[string]json.RawMessage) { setStr(t, m, "pq_public_key", getStr(t, m, "pq_public_key")[:100]) },
		"tamper head":         func(m map[string]json.RawMessage) { setStr(t, m, "head", getStr(t, m, "head")+" ") },
	}
	for name, mut := range cases {
		raw := reserialize(t, good, mut)
		if _, err := ParseWithPolicy(raw, 0, now, Policy{}); !errors.Is(err, ErrBad) {
			t.Errorf("%s: want ErrBad, got %v", name, err)
		}
	}
}

func TestHybridPartialAndDowngradeRefused(t *testing.T) {
	ed, q := keys(t)
	good := hybridPack(t, ed, q)

	// Stripping only some pq fields is malformed (never read as v1).
	for _, k := range []string{"pq_signature", "pq_public_key", "pq_alg"} {
		raw := reserialize(t, good, func(m map[string]json.RawMessage) { delete(m, k) })
		if _, err := ParseWithPolicy(raw, 0, now, Policy{}); !errors.Is(err, ErrBad) {
			t.Errorf("strip %s: want ErrBad, got %v", k, err)
		}
	}
	// Stripping ALL pq fields leaves a four-key document, but the Ed25519 signature was over the hybrid message,
	// not the bare head, so it does not verify as a v1 pack (anti-downgrade, CWE-757). Use a permissive policy so
	// the result is the signature failure (ErrBad), not ErrPQRequired.
	raw := reserialize(t, good, func(m map[string]json.RawMessage) {
		delete(m, "pq_alg")
		delete(m, "pq_public_key")
		delete(m, "pq_signature")
	})
	if _, err := ParseWithPolicy(raw, 0, now, Policy{}); !errors.Is(err, ErrBad) {
		t.Errorf("downgrade to v1: want ErrBad, got %v", err)
	}
}

func TestHybridEnvSwitch(t *testing.T) {
	ed, q := keys(t)
	hybrid := hybridPack(t, ed, q)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	v1, err := Sign(priv, now.Add(-time.Hour).UnixMilli(), []string{"notepad"}, map[string]string{"skills": `{"skills":[]}`})
	if err != nil {
		t.Fatal(err)
	}

	// With the switch on, Parse (which reads the environment) refuses v1 and accepts the hybrid pack.
	t.Setenv(RequirePQEnv, "1")
	if _, err := Parse(v1, 0, now); !errors.Is(err, ErrPQRequired) {
		t.Errorf("env on, v1 = %v, want ErrPQRequired", err)
	}
	if _, err := Parse(hybrid, 0, now); err != nil {
		t.Errorf("env on, hybrid refused: %v", err)
	}
	// With the switch off, v1 is accepted again.
	t.Setenv(RequirePQEnv, "0")
	if _, err := Parse(v1, 0, now); err != nil {
		t.Errorf("env off, v1 refused: %v", err)
	}

	// PolicyFromEnv parsing, including fail-closed on an unknown value.
	for _, c := range []struct {
		v  string
		on bool
	}{{"", false}, {"0", false}, {"false", false}, {"off", false}, {" No ", false},
		{"1", true}, {"true", true}, {"yes", true}, {"On", true}, {"maybe", true}} {
		t.Setenv(RequirePQEnv, c.v)
		if got := PolicyFromEnv().RequirePQ; got != c.on {
			t.Errorf("PolicyFromEnv(%q).RequirePQ = %v, want %v", c.v, got, c.on)
		}
	}
}

func TestSignHybridInputGuards(t *testing.T) {
	ed, _ := keys(t)
	if _, err := SignHybrid(ed, nil, now.UnixMilli(), []string{"notepad"}, nil, map[string]string{"skills": "{}"}); err == nil {
		t.Error("nil ML-DSA key must be refused")
	}
	ed, q := keys(t)
	if _, err := SignHybrid(ed, q, now.UnixMilli(), []string{"notepad"}, nil, map[string]string{"voices": "{}"}); err == nil {
		t.Error("unknown segment must be refused")
	}
}

// --- helpers (white-box: top-level fields are edited while the head bytes stay intact unless the case tampers them) ---

// reserialize decodes the pack to its top-level fields, applies mut, and re-marshals. The head and segment raw bytes
// are preserved exactly (json.RawMessage), so only the named field changes.
func reserialize(t *testing.T, raw []byte, mut func(map[string]json.RawMessage)) []byte {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	mut(m)
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func getStr(t *testing.T, m map[string]json.RawMessage, k string) string {
	t.Helper()
	var s string
	if err := json.Unmarshal(m[k], &s); err != nil {
		t.Fatalf("field %s not a string: %v", k, err)
	}
	return s
}

func setStr(t *testing.T, m map[string]json.RawMessage, k, v string) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	m[k] = b
}

// flipHexField flips the first hex digit of a hex-string field (0<->1), keeping the length and lowercase form so the
// change is a genuine signature mismatch rather than a shape rejection.
func flipHexField(t *testing.T, m map[string]json.RawMessage, k string) {
	t.Helper()
	s := []byte(getStr(t, m, k))
	if s[0] == '0' {
		s[0] = '1'
	} else {
		s[0] = '0'
	}
	setStr(t, m, k, string(s))
}
