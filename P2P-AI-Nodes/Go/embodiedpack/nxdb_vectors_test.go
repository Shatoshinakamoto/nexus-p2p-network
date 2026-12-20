// nxdb_vectors_test.go — NXDB-58.40 (nexus-database plan section 2.16): the Go reader against packs written by an
// NXDB body, envelope v1 and hybrid v2 (the reader itself: hybrid.go, NTI-106).
//
// Covers: the NXDB vectors (testdata/nxdb-pack-vectors.json, written by nexus-database crates/nxdb/tests/
// body_pack.rs nxdb_pack_vectors_verify_and_import, which checks the same file on the Rust side) verify as v1 and
// as hybrid; a hybrid subset still verifies with the same id; refusals on the NXDB hybrid pack (CWE-347, CWE-757,
// CWE-436): a flipped ML-DSA or Ed25519 signature byte, the post-quantum keys stripped (downgrade), a partial set,
// upper-case hex, a swapped ML-DSA key, a wrong algorithm label, a v1 signature kept with v2 fields added.
package embodiedpack

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

type nxdbVectors struct {
	Publisher string          `json:"publisher"`
	Apps      []string        `json:"apps"`
	Ed25519   json.RawMessage `json:"ed25519"`
	Hybrid    json.RawMessage `json:"hybrid"`
}

func nxdbVec(t *testing.T) nxdbVectors {
	t.Helper()
	b, err := os.ReadFile("testdata/nxdb-pack-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v nxdbVectors
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestNXDBVectorsVerify(t *testing.T) {
	v := nxdbVec(t)
	one, err := Parse(v.Ed25519, 0, now)
	if err != nil {
		t.Fatalf("NXDB v1 pack refused: %v", err)
	}
	two, err := Parse(v.Hybrid, 0, now)
	if err != nil {
		t.Fatalf("NXDB hybrid pack refused: %v", err)
	}
	if one.Hybrid || !two.Hybrid {
		t.Fatalf("post-quantum flags: v1 %v hybrid %v", one.Hybrid, two.Hybrid)
	}
	for _, x := range []*Verified{one, two} {
		if x.Publisher != v.Publisher || x.Head.Apps[0] != v.Apps[0] || len(x.Head.Segments) != 2 {
			t.Fatalf("unexpected %+v", x.Head)
		}
		if err := x.Trusted([]string{v.Publisher}); err != nil {
			t.Fatal(err)
		}
	}
	// Same head bytes, different envelopes: different ids.
	if one.Pack.Head != two.Pack.Head || one.ID == two.ID {
		t.Fatal("the two vectors share one head and differ in id")
	}
	// A hybrid subset keeps the post-quantum fields and still verifies.
	sub, err := two.Subset("skills")
	if err != nil {
		t.Fatal(err)
	}
	s, err := Parse(sub, 0, now)
	if err != nil || !s.Hybrid || s.ID != two.ID || len(s.Pack.Segments) != 1 {
		t.Fatalf("hybrid subset: %v %+v", err, s)
	}
}

// mutateNXDB decodes the NXDB hybrid vector, applies f and re-encodes it.
func mutateNXDB(t *testing.T, f func(m map[string]any)) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(nxdbVec(t).Hybrid, &m); err != nil {
		t.Fatal(err)
	}
	f(m)
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func flipNX(s string, i int) string {
	c := byte('0')
	if s[i] == '0' {
		c = '1'
	}
	return s[:i] + string(c) + s[i+1:]
}

func TestNXDBHybridRefusals(t *testing.T) {
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	otherPQ, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(m map[string]any){
		"ml-dsa signature flipped":  func(m map[string]any) { m["pq_signature"] = flipNX(m["pq_signature"].(string), 100) },
		"ed25519 signature flipped": func(m map[string]any) { m["signature"] = flipNX(m["signature"].(string), 10) },
		"post-quantum keys stripped (downgrade)": func(m map[string]any) {
			delete(m, "pq_alg")
			delete(m, "pq_public_key")
			delete(m, "pq_signature")
		},
		"partial set":       func(m map[string]any) { delete(m, "pq_signature") },
		"upper-case pq hex": func(m map[string]any) { m["pq_public_key"] = strings.ToUpper(m["pq_public_key"].(string)) },
		"upper-case ed sig": func(m map[string]any) { m["signature"] = strings.ToUpper(m["signature"].(string)) },
		"swapped ml-dsa key": func(m map[string]any) {
			m["pq_public_key"] = strings.ToLower(hexNX(otherPQ.PublicKey().Bytes()))
		},
		"wrong algorithm": func(m map[string]any) { m["pq_alg"] = "ml-dsa-87" },
		"swapped ed25519 key": func(m map[string]any) {
			m["public_key"] = hexNX(other.Public().(ed25519.PublicKey))
		},
		"extra key": func(m map[string]any) {
			delete(m, "pq_signature")
			m["pq_sig"] = "00"
		},
	}
	for name, f := range cases {
		if _, err := Parse(mutateNXDB(t, f), 0, now); !errors.Is(err, ErrBad) {
			t.Errorf("%s: got %v, want bad_pack", name, err)
		}
	}
	// A v1 pack with post-quantum fields added (signature still over the head only): refused.
	var m map[string]any
	_ = json.Unmarshal(nxdbVec(t).Ed25519, &m)
	var h map[string]any
	_ = json.Unmarshal(nxdbVec(t).Hybrid, &h)
	for _, k := range []string{"pq_alg", "pq_public_key", "pq_signature"} {
		m[k] = h[k]
	}
	b, _ := json.Marshal(m)
	if _, err := Parse(b, 0, now); !errors.Is(err, ErrBad) {
		t.Errorf("v1 signature with v2 fields: got %v", err)
	}
}

func hexNX(b []byte) string {
	const d = "0123456789abcdef"
	out := make([]byte, 0, 2*len(b))
	for _, x := range b {
		out = append(out, d[x>>4], d[x&15])
	}
	return string(out)
}
