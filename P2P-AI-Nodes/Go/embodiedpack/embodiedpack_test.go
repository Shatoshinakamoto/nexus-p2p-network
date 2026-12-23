// embodiedpack_test.go — tests of the Go reader of NEXUS embodied packs (embodiedpack.go, EMB-40).
//
// Covers: the cross-language vector (testdata/pack-vector.json written by the Rust crate nexus-embodb, ENW-R7)
// verifies; a subset of segments still verifies; and refusals for tampered head, segment and signature (CWE-347),
// swapped key, non-canonical heads (key case, extra field, CWE-20/CWE-436), future stamps, bad app ids, unknown or
// out-of-order segments, oversize input (CWE-400), extra top-level keys and untrusted publishers (deny by default).
package embodiedpack

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

func vector(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/pack-vector.json")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

var now = time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)

func TestRustVectorVerifies(t *testing.T) {
	v, err := Parse(vector(t), 0, now)
	if err != nil {
		t.Fatalf("vector refused: %v", err)
	}
	if v.Head.Apps[0] != "ed" || len(v.Head.Segments) != 2 || len(v.ID) != 32 {
		t.Fatalf("unexpected head %+v id %q", v.Head, v.ID)
	}
	if err := v.Trusted(nil); !errors.Is(err, ErrUntrusted) {
		t.Fatal("empty trust list must trust nobody")
	}
	if err := v.Trusted([]string{strings.ToUpper(v.Publisher)}); err != nil {
		t.Fatal("listed key (any case) must be trusted")
	}
	// A subset (skills only) still verifies, with the same id.
	sub, err := v.Subset("skills")
	if err != nil {
		t.Fatal(err)
	}
	v2, err := Parse(sub, 0, now)
	if err != nil || v2.ID != v.ID || len(v2.Pack.Segments) != 1 {
		t.Fatalf("subset: %v %+v", err, v2)
	}
}

// mutate decodes the vector, applies f and re-encodes it.
func mutate(t *testing.T, f func(m map[string]any)) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(vector(t), &m); err != nil {
		t.Fatal(err)
	}
	f(m)
	b, _ := json.Marshal(m)
	return b
}

func TestTamperRefused(t *testing.T) {
	cases := map[string]func(m map[string]any){
		"segment changed": func(m map[string]any) {
			s := m["segments"].(map[string]any)
			s["skills"] = strings.Replace(s["skills"].(string), "export", "exporT", 1)
		},
		"head changed": func(m map[string]any) {
			m["head"] = strings.Replace(m["head"].(string), `"ed"`, `"ee"`, 1)
		},
		"signature changed": func(m map[string]any) {
			s := []byte(m["signature"].(string))
			if s[0] == 'a' {
				s[0] = 'b'
			} else {
				s[0] = 'a'
			}
			m["signature"] = string(s)
		},
		"key swapped": func(m map[string]any) {
			pub, _, _ := ed25519.GenerateKey(rand.Reader)
			m["public_key"] = hex.EncodeToString(pub)
		},
		"unknown segment": func(m map[string]any) {
			m["segments"].(map[string]any)["voices"] = "{}"
		},
		"extra top key": func(m map[string]any) { m["note"] = "x" },
		"missing key":   func(m map[string]any) { delete(m, "segments") },
	}
	for name, f := range cases {
		if _, err := Parse(mutate(t, f), 0, now); !errors.Is(err, ErrBad) {
			t.Errorf("%s: want ErrBad, got %v", name, err)
		}
	}
}

// signed builds a pack signed by a fresh key with the given head text and segments.
func signed(head string, segs map[string]string) []byte {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	p := Pack{Head: head, PublicKey: hex.EncodeToString(pub), Signature: hex.EncodeToString(ed25519.Sign(priv, []byte(head))), Segments: segs}
	b, _ := json.Marshal(p)
	return b
}

// headFor builds a canonical head for the given segment texts.
func headFor(created int64, apps []string, segs map[string]string, order []string) string {
	h := Head{Format: Format, CreatedAt: created, Apps: apps, MerkleScheme: MerkleScheme}
	var ls []leaf
	for _, n := range order {
		d := sha256.Sum256([]byte(segs[n]))
		h.Segments = append(h.Segments, SegmentRef{Name: n, Bytes: uint64(len(segs[n])), SHA256: hex.EncodeToString(d[:])})
		ls = append(ls, leaf{n, d})
	}
	r := MerkleRoot(ls)
	h.MerkleRoot = hex.EncodeToString(r[:])
	b, _ := json.Marshal(h)
	return string(b)
}

func TestGoMadePack(t *testing.T) {
	segs := map[string]string{"atlas": `{"a":1}`, "skills": `{"skills":[]}`}
	ok := headFor(now.Add(-time.Hour).UnixMilli(), []string{"notepad", "win:settings"}, segs, []string{"atlas", "skills"})
	if _, err := Parse(signed(ok, segs), 0, now); err != nil {
		t.Fatalf("good Go-made pack refused: %v", err)
	}
	bad := map[string]string{
		"future stamp":    headFor(now.Add(time.Hour).UnixMilli(), []string{"notepad"}, segs, []string{"atlas", "skills"}),
		"bad app":         headFor(now.UnixMilli(), []string{"note pad"}, segs, []string{"atlas", "skills"}),
		"no apps":         headFor(now.UnixMilli(), []string{}, segs, []string{"atlas", "skills"}),
		"wrong order":     headFor(now.UnixMilli(), []string{"notepad"}, segs, []string{"skills", "atlas"}),
		"key case":        strings.Replace(ok, `"format"`, `"Format"`, 1),
		"extra field":     strings.Replace(ok, `{"format"`, `{"x":1,"format"`, 1),
		"trailing spaces": ok + " ",
		"root changed":    flipRoot(ok),
	}
	for name, h := range bad {
		if _, err := Parse(signed(h, segs), 0, now); !errors.Is(err, ErrBad) {
			t.Errorf("%s: want ErrBad, got %v", name, err)
		}
	}
}

func TestCrossLanguageCanonicalHeadVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/embodied-pack-cross-language-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		Segments  map[string]string `json:"segments"`
		HeadCases []struct {
			Name  string `json:"name"`
			Head  string `json:"head"`
			Valid bool   `json:"valid"`
		} `json:"head_cases"`
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	now := time.UnixMilli(1800000000000)
	for _, tc := range vectors.HeadCases {
		_, err := Parse(signed(tc.Head, vectors.Segments), 0, now)
		if (err == nil) != tc.Valid {
			t.Errorf("%s: expected valid=%v, got err=%v", tc.Name, tc.Valid, err)
		}
	}
}

func TestSizeCaps(t *testing.T) {
	v := vector(t)
	if _, err := Parse(v, len(v)-1, now); !errors.Is(err, ErrBad) {
		t.Fatal("pack over the caller's cap must be refused")
	}
	if _, err := Parse(nil, 0, now); !errors.Is(err, ErrBad) {
		t.Fatal("empty input must be refused")
	}
}

// flipRoot changes the first hex digit of the Merkle root (still canonical JSON, wrong root).
func flipRoot(h string) string {
	i := strings.Index(h, `"merkle_root":"`) + len(`"merkle_root":"`)
	c := byte('0')
	if h[i] == '0' {
		c = '1'
	}
	return h[:i] + string(c) + h[i+1:]
}

func TestSignRoundTrip(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	b, err := Sign(priv, now.UnixMilli(), []string{"notepad"}, map[string]string{"skills": `{"skills":[]}`})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(b, 0, now); err != nil {
		t.Fatal(err)
	}
	if _, err := Sign(priv, now.UnixMilli(), []string{"notepad"}, map[string]string{"voices": "{}"}); err == nil {
		t.Fatal("unknown segment must be refused")
	}
}
