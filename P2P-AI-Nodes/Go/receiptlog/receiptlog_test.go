// receiptlog_test.go — the public verifier of the receipt transparency log (receiptlog.go, EMB-46) against the vector
// the TypeScript log wrote (testdata/receipt-log-vector.json, copied from the private master repository
// master/registry/tests/fixtures). Covers: the STH signature (pinned key only, tampered fields refused, CWE-347), every
// inclusion and consistency proof in the vector, and refusals of tampered, short, oversize and out-of-range proofs.
package receiptlog

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

type vec struct {
	LogKey    string          `json:"log_key"`
	STH       json.RawMessage `json:"sth"`
	Leaves    []string        `json:"leaves"`
	Roots     []string        `json:"roots"`
	Inclusion []struct {
		Index, Size uint64
		Proof       []string
	} `json:"inclusion"`
	Consistency []struct {
		First, Second uint64
		Proof         []string
	} `json:"consistency"`
}

func load(t *testing.T) vec {
	t.Helper()
	b, err := os.ReadFile("testdata/receipt-log-vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vec
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func root(t *testing.T, h string) [32]byte {
	b, _ := hex.DecodeString(h)
	var r [32]byte
	copy(r[:], b)
	return r
}

func flip(h string) string {
	b, _ := hex.DecodeString(h)
	b[0] ^= 1
	return hex.EncodeToString(b)
}

func TestSTH(t *testing.T) {
	v := load(t)
	s, err := VerifySTH(v.STH, []string{v.LogKey})
	if err != nil || s.Size != 7 || hex.EncodeToString(s.Root[:]) != v.Roots[6] {
		t.Fatalf("vector STH: %v %+v", err, s)
	}
	if _, err := VerifySTH(v.STH, nil); err == nil {
		t.Fatal("unpinned key must be refused")
	}
	for _, bad := range []string{
		strings.Replace(string(v.STH), `"size": 7`, `"size": 8`, 1),
		strings.Replace(string(v.STH), `"timestamp": 1800000000`, `"timestamp": 1800000001`, 1),
		strings.Replace(string(v.STH), `"v": 1,`, `"v": 1, "x": 2,`, 1),
	} {
		if bad == string(v.STH) {
			t.Fatal("test mutation did not apply")
		}
		if _, err := VerifySTH([]byte(bad), []string{v.LogKey}); err == nil {
			t.Fatalf("tampered STH accepted: %s", bad)
		}
	}
}

func TestProofs(t *testing.T) {
	v := load(t)
	for _, c := range v.Inclusion {
		d, _ := hex.DecodeString(v.Leaves[c.Index])
		r := root(t, v.Roots[c.Size-1])
		if !VerifyInclusion(d, c.Index, c.Size, c.Proof, r) {
			t.Errorf("inclusion %d/%d refused", c.Index, c.Size)
		}
		if len(c.Proof) > 0 {
			bad := append([]string{}, c.Proof...)
			bad[0] = flip(bad[0])
			if VerifyInclusion(d, c.Index, c.Size, bad, r) {
				t.Errorf("tampered inclusion %d/%d accepted", c.Index, c.Size)
			}
			if VerifyInclusion(d, c.Index, c.Size, c.Proof[:len(c.Proof)-1], r) {
				t.Errorf("short inclusion %d/%d accepted", c.Index, c.Size)
			}
		}
		if VerifyInclusion(d, c.Size, c.Size, c.Proof, r) {
			t.Error("index out of range accepted")
		}
	}
	for _, c := range v.Consistency {
		r1, r2 := root(t, v.Roots[c.First-1]), root(t, v.Roots[c.Second-1])
		if !VerifyConsistency(c.First, c.Second, c.Proof, r1, r2) {
			t.Errorf("consistency %d->%d refused", c.First, c.Second)
		}
		if len(c.Proof) > 0 {
			bad := append([]string{}, c.Proof...)
			bad[len(bad)-1] = flip(bad[len(bad)-1])
			if VerifyConsistency(c.First, c.Second, bad, r1, r2) {
				t.Errorf("tampered consistency %d->%d accepted", c.First, c.Second)
			}
		}
		if c.First != c.Second && VerifyConsistency(c.First, c.Second, c.Proof, r2, r1) {
			t.Errorf("swapped roots %d->%d accepted", c.First, c.Second)
		}
	}
	long := make([]string, maxProof+1)
	for i := range long {
		long[i] = v.Roots[0]
	}
	if VerifyInclusion(make([]byte, 32), 0, 2, long, [32]byte{}) {
		t.Fatal("oversize proof accepted")
	}
}
