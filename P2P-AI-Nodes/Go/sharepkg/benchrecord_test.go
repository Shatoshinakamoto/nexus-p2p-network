// benchrecord_test.go -- tests of VerifyBenchResult (NBS-27) against records signed by the Rust nexus-bench:
// the real hybrid (Ed25519 + ML-DSA-65) record from the 2026-12-21 Qwen2.5-0.5B network run and an Ed25519 (v1)
// re-signing of the same payload. Covers the signature (CWE-347), canonical form, exact keys, require-PQ (CWE-757) and size caps (CWE-400).
package sharepkg

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func TestVerifyBenchResultRustVectors(t *testing.T) {
	ed, _ := os.ReadFile("testdata/bench-result-ed25519.json")
	hy, _ := os.ReadFile("testdata/bench-result-hybrid.json")
	r, err := VerifyBenchResult(ed, Policy{})
	if err != nil {
		t.Fatalf("ed25519 vector: %v", err)
	}
	if r.Benchmark != "gsm8k" || r.ModelCID != "bafybeigftn5b3wtrgftgzqmytpj3pj7ibpkpu7pk4mih6fxpd3v6pdwhfa" ||
		r.NItems != 100 || r.ValueMicro != 510000 || r.Hybrid {
		t.Fatalf("summary: %+v", r)
	}
	sum := int64(0)
	for _, v := range r.ItemScoresMicro {
		sum += v
	}
	if len(r.ItemScoresMicro) != 100 || sum != 51_000_000 || r.CILowMicro == nil || *r.CILowMicro != 413478 ||
		r.CIHighMicro == nil || *r.CIHighMicro != 605782 || r.BenchmarkVersion != "1" || r.Hardware != "cpu-cloud" ||
		len(r.DataSHA256) != 64 {
		t.Fatalf("details: %+v", r)
	}
	if _, err := VerifyBenchResult(ed, Policy{RequirePQ: true}); err != ErrPQRequired {
		t.Fatalf("require-pq must refuse v1: %v", err)
	}
	h, err := VerifyBenchResult(hy, Policy{RequirePQ: true})
	if err != nil || !h.Hybrid {
		t.Fatalf("hybrid vector: %v %+v", err, h)
	}
	for name, b := range map[string][]byte{
		"value changed": bytes.Replace(ed, []byte(`"value_micro":510000`), []byte(`"value_micro":990000`), 1),
		"not canonical": append([]byte(" "), ed...),
		"extra key":     bytes.Replace(ed, []byte(`{"benchmark"`), []byte(`{"aaa":1,"benchmark"`), 1),
		"float":         bytes.Replace(ed, []byte(`"value_micro":510000`), []byte(`"value_micro":0.5`), 1),
		"too big":       append(ed, bytes.Repeat([]byte(" "), MaxBenchRecord)...),
		"pq stripped":   bytes.Replace(hy, []byte(`"pq_alg":"ml-dsa-65",`), nil, 1),
	} {
		if _, err := VerifyBenchResult(b, Policy{}); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	if !strings.Contains(string(ed), `"value_micro":510000`) || !strings.Contains(string(hy), `"pq_alg":"ml-dsa-65"`) {
		t.Fatal("vectors changed: the tamper cases above would be vacuous")
	}
}
