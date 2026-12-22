// File: P2P-AI-Nodes/Go/sharepkg/benchhost_test.go
// Purpose: CheckHost and VerifyHostCard must answer exactly like nexus-engine's host.rs. The cases and answers in
// testdata/bench-host-vectors.json are written by crates/nexus-bench/tests/host_vectors.rs (fixed test keys).
// Security: covers changed cards, foreign keys, hidden worse runs and unlisted confirmers (CWE-347, CWE-345).
package sharepkg

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"testing"
)

func TestBenchHostVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/bench-host-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Cases []struct {
			Name    string
			Card    string
			Results []string
			Request struct {
				Benchmark         string
				LimitMicro        int64 `json:"limit_micro"`
				MinItems          int64 `json:"min_items"`
				MaxAgeSecs        int64 `json:"max_age_secs"`
				Confident         bool
				Now               int64
				ConfirmPeers      int `json:"confirm_peers"`
				Admitted          []string
				TolerancePermille int64 `json:"tolerance_permille"`
			}
			Answer struct {
				OK    *HostMet
				Error string
			}
		}
	}
	if err := json.Unmarshal(raw, &doc); err != nil || len(doc.Cases) < 25 {
		t.Fatalf("vectors: %v, %d cases", err, len(doc.Cases))
	}
	for _, c := range doc.Cases {
		t.Run(c.Name, func(t *testing.T) {
			q := c.Request
			req := MinScore{q.Benchmark, q.LimitMicro, q.MinItems, q.MaxAgeSecs, q.Confident, q.ConfirmPeers, q.Admitted, q.TolerancePermille}
			var rs []*HostResult
			for _, r := range c.Results {
				v, err := VerifyHostResult([]byte(r), Policy{})
				if err != nil {
					t.Fatal(err)
				}
				rs = append(rs, v)
			}
			card, err := VerifyHostCard([]byte(c.Card), Policy{})
			// The answer must not depend on the order of the results.
			for range 2 {
				var met *HostMet
				if err == nil {
					met, err = CheckHost(card, rs, req, q.Now)
				}
				switch {
				case c.Answer.OK != nil && (err != nil || *met != *c.Answer.OK):
					t.Fatalf("got %+v, %v; Rust says %+v", met, err, *c.Answer.OK)
				case c.Answer.OK == nil && (err == nil || err.Error() != c.Answer.Error):
					t.Fatalf("got %+v, %v; Rust says %s", met, err, c.Answer.Error)
				}
				slices.Reverse(rs)
				if card != nil {
					err = nil
				}
			}
		})
	}
}

// TestBenchRegistryCopy pins the registry copy to nexus-engine's file.
func TestBenchRegistryCopy(t *testing.T) {
	sum := sha256.Sum256(benchRegistryJSON)
	if got := hex.EncodeToString(sum[:]); got != "d3e2e59cb48fa72f158f762b14558a65b4713632d38de4b486ef2cb83f7daad8" {
		t.Fatalf("data/bench-benchmarks-v1.json changed: %s", got)
	}
	if low, ok := BenchKnown("librispeech-clean-wer"); !ok || !low {
		t.Fatal("word error rate must be lower-is-better")
	}
	if low, ok := BenchKnown("gsm8k"); !ok || low {
		t.Fatal("gsm8k must be higher-is-better")
	}
}

func FuzzVerifyHostCard(f *testing.F) {
	f.Add([]byte(`{"format":"nexus-bench-host-v1"}`))
	f.Add([]byte(`{"expires_at":"","format":"nexus-bench-host-v1","hardware":"a","issued_at":"","model_cid":"","node_key":"","results":[1],"sig":{}}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		if c, err := VerifyHostCard(b, Policy{}); (c == nil) == (err == nil) {
			t.Fatal("a card or an error, never both or neither")
		}
	})
}
