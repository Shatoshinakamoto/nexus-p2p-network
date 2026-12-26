package gateway

// registry_seams_test.go — ADR-051 groundwork (D38): the ranking benchmark that R-2 (copy-on-write routing snapshot)
// must beat, and the R-1 ratchet that stops new code from reaching into the registry's mutex from outside.
//
// BenchmarkRank1024: one rank pass over 1,024 online nodes under the registry lock, the hot path every request takes
// today (ADR-051 context: "each request ranks every node under that one lock"). Run with
//   go test ./internal/gateway -run '^$' -bench Rank1024 -benchmem
//
// TestRegistryMutexRatchet (R-1, CI grep guard): counts `.Reg.mu.` sites in non-test files. The count may only go
// down; a new direct lock outside the registry must use a Registry method instead. Lower regMuBaseline in the same
// change that removes sites. Security relevance: fewer lock sites means fewer places that can read node state
// without the invariants the registry methods keep (CWE-362, CWE-667).

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// regMuBaseline is the number of `.Reg.mu.` and `.Reg.Nodes` sites outside the registry: 41 lock sites in 12 files on
// 2026-12-08, 15 after registry_facade.go, 0 after Registry.View (the same day). R-1 is complete, so this is now the
// grep guard of brainstorm 17 section 2: any new site fails.
const regMuBaseline = 0

func BenchmarkRank1024(b *testing.B) {
	now := 1000.0
	r := NewRegistry(DefaultConfig().Clusters, 30, func() float64 { return now })
	r.sched = SchedulerConfig{IdleTTLSec: 600, QuarantineSec: 60}
	for i := 0; i < 1024; i++ {
		n := &Node{Name: fmt.Sprintf("n%04d", i), Kind: "gpu", VRAMGB: float64(8 + (i%10)*8)}
		if _, err := r.Register(n); err != nil {
			b.Fatal(err)
		}
		r.mu.Lock()
		n.sched.TPS = float64(10 + i%50)
		n.Inflight = i % 3
		r.mu.Unlock()
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if got := r.CandidatesHint("m:7b", 5, 0, TrustPublic, nil); len(got) == 0 {
			b.Fatal("no candidates")
		}
	}
}

func TestRegistryMutexRatchet(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	total := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		total += strings.Count(string(b), ".Reg.mu.") + strings.Count(string(b), ".Reg.Nodes")
	}
	if total > regMuBaseline {
		t.Fatalf("%d direct .Reg.mu. / .Reg.Nodes sites outside the registry (baseline %d): use a Registry method or Reg.View (ADR-051 R-1)",
			total, regMuBaseline)
	}
	if total < regMuBaseline {
		t.Logf("only %d sites left: lower regMuBaseline to %d", total, total)
	}
}
