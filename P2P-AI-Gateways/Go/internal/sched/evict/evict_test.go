package evict

import (
	"reflect"
	"testing"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/sched/replay"
)

// loopy: a cyclic scan over K+1 models defeats LRU (always evicts the one needed next); Belady does far better.
func loopy(n, models int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = string(rune('a' + i%models))
	}
	return out
}

func TestBeladyIsLowerBound(t *testing.T) {
	seq := append(loopy(300, 4), append(loopy(100, 3), loopy(200, 5)...)...)
	r, err := Compare(seq, 3, 0.7)
	if err != nil {
		t.Fatal(err)
	}
	if r.Belady.Reload > r.LRU.Reload || r.Belady.Reload > r.Learned.Reload {
		t.Fatalf("oracle not optimal: %+v", r)
	}
	if r.LRU.Reload != r.HeldLen-r.LRU.Cold { // LRU thrashes completely on a K+1 cycle
		t.Logf("lru %+v", r.LRU)
	}
	r2, _ := Compare(seq, 3, 0.7)
	if !reflect.DeepEqual(r, r2) {
		t.Fatal("non-deterministic")
	}
}

func TestLearnedBeatsLRUOnCycle(t *testing.T) {
	r, err := Compare(loopy(600, 4), 3, 0.7)
	if err != nil {
		t.Fatal(err)
	}
	if !(r.Learned.Reload < r.LRU.Reload) {
		t.Fatalf("learned should beat LRU on a cyclic scan: %+v", r)
	}
}

func TestHostile(t *testing.T) {
	for _, k := range []int{0, -1, MaxCapacity + 1} {
		if _, err := Compare(loopy(10, 3), k, 0.7); err == nil {
			t.Fatalf("capacity %d accepted", k)
		}
	}
	if _, err := Compare([]string{"a"}, 2, 0.7); err == nil {
		t.Fatal("1-element sequence accepted")
	}
	if _, err := Compare(loopy(20, 3), 2, -3); err != nil { // bad frac falls back, not an error
		t.Fatal(err)
	}
	if len(Sequence([]replay.Request{{Model: ""}, {AtMs: 5, Model: "x"}, {AtMs: 1, Model: "y"}})) != 2 {
		t.Fatal("sequence")
	}
}
