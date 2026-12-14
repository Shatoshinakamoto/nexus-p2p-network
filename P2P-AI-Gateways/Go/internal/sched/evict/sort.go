package evict

import (
	"sort"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/sched/replay"
)

// stableSortByAt orders requests by arrival time, stable (matches replay.Simulate ordering).
func stableSortByAt(r []replay.Request) {
	sort.SliceStable(r, func(i, j int) bool { return r[i].AtMs < r[j].AtMs })
}

// sortedKeys returns map keys in order so learner updates are independent of Go map iteration order.
func sortedKeys(m map[string]*entry) []string {
	k := make([]string, 0, len(m))
	for n := range m {
		k = append(k, n)
	}
	sort.Strings(k)
	return k
}
