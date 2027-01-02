// =============================================================================
// File: P2P-AI-Gateways/Go/internal/sjfqueue/queue.go
// Purpose: Size-ordered interactive-friendly node queue with strict
//          anti-starvation wait ceiling (D47 / CCR-1).
// Security:
//   - CWE-400 / availability: ensures no long job waits past maxWait regardless
//     of how many small chat jobs arrive.
// =============================================================================

package sjfqueue

import "sort"

// Job models one queued request waiting for a node slot.
type Job struct {
	ID            string
	EstimatedCost int64
	WaitedMs      int64
}

// NextIndex selects the job to run next: any job at or past maxWaitMs wins
// oldest-first (anti-starvation); otherwise smallest EstimatedCost runs first.
// Returns -1 when queue is empty.
func NextIndex(jobs []Job, maxWaitMs int64) int {
	if len(jobs) == 0 {
		return -1
	}
	indices := make([]int, len(jobs))
	for i := range jobs {
		indices[i] = i
	}
	// Anti-starvation pass first.
	starved := make([]int, 0)
	if maxWaitMs > 0 {
		for _, i := range indices {
			if jobs[i].WaitedMs >= maxWaitMs {
				starved = append(starved, i)
			}
		}
	}
	if len(starved) > 0 {
		sort.Slice(starved, func(a, b int) bool {
			ja, jb := jobs[starved[a]], jobs[starved[b]]
			if ja.WaitedMs != jb.WaitedMs {
				return ja.WaitedMs > jb.WaitedMs
			}
			return ja.ID < jb.ID
		})
		return starved[0]
	}
	sort.Slice(indices, func(a, b int) bool {
		ja, jb := jobs[indices[a]], jobs[indices[b]]
		if ja.EstimatedCost != jb.EstimatedCost {
			return ja.EstimatedCost < jb.EstimatedCost
		}
		if ja.WaitedMs != jb.WaitedMs {
			return ja.WaitedMs > jb.WaitedMs
		}
		return ja.ID < jb.ID
	})
	return indices[0]
}
