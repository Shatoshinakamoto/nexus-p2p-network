package sjfqueue

import "testing"

func TestNextIndexPrefersSmallJobsAndPreventsStarvation(t *testing.T) {
	jobs := []Job{
		{ID: "long-1", EstimatedCost: 5000, WaitedMs: 1000},
		{ID: "chat-1", EstimatedCost: 100, WaitedMs: 50},
		{ID: "chat-2", EstimatedCost: 200, WaitedMs: 10},
	}
	if got := NextIndex(jobs, 10_000); got != 1 {
		t.Fatalf("expected chat-1 (idx 1), got %d", got)
	}
	jobs[0].WaitedMs = 10_000
	if got := NextIndex(jobs, 10_000); got != 0 {
		t.Fatalf("starved long-1 (idx 0) must preempt short jobs, got %d", got)
	}
	if got := NextIndex(nil, 1000); got != -1 {
		t.Fatalf("empty queue must return -1, got %d", got)
	}
}
