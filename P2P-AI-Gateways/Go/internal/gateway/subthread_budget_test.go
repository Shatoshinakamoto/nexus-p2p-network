package gateway

import "testing"

func TestProviderBudgetIsolationAndAdmission(t *testing.T) {
	b := DefaultProviderHostBudget()
	if err := b.Validate(); err != nil {
		t.Fatalf("DefaultProviderHostBudget.Validate: %v", err)
	}
	if !b.CanAdmitSubthread(0, 1024, 1024, 1024, 1024) {
		t.Fatal("expected admission within host budget")
	}
	if b.CanAdmitSubthread(2, 1024, 1024, 512, 512) {
		t.Fatal("expected refusal when MaxConcurrentThreads exceeded")
	}
	if b.CanAdmitSubthread(0, 3500, 1024, 1024, 512) {
		t.Fatal("expected refusal when MaxRAMMB exceeded")
	}
	b.LowPriorityWorker = false
	if err := b.Validate(); err == nil {
		t.Fatal("expected refusal when LowPriorityWorker is disabled (CCR-1)")
	}
}
