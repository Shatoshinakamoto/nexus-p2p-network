package fairsched

import (
	"errors"
	"testing"
)

func TestFairQueuePriorityAndIsolation(t *testing.T) {
	q := NewQueue(Limits{MaxPerTenant: 3, MaxTotal: 5, Quantum: 10})
	// Background flood from tenant-a hits per-tenant limit on 4th item.
	for i, id := range []string{"a1", "a2", "a3"} {
		if err := q.Enqueue(Item{ID: id, TenantID: "a", Priority: PriorityBackground, Cost: 10}); err != nil {
			t.Fatalf("enqueue %s failed: %v", id, err)
		}
		_ = i
	}
	if err := q.Enqueue(Item{ID: "a4", TenantID: "a", Priority: PriorityBackground, Cost: 10}); !errors.Is(err, ErrTenantFull) {
		t.Fatalf("expected ErrTenantFull, got %v", err)
	}
	// Tenant-b gets background + tenant-c gets interactive (runs first, CCR-1).
	if err := q.Enqueue(Item{ID: "b1", TenantID: "b", Priority: PriorityBackground, Cost: 10}); err != nil {
		t.Fatalf("enqueue b1 failed: %v", err)
	}
	if err := q.Enqueue(Item{ID: "c1", TenantID: "c", Priority: PriorityInteractive, Cost: 10}); err != nil {
		t.Fatalf("enqueue c1 failed: %v", err)
	}
	if err := q.Enqueue(Item{ID: "d1", TenantID: "d", Priority: PriorityBackground, Cost: 10}); !errors.Is(err, ErrQueueFull) {
		t.Fatalf("expected ErrQueueFull, got %v", err)
	}

	// First out MUST be interactive c1, then fair round-robin a1, b1, a2, a3.
	want := []string{"c1", "a1", "b1", "a2", "a3"}
	for i, w := range want {
		got, ok := q.Dequeue()
		if !ok || got.ID != w {
			t.Fatalf("step %d: expected %s, got (%s, %v)", i, w, got.ID, ok)
		}
	}
	if _, ok := q.Dequeue(); ok || q.Len() != 0 {
		t.Fatalf("expected empty queue after draining")
	}
}

func TestFairQueueRejectsInvalidItems(t *testing.T) {
	q := NewQueue(DefaultLimits())
	for _, bad := range []Item{
		{ID: "", TenantID: "a", Cost: 1},
		{ID: "x", TenantID: "", Cost: 1},
		{ID: "x", TenantID: "a", Cost: 0},
		{ID: "x", TenantID: "a", Cost: 5, Priority: Priority(99)},
	} {
		if err := q.Enqueue(bad); !errors.Is(err, ErrInvalidItem) {
			t.Fatalf("expected ErrInvalidItem for %+v, got %v", bad, err)
		}
	}
}
