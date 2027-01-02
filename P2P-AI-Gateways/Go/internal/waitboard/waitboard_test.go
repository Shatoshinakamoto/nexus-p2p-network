package waitboard

import (
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func TestRegisterBoundsAndValidation(t *testing.T) {
	clk := &fakeClock{now: time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)}
	b := New(Options{Clock: clk.Now, TotalBudget: 1800 * time.Second})
	defer b.Close()

	if _, _, err := b.Register(Request{Tenant: "t1", Label: "too-short", Duration: 500 * time.Millisecond}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for short duration, got %v", err)
	}
	if _, _, err := b.Register(Request{Tenant: "t1", Label: "too-long", Duration: 901 * time.Second}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for >900s duration, got %v", err)
	}
	if _, _, err := b.Register(Request{Tenant: "bad tenant", Label: "ok", Duration: 5 * time.Second}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for invalid tenant, got %v", err)
	}
	if _, _, err := b.Register(Request{Tenant: "t1", Label: "bad\nctl", Duration: 5 * time.Second}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for control char label, got %v", err)
	}
	if _, _, err := b.Register(Request{Tenant: "t1", Label: "ok", Duration: 900 * time.Second}); err != nil {
		t.Fatalf("register #1 failed: %v", err)
	}
	if _, _, err := b.Register(Request{Tenant: "t1", Label: "ok", Duration: 900 * time.Second}); err != nil {
		t.Fatalf("register #2 failed: %v", err)
	}
	if _, _, err := b.Register(Request{Tenant: "t1", Label: "over-budget", Duration: 1 * time.Second}); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("expected ErrLimitExceeded for budget overflow, got %v", err)
	}
}

func TestMaxActiveCapAndTenantIsolation(t *testing.T) {
	clk := &fakeClock{now: time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)}
	b := New(Options{Clock: clk.Now})
	defer b.Close()

	var firstID string
	for i := 0; i < MaxActivePerTenant; i++ {
		s, _, err := b.Register(Request{
			Tenant:   "tenant-a",
			Label:    fmt.Sprintf("job-%d", i),
			Duration: 60 * time.Second,
			WakeOn:   []string{"ev-shared"},
		})
		if err != nil {
			t.Fatalf("register %d failed: %v", i, err)
		}
		if i == 0 {
			firstID = s.ID
		}
	}
	if _, _, err := b.Register(Request{Tenant: "tenant-a", Label: "overflow", Duration: 10 * time.Second}); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("expected ErrLimitExceeded at 17th timer, got %v", err)
	}

	// Cross-tenant reads/cancels/events must not leak or mutate tenant-a timers (CWE-639).
	if _, err := b.Get("tenant-b", firstID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant Get expected ErrNotFound, got %v", err)
	}
	if _, err := b.Cancel("tenant-b", firstID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant Cancel expected ErrNotFound, got %v", err)
	}
	woken, err := b.ResolveEvent("tenant-b", "ev-shared")
	if err != nil || len(woken) != 0 {
		t.Fatalf("cross-tenant ResolveEvent should wake 0 timers, got %d err=%v", len(woken), err)
	}
	if _, _, err := b.Register(Request{Tenant: "tenant-b", Label: "own", Duration: 10 * time.Second}); err != nil {
		t.Fatalf("tenant-b should have independent quota, got %v", err)
	}
}

func TestParallelReadyTasksAndReactiveWakeup(t *testing.T) {
	clk := &fakeClock{now: time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)}
	b := New(Options{Clock: clk.Now})
	defer b.Close()

	s1, d1, err := b.Register(Request{Tenant: "t1", Label: "wait-build", Duration: 120 * time.Second, WakeOn: []string{"build-ok"}})
	if err != nil {
		t.Fatal(err)
	}
	s2, d2, err := b.Register(Request{Tenant: "t1", Label: "wait-render", Duration: 300 * time.Second, WakeOn: []string{"render-ok"}})
	if err != nil {
		t.Fatal(err)
	}

	tasks := []Task{
		{ID: "write-docs", BlockedBy: nil},
		{ID: "run-smoke", BlockedBy: []string{s1.ID}},
		{ID: "pack-video", BlockedBy: []string{s2.ID}},
		{ID: "unknown-blocker", BlockedBy: []string{"wt_nonexistent"}},
	}
	ready := b.ReadyTasks("t1", tasks)
	if len(ready) != 1 || ready[0].ID != "write-docs" {
		t.Fatalf("expected only write-docs ready initially, got %+v", ready)
	}

	woken, err := b.ResolveEvent("t1", "build-ok")
	if err != nil || len(woken) != 1 || woken[0].ID != s1.ID || woken[0].Reason != ReasonEvent {
		t.Fatalf("unexpected woken slice: %+v err=%v", woken, err)
	}
	select {
	case <-d1:
	default:
		t.Fatal("d1 should be closed immediately after ResolveEvent")
	}

	ready = b.ReadyTasks("t1", tasks)
	if len(ready) != 2 || ready[0].ID != "write-docs" || ready[1].ID != "run-smoke" {
		t.Fatalf("expected write-docs + run-smoke ready after build-ok, got %+v", ready)
	}

	clk.Advance(300 * time.Second)
	snap2, err := b.Get("t1", s2.ID)
	if err != nil || snap2.Reason != ReasonTimer || snap2.Remaining(clk.Now()) != 0 {
		t.Fatalf("expected timer expiry for s2, got %+v err=%v", snap2, err)
	}
	select {
	case <-d2:
	default:
		t.Fatal("d2 should be closed after expiry")
	}
}
