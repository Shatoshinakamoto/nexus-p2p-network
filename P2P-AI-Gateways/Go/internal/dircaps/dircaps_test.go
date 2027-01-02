package dircaps

import (
	"errors"
	"fmt"
	"testing"
)

func TestDefaultCapsAndIPCanonicalization(t *testing.T) {
	tr, err := New(DefaultConfig())
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	// Operator gets up to MaxPerOperator=3, with at most MaxOrchPerOperator=1.
	if err := tr.Admit("op-1", "192.0.2.1:41001", true); err != nil {
		t.Fatalf("first orch admit failed: %v", err)
	}
	if err := tr.Admit("op-1", "192.0.2.1:41002", true); !errors.Is(err, ErrCapExceeded) {
		t.Fatalf("second orch for same operator should fail, got %v", err)
	}
	if err := tr.Admit("op-1", "::ffff:192.0.2.1", false); err != nil {
		t.Fatalf("second regular admit failed: %v", err)
	}
	if err := tr.Admit("op-1", "192.0.2.1", false); err != nil {
		t.Fatalf("third regular admit failed: %v", err)
	}
	if err := tr.Admit("op-1", "198.51.100.1", false); !errors.Is(err, ErrCapExceeded) {
		t.Fatalf("fourth listing for op-1 should fail, got %v", err)
	}

	// Per-address cap (default 5): 3 already used on 192.0.2.1 across port/IPv4-mapped forms.
	if err := tr.Admit("op-2", "192.0.2.1:42000", false); err != nil {
		t.Fatalf("op-2 addr slot 4 failed: %v", err)
	}
	if err := tr.Admit("op-3", "192.0.2.1:42001", false); err != nil {
		t.Fatalf("op-3 addr slot 5 failed: %v", err)
	}
	if err := tr.Admit("op-4", "192.0.2.1:42002", false); !errors.Is(err, ErrCapExceeded) {
		t.Fatalf("addr slot 6 should fail, got %v", err)
	}

	// Releasing frees slots and prunes zeroed entries.
	tr.Release("op-1", "192.0.2.1", true)
	if err := tr.Check("op-1", "192.0.2.1", true); err != nil {
		t.Fatalf("Check after release should allow new orch, got %v", err)
	}
	if err := tr.Admit("op-1", "192.0.2.1", true); err != nil {
		t.Fatalf("Admit after release failed: %v", err)
	}
}

func TestBoundedLRUEvictionPreventsUnboundedGrowth(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxEntries = 4
	tr, err := New(cfg)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	for i := 0; i < 10; i++ {
		op := fmt.Sprintf("op-%d", i)
		addr := fmt.Sprintf("198.51.100.%d", i+1)
		if err := tr.Admit(op, addr, false); err != nil {
			t.Fatalf("admit %d failed: %v", i, err)
		}
	}
	st := tr.Stats()
	if st.OperatorEntries != 4 || st.AddrEntries != 4 {
		t.Fatalf("LRU failed to bound entries to 4: %+v", st)
	}
	if st.EvictedOperators != 6 || st.EvictedAddrs != 6 {
		t.Fatalf("expected 6 evictions each, got %+v", st)
	}
}

func TestRateLimitsSwitchAndValidation(t *testing.T) {
	if on, err := ParseRateLimitsSwitch(""); err != nil || !on {
		t.Fatalf("empty switch must default on, got on=%v err=%v", on, err)
	}
	if on, err := ParseRateLimitsSwitch("off"); err != nil || on {
		t.Fatalf("off switch should disable limits, got on=%v err=%v", on, err)
	}
	if _, err := ParseRateLimitsSwitch("maybe"); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("invalid switch should fail closed, got %v", err)
	}

	cfg := DefaultConfig()
	cfg.RateLimitsEnabled = false
	tr, err := New(cfg)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	for i := 0; i < 10; i++ {
		if err := tr.Admit("op-unlimited", "192.0.2.5", true); err != nil {
			t.Fatalf("limits-off admit %d should succeed, got %v", i, err)
		}
	}
	// Identity validation still runs even when limits are switched off.
	if err := tr.Admit("", "192.0.2.5", false); !errors.Is(err, ErrInvalidIdentity) {
		t.Fatalf("expected ErrInvalidIdentity for blank operator, got %v", err)
	}
	if err := tr.Admit("op\n1", "192.0.2.5", false); !errors.Is(err, ErrInvalidIdentity) {
		t.Fatalf("expected ErrInvalidIdentity for control char operator, got %v", err)
	}
	if _, err := New(Config{MaxPerOperator: -1, MaxEntries: 10}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for negative cap, got %v", err)
	}
	if _, err := New(Config{MaxEntries: MaxAllowedEntries + 1}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for oversized LRU, got %v", err)
	}
}
