package opcap

import (
	"errors"
	"testing"
)

func TestCheckNR17CapsAndToggle(t *testing.T) {
	cfg := DefaultConfig()
	if err := Check(cfg, "op-1", "203.0.113.1", false, Usage{OperatorTotal: 2, IPTotal: 2}); err != nil {
		t.Fatalf("expected allowed under cap, got %v", err)
	}
	if err := Check(cfg, "op-1", "203.0.113.1", false, Usage{OperatorTotal: 3}); !errors.Is(err, ErrCapExceeded) {
		t.Fatalf("expected operator cap refusal, got %v", err)
	}
	if err := Check(cfg, "op-1", "203.0.113.1", true, Usage{OperatorOrch: 1}); !errors.Is(err, ErrCapExceeded) {
		t.Fatalf("expected orch cap refusal, got %v", err)
	}
	if err := Check(cfg, "op-1", "203.0.113.1", false, Usage{IPTotal: 4}); !errors.Is(err, ErrCapExceeded) {
		t.Fatalf("expected IP cap refusal, got %v", err)
	}
	cfg.RateLimitsEnabled = false
	if err := Check(cfg, "op-1", "203.0.113.1", true, Usage{OperatorTotal: 99, OperatorOrch: 99, IPTotal: 99}); err != nil {
		t.Fatalf("expected bypassed when RateLimitsEnabled=false, got %v", err)
	}
}
