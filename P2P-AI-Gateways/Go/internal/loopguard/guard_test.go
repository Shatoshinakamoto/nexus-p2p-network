package loopguard

import (
	"errors"
	"testing"
	"time"
)

func TestBudgetGuard(t *testing.T) {
	start := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)

	if _, err := NewBudgetGuard(BudgetConfig{}); !errors.Is(err, ErrInvalidBudget) {
		t.Fatalf("expected ErrInvalidBudget, got %v", err)
	}

	g, err := NewBudgetGuard(BudgetConfig{
		MaxIterations:           5,
		MaxWallTime:             10 * time.Minute,
		MaxConsecutiveNoProgess: 2,
		StartTime:               start,
	})
	if err != nil {
		t.Fatalf("NewBudgetGuard failed: %v", err)
	}

	d1 := g.Step(true, start.Add(1*time.Minute))
	if !d1.Continue || d1.Iteration != 1 {
		t.Fatalf("expected continue on step 1, got %+v", d1)
	}

	d2 := g.Step(false, start.Add(2*time.Minute))
	if !d2.Continue || d2.ConsecutiveNoProgress != 1 {
		t.Fatalf("expected continue on first no-progress, got %+v", d2)
	}

	d3 := g.Step(false, start.Add(3*time.Minute))
	if d3.Continue || d3.Reason != "max_consecutive_no_progress" {
		t.Fatalf("expected stop on max_consecutive_no_progress, got %+v", d3)
	}
}

func TestBudgetGuardWallTime(t *testing.T) {
	start := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	g, err := NewBudgetGuard(BudgetConfig{
		MaxIterations:           10,
		MaxWallTime:             5 * time.Minute,
		MaxConsecutiveNoProgess: 5,
		StartTime:               start,
	})
	if err != nil {
		t.Fatalf("NewBudgetGuard failed: %v", err)
	}

	d := g.Step(true, start.Add(6*time.Minute))
	if d.Continue || d.Reason != "max_wall_time_reached" {
		t.Fatalf("expected max_wall_time_reached, got %+v", d)
	}
}

func TestSummarizeTransportLadder(t *testing.T) {
	probes := []TransportProbe{
		{Name: "relay", Priority: 3, Healthy: true, LatencyMs: 120},
		{Name: "quic", Priority: 1, Healthy: false, LastError: "udp blocked"},
		{Name: "tcp", Priority: 2, Healthy: true, LatencyMs: 35},
	}

	s := SummarizeTransportLadder(probes)
	if s.ActiveTransport != "tcp" {
		t.Fatalf("expected ActiveTransport=tcp, got %q", s.ActiveTransport)
	}
	if s.HealthyCount != 2 || s.TotalCount != 3 || !s.Degraded {
		t.Fatalf("unexpected summary counts: %+v", s)
	}
	if s.Ordered[0].Name != "quic" || s.Ordered[1].Name != "tcp" || s.Ordered[2].Name != "relay" {
		t.Fatalf("unexpected ordering: %+v", s.Ordered)
	}
}
