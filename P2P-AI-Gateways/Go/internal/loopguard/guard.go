// Package loopguard provides:
//   - P2P-NEXT-LOOP-02: bounded Ralph-Loop iteration budget guard
//   - P2P-NEXT-NET-03: transport-ladder health summary helper
//
// Capability contract:
//   - needs: monotonic/wall clock
//   - fails: ErrInvalidBudget
//   - provide: NewBudgetGuard, BudgetGuard.Step, SummarizeTransportLadder
package loopguard

import (
	"errors"
	"fmt"
	"sort"
	"time"
)

var ErrInvalidBudget = errors.New("loopguard: invalid budget configuration")

// BudgetConfig configures a bounded Ralph-Loop iteration guard.
type BudgetConfig struct {
	MaxIterations           int
	MaxWallTime             time.Duration
	MaxConsecutiveNoProgess int
	StartTime               time.Time
}

// StepDecision reports whether the loop may continue.
type StepDecision struct {
	Continue              bool
	Reason                string
	Iteration             int
	ConsecutiveNoProgress int
	Elapsed               time.Duration
}

// BudgetGuard enforces bounded iteration, wall-time, and no-progress limits.
type BudgetGuard struct {
	cfg                   BudgetConfig
	iterations            int
	consecutiveNoProgress int
}

// NewBudgetGuard constructs a validated BudgetGuard.
func NewBudgetGuard(cfg BudgetConfig) (*BudgetGuard, error) {
	if cfg.MaxIterations <= 0 {
		return nil, fmt.Errorf("%w: MaxIterations must be > 0", ErrInvalidBudget)
	}
	if cfg.MaxWallTime <= 0 {
		return nil, fmt.Errorf("%w: MaxWallTime must be > 0", ErrInvalidBudget)
	}
	if cfg.MaxConsecutiveNoProgess <= 0 {
		return nil, fmt.Errorf("%w: MaxConsecutiveNoProgess must be > 0", ErrInvalidBudget)
	}
	if cfg.StartTime.IsZero() {
		cfg.StartTime = time.Now()
	}
	return &BudgetGuard{cfg: cfg}, nil
}

// Step advances the loop by one iteration and returns whether to continue.
func (g *BudgetGuard) Step(progressed bool, now time.Time) StepDecision {
	g.iterations++
	if progressed {
		g.consecutiveNoProgress = 0
	} else {
		g.consecutiveNoProgress++
	}

	elapsed := now.Sub(g.cfg.StartTime)
	if g.iterations >= g.cfg.MaxIterations {
		return StepDecision{
			Continue:              false,
			Reason:                "max_iterations_reached",
			Iteration:             g.iterations,
			ConsecutiveNoProgress: g.consecutiveNoProgress,
			Elapsed:               elapsed,
		}
	}
	if elapsed >= g.cfg.MaxWallTime {
		return StepDecision{
			Continue:              false,
			Reason:                "max_wall_time_reached",
			Iteration:             g.iterations,
			ConsecutiveNoProgress: g.consecutiveNoProgress,
			Elapsed:               elapsed,
		}
	}
	if g.consecutiveNoProgress >= g.cfg.MaxConsecutiveNoProgess {
		return StepDecision{
			Continue:              false,
			Reason:                "max_consecutive_no_progress",
			Iteration:             g.iterations,
			ConsecutiveNoProgress: g.consecutiveNoProgress,
			Elapsed:               elapsed,
		}
	}

	return StepDecision{
		Continue:              true,
		Reason:                "ok",
		Iteration:             g.iterations,
		ConsecutiveNoProgress: g.consecutiveNoProgress,
		Elapsed:               elapsed,
	}
}

// TransportProbe represents the health of a single transport in the ladder.
type TransportProbe struct {
	Name      string
	Priority  int
	Healthy   bool
	LatencyMs float64
	LastError string
}

// LadderSummary summarizes the ordered transport ladder and active selection.
type LadderSummary struct {
	ActiveTransport string
	HealthyCount    int
	TotalCount      int
	Degraded        bool
	Ordered         []TransportProbe
}

// SummarizeTransportLadder orders probes by ascending Priority and selects
// the highest-priority healthy transport.
func SummarizeTransportLadder(probes []TransportProbe) LadderSummary {
	ordered := append([]TransportProbe(nil), probes...)
	sort.SliceStable(ordered, func(i, j int) bool {
		return ordered[i].Priority < ordered[j].Priority
	})

	summary := LadderSummary{
		TotalCount: len(ordered),
		Ordered:    ordered,
	}
	for _, p := range ordered {
		if p.Healthy {
			summary.HealthyCount++
			if summary.ActiveTransport == "" {
				summary.ActiveTransport = p.Name
			}
		}
	}
	summary.Degraded = summary.HealthyCount < summary.TotalCount || summary.TotalCount == 0
	return summary
}
