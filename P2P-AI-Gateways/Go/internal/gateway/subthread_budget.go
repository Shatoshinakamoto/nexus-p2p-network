// subthread_budget.go - P2P-ORCH-07: Foreground & host-budget isolation on provider nodes (CCR-1, CCR-5, CCR-6).
// Status (read 2026-12-26): a figure checked by sandbox_ecosphere.go; it does not measure or limit a running node.
package gateway

import "errors"

// ProviderHostBudget caps background subthread CPU/RAM/VRAM usage so the provider's foreground UI stays responsive.
type ProviderHostBudget struct {
	MaxCPUPercent        int  `json:"max_cpu_percent"`
	MaxRAMMB             int  `json:"max_ram_mb"`
	MaxVRAMMB            int  `json:"max_vram_mb"`
	MaxConcurrentThreads int  `json:"max_concurrent_threads"`
	LowPriorityWorker    bool `json:"low_priority_worker"`
}

func DefaultProviderHostBudget() ProviderHostBudget {
	return ProviderHostBudget{
		MaxCPUPercent:        60,
		MaxRAMMB:             4096,
		MaxVRAMMB:            6144,
		MaxConcurrentThreads: 2,
		LowPriorityWorker:    true,
	}
}

// Validate checks host safety bounds and requires lowered background worker priority (CCR-1).
func (b ProviderHostBudget) Validate() error {
	if b.MaxCPUPercent <= 0 || b.MaxCPUPercent > 90 {
		return errors.New("max_cpu_percent must be in 1..90 to preserve foreground responsiveness")
	}
	if b.MaxRAMMB < 256 || b.MaxVRAMMB < 0 {
		return errors.New("invalid RAM/VRAM budget")
	}
	if b.MaxConcurrentThreads <= 0 || b.MaxConcurrentThreads > 8 {
		return errors.New("max_concurrent_threads must be in 1..8")
	}
	if !b.LowPriorityWorker {
		return errors.New("low_priority_worker must remain enabled for background provider subthreads (CCR-1)")
	}
	return nil
}

// CanAdmitSubthread returns true only when adding a subthread stays within the host's active budget.
func (b ProviderHostBudget) CanAdmitSubthread(activeThreads, usedRAMMB, usedVRAMMB, reqRAMMB, reqVRAMMB int) bool {
	if err := b.Validate(); err != nil {
		return false
	}
	if activeThreads+1 > b.MaxConcurrentThreads {
		return false
	}
	if usedRAMMB+reqRAMMB > b.MaxRAMMB {
		return false
	}
	if b.MaxVRAMMB > 0 && usedVRAMMB+reqVRAMMB > b.MaxVRAMMB {
		return false
	}
	return true
}
