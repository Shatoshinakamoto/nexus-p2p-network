// subthread_dispatch.go - P2P-ORCH-01, P2P-ORCH-02, P2P-ORCH-04:
// Subthread dispatch protocol, orchestrator-grade peer routing/load balancing, and opt-in free/paid dynamic peer scaling.
// Security: deny-by-default dynamic scaling (CCR-2); strict field and budget validation (CWE-20, CWE-400).
// Status (read 2026-12-26): only tests call this file. No route or background job of the gateway uses it yet, so its limits
// protect nothing until a caller is added.
package gateway

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
)

const (
	TierOrchestrator = "orchestrator"
	TierWorker       = "worker"
	TierSync         = "sync"

	PeerTierFree = "free"
	PeerTierPaid = "paid"
	PeerTierAuto = "auto"
)

// SubthreadJobRequest describes one subthread unit dispatched by an orchestrator thread.
type SubthreadJobRequest struct {
	JobID             string   `json:"job_id"`
	ParentThreadID    string   `json:"parent_thread_id"`
	SubthreadID       string   `json:"subthread_id"`
	Goal              string   `json:"goal"`
	Dependencies      []string `json:"dependencies,omitempty"`
	WorkspacePatch    string   `json:"workspace_patch,omitempty"`
	CapabilityTier    string   `json:"capability_tier"` // orchestrator | worker | sync
	ExecutionMode     string   `json:"execution_mode"`  // sequential | parallel | sync-merge
	AllowDynamicScale bool     `json:"allow_dynamic_scale"`
	PeerTier          string   `json:"peer_tier"` // free | paid | auto
	BudgetCents       int64    `json:"budget_cents"`
}

// Validate checks contract invariants and CCR-2 opt-in scaling rules.
func (r SubthreadJobRequest) Validate() error {
	if strings.TrimSpace(r.ParentThreadID) == "" {
		return errors.New("parent_thread_id is required")
	}
	if strings.TrimSpace(r.SubthreadID) == "" {
		return errors.New("subthread_id is required")
	}
	if strings.TrimSpace(r.Goal) == "" {
		return errors.New("goal is required")
	}
	switch r.CapabilityTier {
	case TierOrchestrator, TierWorker, TierSync:
	default:
		return fmt.Errorf("invalid capability_tier %q", r.CapabilityTier)
	}
	switch r.ExecutionMode {
	case "", "sequential", "parallel", "sync-merge":
	default:
		return fmt.Errorf("invalid execution_mode %q", r.ExecutionMode)
	}
	tier := r.PeerTier
	if tier == "" {
		tier = PeerTierFree
	}
	switch tier {
	case PeerTierFree, PeerTierPaid, PeerTierAuto:
	default:
		return fmt.Errorf("invalid peer_tier %q", r.PeerTier)
	}
	if !r.AllowDynamicScale && (tier == PeerTierPaid || r.BudgetCents > 0) {
		return errors.New("dynamic peer scaling is disabled by default; opt in before requesting paid scaling")
	}
	if r.BudgetCents < 0 {
		return errors.New("budget_cents must be non-negative")
	}
	if r.AllowDynamicScale && tier == PeerTierPaid && r.BudgetCents == 0 {
		return errors.New("paid peer scaling requires budget_cents > 0")
	}
	return nil
}

// PeerCandidate describes a peer's live capacity and orchestration suitability.
type PeerCandidate struct {
	PeerID             string
	IsOrchestratorTier bool
	Tier               string // free | paid
	PriceCentsPerCall  int64
	QueueDepth         int
	LatencyMs          int
	FreeVRAMMB         int
	FreeRAMMB          int
	Reliability        float64 // 0.0 .. 1.0
	Healthy            bool
}

// ScorePeer computes a deterministic routing score (higher is better).
func ScorePeer(req SubthreadJobRequest, p PeerCandidate) float64 {
	score := p.Reliability * 100.0
	if (req.CapabilityTier == TierOrchestrator || req.CapabilityTier == TierSync) && p.IsOrchestratorTier {
		score += 60.0
	}
	if p.Tier == PeerTierFree {
		score += 10.0
	}
	score -= float64(p.QueueDepth) * 15.0
	score -= float64(p.LatencyMs) * 0.05
	score += float64(p.FreeVRAMMB) * 0.002
	return score
}

// SelectSubthreadPeer picks the highest-scoring eligible peer within tier and budget constraints.
func SelectSubthreadPeer(req SubthreadJobRequest, peers []PeerCandidate) (PeerCandidate, error) {
	if err := req.Validate(); err != nil {
		return PeerCandidate{}, err
	}
	requestedTier := req.PeerTier
	if requestedTier == "" {
		requestedTier = PeerTierFree
	}

	eligible := make([]PeerCandidate, 0, len(peers))
	for _, p := range peers {
		if !p.Healthy || strings.TrimSpace(p.PeerID) == "" {
			continue
		}
		if requestedTier == PeerTierFree && p.Tier != PeerTierFree {
			continue
		}
		if requestedTier == PeerTierPaid {
			if p.Tier != PeerTierPaid || p.PriceCentsPerCall > req.BudgetCents {
				continue
			}
		}
		if requestedTier == PeerTierAuto && p.Tier == PeerTierPaid {
			if !req.AllowDynamicScale || p.PriceCentsPerCall > req.BudgetCents {
				continue
			}
		}
		eligible = append(eligible, p)
	}
	if len(eligible) == 0 {
		return PeerCandidate{}, errors.New("no eligible peer matches capability, tier, and budget constraints")
	}

	sort.SliceStable(eligible, func(i, j int) bool {
		si := ScorePeer(req, eligible[i])
		sj := ScorePeer(req, eligible[j])
		if si == sj {
			return eligible[i].PeerID < eligible[j].PeerID
		}
		return si > sj
	})
	return eligible[0], nil
}

// SubthreadDispatchResult captures the routed peer and structured output returned to the orchestrator.
type SubthreadDispatchResult struct {
	ParentThreadID string `json:"parent_thread_id"`
	SubthreadID    string `json:"subthread_id"`
	PeerID         string `json:"peer_id"`
	Status         string `json:"status"` // dispatched | completed | failed
	Summary        string `json:"summary,omitempty"`
	DiffPatch      string `json:"diff_patch,omitempty"`
	CostCents      int64  `json:"cost_cents"`
}

// SubthreadBoard tracks dispatched subthreads and their returned summaries/diffs for Sync & Merge.
type SubthreadBoard struct {
	mu       sync.Mutex
	results  map[string]SubthreadDispatchResult
	messages map[string][]SubthreadMessage
}

func NewSubthreadBoard() *SubthreadBoard {
	return &SubthreadBoard{
		results:  make(map[string]SubthreadDispatchResult),
		messages: make(map[string][]SubthreadMessage),
	}
}

// Dispatch validates req, routes to the best peer, and records the active subthread entry.
func (b *SubthreadBoard) Dispatch(req SubthreadJobRequest, peers []PeerCandidate) (SubthreadDispatchResult, error) {
	peer, err := SelectSubthreadPeer(req, peers)
	if err != nil {
		return SubthreadDispatchResult{}, err
	}
	res := SubthreadDispatchResult{
		ParentThreadID: req.ParentThreadID,
		SubthreadID:    req.SubthreadID,
		PeerID:         peer.PeerID,
		Status:         "dispatched",
		CostCents:      peer.PriceCentsPerCall,
	}
	b.mu.Lock()
	b.results[req.SubthreadID] = res
	b.mu.Unlock()
	return res, nil
}

// Complete records the structured summary and diff returned by a peer subthread.
func (b *SubthreadBoard) Complete(subthreadID, summary, diffPatch string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	rec, ok := b.results[subthreadID]
	if !ok {
		return fmt.Errorf("unknown subthread %q", subthreadID)
	}
	rec.Status = "completed"
	rec.Summary = summary
	rec.DiffPatch = diffPatch
	b.results[subthreadID] = rec
	return nil
}

// ListByParent returns all subthread results belonging to one orchestrator thread, ordered by SubthreadID.
func (b *SubthreadBoard) ListByParent(parentThreadID string) []SubthreadDispatchResult {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []SubthreadDispatchResult
	for _, rec := range b.results {
		if rec.ParentThreadID == parentThreadID {
			out = append(out, rec)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].SubthreadID < out[j].SubthreadID
	})
	return out
}
