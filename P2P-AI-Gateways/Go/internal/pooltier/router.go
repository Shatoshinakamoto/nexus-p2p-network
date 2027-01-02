package pooltier

// router.go — deterministic pool-group eligibility selector and failover
// replanner (`NSR-22`, `NSR-23`, `NSR-24`, `NSR-26`).
//
// Security controls:
//   - Lowest-member trust & no mixed-trust private routing (NIST AC-4, CWE-863).
//   - Fail fast on unhealthy groups (`NSR-23`, CWE-636) and enforce per-group
//     concurrency >= 1 (`NSR-24`, CWE-400).
//   - Excludes caller-banned public peer IDs (`NXR-05`, CWE-200).
//
// Dependencies: Go standard library only.

import "sort"

// RouteRequest specifies the caller's hard constraints for landing on a pool group.
type RouteRequest struct {
	Model          string
	RequiredTrust  TrustLevel
	MinVRAMGB      float64
	MinTPS         float64
	ExcludedPeers  map[string]bool
	InFlightByPool map[string]int
}

// SelectEligibleGroups filters pools strictly to healthy, matching, trust-safe,
// non-excluded, un-saturated groups and sorts deterministically by MeasuredTPS
// descending, then SumVRAMGB descending, then ID ascending (`NSR-22..26`).
func SelectEligibleGroups(cfg Config, groups []PoolGroup, req RouteRequest) []PoolGroup {
	if !cfg.Enabled || cfg.Validate() != nil || req.Model == "" {
		return nil
	}
	out := make([]PoolGroup, 0, len(groups))
	for _, g := range groups {
		if !g.Healthy || g.Model != req.Model || len(g.Members) == 0 || len(g.Members) > cfg.MaxMembers {
			continue
		}
		// SECURITY: trust floor and mixed-trust private ban (NSR-26, CWE-863).
		if g.Trust < req.RequiredTrust {
			continue
		}
		if req.RequiredTrust == TrustPrivate && g.MixedTrust {
			continue
		}
		if g.SumVRAMGB < req.MinVRAMGB || g.SumVRAMGB < cfg.MinVRAMGB {
			continue
		}
		if g.MeasuredTPS < req.MinTPS || g.MeasuredTPS < cfg.MinTokS {
			continue
		}
		// SECURITY: honor consumer-side peer exclusion across every member (NXR-05).
		if hasExcludedMember(g.Members, req.ExcludedPeers) {
			continue
		}
		// SECURITY: enforce min-member concurrency cap (NSR-24, CWE-400).
		inFlight := 0
		if req.InFlightByPool != nil {
			inFlight = req.InFlightByPool[g.ID]
		}
		if g.MaxConcurrency <= 0 || inFlight >= g.MaxConcurrency {
			continue
		}
		out = append(out, g)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].MeasuredTPS != out[j].MeasuredTPS {
			return out[i].MeasuredTPS > out[j].MeasuredTPS
		}
		if out[i].SumVRAMGB != out[j].SumVRAMGB {
			return out[i].SumVRAMGB > out[j].SumVRAMGB
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func hasExcludedMember(members []MemberContribution, excluded map[string]bool) bool {
	if len(excluded) == 0 {
		return false
	}
	for _, m := range members {
		if excluded[m.PeerID] {
			return true
		}
	}
	return false
}

// ReplanAfterFailure drops a failed group ID (and any group sharing failedPeerID)
// and returns the next highest-ranked eligible fallback (`NSR-23`).
func ReplanAfterFailure(cfg Config, groups []PoolGroup, req RouteRequest, failedPoolID, failedPeerID string) (PoolGroup, bool) {
	reqCopy := req
	excl := make(map[string]bool, len(req.ExcludedPeers)+1)
	for k, v := range req.ExcludedPeers {
		excl[k] = v
	}
	if failedPeerID != "" {
		excl[failedPeerID] = true
	}
	reqCopy.ExcludedPeers = excl
	for _, cand := range SelectEligibleGroups(cfg, groups, reqCopy) {
		if cand.ID != failedPoolID {
			return cand, true
		}
	}
	return PoolGroup{}, false
}
