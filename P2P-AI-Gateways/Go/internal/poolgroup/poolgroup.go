// =============================================================================
// File: P2P-AI-Gateways/Go/internal/poolgroup/poolgroup.go
// Purpose: NSR-20..26 pooled small-device group records, speed-gated tier
//          placement, lowest-member trust isolation, min-member concurrency
//          caps, proportional layers*time credit splits, and fast
//          member-departure failover replan flags.
//
// Capability contract:
//   - needs: none (Go standard library only)
//   - fails: ErrInvalidGroup, ErrIncompleteCover, ErrMemberNotFound,
//            ErrInvalidSplit
//   - provide: TrustLevel, Member, LayerSlice, TierRule, PoolGroup,
//              CreditWork, CreditShare, Build, PlaceTier, SplitCredits
//
// Security:
//   - CWE-20: strict ID validation, finite numeric bounds, contiguous slice cover.
//   - CWE-400: bounded member count (16), tier rule count (32), layers (4096),
//     and min-member concurrency cap (NSR-24).
//   - CWE-682 / CWE-190: overflow-safe 128-bit largest-remainder credit split
//     conserving total units exactly (NSR-25).
//   - CWE-863: lowest-member trust rule forbids mixed-trust private routing (NSR-26).
//   - CWE-636: member departure fails the group fast with NeedsReplan=true (NSR-23).
// =============================================================================

package poolgroup

import (
	"errors"
	"fmt"
	"math"
	"math/bits"
	"sort"
	"strings"
)

// TrustLevel orders peer trust classes (public < trusted < private).
type TrustLevel int

const (
	TrustPublic TrustLevel = iota
	TrustTrusted
	TrustPrivate
)

// String returns the canonical label for a TrustLevel.
func (t TrustLevel) String() string {
	switch t {
	case TrustPublic:
		return "public"
	case TrustTrusted:
		return "trusted"
	case TrustPrivate:
		return "private"
	default:
		return "unknown"
	}
}

const (
	// MaxGroupMembers bounds members combined into one pool group (CWE-400).
	MaxGroupMembers = 16
	// MaxTierRules bounds tier placement rules evaluated per call (CWE-400).
	MaxTierRules = 32
	// MaxTotalLayers bounds model layer count accepted in a group record (CWE-400).
	MaxTotalLayers = 4096
	// MaxIDBytes bounds group, model, peer, and tier identifiers (CWE-20).
	MaxIDBytes = 128
	// MaxReasonBytes bounds replan reason labels (CWE-20 / CWE-117).
	MaxReasonBytes = 128
)

var (
	// ErrInvalidGroup indicates invalid metadata, member fields, or violated bounds.
	ErrInvalidGroup = errors.New("poolgroup: invalid pool group")
	// ErrIncompleteCover indicates slices do not cover [0, TotalLayers) without gaps/overlaps.
	ErrIncompleteCover = errors.New("poolgroup: incomplete or overlapping layer cover")
	// ErrMemberNotFound indicates a departure referenced an unknown peer ID.
	ErrMemberNotFound = errors.New("poolgroup: member not found")
	// ErrInvalidSplit indicates invalid or overflowing layers*time credit split inputs.
	ErrInvalidSplit = errors.New("poolgroup: invalid credit split inputs")
)

// Member describes one peer contributing a contiguous layer range (NSR-20).
type Member struct {
	PeerID         string
	LayerStart     int // inclusive
	LayerEnd       int // exclusive
	VRAMGB         float64
	MaxConcurrency int
	Trust          TrustLevel
	Healthy        bool
	MeasuredTPS    float64 // 0 means unmeasured; unmeasured pools cannot claim apex
}

// LayerSlice records one member's contiguous slice assignment.
type LayerSlice struct {
	PeerID     string
	LayerStart int
	LayerEnd   int
}

// TierRule defines both VRAM and measured speed gates for a tier (NSR-21).
type TierRule struct {
	Name      string
	MinVRAMGB float64
	MinTPS    float64
}

// PoolGroup is a virtual device formed by small pooled peers (NSR-20..26).
type PoolGroup struct {
	ID             string
	Model          string
	TotalLayers    int
	Members        []Member
	LayerSplit     []LayerSlice
	SumVRAMGB      float64
	MeasuredTPS    float64
	MaxConcurrency int
	Trust          TrustLevel
	MixedTrust     bool
	Healthy        bool
	Tier           string
	NeedsReplan    bool
	DepartedPeerID string
	ReplanReason   string
}

// CreditWork describes one member's executed layers and active duration (NSR-25).
type CreditWork struct {
	PeerID     string
	Layers     int
	DurationMS int64
}

// CreditShare holds a member's exact allocated credit units after largest-remainder split.
type CreditShare struct {
	PeerID     string
	Layers     int
	DurationMS int64
	Units      uint64
}

func validID(s string, allowColon bool) bool {
	if s == "" || len(s) > MaxIDBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || (allowColon && c == ':')
		if !ok {
			return false
		}
	}
	return true
}

func validTrust(t TrustLevel) bool {
	return t == TrustPublic || t == TrustTrusted || t == TrustPrivate
}

func finitePositive(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0) && v > 0
}

func finiteNonNeg(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0
}

func cleanReason(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "member_departed"
	}
	if len(s) > MaxReasonBytes {
		s = s[:MaxReasonBytes]
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x20 && s[i] != 0x7f {
			b.WriteByte(s[i])
		}
	}
	if b.Len() == 0 {
		return "member_departed"
	}
	return b.String()
}

// Build validates and constructs a PoolGroup record (NSR-20, 21, 23, 24, 26).
func Build(id, model string, totalLayers int, members []Member, rules []TierRule) (PoolGroup, error) {
	if !validID(id, false) || !validID(model, true) {
		return PoolGroup{}, fmt.Errorf("%w: invalid group id or model", ErrInvalidGroup)
	}
	if totalLayers <= 0 || totalLayers > MaxTotalLayers {
		return PoolGroup{}, fmt.Errorf("%w: totalLayers must be in 1..%d", ErrInvalidGroup, MaxTotalLayers)
	}
	if len(members) == 0 || len(members) > MaxGroupMembers {
		return PoolGroup{}, fmt.Errorf("%w: member count must be in 1..%d", ErrInvalidGroup, MaxGroupMembers)
	}
	if len(rules) > MaxTierRules {
		return PoolGroup{}, fmt.Errorf("%w: tier rule count exceeds %d", ErrInvalidGroup, MaxTierRules)
	}

	sorted := make([]Member, len(members))
	copy(sorted, members)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].LayerStart != sorted[j].LayerStart {
			return sorted[i].LayerStart < sorted[j].LayerStart
		}
		return sorted[i].PeerID < sorted[j].PeerID
	})

	seen := make(map[string]struct{}, len(sorted))
	slices := make([]LayerSlice, 0, len(sorted))
	cursor := 0
	sumVRAM := 0.0
	minConc := math.MaxInt
	minTrust := sorted[0].Trust
	maxTrust := sorted[0].Trust
	healthy := true
	firstUnhealthy := ""
	minTPS := math.Inf(1)
	allMeasured := true

	for _, m := range sorted {
		if !validID(m.PeerID, false) || !validTrust(m.Trust) {
			return PoolGroup{}, fmt.Errorf("%w: invalid member id or trust", ErrInvalidGroup)
		}
		if _, dup := seen[m.PeerID]; dup {
			return PoolGroup{}, fmt.Errorf("%w: duplicate member %q", ErrInvalidGroup, m.PeerID)
		}
		seen[m.PeerID] = struct{}{}
		if m.LayerStart < 0 || m.LayerEnd <= m.LayerStart || m.LayerEnd > totalLayers {
			return PoolGroup{}, fmt.Errorf("%w: invalid layer range for %q", ErrInvalidGroup, m.PeerID)
		}
		if !finitePositive(m.VRAMGB) || m.MaxConcurrency <= 0 || !finiteNonNeg(m.MeasuredTPS) {
			return PoolGroup{}, fmt.Errorf("%w: invalid capacity or speed for %q", ErrInvalidGroup, m.PeerID)
		}
		if m.LayerStart != cursor {
			return PoolGroup{}, fmt.Errorf("%w: gap or overlap at layer %d", ErrIncompleteCover, cursor)
		}
		cursor = m.LayerEnd
		slices = append(slices, LayerSlice{
			PeerID:     m.PeerID,
			LayerStart: m.LayerStart,
			LayerEnd:   m.LayerEnd,
		})
		sumVRAM += m.VRAMGB
		if m.MaxConcurrency < minConc {
			minConc = m.MaxConcurrency
		}
		if m.Trust < minTrust {
			minTrust = m.Trust
		}
		if m.Trust > maxTrust {
			maxTrust = m.Trust
		}
		if !m.Healthy {
			healthy = false
			if firstUnhealthy == "" {
				firstUnhealthy = m.PeerID
			}
		}
		if m.MeasuredTPS == 0 {
			allMeasured = false
		} else if m.MeasuredTPS < minTPS {
			minTPS = m.MeasuredTPS
		}
	}
	if cursor != totalLayers {
		return PoolGroup{}, fmt.Errorf("%w: covered %d of %d layers", ErrIncompleteCover, cursor, totalLayers)
	}

	effTPS := 0.0
	if allMeasured && !math.IsInf(minTPS, 1) {
		effTPS = minTPS
	}

	g := PoolGroup{
		ID:             id,
		Model:          model,
		TotalLayers:    totalLayers,
		Members:        sorted,
		LayerSplit:     slices,
		SumVRAMGB:      sumVRAM,
		MeasuredTPS:    effTPS,
		MaxConcurrency: minConc,
		Trust:          minTrust,
		MixedTrust:     minTrust != maxTrust,
		Healthy:        healthy,
	}
	if healthy {
		g.Tier = PlaceTier(sumVRAM, effTPS, rules)
	} else {
		g.NeedsReplan = true
		g.DepartedPeerID = firstUnhealthy
		g.ReplanReason = "unhealthy_member"
	}
	return g, nil
}

// PlaceTier selects the highest tier whose VRAM AND measured speed gates are
// both satisfied so slow pools never claim apex by VRAM alone (NSR-21).
func PlaceTier(sumVRAMGB, measuredTPS float64, rules []TierRule) string {
	if !finitePositive(sumVRAMGB) || !finiteNonNeg(measuredTPS) || len(rules) > MaxTierRules {
		return ""
	}
	bestName := ""
	bestVRAM := -1.0
	bestTPS := -1.0
	for _, r := range rules {
		if !validID(r.Name, false) || !finitePositive(r.MinVRAMGB) || !finiteNonNeg(r.MinTPS) {
			continue
		}
		if sumVRAMGB < r.MinVRAMGB || measuredTPS < r.MinTPS {
			continue
		}
		better := r.MinVRAMGB > bestVRAM ||
			(r.MinVRAMGB == bestVRAM && r.MinTPS > bestTPS) ||
			(r.MinVRAMGB == bestVRAM && r.MinTPS == bestTPS && (bestName == "" || r.Name < bestName))
		if better {
			bestName = r.Name
			bestVRAM = r.MinVRAMGB
			bestTPS = r.MinTPS
		}
	}
	return bestName
}

// CanRoutePrivate reports whether private requests may land on this group (NSR-26).
// Mixed-trust or degraded groups always fail closed.
func (g PoolGroup) CanRoutePrivate() bool {
	return g.EligibleForTrust(TrustPrivate)
}

// EligibleForTrust enforces lowest-member trust and fast failover flags (NSR-23, NSR-26).
func (g PoolGroup) EligibleForTrust(need TrustLevel) bool {
	if !validTrust(need) || !g.Healthy || g.NeedsReplan || g.Trust < need {
		return false
	}
	if need == TrustPrivate && g.MixedTrust {
		return false
	}
	return true
}

// RecordMemberDeparture marks peerID departed and immediately flags the group
// unhealthy with NeedsReplan=true so requests fail over fast (NSR-23).
func (g *PoolGroup) RecordMemberDeparture(peerID, reason string) error {
	idx := -1
	for i := range g.Members {
		if g.Members[i].PeerID == peerID {
			idx = i
			break
		}
	}
	if idx < 0 {
		return fmt.Errorf("%w: %q", ErrMemberNotFound, peerID)
	}
	g.Members[idx].Healthy = false
	g.Healthy = false
	g.NeedsReplan = true
	g.Tier = ""
	g.DepartedPeerID = peerID
	g.ReplanReason = cleanReason(reason)
	return nil
}

// SplitCredits distributes totalUnits across members strictly proportional to
// layers * duration_ms using exact 128-bit largest-remainder math (NSR-25, CWE-682).
func SplitCredits(totalUnits uint64, work []CreditWork) ([]CreditShare, error) {
	if len(work) == 0 || len(work) > MaxGroupMembers {
		return nil, fmt.Errorf("%w: work count must be in 1..%d", ErrInvalidSplit, MaxGroupMembers)
	}
	seen := make(map[string]struct{}, len(work))
	weights := make([]uint64, len(work))
	var totalWeight uint64
	for i, w := range work {
		if !validID(w.PeerID, false) || w.Layers <= 0 || w.DurationMS <= 0 {
			return nil, fmt.Errorf("%w: invalid work item", ErrInvalidSplit)
		}
		if _, dup := seen[w.PeerID]; dup {
			return nil, fmt.Errorf("%w: duplicate peer %q", ErrInvalidSplit, w.PeerID)
		}
		seen[w.PeerID] = struct{}{}
		hi, prod := bits.Mul64(uint64(w.Layers), uint64(w.DurationMS))
		if hi != 0 || math.MaxUint64-totalWeight < prod {
			return nil, fmt.Errorf("%w: weight overflow", ErrInvalidSplit)
		}
		weights[i] = prod
		totalWeight += prod
	}

	out := make([]CreditShare, len(work))
	type remEntry struct {
		idx int
		rem uint64
		id  string
	}
	rems := make([]remEntry, len(work))
	var distributed uint64
	q := totalUnits / totalWeight
	r := totalUnits % totalWeight

	for i, w := range work {
		out[i] = CreditShare{PeerID: w.PeerID, Layers: w.Layers, DurationMS: w.DurationMS}
		hi, lo := bits.Mul64(r, weights[i])
		frac, rem := bits.Div64(hi, lo, totalWeight)
		part := q*weights[i] + frac
		out[i].Units = part
		distributed += part
		rems[i] = remEntry{idx: i, rem: rem, id: w.PeerID}
	}

	leftover := totalUnits - distributed
	sort.Slice(rems, func(i, j int) bool {
		if rems[i].rem != rems[j].rem {
			return rems[i].rem > rems[j].rem
		}
		return rems[i].id < rems[j].id
	})
	for i := uint64(0); i < leftover; i++ {
		out[rems[int(i)%len(rems)].idx].Units++
	}
	return out, nil
}
