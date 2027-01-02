// =============================================================================
// File: P2P-AI-Gateways/Go/internal/advertslice/advertslice.go
// Purpose: ADR-054 handshake limits validator (with outside-concurrency-cap
//          handling), verify_p2p_advert role/open_slots validator (ADR-039 &
//          ADR-054 U3 with mac<->macos normalization), and MoE expert-slice
//          cross-node assignment checker enforcing exclusive expert ownership
//          and RAM floor headroom (ADR-054, PRC-F-20).
//
// Capability contract:
//   - needs: Go standard library only (errors, fmt, math/bits, sort, strings)
//   - fails: ErrInvalidLimits, ErrHandshakeCapViolation, ErrInvalidAdvert,
//            ErrInvalidRole, ErrInvalidSlotKey, ErrSlotCapExceeded,
//            ErrInvalidOS, ErrInvalidMoEPolicy, ErrInvalidNode,
//            ErrInvalidExpertSlice, ErrDuplicateExpertOwner, ErrUnknownNode,
//            ErrUnhealthyNode, ErrRAMFloorViolated, ErrNodeExpertCapExceeded,
//            ErrMissingExpert, ErrOverflow
//   - provide: HandshakeLimits, DefaultHandshakeLimits, HandshakeCheck,
//              ValidateHandshakeLimits, NormalizeOS, AdvertPayload,
//              AdvertCheck, VerifyP2PAdvert, NodeCapacity, ExpertSlice,
//              MoEPolicy, DefaultMoEPolicy, NodeUsage, MoEPlanReport,
//              CheckMoEAssignments
//
// Security:
//   - CWE-20: strict closed allow-lists for advert roles, open_slots keys, and
//     OS names; rejects oversized identifiers, zero/negative limits, and
//     malformed layer/expert coordinates.
//   - CWE-190: overflow-safe uint64 memory accumulation via math/bits.Add64.
//   - CWE-400: hard caps on token limits, body bytes, concurrency, ADR-039
//     slot ceilings, cluster nodes, layers, experts per layer, and total slices.
//   - Fail-closed ownership: duplicate (layer, expert) assignments across or
//     within nodes are rejected unless policy explicitly allows replicas.
// =============================================================================

package advertslice

import (
	"errors"
	"fmt"
	"math/bits"
	"sort"
	"strings"
)

const (
	// DefaultMaxTokens matches ADR-054 nexus-proxy C8 default.
	DefaultMaxTokens = 4096
	// MaxAllowedTokens is the hard ceiling on advertised max_tokens.
	MaxAllowedTokens = 131072
	// MinBodyBytes is the lower bound on advertised max_body_bytes.
	MinBodyBytes int64 = 1024
	// DefaultMaxBodyBytes matches ADR-054 nexus-proxy C8 default (4 MiB).
	DefaultMaxBodyBytes int64 = 4 << 20
	// MaxAllowedBodyBytes is the hard ceiling on advertised max_body_bytes (64 MiB).
	MaxAllowedBodyBytes int64 = 64 << 20
	// DefaultMaxConcurrent matches ADR-054 nexus-proxy C8 default.
	DefaultMaxConcurrent = 8
	// MaxAllowedConcurrent is the hard ceiling on advertised max_concurrent.
	MaxAllowedConcurrent = 128

	// ADR-039 slot ceilings (can only be lowered, never raised).
	MaxSlotBigNexus      = 10
	MaxSlotBigOllama     = 5
	MaxSlotMediumNexus   = 20
	MaxSlotMediumOllama  = 10
	MaxSlotSmallNexus    = 40
	MaxSlotSmallOllama   = 20
	MaxSlotToolsPerOS    = 3
	MaxSlotToolsCombined = 12

	// MaxIDBytes bounds peer and node identifiers.
	MaxIDBytes = 128
	// MaxClusterNodes bounds MoE cluster capacity checks (CWE-400).
	MaxClusterNodes = 512
	// MaxMoELayers bounds MoE transformer layers checked.
	MaxMoELayers uint16 = 256
	// MaxExpertsPerLayer bounds experts per MoE layer.
	MaxExpertsPerLayer uint16 = 1024
	// MaxTotalExpertSlices bounds total slice assignments evaluated at once.
	MaxTotalExpertSlices = 16384
)

var (
	// ErrInvalidLimits indicates out-of-range handshake limit values.
	ErrInvalidLimits = errors.New("advertslice: invalid handshake limits")
	// ErrHandshakeCapViolation indicates handshake consumes normal slot cap when forbidden.
	ErrHandshakeCapViolation = errors.New("advertslice: handshake must stay outside concurrency cap")
	// ErrInvalidAdvert indicates malformed advert identifier or fields.
	ErrInvalidAdvert = errors.New("advertslice: invalid p2p advert")
	// ErrInvalidRole indicates an unknown or empty advert role.
	ErrInvalidRole = errors.New("advertslice: invalid advert role")
	// ErrInvalidSlotKey indicates an unknown open_slots key.
	ErrInvalidSlotKey = errors.New("advertslice: unknown open_slots key")
	// ErrSlotCapExceeded indicates negative, excessive, or role-forbidden open_slots.
	ErrSlotCapExceeded = errors.New("advertslice: open_slots cap exceeded or disallowed")
	// ErrInvalidOS indicates an unsupported OS label.
	ErrInvalidOS = errors.New("advertslice: unsupported os identifier")
	// ErrInvalidMoEPolicy indicates invalid MoE placement policy bounds.
	ErrInvalidMoEPolicy = errors.New("advertslice: invalid moe policy")
	// ErrInvalidNode indicates malformed node capacity specification.
	ErrInvalidNode = errors.New("advertslice: invalid node capacity")
	// ErrInvalidExpertSlice indicates malformed or out-of-range expert slice.
	ErrInvalidExpertSlice = errors.New("advertslice: invalid expert slice")
	// ErrDuplicateExpertOwner indicates two assignments claim the same expert.
	ErrDuplicateExpertOwner = errors.New("advertslice: duplicate expert ownership")
	// ErrUnknownNode indicates an assignment targets an unregistered node.
	ErrUnknownNode = errors.New("advertslice: unknown target node")
	// ErrUnhealthyNode indicates an assignment targets an unhealthy node.
	ErrUnhealthyNode = errors.New("advertslice: target node unhealthy")
	// ErrRAMFloorViolated indicates a node falls below RAM floor after placement.
	ErrRAMFloorViolated = errors.New("advertslice: node ram floor violated")
	// ErrNodeExpertCapExceeded indicates a node exceeded its MaxExperts cap.
	ErrNodeExpertCapExceeded = errors.New("advertslice: node expert cap exceeded")
	// ErrMissingExpert indicates required expert coverage is incomplete.
	ErrMissingExpert = errors.New("advertslice: missing expert assignment")
	// ErrOverflow indicates unsigned 64-bit arithmetic overflow.
	ErrOverflow = errors.New("advertslice: integer overflow")
)

var allowedRoles = map[string]struct{}{
	"contributor":      {},
	"gateway":          {},
	"dev-orchestrator": {},
	"swarm-entry":      {},
	"sandbox":          {},
	"nexus-proxy":      {},
}

var slotCaps = map[string]int{
	"big_nexus":       MaxSlotBigNexus,
	"big_ollama":      MaxSlotBigOllama,
	"medium_nexus":    MaxSlotMediumNexus,
	"medium_ollama":   MaxSlotMediumOllama,
	"small_nexus":     MaxSlotSmallNexus,
	"small_ollama":    MaxSlotSmallOllama,
	"tools_linux":     MaxSlotToolsPerOS,
	"tools_windows":   MaxSlotToolsPerOS,
	"tools_macos":     MaxSlotToolsPerOS,
	"tools_universal": MaxSlotToolsPerOS,
}

// HandshakeLimits models ADR-054 U1/U2 handshake limits and concurrency isolation.
type HandshakeLimits struct {
	MaxTokens             int   `json:"max_tokens"`
	MaxBodyBytes          int64 `json:"max_body_bytes"`
	MaxConcurrent         int   `json:"max_concurrent"`
	OutsideConcurrencyCap bool  `json:"outside_concurrency_cap"`
}

// DefaultHandshakeLimits returns ADR-054 default C8 limits with U2 enabled.
func DefaultHandshakeLimits() HandshakeLimits {
	return HandshakeLimits{
		MaxTokens:             DefaultMaxTokens,
		MaxBodyBytes:          DefaultMaxBodyBytes,
		MaxConcurrent:         DefaultMaxConcurrent,
		OutsideConcurrencyCap: true,
	}
}

// HandshakeCheck describes a validated handshake limits decision.
type HandshakeCheck struct {
	Limits          HandshakeLimits
	ConsumesJobSlot bool
	KeepLastOnBusy  bool
}

// ValidateHandshakeLimits validates ADR-054 handshake limits and optionally
// requires the handshake to bypass the proxy's normal concurrency cap (U2).
func ValidateHandshakeLimits(l HandshakeLimits, requireOutsideCap bool) (HandshakeCheck, error) {
	if l.MaxTokens < 1 || l.MaxTokens > MaxAllowedTokens {
		return HandshakeCheck{}, ErrInvalidLimits
	}
	if l.MaxBodyBytes < MinBodyBytes || l.MaxBodyBytes > MaxAllowedBodyBytes {
		return HandshakeCheck{}, ErrInvalidLimits
	}
	if l.MaxConcurrent < 1 || l.MaxConcurrent > MaxAllowedConcurrent {
		return HandshakeCheck{}, ErrInvalidLimits
	}
	if requireOutsideCap && !l.OutsideConcurrencyCap {
		return HandshakeCheck{}, ErrHandshakeCapViolation
	}
	return HandshakeCheck{
		Limits:          l,
		ConsumesJobSlot: !l.OutsideConcurrencyCap,
		// ADR-054 C1: a 503/429 handshake keeps the last known state.
		KeepLastOnBusy: true,
	}, nil
}

// NormalizeOS maps ADR-054 advert OS label "mac" <-> canonical tool OS "macos".
func NormalizeOS(raw string) (canonical string, advertForm string, err error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "linux":
		return "linux", "linux", nil
	case "windows":
		return "windows", "windows", nil
	case "mac", "macos":
		return "macos", "mac", nil
	case "universal":
		return "universal", "universal", nil
	default:
		return "", "", ErrInvalidOS
	}
}

// AdvertPayload models ADR-039 / ADR-054 U3 verify_p2p_advert fields.
type AdvertPayload struct {
	NodeID    string
	Role      string
	OS        string
	OpenSlots map[string]int
}

// AdvertCheck reports validated advert fields with normalized OS names.
type AdvertCheck struct {
	NodeID      string
	Role        string
	CanonicalOS string
	AdvertOS    string
	TotalSlots  int
	ToolsSlots  int
}

// VerifyP2PAdvert strictly validates role, optional OS (mac<->macos), and
// open_slots keys and ceilings against ADR-039 and ADR-054 U3 rules.
func VerifyP2PAdvert(a AdvertPayload) (AdvertCheck, error) {
	if !validID(a.NodeID) {
		return AdvertCheck{}, ErrInvalidAdvert
	}
	role := strings.ToLower(strings.TrimSpace(a.Role))
	if _, ok := allowedRoles[role]; !ok {
		return AdvertCheck{}, ErrInvalidRole
	}

	var canonOS, advertOS string
	if a.OS != "" {
		var err error
		canonOS, advertOS, err = NormalizeOS(a.OS)
		if err != nil {
			return AdvertCheck{}, err
		}
	}

	if len(a.OpenSlots) > len(slotCaps) {
		return AdvertCheck{}, ErrInvalidSlotKey
	}
	canOfferOpenSlots := role == "dev-orchestrator" || role == "gateway"

	totalSlots := 0
	toolsSlots := 0
	for k, v := range a.OpenSlots {
		key := strings.ToLower(strings.TrimSpace(k))
		capVal, ok := slotCaps[key]
		if !ok {
			return AdvertCheck{}, fmt.Errorf("%w: %q", ErrInvalidSlotKey, k)
		}
		if v < 0 || v > capVal {
			return AdvertCheck{}, fmt.Errorf("%w: %s=%d (cap %d)", ErrSlotCapExceeded, key, v, capVal)
		}
		if v > 0 && !canOfferOpenSlots {
			return AdvertCheck{}, fmt.Errorf("%w: role %q cannot advertise open slots", ErrSlotCapExceeded, role)
		}
		totalSlots += v
		if strings.HasPrefix(key, "tools_") {
			toolsSlots += v
		}
	}
	if toolsSlots > MaxSlotToolsCombined {
		return AdvertCheck{}, fmt.Errorf("%w: tools_total=%d (cap %d)", ErrSlotCapExceeded, toolsSlots, MaxSlotToolsCombined)
	}

	return AdvertCheck{
		NodeID:      a.NodeID,
		Role:        role,
		CanonicalOS: canonOS,
		AdvertOS:    advertOS,
		TotalSlots:  totalSlots,
		ToolsSlots:  toolsSlots,
	}, nil
}

// NodeCapacity describes memory and health bounds for a MoE serving node.
type NodeCapacity struct {
	NodeID          string
	TotalRAMMiB     uint64
	ReservedRAMMiB  uint64
	AvailableRAMMiB uint64
	MaxExperts      int
	Healthy         bool
}

// ExpertSlice assigns one MoE (layer, expert) shard to a target node.
type ExpertSlice struct {
	LayerIndex     uint16
	ExpertIndex    uint16
	RequiredRAMMiB uint64
	NodeID         string
}

// MoEPolicy configures RAM floor and ownership checks for expert placement.
type MoEPolicy struct {
	RAMFloorMiB             uint64
	RequireCompleteCoverage bool
}

// DefaultMoEPolicy enforces non-zero RAM floor headroom and complete coverage.
func DefaultMoEPolicy() MoEPolicy {
	return MoEPolicy{
		RAMFloorMiB:             1024,
		RequireCompleteCoverage: true,
	}
}

// NodeUsage summarizes validated expert memory allocation on one node.
type NodeUsage struct {
	NodeID          string
	AssignedExperts int
	UsedRAMMiB      uint64
	HeadroomRAMMiB  uint64
}

// MoEPlanReport summarizes a validated cross-node MoE expert-slice assignment.
type MoEPlanReport struct {
	ExpectedSlices int
	AssignedSlices int
	NodeSummaries  []NodeUsage
}

type expertKey struct {
	layer  uint16
	expert uint16
}

// CheckMoEAssignments validates that MoE expert slices have exclusive ownership
// (no duplicate expert ownership), land only on healthy known nodes within per-node
// expert caps, honor policy.RAMFloorMiB headroom with overflow-safe math, and
// optionally cover the full (expectedLayers x expertsPerLayer) grid.
func CheckMoEAssignments(
	policy MoEPolicy,
	nodes []NodeCapacity,
	expectedLayers, expertsPerLayer uint16,
	assignments []ExpertSlice,
) (MoEPlanReport, error) {
	if policy.RAMFloorMiB == 0 {
		return MoEPlanReport{}, ErrInvalidMoEPolicy
	}
	if expectedLayers == 0 || expectedLayers > MaxMoELayers ||
		expertsPerLayer == 0 || expertsPerLayer > MaxExpertsPerLayer {
		return MoEPlanReport{}, ErrInvalidMoEPolicy
	}
	expectedTotal := int(expectedLayers) * int(expertsPerLayer)
	if expectedTotal > MaxTotalExpertSlices || len(assignments) > MaxTotalExpertSlices {
		return MoEPlanReport{}, ErrInvalidMoEPolicy
	}
	if len(nodes) == 0 || len(nodes) > MaxClusterNodes {
		return MoEPlanReport{}, ErrInvalidNode
	}

	nodeMap := make(map[string]NodeCapacity, len(nodes))
	usedRAM := make(map[string]uint64, len(nodes))
	usedCount := make(map[string]int, len(nodes))
	for _, n := range nodes {
		if !validID(n.NodeID) || n.TotalRAMMiB == 0 || n.MaxExperts < 0 {
			return MoEPlanReport{}, ErrInvalidNode
		}
		if _, dup := nodeMap[n.NodeID]; dup {
			return MoEPlanReport{}, fmt.Errorf("%w: duplicate node %q", ErrInvalidNode, n.NodeID)
		}
		if n.ReservedRAMMiB > n.TotalRAMMiB {
			return MoEPlanReport{}, ErrInvalidNode
		}
		usable := n.TotalRAMMiB - n.ReservedRAMMiB
		if n.AvailableRAMMiB > usable {
			return MoEPlanReport{}, fmt.Errorf("%w: available exceeds total minus reserved on %q", ErrInvalidNode, n.NodeID)
		}
		nodeMap[n.NodeID] = n
	}

	owned := make(map[expertKey]string, len(assignments))
	for _, s := range assignments {
		if !validID(s.NodeID) || s.RequiredRAMMiB == 0 {
			return MoEPlanReport{}, ErrInvalidExpertSlice
		}
		if s.LayerIndex >= expectedLayers || s.ExpertIndex >= expertsPerLayer {
			return MoEPlanReport{}, ErrInvalidExpertSlice
		}
		node, ok := nodeMap[s.NodeID]
		if !ok {
			return MoEPlanReport{}, fmt.Errorf("%w: %q", ErrUnknownNode, s.NodeID)
		}
		if !node.Healthy {
			return MoEPlanReport{}, fmt.Errorf("%w: %q", ErrUnhealthyNode, s.NodeID)
		}

		// SECURITY: forbid duplicate expert ownership across or within nodes.
		key := expertKey{layer: s.LayerIndex, expert: s.ExpertIndex}
		if prevOwner, dup := owned[key]; dup {
			return MoEPlanReport{}, fmt.Errorf("%w: layer=%d expert=%d owned by %q and %q",
				ErrDuplicateExpertOwner, s.LayerIndex, s.ExpertIndex, prevOwner, s.NodeID)
		}
		owned[key] = s.NodeID

		nextCount := usedCount[s.NodeID] + 1
		if node.MaxExperts > 0 && nextCount > node.MaxExperts {
			return MoEPlanReport{}, fmt.Errorf("%w: node %q cap %d", ErrNodeExpertCapExceeded, s.NodeID, node.MaxExperts)
		}
		usedCount[s.NodeID] = nextCount

		nextUsed, carry := bits.Add64(usedRAM[s.NodeID], s.RequiredRAMMiB, 0)
		if carry != 0 {
			return MoEPlanReport{}, ErrOverflow
		}
		totalNeeded, carry2 := bits.Add64(nextUsed, policy.RAMFloorMiB, 0)
		if carry2 != 0 {
			return MoEPlanReport{}, ErrOverflow
		}
		if totalNeeded > node.AvailableRAMMiB {
			return MoEPlanReport{}, fmt.Errorf("%w: node %q needs %d MiB (incl. %d floor), available %d MiB",
				ErrRAMFloorViolated, s.NodeID, totalNeeded, policy.RAMFloorMiB, node.AvailableRAMMiB)
		}
		usedRAM[s.NodeID] = nextUsed
	}

	if policy.RequireCompleteCoverage && len(owned) != expectedTotal {
		return MoEPlanReport{}, fmt.Errorf("%w: got %d of %d experts", ErrMissingExpert, len(owned), expectedTotal)
	}

	summaries := make([]NodeUsage, 0, len(nodeMap))
	for id, node := range nodeMap {
		used := usedRAM[id]
		var headroom uint64
		if node.AvailableRAMMiB >= used {
			headroom = node.AvailableRAMMiB - used
		}
		summaries = append(summaries, NodeUsage{
			NodeID:          id,
			AssignedExperts: usedCount[id],
			UsedRAMMiB:      used,
			HeadroomRAMMiB:  headroom,
		})
	}
	sort.Slice(summaries, func(i, j int) bool { return summaries[i].NodeID < summaries[j].NodeID })

	return MoEPlanReport{
		ExpectedSlices: expectedTotal,
		AssignedSlices: len(owned),
		NodeSummaries:  summaries,
	}, nil
}

func validID(s string) bool {
	if s == "" || len(s) > MaxIDBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == ':' {
			continue
		}
		return false
	}
	return true
}
