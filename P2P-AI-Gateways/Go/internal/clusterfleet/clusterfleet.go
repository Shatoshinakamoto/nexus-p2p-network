// =============================================================================
// File: P2P-AI-Gateways/Go/internal/clusterfleet/clusterfleet.go
// Purpose: 64 GB+ apex cluster VRAM admission, per-device health quorum
//          evaluator, and deterministic placement snapshot generator
//          (PRC-B-15, PRC-C-02, docs/MASTER-TODO.md:184).
//
// Capability contract:
//   - needs: Go standard library only (crypto/sha256, encoding/binary,
//            encoding/hex, errors, fmt, math, sort, strconv)
//   - fails: ErrInvalidPolicy, ErrInvalidMember, ErrDuplicateMember,
//            ErrInvalidID, ErrSubThresholdApex, ErrInvalidWorkload,
//            ErrQuorumNotMet
//   - provide: SnapshotDigestDomain, DefaultApexMinVRAMGB,
//              DefaultMidMinVRAMGB, MaxApexMinVRAMGB, MaxMembers,
//              MemberState, StateHealthy, StateDegraded, StateDrained,
//              StateQuarantined, Tier, TierEdge, TierMid, TierApex, Policy,
//              Member, WorkloadRequest, MemberAssessment, HealthCounts,
//              PlacementEntry, PlacementSnapshot, DefaultPolicy,
//              ValidatePolicy, EvaluateFleet, AdmitPlacement
//
// Security & correctness invariants:
//   - Never sums VRAM across peers: each member is classified solely on its
//     own physical VRAMTotalGB (matching MASTER-TODO.md:180).
//   - Never admits sub-threshold (< 64 GB or < ApexMinVRAMGB) members or
//     policies as apex.
//   - CWE-20 / CWE-400: strict ASCII IDs, closed enums, finite non-NaN/Inf
//     VRAM and failure-rate bounds, lowercase 64-hex SHA-256 model digest,
//     capped member slice.
//   - Tracks healthy, degraded, drained, quarantined, and stale counts with
//     100% deterministic placement ranking and order-invariant SHA-256 digest.
//   - Zero integer-width narrowing casts (gosec G115 clean).
// =============================================================================

package clusterfleet

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
)

const (
	// SnapshotDigestDomain domain-separates placement snapshot SHA-256 digests.
	SnapshotDigestDomain = "P2P-AI-CLUSTERFLEET-V1"

	// DefaultApexMinVRAMGB matches gateway config.go default apex threshold.
	DefaultApexMinVRAMGB = 64.0
	// DefaultMidMinVRAMGB matches gateway config.go default mid threshold.
	DefaultMidMinVRAMGB = 16.0
	// MaxApexMinVRAMGB matches gateway admin_ui.go APEX_MIN_VRAM_GB ceiling.
	MaxApexMinVRAMGB = 4096.0
	// MaxMembers caps fleet size evaluated per snapshot (CWE-400).
	MaxMembers = 256
	// MaxIDLen caps member and request identifiers.
	MaxIDLen = 128
	// MaxLabelLen caps human-readable member labels.
	MaxLabelLen = 128
	// sha256HexLen is the exact length of a lowercase hex SHA-256 digest.
	sha256HexLen = 64
)

var (
	ErrInvalidPolicy    = errors.New("clusterfleet: invalid policy")
	ErrInvalidMember    = errors.New("clusterfleet: invalid member")
	ErrDuplicateMember  = errors.New("clusterfleet: duplicate member id")
	ErrInvalidID        = errors.New("clusterfleet: invalid identifier")
	ErrSubThresholdApex = errors.New("clusterfleet: apex threshold must be >= 64 GB")
	ErrInvalidWorkload  = errors.New("clusterfleet: invalid workload request")
	ErrQuorumNotMet     = errors.New("clusterfleet: cluster quorum or placement not met")
)

// MemberState enumerates per-member health lifecycle states.
type MemberState string

const (
	StateHealthy     MemberState = "healthy"
	StateDegraded    MemberState = "degraded"
	StateDrained     MemberState = "drained"
	StateQuarantined MemberState = "quarantined"
)

// Tier enumerates hardware VRAM tiers in strictly ascending order.
type Tier string

const (
	TierEdge Tier = "edge"
	TierMid  Tier = "mid"
	TierApex Tier = "apex"
)

// Policy configures VRAM admission thresholds and health quorum rules.
type Policy struct {
	ApexMinVRAMGB        float64
	MidMinVRAMGB         float64
	MinHealthyQuorum     int
	AllowDegradedForApex bool
	MaxDegradedRatio     float64
	MaxFailureRate       float64
}

// Member reports one individual node's VRAM capacity and health state.
type Member struct {
	MemberID            string
	Label               string
	DeclaredTier        Tier
	VRAMTotalGB         float64
	VRAMFreeGB          float64
	VRAMReservedGB      float64
	State               MemberState
	FailureRate         float64
	LastHeartbeatUnixMs int64
	DigestPinned        bool
}

// WorkloadRequest describes the tier and per-device VRAM required for placement.
type WorkloadRequest struct {
	RequestID           string
	ModelSHA256         string
	RequiredTier        Tier
	RequiredVRAMGB      float64
	RequireDigestPinned bool
}

// MemberAssessment captures per-member admission truth (never pooled VRAM).
type MemberAssessment struct {
	MemberID         string
	DeclaredTier     Tier
	EffectiveTier    Tier
	State            MemberState
	Stale            bool
	VRAMTotalGB      float64
	VRAMFreeGB       float64
	VRAMReservedGB   float64
	VRAMAvailableGB  float64
	ApexAdmitted     bool
	RejectionReasons []string
}

// HealthCounts summarizes fleet-wide and apex-eligible member health counts.
type HealthCounts struct {
	Total                  int
	Healthy                int
	Degraded               int
	Drained                int
	Quarantined            int
	Stale                  int
	ApexCapableHealthy     int
	ApexCapableDegraded    int
	ApexCapableDrained     int
	ApexCapableQuarantined int
}

// PlacementEntry records one ranked placement candidate.
type PlacementEntry struct {
	MemberID        string
	EffectiveTier   Tier
	State           MemberState
	Score           int
	VRAMAvailableGB float64
	Reason          string
}

// PlacementSnapshot is the deterministic evaluation output for a fleet snapshot.
type PlacementSnapshot struct {
	SnapshotDigest   string
	ApexMinVRAMGB    float64
	Counts           HealthCounts
	QuorumMet        bool
	QuorumReason     string
	Assessments      []MemberAssessment
	SelectedMemberID string
	Candidates       []PlacementEntry
	RejectedApexIDs  []string
}

// DefaultPolicy returns the standard 64 GB apex admission and quorum policy.
func DefaultPolicy() Policy {
	return Policy{
		ApexMinVRAMGB:        DefaultApexMinVRAMGB,
		MidMinVRAMGB:         DefaultMidMinVRAMGB,
		MinHealthyQuorum:     1,
		AllowDegradedForApex: false,
		MaxDegradedRatio:     0.5,
		MaxFailureRate:       0.25,
	}
}

// ValidatePolicy rejects sub-64 GB apex thresholds and out-of-range bounds.
func ValidatePolicy(p Policy) error {
	if !isFinite(p.ApexMinVRAMGB) || p.ApexMinVRAMGB < DefaultApexMinVRAMGB {
		return fmt.Errorf("%w: got %.2f GB", ErrSubThresholdApex, p.ApexMinVRAMGB)
	}
	if p.ApexMinVRAMGB > MaxApexMinVRAMGB {
		return fmt.Errorf("%w: ApexMinVRAMGB %.2f exceeds max %.2f", ErrInvalidPolicy, p.ApexMinVRAMGB, MaxApexMinVRAMGB)
	}
	if !isFinite(p.MidMinVRAMGB) || p.MidMinVRAMGB < 0 || p.MidMinVRAMGB >= p.ApexMinVRAMGB {
		return fmt.Errorf("%w: MidMinVRAMGB %.2f must be in [0, %.2f)", ErrInvalidPolicy, p.MidMinVRAMGB, p.ApexMinVRAMGB)
	}
	if p.MinHealthyQuorum < 1 || p.MinHealthyQuorum > MaxMembers {
		return fmt.Errorf("%w: MinHealthyQuorum %d out of range [1, %d]", ErrInvalidPolicy, p.MinHealthyQuorum, MaxMembers)
	}
	if !isFinite(p.MaxDegradedRatio) || p.MaxDegradedRatio < 0 || p.MaxDegradedRatio > 1 {
		return fmt.Errorf("%w: MaxDegradedRatio must be finite and in [0, 1]", ErrInvalidPolicy)
	}
	if !isFinite(p.MaxFailureRate) || p.MaxFailureRate < 0 || p.MaxFailureRate > 1 {
		return fmt.Errorf("%w: MaxFailureRate must be finite and in [0, 1]", ErrInvalidPolicy)
	}
	return nil
}

// EvaluateFleet validates members and policy, refuses sub-threshold apex claims
// without summing VRAM across peers, evaluates health quorum, and emits a
// deterministic placement snapshot sealed with a canonical SHA-256 digest.
func EvaluateFleet(members []Member, req WorkloadRequest, p Policy, nowUnixMs, maxStaleMs int64) (PlacementSnapshot, error) {
	if err := ValidatePolicy(p); err != nil {
		return PlacementSnapshot{}, err
	}
	if err := validateWorkload(req); err != nil {
		return PlacementSnapshot{}, err
	}
	if nowUnixMs <= 0 || maxStaleMs <= 0 {
		return PlacementSnapshot{}, fmt.Errorf("%w: nowUnixMs and maxStaleMs must be > 0", ErrInvalidPolicy)
	}
	if len(members) > MaxMembers {
		return PlacementSnapshot{}, fmt.Errorf("%w: member count %d exceeds max %d", ErrInvalidMember, len(members), MaxMembers)
	}

	seen := make(map[string]bool, len(members))
	sortedMembers := make([]Member, len(members))
	copy(sortedMembers, members)
	sort.Slice(sortedMembers, func(i, j int) bool {
		return sortedMembers[i].MemberID < sortedMembers[j].MemberID
	})

	for _, m := range sortedMembers {
		if err := validateMember(m); err != nil {
			return PlacementSnapshot{}, err
		}
		if seen[m.MemberID] {
			return PlacementSnapshot{}, fmt.Errorf("%w: %s", ErrDuplicateMember, m.MemberID)
		}
		seen[m.MemberID] = true
	}

	var counts HealthCounts
	counts.Total = len(sortedMembers)
	assessments := make([]MemberAssessment, 0, len(sortedMembers))
	var candidates []PlacementEntry
	var rejectedApex []string

	eligibleHealthyForTier := 0
	eligibleDegradedForTier := 0
	apexActiveHealthy := 0
	apexActiveDegraded := 0

	for _, m := range sortedMembers {
		stale := nowUnixMs-m.LastHeartbeatUnixMs > maxStaleMs
		if stale {
			counts.Stale++
		}
		effectiveTier := classifyTier(m.VRAMTotalGB, p)
		avail := computeAvailableVRAM(m)
		apexAdmitted := effectiveTier == TierApex

		var reasons []string
		if m.DeclaredTier == TierApex && !apexAdmitted {
			rejectedApex = append(rejectedApex, m.MemberID)
			reasons = append(reasons, fmt.Sprintf("sub-threshold apex VRAM: %.2f GB < %.2f GB (never summed across peers)", m.VRAMTotalGB, p.ApexMinVRAMGB))
		}
		switch m.State {
		case StateHealthy:
			counts.Healthy++
			if apexAdmitted {
				counts.ApexCapableHealthy++
				if !stale {
					apexActiveHealthy++
				}
			}
		case StateDegraded:
			counts.Degraded++
			if apexAdmitted {
				counts.ApexCapableDegraded++
				if !stale {
					apexActiveDegraded++
				}
			}
		case StateDrained:
			counts.Drained++
			if apexAdmitted {
				counts.ApexCapableDrained++
			}
		case StateQuarantined:
			counts.Quarantined++
			if apexAdmitted {
				counts.ApexCapableQuarantined++
			}
		}

		if tierRank(effectiveTier) >= tierRank(req.RequiredTier) && !stale {
			if m.State == StateHealthy {
				eligibleHealthyForTier++
			} else if m.State == StateDegraded {
				eligibleDegradedForTier++
			}
		}

		canPlace := true
		if tierRank(effectiveTier) < tierRank(req.RequiredTier) {
			canPlace = false
			reasons = append(reasons, fmt.Sprintf("tier %s below required %s", effectiveTier, req.RequiredTier))
		}
		if stale {
			canPlace = false
			reasons = append(reasons, "stale heartbeat")
		}
		if m.State == StateDrained || m.State == StateQuarantined {
			canPlace = false
			reasons = append(reasons, fmt.Sprintf("member state %s excluded from placement", m.State))
		}
		if m.State == StateDegraded && req.RequiredTier == TierApex && !p.AllowDegradedForApex {
			canPlace = false
			reasons = append(reasons, "degraded member refused for apex workload")
		}
		if m.FailureRate > p.MaxFailureRate {
			canPlace = false
			reasons = append(reasons, fmt.Sprintf("failure rate %.4f exceeds max %.4f", m.FailureRate, p.MaxFailureRate))
		}
		if req.RequireDigestPinned && !m.DigestPinned {
			canPlace = false
			reasons = append(reasons, "model digest not pinned")
		}
		if avail < req.RequiredVRAMGB {
			canPlace = false
			reasons = append(reasons, fmt.Sprintf("available VRAM %.2f GB below required %.2f GB", avail, req.RequiredVRAMGB))
		}

		assessments = append(assessments, MemberAssessment{
			MemberID:         m.MemberID,
			DeclaredTier:     m.DeclaredTier,
			EffectiveTier:    effectiveTier,
			State:            m.State,
			Stale:            stale,
			VRAMTotalGB:      m.VRAMTotalGB,
			VRAMFreeGB:       m.VRAMFreeGB,
			VRAMReservedGB:   m.VRAMReservedGB,
			VRAMAvailableGB:  avail,
			ApexAdmitted:     apexAdmitted,
			RejectionReasons: reasons,
		})

		if canPlace {
			score := scoreMember(m, effectiveTier, req, avail)
			reason := fmt.Sprintf("tier=%s state=%s avail=%.2fGB fail=%.4f", effectiveTier, m.State, avail, m.FailureRate)
			candidates = append(candidates, PlacementEntry{
				MemberID:        m.MemberID,
				EffectiveTier:   effectiveTier,
				State:           m.State,
				Score:           score,
				VRAMAvailableGB: avail,
				Reason:          reason,
			})
		}
	}

	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].Score != candidates[j].Score {
			return candidates[i].Score > candidates[j].Score
		}
		if candidates[i].VRAMAvailableGB != candidates[j].VRAMAvailableGB {
			return candidates[i].VRAMAvailableGB > candidates[j].VRAMAvailableGB
		}
		return candidates[i].MemberID < candidates[j].MemberID
	})

	quorumMet, quorumReason := evaluateQuorum(req.RequiredTier, p, eligibleHealthyForTier, eligibleDegradedForTier, apexActiveHealthy, apexActiveDegraded)
	selected := ""
	if quorumMet && len(candidates) > 0 {
		selected = candidates[0].MemberID
	} else if quorumMet && len(candidates) == 0 {
		quorumReason = "quorum met but no candidate satisfies workload VRAM/pin/failure bounds"
	}

	digest := computeSnapshotDigest(req, p, counts, quorumMet, quorumReason, assessments, selected, candidates, rejectedApex)
	return PlacementSnapshot{
		SnapshotDigest:   digest,
		ApexMinVRAMGB:    p.ApexMinVRAMGB,
		Counts:           counts,
		QuorumMet:        quorumMet,
		QuorumReason:     quorumReason,
		Assessments:      assessments,
		SelectedMemberID: selected,
		Candidates:       candidates,
		RejectedApexIDs:  rejectedApex,
	}, nil
}

// AdmitPlacement fails closed unless quorum is met and a deterministic member was selected.
func AdmitPlacement(snap PlacementSnapshot) error {
	if !snap.QuorumMet || snap.SelectedMemberID == "" {
		return fmt.Errorf("%w: %s", ErrQuorumNotMet, snap.QuorumReason)
	}
	return nil
}

func evaluateQuorum(reqTier Tier, p Policy, healthyTier, degradedTier, apexHealthy, apexDegraded int) (bool, string) {
	if reqTier == TierApex {
		if apexHealthy < p.MinHealthyQuorum {
			return false, fmt.Sprintf("apex healthy quorum %d below required %d", apexHealthy, p.MinHealthyQuorum)
		}
		active := apexHealthy + apexDegraded
		if active > 0 {
			ratio := float64(apexDegraded) / float64(active)
			if ratio > p.MaxDegradedRatio {
				return false, fmt.Sprintf("apex degraded ratio %.4f exceeds max %.4f", ratio, p.MaxDegradedRatio)
			}
		}
		return true, fmt.Sprintf("apex healthy quorum %d/%d met", apexHealthy, p.MinHealthyQuorum)
	}

	if healthyTier < p.MinHealthyQuorum {
		return false, fmt.Sprintf("%s healthy quorum %d below required %d", reqTier, healthyTier, p.MinHealthyQuorum)
	}
	active := healthyTier + degradedTier
	if active > 0 {
		ratio := float64(degradedTier) / float64(active)
		if ratio > p.MaxDegradedRatio {
			return false, fmt.Sprintf("%s degraded ratio %.4f exceeds max %.4f", reqTier, ratio, p.MaxDegradedRatio)
		}
	}
	return true, fmt.Sprintf("%s healthy quorum %d/%d met", reqTier, healthyTier, p.MinHealthyQuorum)
}

func scoreMember(m Member, eff Tier, req WorkloadRequest, avail float64) int {
	score := 0
	if m.State == StateHealthy {
		score += 400
	} else if m.State == StateDegraded {
		score += 100
	}
	if eff == req.RequiredTier {
		// Exact tier fit preserves apex devices for apex workloads.
		score += 200
	} else if tierRank(eff) > tierRank(req.RequiredTier) {
		score += 100
	}
	if m.DigestPinned {
		score += 50
	}
	failPenalty := int(math.Round(m.FailureRate * 100.0))
	score -= failPenalty
	headroom := avail - req.RequiredVRAMGB
	if headroom > 200 {
		headroom = 200
	}
	if headroom > 0 {
		score += int(math.Floor(headroom))
	}
	return score
}

func computeAvailableVRAM(m Member) float64 {
	unreserved := m.VRAMTotalGB - m.VRAMReservedGB
	if unreserved < 0 {
		return 0
	}
	if m.VRAMFreeGB < unreserved {
		return m.VRAMFreeGB
	}
	return unreserved
}

func classifyTier(totalVRAMGB float64, p Policy) Tier {
	if totalVRAMGB >= p.ApexMinVRAMGB {
		return TierApex
	}
	if totalVRAMGB >= p.MidMinVRAMGB {
		return TierMid
	}
	return TierEdge
}

func tierRank(t Tier) int {
	switch t {
	case TierEdge:
		return 1
	case TierMid:
		return 2
	case TierApex:
		return 3
	default:
		return 0
	}
}

func validateMember(m Member) error {
	if err := validateID(m.MemberID, "member_id"); err != nil {
		return err
	}
	if len(m.Label) > MaxLabelLen || hasControlChars(m.Label) {
		return fmt.Errorf("%w: member %q invalid label", ErrInvalidMember, m.MemberID)
	}
	if !validTier(m.DeclaredTier) {
		return fmt.Errorf("%w: member %q invalid declared_tier %q", ErrInvalidMember, m.MemberID, m.DeclaredTier)
	}
	if !validState(m.State) {
		return fmt.Errorf("%w: member %q invalid state %q", ErrInvalidMember, m.MemberID, m.State)
	}
	if !isFinite(m.VRAMTotalGB) || m.VRAMTotalGB < 0 || m.VRAMTotalGB > MaxApexMinVRAMGB*4 {
		return fmt.Errorf("%w: member %q invalid VRAMTotalGB", ErrInvalidMember, m.MemberID)
	}
	if !isFinite(m.VRAMFreeGB) || m.VRAMFreeGB < 0 || m.VRAMFreeGB > m.VRAMTotalGB {
		return fmt.Errorf("%w: member %q invalid VRAMFreeGB", ErrInvalidMember, m.MemberID)
	}
	if !isFinite(m.VRAMReservedGB) || m.VRAMReservedGB < 0 || m.VRAMReservedGB > m.VRAMTotalGB {
		return fmt.Errorf("%w: member %q invalid VRAMReservedGB", ErrInvalidMember, m.MemberID)
	}
	if !isFinite(m.FailureRate) || m.FailureRate < 0 || m.FailureRate > 1 {
		return fmt.Errorf("%w: member %q failure_rate must be in [0, 1]", ErrInvalidMember, m.MemberID)
	}
	if m.LastHeartbeatUnixMs <= 0 {
		return fmt.Errorf("%w: member %q last_heartbeat_unix_ms must be > 0", ErrInvalidMember, m.MemberID)
	}
	return nil
}

func validateWorkload(req WorkloadRequest) error {
	if err := validateID(req.RequestID, "request_id"); err != nil {
		return err
	}
	if !isSHA256Hex(req.ModelSHA256) {
		return fmt.Errorf("%w: invalid model_sha256", ErrInvalidWorkload)
	}
	if !validTier(req.RequiredTier) {
		return fmt.Errorf("%w: invalid required_tier %q", ErrInvalidWorkload, req.RequiredTier)
	}
	if !isFinite(req.RequiredVRAMGB) || req.RequiredVRAMGB < 0 || req.RequiredVRAMGB > MaxApexMinVRAMGB {
		return fmt.Errorf("%w: required_vram_gb out of range", ErrInvalidWorkload)
	}
	return nil
}

func validTier(t Tier) bool {
	return t == TierEdge || t == TierMid || t == TierApex
}

func validState(s MemberState) bool {
	switch s {
	case StateHealthy, StateDegraded, StateDrained, StateQuarantined:
		return true
	default:
		return false
	}
}

func validateID(id, field string) error {
	if len(id) == 0 || len(id) > MaxIDLen {
		return fmt.Errorf("%w: %s length %d out of range [1, %d]", ErrInvalidID, field, len(id), MaxIDLen)
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '_' || c == '-' || c == '.' || c == ':'
		if !ok {
			return fmt.Errorf("%w: %s contains disallowed char", ErrInvalidID, field)
		}
	}
	return nil
}

func isSHA256Hex(s string) bool {
	if len(s) != sha256HexLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func hasControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c == 0x7f {
			return true
		}
	}
	return false
}

func isFinite(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0)
}

func computeSnapshotDigest(
	req WorkloadRequest,
	p Policy,
	counts HealthCounts,
	quorumMet bool,
	quorumReason string,
	assessments []MemberAssessment,
	selected string,
	candidates []PlacementEntry,
	rejectedApex []string,
) string {
	h := sha256.New()
	writeNetString(h, SnapshotDigestDomain)
	writeNetString(h, req.RequestID)
	writeNetString(h, req.ModelSHA256)
	writeNetString(h, string(req.RequiredTier))
	writeF64(h, req.RequiredVRAMGB)
	writeBool(h, req.RequireDigestPinned)
	writeF64(h, p.ApexMinVRAMGB)
	writeF64(h, p.MidMinVRAMGB)
	writeInt(h, p.MinHealthyQuorum)
	writeBool(h, quorumMet)
	writeNetString(h, quorumReason)
	writeNetString(h, selected)
	writeInt(h, counts.Total)
	writeInt(h, counts.Healthy)
	writeInt(h, counts.Degraded)
	writeInt(h, counts.Drained)
	writeInt(h, counts.Quarantined)
	writeInt(h, counts.Stale)
	writeInt(h, counts.ApexCapableHealthy)
	writeInt(h, counts.ApexCapableDegraded)
	writeInt(h, counts.ApexCapableDrained)
	writeInt(h, counts.ApexCapableQuarantined)

	writeInt(h, len(assessments))
	for _, a := range assessments {
		writeNetString(h, a.MemberID)
		writeNetString(h, string(a.DeclaredTier))
		writeNetString(h, string(a.EffectiveTier))
		writeNetString(h, string(a.State))
		writeBool(h, a.Stale)
		writeBool(h, a.ApexAdmitted)
		writeF64(h, a.VRAMTotalGB)
		writeF64(h, a.VRAMAvailableGB)
	}
	writeInt(h, len(candidates))
	for _, c := range candidates {
		writeNetString(h, c.MemberID)
		writeInt(h, c.Score)
		writeF64(h, c.VRAMAvailableGB)
	}
	writeInt(h, len(rejectedApex))
	for _, id := range rejectedApex {
		writeNetString(h, id)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func writeNetString(h interface{ Write([]byte) (int, error) }, s string) {
	_, _ = h.Write([]byte(strconv.Itoa(len(s))))
	_, _ = h.Write([]byte{':'})
	_, _ = h.Write([]byte(s))
	_, _ = h.Write([]byte{','})
}

func writeInt(h interface{ Write([]byte) (int, error) }, v int) {
	writeNetString(h, strconv.Itoa(v))
}

func writeF64(h interface{ Write([]byte) (int, error) }, v float64) {
	if v == 0 {
		v = 0
	}
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], math.Float64bits(v))
	_, _ = h.Write(buf[:])
}

func writeBool(h interface{ Write([]byte) (int, error) }, v bool) {
	if v {
		_, _ = h.Write([]byte{1})
	} else {
		_, _ = h.Write([]byte{0})
	}
}
