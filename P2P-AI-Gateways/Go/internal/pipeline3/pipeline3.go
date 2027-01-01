// =============================================================================
// File: P2P-AI-Gateways/Go/internal/pipeline3/pipeline3.go
// Purpose: 3+ stage direct peer-to-peer activation handoff plan validator,
//          lease-expiry / kill-link reschedule state machine, and numeric
//          tolerance parity record (L1/Linf vs single-machine baseline)
//          (NEXT_TODO.md:377, 378, 379, 381).
//
// Capability contract:
//   - needs: Go standard library only (crypto/sha256, crypto/subtle,
//            encoding/binary, encoding/hex, errors, fmt, math, sort, strings)
//   - fails: ErrInvalidConfig, ErrInvalidID, ErrInvalidDigest, ErrInvalidPlan,
//            ErrGatewayActivation, ErrInvalidRole, ErrLayerCoverage,
//            ErrDuplicatePeer, ErrInvalidEdge, ErrInvalidStage, ErrInvalidFault,
//            ErrInvalidState, ErrStaleEpoch, ErrLeaseExpired,
//            ErrGatewayUnavailable, ErrRetryExhausted, ErrTransitionLimit,
//            ErrNonMonotonicTime, ErrInvalidProvenance, ErrInvalidParity,
//            ErrToleranceExceeded
//   - provide: StageRole, RoleHead, RoleMiddle, RoleTail, EdgeKind,
//              EdgeActivation, EdgeTokenReturn, EdgeControl, StageNode,
//              TransferEdge, Plan, PlanPolicy, DefaultPlanPolicy, PlanReport,
//              ValidatePlan, ComputePlanDigest, VerifyPlanDigest,
//              FaultKind, FaultKillHead, FaultKillMiddle, FaultKillTail,
//              FaultKillGateway, FaultKillLink, FaultLeaseExpired,
//              LeaseState, LeaseActive, LeaseExpired, LeaseCancelled,
//              LeaseRescheduling, LeaseReassigned, LeaseCompleted, LeaseFailed,
//              StageLease, ReschedulePolicy, DefaultReschedulePolicy,
//              RescheduleEvent, RescheduleMachine, NewRescheduleMachine,
//              RuntimeProvenance, ParityTolerance, DefaultParityTolerance,
//              ParityRecord, ParityResult, EvaluateParity
//
// Security:
//   - CWE-20: strict ASCII allow-list for IDs, closed enums for roles/edges/
//     faults/states, 64-hex lowercase SHA-256 verification, NaN/Inf refusal,
//     contiguous non-overlapping layer coverage, and zero control chars.
//   - CWE-362 / CWE-294: monotonic lease epochs reject stale/replayed commits
//     after cancellation, expiry, kill-link, or reassignment.
//   - CWE-400: caps stage count, layer count, edge count, memory/activation
//     budgets, retry counts, transition history, and parity vector lengths.
//   - Isolation: proves gateway carries zero activation or token-return bytes;
//     gateway peer may only appear on EdgeControl edges.
// =============================================================================

package pipeline3

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
)

const (
	planDigestDomain   = "P2P-AI-PIPELINE3-PLAN-V1"
	parityDigestDomain = "P2P-AI-PIPELINE3-PARITY-V1"

	// MinPipelineStages enforces 3+ pipeline stages (NEXT_TODO.md:381).
	MinPipelineStages = 3
	// MaxPipelineStages caps pipeline stages per plan (CWE-400).
	MaxPipelineStages = 64
	// MaxLayersLimit caps total model layers per plan (CWE-400).
	MaxLayersLimit = 4096
	// MaxEdgesLimit caps transfer edges per plan (CWE-400).
	MaxEdgesLimit = 256
	// MaxRetriesLimit caps automatic stage reschedules (CWE-400).
	MaxRetriesLimit = 16
	// MaxLeaseTTLMS caps one stage lease TTL (10 minutes).
	MaxLeaseTTLMS int64 = 10 * 60 * 1000
	// MaxTransitionsLimit caps retained reschedule audit events (CWE-400).
	MaxTransitionsLimit = 512
	// MaxParityVectorLimit hard-caps compared token/logit slice lengths (CWE-400).
	MaxParityVectorLimit = 1 << 20
	// DefaultParityVectorLimit is the default max compared vector length.
	DefaultParityVectorLimit = 65536
	// MaxIDLen caps ASCII identifier fields.
	MaxIDLen = 128
	// MaxTextLen caps provenance and reason fields.
	MaxTextLen = 256
)

var (
	ErrInvalidConfig      = errors.New("pipeline3: invalid config")
	ErrInvalidID          = errors.New("pipeline3: invalid identifier")
	ErrInvalidDigest      = errors.New("pipeline3: invalid sha256 digest")
	ErrInvalidPlan        = errors.New("pipeline3: invalid plan")
	ErrGatewayActivation  = errors.New("pipeline3: gateway must not carry activation bytes")
	ErrInvalidRole        = errors.New("pipeline3: invalid stage role")
	ErrLayerCoverage      = errors.New("pipeline3: invalid layer coverage")
	ErrDuplicatePeer      = errors.New("pipeline3: duplicate or reserved peer")
	ErrInvalidEdge        = errors.New("pipeline3: invalid transfer edge")
	ErrInvalidStage       = errors.New("pipeline3: invalid stage index")
	ErrInvalidFault       = errors.New("pipeline3: invalid fault kind")
	ErrInvalidState       = errors.New("pipeline3: invalid lease state transition")
	ErrStaleEpoch         = errors.New("pipeline3: stale or mismatched lease epoch")
	ErrLeaseExpired       = errors.New("pipeline3: stage lease expired")
	ErrGatewayUnavailable = errors.New("pipeline3: gateway control plane unavailable")
	ErrRetryExhausted     = errors.New("pipeline3: stage retry budget exhausted")
	ErrTransitionLimit    = errors.New("pipeline3: transition history limit reached")
	ErrNonMonotonicTime   = errors.New("pipeline3: non-monotonic timestamp")
	ErrInvalidProvenance  = errors.New("pipeline3: invalid runtime provenance")
	ErrInvalidParity      = errors.New("pipeline3: invalid parity record")
	ErrToleranceExceeded  = errors.New("pipeline3: numeric parity tolerance exceeded")
)

// StageRole classifies a stage position in a 3+ stage pipeline.
type StageRole string

const (
	RoleHead   StageRole = "head"
	RoleMiddle StageRole = "middle"
	RoleTail   StageRole = "tail"
)

// EdgeKind distinguishes direct peer data paths from gateway control paths.
type EdgeKind string

const (
	EdgeActivation  EdgeKind = "activation"
	EdgeTokenReturn EdgeKind = "token_return"
	EdgeControl     EdgeKind = "control"
)

// StageNode describes one peer-assigned contiguous slice of layers.
type StageNode struct {
	StageIndex        int
	Role              StageRole
	PeerID            string
	StartLayer        int
	EndLayer          int
	MemoryBudgetBytes int64
}

// TransferEdge describes one directed hop in the pipeline execution plan.
type TransferEdge struct {
	FromPeerID       string
	ToPeerID         string
	Kind             EdgeKind
	ViaGateway       bool
	ActivationBytes  int64
	TokenReturnBytes int64
}

// Plan describes a complete 3+ stage direct peer-to-peer execution plan.
type Plan struct {
	PlanID                 string
	ModelSHA256            string
	GatewayPeerID          string
	TotalLayers            int
	IssuedAtMS             int64
	ExpiresAtMS            int64
	GatewayActivationBytes int64
	Stages                 []StageNode
	Edges                  []TransferEdge
}

// PlanPolicy bounds plan validation inputs (CWE-400).
type PlanPolicy struct {
	MinStages           int
	MaxStages           int
	MaxTotalLayers      int
	MaxStageMemoryBytes int64
	MaxActivationBytes  int64
	MaxTokenReturnBytes int64
	MaxEdges            int
	MaxTTLMS            int64
}

// DefaultPlanPolicy returns bounded defaults for 3+ stage plans.
func DefaultPlanPolicy() PlanPolicy {
	return PlanPolicy{
		MinStages:           MinPipelineStages,
		MaxStages:           MaxPipelineStages,
		MaxTotalLayers:      MaxLayersLimit,
		MaxStageMemoryBytes: 512 << 30,
		MaxActivationBytes:  256 << 20,
		MaxTokenReturnBytes: 16 << 20,
		MaxEdges:            MaxEdgesLimit,
		MaxTTLMS:            MaxLeaseTTLMS,
	}
}

// PlanReport summarizes verified direct peer-to-peer plan metrics.
type PlanReport struct {
	PlanID                 string
	StageCount             int
	TotalLayers            int
	DirectActivationBytes  int64
	GatewayActivationBytes int64
	TokenReturnBytes       int64
	ActivationHops         int
	ControlEdges           int
	Digest                 string
	Valid                  bool
}

func validatePlanPolicy(p PlanPolicy) error {
	if p.MinStages < MinPipelineStages || p.MinStages > MaxPipelineStages {
		return fmt.Errorf("%w: min stages must be in [%d,%d]", ErrInvalidConfig, MinPipelineStages, MaxPipelineStages)
	}
	if p.MaxStages < p.MinStages || p.MaxStages > MaxPipelineStages {
		return fmt.Errorf("%w: max stages must be in [%d,%d]", ErrInvalidConfig, p.MinStages, MaxPipelineStages)
	}
	if p.MaxTotalLayers <= 0 || p.MaxTotalLayers > MaxLayersLimit {
		return fmt.Errorf("%w: max total layers out of range", ErrInvalidConfig)
	}
	if p.MaxStageMemoryBytes <= 0 || p.MaxActivationBytes <= 0 || p.MaxTokenReturnBytes <= 0 {
		return fmt.Errorf("%w: byte limits must be positive", ErrInvalidConfig)
	}
	if p.MaxEdges <= 0 || p.MaxEdges > MaxEdgesLimit {
		return fmt.Errorf("%w: max edges out of range", ErrInvalidConfig)
	}
	if p.MaxTTLMS <= 0 || p.MaxTTLMS > MaxLeaseTTLMS*6 {
		return fmt.Errorf("%w: max ttl out of range", ErrInvalidConfig)
	}
	return nil
}

// ValidatePlan verifies a 3+ stage pipeline plan and proves zero activation
// bytes cross the gateway.
func ValidatePlan(plan Plan, policy PlanPolicy) (PlanReport, error) {
	if err := validatePlanPolicy(policy); err != nil {
		return PlanReport{}, err
	}
	if err := validateID(plan.PlanID); err != nil {
		return PlanReport{}, err
	}
	if err := validateSHA256Hex(plan.ModelSHA256); err != nil {
		return PlanReport{}, err
	}
	if err := validateID(plan.GatewayPeerID); err != nil {
		return PlanReport{}, err
	}
	if plan.TotalLayers <= 0 || plan.TotalLayers > policy.MaxTotalLayers {
		return PlanReport{}, fmt.Errorf("%w: total layers out of range", ErrInvalidPlan)
	}
	if plan.IssuedAtMS < 0 || plan.ExpiresAtMS <= plan.IssuedAtMS {
		return PlanReport{}, fmt.Errorf("%w: invalid plan window", ErrInvalidPlan)
	}
	if plan.ExpiresAtMS-plan.IssuedAtMS > policy.MaxTTLMS {
		return PlanReport{}, fmt.Errorf("%w: plan ttl exceeds cap", ErrInvalidPlan)
	}
	if plan.GatewayActivationBytes != 0 {
		return PlanReport{}, ErrGatewayActivation
	}
	if len(plan.Stages) < policy.MinStages || len(plan.Stages) > policy.MaxStages {
		return PlanReport{}, fmt.Errorf("%w: stage count must be in [%d,%d]", ErrInvalidPlan, policy.MinStages, policy.MaxStages)
	}
	if len(plan.Edges) > policy.MaxEdges {
		return PlanReport{}, fmt.Errorf("%w: edge count exceeds limit", ErrInvalidEdge)
	}

	seenPeers := make(map[string]int, len(plan.Stages))
	nextLayer := 0
	for i, s := range plan.Stages {
		if s.StageIndex != i {
			return PlanReport{}, fmt.Errorf("%w: non-sequential stage index %d", ErrInvalidStage, s.StageIndex)
		}
		if err := validateID(s.PeerID); err != nil {
			return PlanReport{}, err
		}
		if s.PeerID == plan.GatewayPeerID {
			return PlanReport{}, fmt.Errorf("%w: gateway cannot host stage %d", ErrDuplicatePeer, i)
		}
		if _, dup := seenPeers[s.PeerID]; dup {
			return PlanReport{}, fmt.Errorf("%w: peer reused across stages", ErrDuplicatePeer)
		}
		seenPeers[s.PeerID] = i

		wantRole := RoleMiddle
		if i == 0 {
			wantRole = RoleHead
		} else if i == len(plan.Stages)-1 {
			wantRole = RoleTail
		}
		if s.Role != wantRole {
			return PlanReport{}, fmt.Errorf("%w: stage %d must have role %s", ErrInvalidRole, i, wantRole)
		}
		if s.StartLayer != nextLayer || s.EndLayer <= s.StartLayer || s.EndLayer > plan.TotalLayers {
			return PlanReport{}, fmt.Errorf("%w: stage %d range mismatch", ErrLayerCoverage, i)
		}
		nextLayer = s.EndLayer
		if s.MemoryBudgetBytes <= 0 || s.MemoryBudgetBytes > policy.MaxStageMemoryBytes {
			return PlanReport{}, fmt.Errorf("%w: stage %d memory budget out of range", ErrInvalidPlan, i)
		}
	}
	if nextLayer != plan.TotalLayers {
		return PlanReport{}, fmt.Errorf("%w: uncovered trailing layers", ErrLayerCoverage)
	}

	type hopKey struct{ from, to string }
	actSeen := make(map[hopKey]bool, len(plan.Stages)-1)
	var tokenReturnSeen bool
	var directActBytes int64
	var tokenRetBytes int64
	var controlEdges int

	for _, e := range plan.Edges {
		if err := validateID(e.FromPeerID); err != nil {
			return PlanReport{}, err
		}
		if err := validateID(e.ToPeerID); err != nil {
			return PlanReport{}, err
		}
		if e.FromPeerID == e.ToPeerID {
			return PlanReport{}, fmt.Errorf("%w: self-loop edge forbidden", ErrInvalidEdge)
		}
		if e.ActivationBytes < 0 || e.TokenReturnBytes < 0 {
			return PlanReport{}, fmt.Errorf("%w: negative edge byte count", ErrInvalidEdge)
		}
		switch e.Kind {
		case EdgeActivation:
			if e.ViaGateway || e.FromPeerID == plan.GatewayPeerID || e.ToPeerID == plan.GatewayPeerID {
				return PlanReport{}, ErrGatewayActivation
			}
			if e.ActivationBytes == 0 || e.ActivationBytes > policy.MaxActivationBytes || e.TokenReturnBytes != 0 {
				return PlanReport{}, fmt.Errorf("%w: invalid activation edge payload", ErrInvalidEdge)
			}
			fromIdx, okFrom := seenPeers[e.FromPeerID]
			toIdx, okTo := seenPeers[e.ToPeerID]
			if !okFrom || !okTo || toIdx != fromIdx+1 {
				return PlanReport{}, fmt.Errorf("%w: activation edge must link stage i to i+1", ErrInvalidEdge)
			}
			k := hopKey{e.FromPeerID, e.ToPeerID}
			if actSeen[k] {
				return PlanReport{}, fmt.Errorf("%w: duplicate activation edge", ErrInvalidEdge)
			}
			actSeen[k] = true
			if math.MaxInt64-directActBytes < e.ActivationBytes {
				return PlanReport{}, fmt.Errorf("%w: activation byte overflow", ErrInvalidEdge)
			}
			directActBytes += e.ActivationBytes

		case EdgeTokenReturn:
			if e.ViaGateway || e.FromPeerID == plan.GatewayPeerID || e.ToPeerID == plan.GatewayPeerID {
				return PlanReport{}, ErrGatewayActivation
			}
			if e.ActivationBytes != 0 || e.TokenReturnBytes == 0 || e.TokenReturnBytes > policy.MaxTokenReturnBytes {
				return PlanReport{}, fmt.Errorf("%w: invalid token return edge payload", ErrInvalidEdge)
			}
			headPeer := plan.Stages[0].PeerID
			tailPeer := plan.Stages[len(plan.Stages)-1].PeerID
			if e.FromPeerID != tailPeer || e.ToPeerID != headPeer {
				return PlanReport{}, fmt.Errorf("%w: token return must go tail to head", ErrInvalidEdge)
			}
			if tokenReturnSeen {
				return PlanReport{}, fmt.Errorf("%w: duplicate token return edge", ErrInvalidEdge)
			}
			tokenReturnSeen = true
			tokenRetBytes = e.TokenReturnBytes

		case EdgeControl:
			if e.ActivationBytes != 0 || e.TokenReturnBytes != 0 {
				return PlanReport{}, ErrGatewayActivation
			}
			if e.FromPeerID != plan.GatewayPeerID {
				return PlanReport{}, fmt.Errorf("%w: control edge must originate at gateway", ErrInvalidEdge)
			}
			if _, ok := seenPeers[e.ToPeerID]; !ok {
				return PlanReport{}, fmt.Errorf("%w: control edge target not in plan", ErrInvalidEdge)
			}
			if !e.ViaGateway {
				return PlanReport{}, fmt.Errorf("%w: control edge must mark ViaGateway=true", ErrInvalidEdge)
			}
			controlEdges++

		default:
			return PlanReport{}, fmt.Errorf("%w: unknown edge kind", ErrInvalidEdge)
		}
	}

	if len(actSeen) != len(plan.Stages)-1 {
		return PlanReport{}, fmt.Errorf("%w: missing direct activation hop", ErrInvalidEdge)
	}
	if !tokenReturnSeen {
		return PlanReport{}, fmt.Errorf("%w: missing direct tail-to-head token return edge", ErrInvalidEdge)
	}

	digest, err := ComputePlanDigest(plan)
	if err != nil {
		return PlanReport{}, err
	}

	return PlanReport{
		PlanID:                 plan.PlanID,
		StageCount:             len(plan.Stages),
		TotalLayers:            plan.TotalLayers,
		DirectActivationBytes:  directActBytes,
		GatewayActivationBytes: 0,
		TokenReturnBytes:       tokenRetBytes,
		ActivationHops:         len(actSeen),
		ControlEdges:           controlEdges,
		Digest:                 digest,
		Valid:                  true,
	}, nil
}

// ComputePlanDigest computes a deterministic length-prefixed SHA-256 digest
// over plan fields invariant to edge slice ordering.
func ComputePlanDigest(plan Plan) (string, error) {
	if err := validateID(plan.PlanID); err != nil {
		return "", err
	}
	if err := validateSHA256Hex(plan.ModelSHA256); err != nil {
		return "", err
	}
	if err := validateID(plan.GatewayPeerID); err != nil {
		return "", err
	}
	edges := make([]TransferEdge, len(plan.Edges))
	copy(edges, plan.Edges)
	sort.Slice(edges, func(i, j int) bool {
		if edges[i].Kind != edges[j].Kind {
			return edges[i].Kind < edges[j].Kind
		}
		if edges[i].FromPeerID != edges[j].FromPeerID {
			return edges[i].FromPeerID < edges[j].FromPeerID
		}
		return edges[i].ToPeerID < edges[j].ToPeerID
	})

	h := sha256.New()
	writeLP(h, planDigestDomain)
	writeLP(h, plan.PlanID)
	writeLP(h, plan.ModelSHA256)
	writeLP(h, plan.GatewayPeerID)
	writeI64(h, int64(plan.TotalLayers))
	writeI64(h, plan.IssuedAtMS)
	writeI64(h, plan.ExpiresAtMS)
	writeI64(h, plan.GatewayActivationBytes)
	writeI64(h, int64(len(plan.Stages)))
	for _, s := range plan.Stages {
		writeI64(h, int64(s.StageIndex))
		writeLP(h, string(s.Role))
		writeLP(h, s.PeerID)
		writeI64(h, int64(s.StartLayer))
		writeI64(h, int64(s.EndLayer))
		writeI64(h, s.MemoryBudgetBytes)
	}
	writeI64(h, int64(len(edges)))
	for _, e := range edges {
		writeLP(h, e.FromPeerID)
		writeLP(h, e.ToPeerID)
		writeLP(h, string(e.Kind))
		writeBool(h, e.ViaGateway)
		writeI64(h, e.ActivationBytes)
		writeI64(h, e.TokenReturnBytes)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// VerifyPlanDigest checks expectedHex against plan's canonical digest in constant time.
func VerifyPlanDigest(plan Plan, expectedHex string) error {
	if err := validateSHA256Hex(expectedHex); err != nil {
		return err
	}
	got, err := ComputePlanDigest(plan)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(got), []byte(expectedHex)) != 1 {
		return ErrInvalidDigest
	}
	return nil
}

// FaultKind enumerates supported kill/expiry failure modes (NEXT_TODO.md:379).
type FaultKind string

const (
	FaultKillHead     FaultKind = "kill_head"
	FaultKillMiddle   FaultKind = "kill_middle"
	FaultKillTail     FaultKind = "kill_tail"
	FaultKillGateway  FaultKind = "kill_gateway"
	FaultKillLink     FaultKind = "kill_link"
	FaultLeaseExpired FaultKind = "lease_expired"
)

// LeaseState tracks the lifecycle of one stage lease.
type LeaseState string

const (
	LeaseActive       LeaseState = "active"
	LeaseExpired      LeaseState = "expired"
	LeaseCancelled    LeaseState = "cancelled"
	LeaseRescheduling LeaseState = "rescheduling"
	LeaseReassigned   LeaseState = "reassigned"
	LeaseCompleted    LeaseState = "completed"
	LeaseFailed       LeaseState = "failed"
)

// StageLease holds fenced-epoch state for a single pipeline stage.
type StageLease struct {
	StageIndex  int
	Role        StageRole
	PeerID      string
	Epoch       uint64
	State       LeaseState
	IssuedAtMS  int64
	ExpiresAtMS int64
	Retries     int
	LastFault   FaultKind
}

// ReschedulePolicy configures lease TTL, retries, and audit history limits.
type ReschedulePolicy struct {
	MaxRetries     int
	LeaseTTLMS     int64
	MaxTransitions int
}

// DefaultReschedulePolicy returns bounded defaults for reschedule tracking.
func DefaultReschedulePolicy() ReschedulePolicy {
	return ReschedulePolicy{
		MaxRetries:     3,
		LeaseTTLMS:     30_000,
		MaxTransitions: 256,
	}
}

// RescheduleEvent records one audited transition in the reschedule state machine.
type RescheduleEvent struct {
	Seq        int
	AtMS       int64
	StageIndex int
	PeerID     string
	Epoch      uint64
	FromState  LeaseState
	ToState    LeaseState
	Fault      FaultKind
	Reason     string
}

// RescheduleMachine manages fenced stage leases across kill/expiry/retry paths.
type RescheduleMachine struct {
	planID        string
	gatewayPeerID string
	policy        ReschedulePolicy
	nowMS         int64
	gatewayDown   bool
	leases        []StageLease
	history       []RescheduleEvent
}

// NewRescheduleMachine validates plan under DefaultPlanPolicy and initializes
// active fenced leases (epoch 1) for every stage.
func NewRescheduleMachine(plan Plan, issuedAtMS int64, policy ReschedulePolicy) (*RescheduleMachine, error) {
	if _, err := ValidatePlan(plan, DefaultPlanPolicy()); err != nil {
		return nil, err
	}
	if issuedAtMS < 0 {
		return nil, ErrNonMonotonicTime
	}
	if policy.MaxRetries < 0 || policy.MaxRetries > MaxRetriesLimit {
		return nil, fmt.Errorf("%w: max retries out of range", ErrInvalidConfig)
	}
	if policy.LeaseTTLMS <= 0 || policy.LeaseTTLMS > MaxLeaseTTLMS {
		return nil, fmt.Errorf("%w: lease ttl out of range", ErrInvalidConfig)
	}
	if policy.MaxTransitions <= 0 || policy.MaxTransitions > MaxTransitionsLimit {
		return nil, fmt.Errorf("%w: max transitions out of range", ErrInvalidConfig)
	}

	leases := make([]StageLease, len(plan.Stages))
	for i, s := range plan.Stages {
		leases[i] = StageLease{
			StageIndex:  s.StageIndex,
			Role:        s.Role,
			PeerID:      s.PeerID,
			Epoch:       1,
			State:       LeaseActive,
			IssuedAtMS:  issuedAtMS,
			ExpiresAtMS: issuedAtMS + policy.LeaseTTLMS,
		}
	}
	return &RescheduleMachine{
		planID:        plan.PlanID,
		gatewayPeerID: plan.GatewayPeerID,
		policy:        policy,
		nowMS:         issuedAtMS,
		leases:        leases,
		history:       make([]RescheduleEvent, 0, minInt(len(leases)*4, policy.MaxTransitions)),
	}, nil
}

// GatewayDown reports whether a FaultKillGateway outage is currently active.
func (m *RescheduleMachine) GatewayDown() bool {
	return m.gatewayDown
}

// LeaseSnapshot returns a value copy of stageIndex's current lease.
func (m *RescheduleMachine) LeaseSnapshot(stageIndex int) (StageLease, error) {
	if stageIndex < 0 || stageIndex >= len(m.leases) {
		return StageLease{}, ErrInvalidStage
	}
	return m.leases[stageIndex], nil
}

// History returns a defensive copy of all recorded transition events.
func (m *RescheduleMachine) History() []RescheduleEvent {
	out := make([]RescheduleEvent, len(m.history))
	copy(out, m.history)
	return out
}

// AdvanceTime advances the monotonic clock and expires any active/reassigned
// leases whose ExpiresAtMS <= nowMS.
func (m *RescheduleMachine) AdvanceTime(nowMS int64) (int, error) {
	if nowMS < m.nowMS {
		return 0, ErrNonMonotonicTime
	}
	m.nowMS = nowMS
	expired := 0
	for i := range m.leases {
		l := &m.leases[i]
		if (l.State == LeaseActive || l.State == LeaseReassigned) && nowMS >= l.ExpiresAtMS {
			prev := l.State
			l.State = LeaseExpired
			l.LastFault = FaultLeaseExpired
			if err := m.record(nowMS, i, l.PeerID, l.Epoch, prev, l.State, FaultLeaseExpired, "lease deadline elapsed"); err != nil {
				return expired, err
			}
			expired++
		}
	}
	return expired, nil
}

// InjectFault applies one of the 6 fault kinds with strict role alignment.
// FaultKillGateway marks the control plane unavailable; stage-scoped faults
// cancel or expire the targeted stage lease so stale commits fail closed.
func (m *RescheduleMachine) InjectFault(stageIndex int, kind FaultKind, nowMS int64, reason string) (RescheduleEvent, error) {
	if nowMS < m.nowMS {
		return RescheduleEvent{}, ErrNonMonotonicTime
	}
	if err := validateText(reason); err != nil {
		return RescheduleEvent{}, err
	}
	if !validFaultKind(kind) {
		return RescheduleEvent{}, ErrInvalidFault
	}
	if kind == FaultKillGateway {
		m.nowMS = nowMS
		m.gatewayDown = true
		if err := m.record(nowMS, -1, m.gatewayPeerID, 0, "", LeaseCancelled, kind, reason); err != nil {
			return RescheduleEvent{}, err
		}
		return m.history[len(m.history)-1], nil
	}
	if stageIndex < 0 || stageIndex >= len(m.leases) {
		return RescheduleEvent{}, ErrInvalidStage
	}
	l := &m.leases[stageIndex]
	switch kind {
	case FaultKillHead:
		if l.Role != RoleHead {
			return RescheduleEvent{}, fmt.Errorf("%w: fault requires head stage", ErrInvalidFault)
		}
	case FaultKillMiddle:
		if l.Role != RoleMiddle {
			return RescheduleEvent{}, fmt.Errorf("%w: fault requires middle stage", ErrInvalidFault)
		}
	case FaultKillTail:
		if l.Role != RoleTail {
			return RescheduleEvent{}, fmt.Errorf("%w: fault requires tail stage", ErrInvalidFault)
		}
	}
	if l.State != LeaseActive && l.State != LeaseReassigned {
		return RescheduleEvent{}, fmt.Errorf("%w: cannot fault lease in state %s", ErrInvalidState, l.State)
	}
	m.nowMS = nowMS
	prev := l.State
	l.LastFault = kind
	if kind == FaultLeaseExpired {
		l.State = LeaseExpired
	} else {
		l.State = LeaseCancelled
	}
	if err := m.record(nowMS, stageIndex, l.PeerID, l.Epoch, prev, l.State, kind, reason); err != nil {
		return RescheduleEvent{}, err
	}
	return m.history[len(m.history)-1], nil
}

// RestoreGateway brings the control plane back online so rescheduling can proceed.
func (m *RescheduleMachine) RestoreGateway(nowMS int64, reason string) error {
	if nowMS < m.nowMS {
		return ErrNonMonotonicTime
	}
	if err := validateText(reason); err != nil {
		return err
	}
	if !m.gatewayDown {
		return fmt.Errorf("%w: gateway already available", ErrInvalidState)
	}
	m.nowMS = nowMS
	m.gatewayDown = false
	return m.record(nowMS, -1, m.gatewayPeerID, 0, LeaseCancelled, LeaseActive, "", reason)
}

// BeginReschedule transitions a cancelled or expired stage into rescheduling.
// Returns ErrRetryExhausted (and marks LeaseFailed) when MaxRetries is exceeded.
func (m *RescheduleMachine) BeginReschedule(stageIndex int, nowMS int64) (StageLease, error) {
	if nowMS < m.nowMS {
		return StageLease{}, ErrNonMonotonicTime
	}
	if m.gatewayDown {
		return StageLease{}, ErrGatewayUnavailable
	}
	if stageIndex < 0 || stageIndex >= len(m.leases) {
		return StageLease{}, ErrInvalidStage
	}
	l := &m.leases[stageIndex]
	if l.State != LeaseCancelled && l.State != LeaseExpired {
		return StageLease{}, fmt.Errorf("%w: stage must be cancelled or expired", ErrInvalidState)
	}
	m.nowMS = nowMS
	prev := l.State
	if l.Retries >= m.policy.MaxRetries {
		l.State = LeaseFailed
		_ = m.record(nowMS, stageIndex, l.PeerID, l.Epoch, prev, LeaseFailed, l.LastFault, "retry budget exhausted")
		return *l, ErrRetryExhausted
	}
	l.Retries++
	l.State = LeaseRescheduling
	if err := m.record(nowMS, stageIndex, l.PeerID, l.Epoch, prev, l.State, l.LastFault, "reschedule requested"); err != nil {
		return StageLease{}, err
	}
	return *l, nil
}

// ReassignStage assigns a replacement peer with a strictly incremented epoch.
func (m *RescheduleMachine) ReassignStage(stageIndex int, newPeerID string, nowMS int64) (StageLease, error) {
	if nowMS < m.nowMS {
		return StageLease{}, ErrNonMonotonicTime
	}
	if m.gatewayDown {
		return StageLease{}, ErrGatewayUnavailable
	}
	if stageIndex < 0 || stageIndex >= len(m.leases) {
		return StageLease{}, ErrInvalidStage
	}
	if err := validateID(newPeerID); err != nil {
		return StageLease{}, err
	}
	if newPeerID == m.gatewayPeerID {
		return StageLease{}, fmt.Errorf("%w: gateway cannot host stage", ErrDuplicatePeer)
	}
	for i, other := range m.leases {
		if i != stageIndex && other.PeerID == newPeerID && (other.State == LeaseActive || other.State == LeaseReassigned || other.State == LeaseCompleted) {
			return StageLease{}, fmt.Errorf("%w: replacement peer busy on stage %d", ErrDuplicatePeer, i)
		}
	}
	l := &m.leases[stageIndex]
	if l.State != LeaseRescheduling {
		return StageLease{}, fmt.Errorf("%w: stage not in rescheduling state", ErrInvalidState)
	}
	m.nowMS = nowMS
	prev := l.State
	l.PeerID = newPeerID
	l.Epoch++
	l.IssuedAtMS = nowMS
	l.ExpiresAtMS = nowMS + m.policy.LeaseTTLMS
	l.State = LeaseReassigned
	if err := m.record(nowMS, stageIndex, newPeerID, l.Epoch, prev, l.State, "", "stage reassigned with new epoch"); err != nil {
		return StageLease{}, err
	}
	return *l, nil
}

// CommitStage marks a stage complete only if peer, epoch, deadline, and control
// plane are all valid (rejects stale/replayed/expired execution).
func (m *RescheduleMachine) CommitStage(stageIndex int, peerID string, epoch uint64, nowMS int64) (StageLease, error) {
	if nowMS < m.nowMS {
		return StageLease{}, ErrNonMonotonicTime
	}
	if m.gatewayDown {
		return StageLease{}, ErrGatewayUnavailable
	}
	if stageIndex < 0 || stageIndex >= len(m.leases) {
		return StageLease{}, ErrInvalidStage
	}
	l := &m.leases[stageIndex]
	if epoch != l.Epoch || peerID != l.PeerID {
		return StageLease{}, ErrStaleEpoch
	}
	if l.State != LeaseActive && l.State != LeaseReassigned {
		return StageLease{}, fmt.Errorf("%w: cannot commit lease in state %s", ErrInvalidState, l.State)
	}
	if nowMS >= l.ExpiresAtMS {
		prev := l.State
		l.State = LeaseExpired
		l.LastFault = FaultLeaseExpired
		_ = m.record(nowMS, stageIndex, l.PeerID, l.Epoch, prev, LeaseExpired, FaultLeaseExpired, "expired on commit")
		return StageLease{}, ErrLeaseExpired
	}
	m.nowMS = nowMS
	prev := l.State
	l.State = LeaseCompleted
	if err := m.record(nowMS, stageIndex, l.PeerID, l.Epoch, prev, l.State, "", "stage committed"); err != nil {
		return StageLease{}, err
	}
	return *l, nil
}

func (m *RescheduleMachine) record(atMS int64, stageIndex int, peerID string, epoch uint64, from, to LeaseState, fault FaultKind, reason string) error {
	if len(m.history) >= m.policy.MaxTransitions {
		return ErrTransitionLimit
	}
	m.history = append(m.history, RescheduleEvent{
		Seq:        len(m.history) + 1,
		AtMS:       atMS,
		StageIndex: stageIndex,
		PeerID:     peerID,
		Epoch:      epoch,
		FromState:  from,
		ToState:    to,
		Fault:      fault,
		Reason:     reason,
	})
	return nil
}

// RuntimeProvenance records exact model/runtime/compiler metadata for parity runs.
type RuntimeProvenance struct {
	ModelName       string
	ModelSHA256     string
	RuntimeVersion  string
	CompilerVersion string
	Backend         string
	DType           string
}

// ParityTolerance defines numeric L1/Linf and token match tolerances.
type ParityTolerance struct {
	MaxL1                float64
	MaxMeanL1            float64
	MaxLInf              float64
	RequireExactTokens   bool
	MaxTokenMismatchRate float64
	MaxVectorLen         int
}

// DefaultParityTolerance returns conservative fp16/bf16-class default bounds.
func DefaultParityTolerance() ParityTolerance {
	return ParityTolerance{
		MaxL1:                1e-2,
		MaxMeanL1:            1e-4,
		MaxLInf:              1e-3,
		RequireExactTokens:   true,
		MaxTokenMismatchRate: 0,
		MaxVectorLen:         DefaultParityVectorLimit,
	}
}

// ParityRecord binds a distributed run's logits/tokens to a single-machine baseline.
type ParityRecord struct {
	PlanID            string
	Baseline          RuntimeProvenance
	Distributed       RuntimeProvenance
	BaselineTokens    []int32
	DistributedTokens []int32
	BaselineLogits    []float64
	DistributedLogits []float64
	Tolerance         ParityTolerance
	MeasuredAtMS      int64
}

// ParityResult reports computed L1, MeanL1, Linf, token parity, and digest.
type ParityResult struct {
	L1                float64
	MeanL1            float64
	LInf              float64
	TokenMismatches   int
	TokenMismatchRate float64
	ExactTokens       bool
	WithinTolerance   bool
	Digest            string
}

// EvaluateParity verifies L1, MeanL1, Linf, and token parity against the baseline.
func EvaluateParity(rec ParityRecord) (ParityResult, error) {
	if err := validateID(rec.PlanID); err != nil {
		return ParityResult{}, err
	}
	if rec.MeasuredAtMS < 0 {
		return ParityResult{}, ErrNonMonotonicTime
	}
	if err := validateProvenance(rec.Baseline); err != nil {
		return ParityResult{}, err
	}
	if err := validateProvenance(rec.Distributed); err != nil {
		return ParityResult{}, err
	}
	if subtle.ConstantTimeCompare([]byte(rec.Baseline.ModelSHA256), []byte(rec.Distributed.ModelSHA256)) != 1 {
		return ParityResult{}, fmt.Errorf("%w: model sha256 mismatch", ErrInvalidProvenance)
	}
	tol := rec.Tolerance
	if tol.MaxVectorLen <= 0 || tol.MaxVectorLen > MaxParityVectorLimit {
		return ParityResult{}, fmt.Errorf("%w: invalid max vector len", ErrInvalidParity)
	}
	if badNonNeg(tol.MaxL1) || badNonNeg(tol.MaxMeanL1) || badNonNeg(tol.MaxLInf) || badNonNeg(tol.MaxTokenMismatchRate) || tol.MaxTokenMismatchRate > 1.0 {
		return ParityResult{}, fmt.Errorf("%w: invalid tolerance threshold", ErrInvalidParity)
	}
	if len(rec.BaselineTokens) == 0 || len(rec.BaselineTokens) != len(rec.DistributedTokens) || len(rec.BaselineTokens) > tol.MaxVectorLen {
		return ParityResult{}, fmt.Errorf("%w: invalid token slice lengths", ErrInvalidParity)
	}
	if len(rec.BaselineLogits) == 0 || len(rec.BaselineLogits) != len(rec.DistributedLogits) || len(rec.BaselineLogits) > tol.MaxVectorLen {
		return ParityResult{}, fmt.Errorf("%w: invalid logit slice lengths", ErrInvalidParity)
	}

	var l1, lInf float64
	for i := range rec.BaselineLogits {
		a := rec.BaselineLogits[i]
		b := rec.DistributedLogits[i]
		if math.IsNaN(a) || math.IsInf(a, 0) || math.IsNaN(b) || math.IsInf(b, 0) {
			return ParityResult{}, fmt.Errorf("%w: non-finite logit at index %d", ErrInvalidParity, i)
		}
		d := math.Abs(a - b)
		if math.IsNaN(d) || math.IsInf(d, 0) {
			return ParityResult{}, fmt.Errorf("%w: non-finite logit delta", ErrInvalidParity)
		}
		l1 += d
		if math.IsInf(l1, 0) {
			return ParityResult{}, fmt.Errorf("%w: L1 overflow", ErrInvalidParity)
		}
		if d > lInf {
			lInf = d
		}
	}
	meanL1 := l1 / float64(len(rec.BaselineLogits))

	mismatches := 0
	for i := range rec.BaselineTokens {
		if rec.BaselineTokens[i] != rec.DistributedTokens[i] {
			mismatches++
		}
	}
	mismatchRate := float64(mismatches) / float64(len(rec.BaselineTokens))
	exact := mismatches == 0

	within := l1 <= tol.MaxL1 && meanL1 <= tol.MaxMeanL1 && lInf <= tol.MaxLInf
	if tol.RequireExactTokens {
		within = within && exact
	} else {
		within = within && mismatchRate <= tol.MaxTokenMismatchRate
	}

	digest := computeParityDigest(rec, l1, meanL1, lInf, mismatches, exact, within)
	res := ParityResult{
		L1:                l1,
		MeanL1:            meanL1,
		LInf:              lInf,
		TokenMismatches:   mismatches,
		TokenMismatchRate: mismatchRate,
		ExactTokens:       exact,
		WithinTolerance:   within,
		Digest:            digest,
	}
	if !within {
		return res, ErrToleranceExceeded
	}
	return res, nil
}

func computeParityDigest(rec ParityRecord, l1, meanL1, lInf float64, mismatches int, exact, within bool) string {
	h := sha256.New()
	writeLP(h, parityDigestDomain)
	writeLP(h, rec.PlanID)
	writeI64(h, rec.MeasuredAtMS)
	writeProv(h, rec.Baseline)
	writeProv(h, rec.Distributed)
	writeF64(h, l1)
	writeF64(h, meanL1)
	writeF64(h, lInf)
	writeI64(h, int64(mismatches))
	writeBool(h, exact)
	writeBool(h, within)
	writeI64(h, int64(len(rec.BaselineTokens)))
	for i := range rec.BaselineTokens {
		writeI64(h, int64(rec.BaselineTokens[i]))
		writeI64(h, int64(rec.DistributedTokens[i]))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func writeProv(h interface{ Write([]byte) (int, error) }, p RuntimeProvenance) {
	writeLP(h, p.ModelName)
	writeLP(h, p.ModelSHA256)
	writeLP(h, p.RuntimeVersion)
	writeLP(h, p.CompilerVersion)
	writeLP(h, p.Backend)
	writeLP(h, p.DType)
}

func validateProvenance(p RuntimeProvenance) error {
	if err := validateText(p.ModelName); err != nil {
		return ErrInvalidProvenance
	}
	if err := validateSHA256Hex(p.ModelSHA256); err != nil {
		return ErrInvalidProvenance
	}
	for _, field := range []string{p.RuntimeVersion, p.CompilerVersion, p.Backend, p.DType} {
		if err := validateText(field); err != nil {
			return ErrInvalidProvenance
		}
	}
	return nil
}

func validFaultKind(k FaultKind) bool {
	switch k {
	case FaultKillHead, FaultKillMiddle, FaultKillTail, FaultKillGateway, FaultKillLink, FaultLeaseExpired:
		return true
	default:
		return false
	}
}

func validateID(s string) error {
	if len(s) == 0 || len(s) > MaxIDLen {
		return ErrInvalidID
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == ':'
		if !ok {
			return ErrInvalidID
		}
	}
	return nil
}

func validateText(s string) error {
	trimmed := strings.TrimSpace(s)
	if len(trimmed) == 0 || len(s) > MaxTextLen {
		return ErrInvalidID
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return ErrInvalidID
		}
	}
	return nil
}

func validateSHA256Hex(s string) error {
	if len(s) != 64 {
		return ErrInvalidDigest
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return ErrInvalidDigest
		}
	}
	return nil
}

func badNonNeg(v float64) bool {
	return math.IsNaN(v) || math.IsInf(v, 0) || v < 0
}

func writeLP(h interface{ Write([]byte) (int, error) }, s string) {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(s)))
	_, _ = h.Write(lenBuf[:])
	_, _ = h.Write([]byte(s))
}

func writeI64(h interface{ Write([]byte) (int, error) }, v int64) {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(v))
	_, _ = h.Write(buf[:])
}

func writeF64(h interface{ Write([]byte) (int, error) }, v float64) {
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

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
