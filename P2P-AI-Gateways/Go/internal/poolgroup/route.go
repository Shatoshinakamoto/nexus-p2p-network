// =============================================================================
// File: P2P-AI-Gateways/Go/internal/poolgroup/route.go
// Purpose: NSR-22 pure-code routing contract for pooled small devices:
//          deterministic nexus-slice group selection, multi-stage (>2 hops)
//          pipeline topology validation for generalizing head_driver beyond
//          two stages, and monotonic bounded streaming frame validation with
//          netstring wire framing.
//
// Capability contract:
//   - needs: Go standard library only (errors, fmt, math, sort, strconv,
//            strings, unicode/utf8)
//   - fails: ErrInvalidRouteRequest, ErrNoEligibleGroup, ErrInvalidPipeline,
//            ErrInvalidStreamFrame
//   - provide: LaneNexusSlice, RouteRequest, RouteRejection, RouteDecision,
//              PlanGroupRoute, StageHop, StagePipeline, BuildStagePipeline,
//              StreamChunk, ValidateStreamChunk, EncodeStreamFrame
//
// Security:
//   - CWE-20 / CWE-117: closed engine-lane allow-list, printable ASCII IDs,
//     valid UTF-8 streaming payloads, no control-character injection.
//   - CWE-400: bounded group batches, stage counts, and stream frame sizes.
//   - CWE-863: enforces lowest-member trust and refuses mixed-trust private
//     requests as well as departed/unhealthy groups (NSR-23 / NSR-26).
//   - CWE-345: monotonic gap-free streaming sequence checks prevent dropped,
//     reordered, or duplicated token chunks.
//   - gosec G115 safe: wire framing uses netstring lengths via strconv.Itoa
//     and strconv.FormatUint with zero int-to-unsigned casts.
// =============================================================================

package poolgroup

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	// LaneNexusSlice is the engine lane used to route chat requests to pooled groups (NSR-22).
	LaneNexusSlice = "nexus-slice"
	// MaxRouteGroups bounds pool groups evaluated in one routing decision (CWE-400).
	MaxRouteGroups = 256
	// MaxStreamChunkBytes is the default hard ceiling on one streamed token chunk (CWE-400).
	MaxStreamChunkBytes = 16 * 1024
)

var (
	// ErrInvalidRouteRequest indicates invalid model, trust, lane, or batch bounds.
	ErrInvalidRouteRequest = errors.New("poolgroup: invalid route request")
	// ErrNoEligibleGroup indicates no healthy, trust-compatible pool group matched.
	ErrNoEligibleGroup = errors.New("poolgroup: no eligible pool group")
	// ErrInvalidPipeline indicates a group cannot form a contiguous >=2-stage pipeline.
	ErrInvalidPipeline = errors.New("poolgroup: invalid multi-stage pipeline")
	// ErrInvalidStreamFrame indicates out-of-order, oversized, or malformed stream chunks.
	ErrInvalidStreamFrame = errors.New("poolgroup: invalid stream frame")
)

// RouteRequest describes a normal chat request seeking a nexus-slice pool group (NSR-22).
type RouteRequest struct {
	RequestID string
	Model     string
	Lane      string // defaults to LaneNexusSlice when empty
	NeedTrust TrustLevel
	Stream    bool
}

// RouteRejection records why a specific pool group was skipped.
type RouteRejection struct {
	GroupID string
	Reason  string
}

// RouteDecision describes the selected pool group and validated stage pipeline.
type RouteDecision struct {
	RequestID  string
	GroupID    string
	Model      string
	Lane       string
	HeadPeerID string
	TailPeerID string
	StageCount int
	Tier       string
	Stream     bool
	Pipeline   StagePipeline
	Rejections []RouteRejection
}

// StageHop describes one ordered stage executed from head to tail.
type StageHop struct {
	Index      int
	PeerID     string
	LayerStart int
	LayerEnd   int
	IsHead     bool
	IsTail     bool
}

// StagePipeline generalizes head_driver routing to 2..MaxGroupMembers contiguous stages.
type StagePipeline struct {
	GroupID     string
	Model       string
	TotalLayers int
	HeadPeerID  string
	TailPeerID  string
	Hops        []StageHop
}

// StreamChunk represents one ordered streamed token chunk emitted by a pool head.
type StreamChunk struct {
	GroupID string
	Seq     uint64
	Payload string
	Done    bool
}

func validatePipelineMembers(g PoolGroup) ([]StageHop, error) {
	if !validID(g.ID, false) || !validID(g.Model, true) {
		return nil, fmt.Errorf("%w: invalid group id or model", ErrInvalidPipeline)
	}
	if !g.Healthy || g.NeedsReplan {
		return nil, fmt.Errorf("%w: group %q is unhealthy or needs replan", ErrInvalidPipeline, g.ID)
	}
	if g.TotalLayers <= 0 || g.TotalLayers > MaxTotalLayers {
		return nil, fmt.Errorf("%w: invalid total layers %d", ErrInvalidPipeline, g.TotalLayers)
	}
	if len(g.Members) < 2 || len(g.Members) > MaxGroupMembers {
		return nil, fmt.Errorf("%w: pipeline requires 2..%d members, got %d", ErrInvalidPipeline, MaxGroupMembers, len(g.Members))
	}

	sorted := make([]Member, len(g.Members))
	copy(sorted, g.Members)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].LayerStart != sorted[j].LayerStart {
			return sorted[i].LayerStart < sorted[j].LayerStart
		}
		return sorted[i].PeerID < sorted[j].PeerID
	})

	seen := make(map[string]struct{}, len(sorted))
	hops := make([]StageHop, len(sorted))
	cursor := 0
	for i, m := range sorted {
		if !validID(m.PeerID, false) || !m.Healthy {
			return nil, fmt.Errorf("%w: invalid or unhealthy stage member %q", ErrInvalidPipeline, m.PeerID)
		}
		if _, dup := seen[m.PeerID]; dup {
			return nil, fmt.Errorf("%w: duplicate stage member %q", ErrInvalidPipeline, m.PeerID)
		}
		seen[m.PeerID] = struct{}{}
		if m.LayerStart != cursor || m.LayerEnd <= m.LayerStart || m.LayerEnd > g.TotalLayers {
			return nil, fmt.Errorf("%w: non-contiguous layer range for %q at %d", ErrInvalidPipeline, m.PeerID, cursor)
		}
		cursor = m.LayerEnd
		hops[i] = StageHop{
			Index:      i,
			PeerID:     m.PeerID,
			LayerStart: m.LayerStart,
			LayerEnd:   m.LayerEnd,
			IsHead:     i == 0,
			IsTail:     i == len(sorted)-1,
		}
	}
	if cursor != g.TotalLayers {
		return nil, fmt.Errorf("%w: covered %d of %d layers", ErrInvalidPipeline, cursor, g.TotalLayers)
	}
	return hops, nil
}

// BuildStagePipeline validates and returns the ordered multi-stage execution hops
// for a healthy PoolGroup, generalizing routing beyond fixed 2-stage plans (NSR-22).
func BuildStagePipeline(g PoolGroup) (StagePipeline, error) {
	hops, err := validatePipelineMembers(g)
	if err != nil {
		return StagePipeline{}, err
	}
	return StagePipeline{
		GroupID:     g.ID,
		Model:       g.Model,
		TotalLayers: g.TotalLayers,
		HeadPeerID:  hops[0].PeerID,
		TailPeerID:  hops[len(hops)-1].PeerID,
		Hops:        hops,
	}, nil
}

// PlanGroupRoute selects one eligible PoolGroup for a chat request on the
// nexus-slice lane with deterministic tie-breaking and fail-closed trust/health
// filtering (NSR-22, NSR-23, NSR-26). Inputs are never mutated.
func PlanGroupRoute(groups []PoolGroup, req RouteRequest) (RouteDecision, error) {
	if !validID(req.RequestID, false) || !validID(req.Model, true) || !validTrust(req.NeedTrust) {
		return RouteDecision{}, fmt.Errorf("%w: invalid request id, model, or trust", ErrInvalidRouteRequest)
	}
	lane := strings.TrimSpace(req.Lane)
	if lane == "" {
		lane = LaneNexusSlice
	}
	if lane != LaneNexusSlice {
		return RouteDecision{}, fmt.Errorf("%w: unsupported lane %q", ErrInvalidRouteRequest, lane)
	}
	if len(groups) == 0 || len(groups) > MaxRouteGroups {
		return RouteDecision{}, fmt.Errorf("%w: group count out of 1..%d", ErrInvalidRouteRequest, MaxRouteGroups)
	}

	type candidate struct {
		group    PoolGroup
		pipeline StagePipeline
	}
	var eligible []candidate
	var rejections []RouteRejection
	seenGroups := make(map[string]struct{}, len(groups))

	for _, g := range groups {
		if !validID(g.ID, false) {
			return RouteDecision{}, fmt.Errorf("%w: invalid group id in candidate list", ErrInvalidRouteRequest)
		}
		if _, dup := seenGroups[g.ID]; dup {
			return RouteDecision{}, fmt.Errorf("%w: duplicate group id %q", ErrInvalidRouteRequest, g.ID)
		}
		seenGroups[g.ID] = struct{}{}

		if g.Model != req.Model {
			rejections = append(rejections, RouteRejection{GroupID: g.ID, Reason: "model_mismatch"})
			continue
		}
		if !g.Healthy || g.NeedsReplan {
			rejections = append(rejections, RouteRejection{GroupID: g.ID, Reason: "group_unhealthy_or_replan"})
			continue
		}
		if !g.EligibleForTrust(req.NeedTrust) {
			reason := "trust_insufficient"
			if req.NeedTrust == TrustPrivate && g.MixedTrust {
				reason = "mixed_trust_private_denied"
			}
			rejections = append(rejections, RouteRejection{GroupID: g.ID, Reason: reason})
			continue
		}
		if g.MaxConcurrency <= 0 {
			rejections = append(rejections, RouteRejection{GroupID: g.ID, Reason: "no_concurrency"})
			continue
		}
		pipe, err := BuildStagePipeline(g)
		if err != nil {
			rejections = append(rejections, RouteRejection{GroupID: g.ID, Reason: "invalid_pipeline"})
			continue
		}
		eligible = append(eligible, candidate{group: g, pipeline: pipe})
	}

	sort.Slice(rejections, func(i, j int) bool {
		if rejections[i].GroupID != rejections[j].GroupID {
			return rejections[i].GroupID < rejections[j].GroupID
		}
		return rejections[i].Reason < rejections[j].Reason
	})

	if len(eligible) == 0 {
		return RouteDecision{
			RequestID:  req.RequestID,
			Model:      req.Model,
			Lane:       lane,
			Stream:     req.Stream,
			Rejections: rejections,
		}, ErrNoEligibleGroup
	}

	sort.Slice(eligible, func(i, j int) bool {
		a, b := eligible[i].group, eligible[j].group
		if a.MeasuredTPS != b.MeasuredTPS {
			return a.MeasuredTPS > b.MeasuredTPS
		}
		if a.MaxConcurrency != b.MaxConcurrency {
			return a.MaxConcurrency > b.MaxConcurrency
		}
		if a.SumVRAMGB != b.SumVRAMGB {
			return a.SumVRAMGB > b.SumVRAMGB
		}
		return a.ID < b.ID
	})

	best := eligible[0]
	return RouteDecision{
		RequestID:  req.RequestID,
		GroupID:    best.group.ID,
		Model:      best.group.Model,
		Lane:       lane,
		HeadPeerID: best.pipeline.HeadPeerID,
		TailPeerID: best.pipeline.TailPeerID,
		StageCount: len(best.pipeline.Hops),
		Tier:       best.group.Tier,
		Stream:     req.Stream,
		Pipeline:   best.pipeline,
		Rejections: rejections,
	}, nil
}

// ValidateStreamChunk checks monotonic sequence numbering, UTF-8 validity,
// non-empty intermediate chunks, and byte caps for streamed pool-group replies.
func ValidateStreamChunk(expectedSeq uint64, chunk StreamChunk, maxBytes int) error {
	if maxBytes <= 0 || maxBytes > MaxStreamChunkBytes {
		return fmt.Errorf("%w: maxBytes=%d out of 1..%d", ErrInvalidStreamFrame, maxBytes, MaxStreamChunkBytes)
	}
	if !validID(chunk.GroupID, false) {
		return fmt.Errorf("%w: invalid group id", ErrInvalidStreamFrame)
	}
	if chunk.Seq != expectedSeq {
		return fmt.Errorf("%w: expected seq %d, got %d", ErrInvalidStreamFrame, expectedSeq, chunk.Seq)
	}
	if len(chunk.Payload) > maxBytes {
		return fmt.Errorf("%w: payload exceeds %d bytes", ErrInvalidStreamFrame, maxBytes)
	}
	if !utf8.ValidString(chunk.Payload) {
		return fmt.Errorf("%w: payload is not valid UTF-8", ErrInvalidStreamFrame)
	}
	if !chunk.Done && chunk.Payload == "" {
		return fmt.Errorf("%w: non-terminal chunk payload cannot be empty", ErrInvalidStreamFrame)
	}
	return nil
}

func netstring(s string) string {
	return strconv.Itoa(len(s)) + ":" + s + ","
}

// EncodeStreamFrame validates chunk and returns a deterministic netstring-framed
// representation safe for bounded relay transports without integer-width casts.
func EncodeStreamFrame(expectedSeq uint64, chunk StreamChunk, maxBytes int) (string, error) {
	if err := ValidateStreamChunk(expectedSeq, chunk, maxBytes); err != nil {
		return "", err
	}
	done := "0"
	if chunk.Done {
		done = "1"
	}
	var b strings.Builder
	b.WriteString(netstring("NSR22-STREAM-V1"))
	b.WriteString(netstring(chunk.GroupID))
	b.WriteString(netstring(strconv.FormatUint(chunk.Seq, 10)))
	b.WriteString(netstring(done))
	b.WriteString(netstring(chunk.Payload))
	return b.String(), nil
}
