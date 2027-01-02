// =============================================================================
// File: P2P-AI-Gateways/Go/internal/cpuroute/cpuroute.go
// Purpose: CPU inference node capability and admission planner (PRC-C-03,
//          R-006). Reserves at least 1 host CPU core (CCR-1) and at least
//          1 GiB free OS RAM (FLM-05) on every admission, and honestly
//          distinguishes the ollama-cpu lane from the dedicated native-cpu lane.
//
// Capability contract:
//   - needs: Go standard library only (errors, fmt, math, sort, strings)
//   - fails: ErrInvalidPolicy, ErrInvalidNode, ErrInvalidRequest,
//            ErrNoAdmissibleNode
//   - provide: Lane, LaneOllamaCPU, LaneNativeCPU, AdmissionPolicy,
//              DefaultAdmissionPolicy, ValidatePolicy, NodeCapabilities,
//              ValidateNode, JobRequest, Rejection, Decision, PlanAdmission
//
// Security:
//   - CWE-20 / CWE-400: validates closed lane allow-lists, bounded ASCII node
//     and model identifiers, finite CPU utilization percentages, non-overflowing
//     core/RAM ceilings, duplicate node IDs, and node slice caps.
//   - CCR-1 / FLM-05: admission policy cannot lower ReservedCores below 1 or
//     ReservedRAMMiB below 1024 MiB (1 GiB), preventing host/foreground starvation.
//   - Honest capability labeling (PRC-C-03 / brainstorm 04): refuses to route
//     to native-cpu unless NativeCPUReady and (by default) NativeParityVerified
//     are explicitly true, never conflating ollama-cpu with native-cpu.
// =============================================================================

package cpuroute

import (
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
)

// Lane identifies the CPU execution backend without conflating Ollama and native runtimes.
type Lane string

const (
	// LaneOllamaCPU routes inference to a peer running Ollama on CPU.
	LaneOllamaCPU Lane = "ollama-cpu"
	// LaneNativeCPU routes inference to a dedicated native CPU backend.
	LaneNativeCPU Lane = "native-cpu"

	// MinReservedCores enforces CCR-1 foreground responsiveness headroom.
	MinReservedCores = 1
	// MinReservedRAMMiB enforces FLM-05 host memory headroom (1 GiB).
	MinReservedRAMMiB uint64 = 1024

	// MaxAllowedCores caps reported CPU cores per node (CWE-20 / CWE-400).
	MaxAllowedCores = 4096
	// MaxAllowedRAMMiB caps reported RAM per node at 16 TiB (CWE-20 / CWE-400).
	MaxAllowedRAMMiB uint64 = 16 * 1024 * 1024
	// MaxAllowedConcurrent caps per-node concurrent CPU jobs (CWE-400).
	MaxAllowedConcurrent = 256
	// MaxNodes caps nodes inspected in a single admission call (CWE-400).
	MaxNodes = 1024
	// MaxModelsPerNode caps advertised model entries per node (CWE-400).
	MaxModelsPerNode = 256
	// MaxIDLen caps node and model identifier length (CWE-20).
	MaxIDLen = 128

	// Honest labels surfaced in logs and telemetry.
	LabelOllamaCPU = "ollama_cpu_lane"
	LabelNativeCPU = "dedicated_native_cpu_lane"
)

var (
	// ErrInvalidPolicy is returned when AdmissionPolicy violates safety floors or bounds.
	ErrInvalidPolicy = errors.New("cpuroute: invalid admission policy")
	// ErrInvalidNode is returned when NodeCapabilities are malformed or duplicated.
	ErrInvalidNode = errors.New("cpuroute: invalid node capabilities")
	// ErrInvalidRequest is returned when JobRequest fields are invalid.
	ErrInvalidRequest = errors.New("cpuroute: invalid job request")
	// ErrNoAdmissibleNode is returned when no node satisfies lane and headroom rules.
	ErrNoAdmissibleNode = errors.New("cpuroute: no admissible cpu node")
)

// AdmissionPolicy configures host headroom and backend lane admission rules.
type AdmissionPolicy struct {
	ReservedCores         int
	ReservedRAMMiB        uint64
	AllowOllamaCPU        bool
	AllowNativeCPU        bool
	RequireNativeVerified bool
	MaxUtilPercent        float64
}

// DefaultAdmissionPolicy enforces CCR-1 (>=1 core), FLM-05 (>=1 GiB free RAM),
// and requires native-cpu parity verification before advertising native routing.
func DefaultAdmissionPolicy() AdmissionPolicy {
	return AdmissionPolicy{
		ReservedCores:         MinReservedCores,
		ReservedRAMMiB:        MinReservedRAMMiB,
		AllowOllamaCPU:        true,
		AllowNativeCPU:        true,
		RequireNativeVerified: true,
		MaxUtilPercent:        90.0,
	}
}

// NodeCapabilities captures one peer's reported CPU/RAM headroom and available lanes.
type NodeCapabilities struct {
	NodeID               string
	TotalCores           int
	BusyCores            int
	TotalRAMMiB          uint64
	FreeRAMMiB           uint64
	CPUUtilPercent       float64
	ActiveJobs           int
	MaxConcurrent        int
	Healthy              bool
	OllamaCPUReady       bool
	NativeCPUReady       bool
	NativeParityVerified bool
	Models               []string
}

// JobRequest describes the resource demand and lane preference of one CPU job.
type JobRequest struct {
	Model          string
	RequiredCores  int
	RequiredRAMMiB uint64
	PreferredLane  Lane
	AllowFallback  bool
}

// Rejection records why a specific node (and optionally lane) was excluded.
type Rejection struct {
	NodeID string
	Lane   Lane
	Reason string
}

// Decision reports the admitted node/lane or structured rejections on refusal.
type Decision struct {
	Admitted             bool
	NodeID               string
	Lane                 Lane
	FallbackUsed         bool
	UsableCores          int
	UsableRAMMiB         uint64
	RemainingCoresAfter  int
	RemainingRAMAfterMiB uint64
	Reason               string
	HonestLabel          string
	Rejections           []Rejection
}

func validIdent(raw string) bool {
	if len(raw) == 0 || len(raw) > MaxIDLen {
		return false
	}
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		if b <= 0x20 || b >= 0x7f {
			return false
		}
	}
	return true
}

func validLane(l Lane) bool {
	return l == LaneOllamaCPU || l == LaneNativeCPU
}

// ValidatePolicy ensures CCR-1 core reservation and FLM-05 RAM reservation cannot be bypassed.
// Security: fails closed when reserved headroom drops below standing minimums (CWE-400).
func ValidatePolicy(p AdmissionPolicy) error {
	if p.ReservedCores < MinReservedCores || p.ReservedCores > MaxAllowedCores {
		return fmt.Errorf("%w: ReservedCores=%d must be in [%d,%d] (CCR-1)", ErrInvalidPolicy, p.ReservedCores, MinReservedCores, MaxAllowedCores)
	}
	if p.ReservedRAMMiB < MinReservedRAMMiB || p.ReservedRAMMiB > MaxAllowedRAMMiB {
		return fmt.Errorf("%w: ReservedRAMMiB=%d must be in [%d,%d] (FLM-05)", ErrInvalidPolicy, p.ReservedRAMMiB, MinReservedRAMMiB, MaxAllowedRAMMiB)
	}
	if !p.AllowOllamaCPU && !p.AllowNativeCPU {
		return fmt.Errorf("%w: at least one CPU lane must be enabled", ErrInvalidPolicy)
	}
	if math.IsNaN(p.MaxUtilPercent) || math.IsInf(p.MaxUtilPercent, 0) || p.MaxUtilPercent <= 0 || p.MaxUtilPercent > 100 {
		return fmt.Errorf("%w: MaxUtilPercent=%g out of (0,100]", ErrInvalidPolicy, p.MaxUtilPercent)
	}
	return nil
}

// ValidateNode checks one node's capability record for consistency and safe bounds.
func ValidateNode(n NodeCapabilities) error {
	if !validIdent(n.NodeID) {
		return fmt.Errorf("%w: invalid NodeID", ErrInvalidNode)
	}
	if n.TotalCores < 1 || n.TotalCores > MaxAllowedCores {
		return fmt.Errorf("%w: node %q TotalCores=%d out of [1,%d]", ErrInvalidNode, n.NodeID, n.TotalCores, MaxAllowedCores)
	}
	if n.BusyCores < 0 || n.BusyCores > n.TotalCores {
		return fmt.Errorf("%w: node %q BusyCores=%d out of [0,%d]", ErrInvalidNode, n.NodeID, n.BusyCores, n.TotalCores)
	}
	if n.TotalRAMMiB == 0 || n.TotalRAMMiB > MaxAllowedRAMMiB {
		return fmt.Errorf("%w: node %q TotalRAMMiB=%d out of [1,%d]", ErrInvalidNode, n.NodeID, n.TotalRAMMiB, MaxAllowedRAMMiB)
	}
	if n.FreeRAMMiB > n.TotalRAMMiB {
		return fmt.Errorf("%w: node %q FreeRAMMiB=%d exceeds TotalRAMMiB=%d", ErrInvalidNode, n.NodeID, n.FreeRAMMiB, n.TotalRAMMiB)
	}
	if math.IsNaN(n.CPUUtilPercent) || math.IsInf(n.CPUUtilPercent, 0) || n.CPUUtilPercent < 0 || n.CPUUtilPercent > 100 {
		return fmt.Errorf("%w: node %q CPUUtilPercent=%g out of [0,100]", ErrInvalidNode, n.NodeID, n.CPUUtilPercent)
	}
	if n.MaxConcurrent < 0 || n.MaxConcurrent > MaxAllowedConcurrent {
		return fmt.Errorf("%w: node %q MaxConcurrent=%d out of [0,%d]", ErrInvalidNode, n.NodeID, n.MaxConcurrent, MaxAllowedConcurrent)
	}
	if n.ActiveJobs < 0 || n.ActiveJobs > MaxAllowedConcurrent {
		return fmt.Errorf("%w: node %q ActiveJobs=%d out of [0,%d]", ErrInvalidNode, n.NodeID, n.ActiveJobs, MaxAllowedConcurrent)
	}
	if len(n.Models) > MaxModelsPerNode {
		return fmt.Errorf("%w: node %q Models length=%d exceeds %d", ErrInvalidNode, n.NodeID, len(n.Models), MaxModelsPerNode)
	}
	for _, m := range n.Models {
		if !validIdent(m) {
			return fmt.Errorf("%w: node %q contains invalid model id", ErrInvalidNode, n.NodeID)
		}
	}
	return nil
}

func validateRequest(req JobRequest) error {
	if !validIdent(req.Model) {
		return fmt.Errorf("%w: invalid Model id", ErrInvalidRequest)
	}
	if req.RequiredCores < 1 || req.RequiredCores > MaxAllowedCores {
		return fmt.Errorf("%w: RequiredCores=%d out of [1,%d]", ErrInvalidRequest, req.RequiredCores, MaxAllowedCores)
	}
	if req.RequiredRAMMiB == 0 || req.RequiredRAMMiB > MaxAllowedRAMMiB {
		return fmt.Errorf("%w: RequiredRAMMiB=%d out of [1,%d]", ErrInvalidRequest, req.RequiredRAMMiB, MaxAllowedRAMMiB)
	}
	if req.PreferredLane != "" && !validLane(req.PreferredLane) {
		return fmt.Errorf("%w: unknown PreferredLane %q", ErrInvalidRequest, req.PreferredLane)
	}
	return nil
}

func servesModel(models []string, target string) bool {
	t := strings.TrimSpace(target)
	for _, m := range models {
		if m == t {
			return true
		}
	}
	return false
}

func checkLane(policy AdmissionPolicy, node NodeCapabilities, lane Lane) (bool, string) {
	switch lane {
	case LaneNativeCPU:
		if !policy.AllowNativeCPU {
			return false, "lane_disabled"
		}
		if !node.NativeCPUReady {
			return false, "native_cpu_unavailable"
		}
		if policy.RequireNativeVerified && !node.NativeParityVerified {
			return false, "native_unverified"
		}
		return true, ""
	case LaneOllamaCPU:
		if !policy.AllowOllamaCPU {
			return false, "lane_disabled"
		}
		if !node.OllamaCPUReady {
			return false, "ollama_cpu_unavailable"
		}
		return true, ""
	default:
		return false, "lane_disabled"
	}
}

func laneOrder(req JobRequest) []struct {
	lane     Lane
	fallback bool
} {
	if req.PreferredLane == LaneNativeCPU {
		out := []struct {
			lane     Lane
			fallback bool
		}{{LaneNativeCPU, false}}
		if req.AllowFallback {
			out = append(out, struct {
				lane     Lane
				fallback bool
			}{LaneOllamaCPU, true})
		}
		return out
	}
	if req.PreferredLane == LaneOllamaCPU {
		out := []struct {
			lane     Lane
			fallback bool
		}{{LaneOllamaCPU, false}}
		if req.AllowFallback {
			out = append(out, struct {
				lane     Lane
				fallback bool
			}{LaneNativeCPU, true})
		}
		return out
	}
	// When no lane is requested, prefer verified dedicated native-cpu over ollama-cpu.
	return []struct {
		lane     Lane
		fallback bool
	}{
		{LaneNativeCPU, false},
		{LaneOllamaCPU, false},
	}
}

func honestLabel(lane Lane) string {
	if lane == LaneNativeCPU {
		return LabelNativeCPU
	}
	return LabelOllamaCPU
}

type candidate struct {
	nodeID         string
	lane           Lane
	laneRank       int
	fallback       bool
	usableCores    int
	usableRAMMiB   uint64
	remCoresAfter  int
	remRAMAfterMiB uint64
	util           float64
}

// PlanAdmission selects the best admissible CPU node and lane while enforcing
// CCR-1 core headroom, FLM-05 RAM headroom, model availability, concurrency limits,
// and honest distinction between ollama-cpu and native-cpu lanes.
//
// Security: fails closed with structured rejections when no node meets policy;
// duplicate node IDs and oversized node lists are rejected (CWE-20, CWE-400).
func PlanAdmission(policy AdmissionPolicy, nodes []NodeCapabilities, req JobRequest) (Decision, error) {
	if err := ValidatePolicy(policy); err != nil {
		return Decision{}, err
	}
	if err := validateRequest(req); err != nil {
		return Decision{}, err
	}
	if len(nodes) == 0 || len(nodes) > MaxNodes {
		return Decision{}, fmt.Errorf("%w: node count=%d out of [1,%d]", ErrInvalidNode, len(nodes), MaxNodes)
	}

	seen := make(map[string]struct{}, len(nodes))
	for _, n := range nodes {
		if err := ValidateNode(n); err != nil {
			return Decision{}, err
		}
		if _, dup := seen[n.NodeID]; dup {
			return Decision{}, fmt.Errorf("%w: duplicate NodeID %q", ErrInvalidNode, n.NodeID)
		}
		seen[n.NodeID] = struct{}{}
	}

	lanes := laneOrder(req)
	var rejections []Rejection
	var admitted []candidate

	for _, n := range nodes {
		if !n.Healthy {
			rejections = append(rejections, Rejection{NodeID: n.NodeID, Reason: "unhealthy"})
			continue
		}
		if !servesModel(n.Models, req.Model) {
			rejections = append(rejections, Rejection{NodeID: n.NodeID, Reason: "model_not_served"})
			continue
		}
		if n.MaxConcurrent == 0 || n.ActiveJobs >= n.MaxConcurrent {
			rejections = append(rejections, Rejection{NodeID: n.NodeID, Reason: "concurrency_full"})
			continue
		}
		if n.CPUUtilPercent > policy.MaxUtilPercent {
			rejections = append(rejections, Rejection{NodeID: n.NodeID, Reason: "cpu_util_high"})
			continue
		}

		// SECURITY (CCR-1): never consume the reserved foreground core(s).
		usableCores := n.TotalCores - n.BusyCores - policy.ReservedCores
		if usableCores < req.RequiredCores {
			rejections = append(rejections, Rejection{NodeID: n.NodeID, Reason: "core_headroom_ccr1"})
			continue
		}

		// SECURITY (FLM-05): guard unsigned subtraction before checking free RAM floor.
		if n.FreeRAMMiB < policy.ReservedRAMMiB {
			rejections = append(rejections, Rejection{NodeID: n.NodeID, Reason: "ram_headroom_flm05"})
			continue
		}
		usableRAM := n.FreeRAMMiB - policy.ReservedRAMMiB
		if usableRAM < req.RequiredRAMMiB {
			rejections = append(rejections, Rejection{NodeID: n.NodeID, Reason: "ram_headroom_flm05"})
			continue
		}

		for rank, attempt := range lanes {
			ok, reason := checkLane(policy, n, attempt.lane)
			if !ok {
				rejections = append(rejections, Rejection{NodeID: n.NodeID, Lane: attempt.lane, Reason: reason})
				continue
			}
			admitted = append(admitted, candidate{
				nodeID:         n.NodeID,
				lane:           attempt.lane,
				laneRank:       rank,
				fallback:       attempt.fallback,
				usableCores:    usableCores,
				usableRAMMiB:   usableRAM,
				remCoresAfter:  usableCores - req.RequiredCores,
				remRAMAfterMiB: usableRAM - req.RequiredRAMMiB,
				util:           n.CPUUtilPercent,
			})
			break
		}
	}

	sort.Slice(rejections, func(i, j int) bool {
		if rejections[i].NodeID != rejections[j].NodeID {
			return rejections[i].NodeID < rejections[j].NodeID
		}
		if rejections[i].Lane != rejections[j].Lane {
			return rejections[i].Lane < rejections[j].Lane
		}
		return rejections[i].Reason < rejections[j].Reason
	})

	if len(admitted) == 0 {
		return Decision{Admitted: false, Rejections: rejections}, ErrNoAdmissibleNode
	}

	// Deterministic selection: non-fallback and higher-preference lane first
	// (e.g., verified native-cpu before ollama-cpu when PreferredLane is unset),
	// then most remaining cores, most remaining RAM, lowest CPU utilization, and ascending NodeID.
	sort.Slice(admitted, func(i, j int) bool {
		if admitted[i].fallback != admitted[j].fallback {
			return !admitted[i].fallback
		}
		if admitted[i].laneRank != admitted[j].laneRank {
			return admitted[i].laneRank < admitted[j].laneRank
		}
		if admitted[i].remCoresAfter != admitted[j].remCoresAfter {
			return admitted[i].remCoresAfter > admitted[j].remCoresAfter
		}
		if admitted[i].remRAMAfterMiB != admitted[j].remRAMAfterMiB {
			return admitted[i].remRAMAfterMiB > admitted[j].remRAMAfterMiB
		}
		if admitted[i].util != admitted[j].util {
			return admitted[i].util < admitted[j].util
		}
		return admitted[i].nodeID < admitted[j].nodeID
	})

	pick := admitted[0]
	reason := "admitted_" + strings.ReplaceAll(string(pick.lane), "-", "_")
	if pick.fallback {
		reason = "admitted_fallback_" + strings.ReplaceAll(string(pick.lane), "-", "_")
	}

	return Decision{
		Admitted:             true,
		NodeID:               pick.nodeID,
		Lane:                 pick.lane,
		FallbackUsed:         pick.fallback,
		UsableCores:          pick.usableCores,
		UsableRAMMiB:         pick.usableRAMMiB,
		RemainingCoresAfter:  pick.remCoresAfter,
		RemainingRAMAfterMiB: pick.remRAMAfterMiB,
		Reason:               reason,
		HonestLabel:          honestLabel(pick.lane),
		Rejections:           rejections,
	}, nil
}
