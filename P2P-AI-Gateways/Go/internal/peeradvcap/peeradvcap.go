// =============================================================================
// File: P2P-AI-Gateways/Go/internal/peeradvcap/peeradvcap.go
// Purpose: Validates peer advanced-capability advertisements (shared-prefix GQA,
//          LAST-KV opt-in, Dory 2.0 loop-k pools, KV quantization safety, and
//          lossy KV helper flags), validates UMFS looped-model receipts with
//          CWE-94 custom-plugin hard refusal and benchmark/license flags, and
//          selects workload-safe homogeneous k-pool peer cohorts (NXH-W9-04,
//          NXH-W9-10).
//
// Capability contract:
//   - needs: Go standard library only (errors, fmt, slices, sort, strings)
//   - fails: ErrInvalidPeerID, ErrInvalidKVQuant, ErrInvalidLoopKPool,
//            ErrDuplicateLoopK, ErrInvalidUnrolledPasses,
//            ErrInvalidPrecisionBps, ErrInvalidWeightsLicense,
//            ErrCustomPythonPluginForbidden, ErrInvalidWorkload,
//            ErrTooManyAdverts, ErrDuplicatePeerID
//   - provide: PeerCapabilityAdvert, ValidatePeerAdvert,
//              UmfsLoopedModelReceipt, UmfsLoopedReceiptReport,
//              ValidateUmfsLoopedReceipt, WorkloadRequirement,
//              SelectPeersForWorkload
//
// Security:
//   - CWE-20: strict closed allow-lists for KV quantization tokens and workload
//     names; rejects malformed peer IDs, duplicate/out-of-range loop-k values,
//     and out-of-range basis points.
//   - CWE-94: hard-rejects UmfsLoopedModelReceipt entries requiring custom
//     Python plugin code execution.
//   - CWE-117: rejects control characters in PeerID and WeightsLicense strings.
//   - CWE-400: hard caps on identifier lengths, license lengths, LoopKPools
//     slice length, unrolled passes, and candidate advert fan-in.
//   - Fail-closed routing: exact-quote workloads reject non-QAT Q4_0 and lossy
//     KV helpers; requested loop-k pools are strictly homogeneous (never mixing
//     k=1 and k=4).
// =============================================================================

package peeradvcap

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
)

const (
	// MaxPeerIDBytes bounds peer identifiers (CWE-400).
	MaxPeerIDBytes = 128
	// MaxLicenseBytes bounds weights license identifiers (CWE-400).
	MaxLicenseBytes = 128
	// MaxLoopKPools bounds advertised Dory 2.0 loop-k pools per peer (CWE-400).
	MaxLoopKPools = 8
	// MinLoopK is the minimum supported Dory 2.0 loop-count pool (baseline k=1).
	MinLoopK = 1
	// MaxLoopK is the maximum supported Dory 2.0 loop-count pool.
	MaxLoopK = 16
	// MaxUnrolledLoopPasses bounds declared looped-model unrolled passes (CWE-400).
	MaxUnrolledLoopPasses = 64
	// MaxBasisPoints is 100.00% expressed in basis points.
	MaxBasisPoints = 10_000
	// MaxCandidateAdverts bounds candidate adverts evaluated per selection call (CWE-400).
	MaxCandidateAdverts = 1024

	// WorkloadGeneral selects compatible peers without exact-quote or multi-agent preference.
	WorkloadGeneral = "general"
	// WorkloadExactQuoteRAG forbids non-QAT Q4_0 and lossy KV helpers.
	WorkloadExactQuoteRAG = "exact_quote_rag"
	// WorkloadMultiAgent prefers peers advertising SharedPrefixGQA.
	WorkloadMultiAgent = "multi_agent"
)

var (
	// ErrInvalidPeerID indicates an empty, oversized, or malformed peer ID.
	ErrInvalidPeerID = errors.New("peeradvcap: invalid peer_id")
	// ErrInvalidKVQuant indicates an unknown or non-canonical KV quantization token.
	ErrInvalidKVQuant = errors.New("peeradvcap: invalid max_safe_kv_quant")
	// ErrInvalidLoopKPool indicates an oversized LoopKPools slice or out-of-range k value.
	ErrInvalidLoopKPool = errors.New("peeradvcap: invalid loop_k pool")
	// ErrDuplicateLoopK indicates duplicate entries inside LoopKPools.
	ErrDuplicateLoopK = errors.New("peeradvcap: duplicate loop_k value")
	// ErrInvalidUnrolledPasses indicates out-of-range UnrolledLoopPasses.
	ErrInvalidUnrolledPasses = errors.New("peeradvcap: unrolled_loop_passes must be in 1..64")
	// ErrInvalidPrecisionBps indicates ConditionalFactualPrecisionBps outside 0..10000.
	ErrInvalidPrecisionBps = errors.New("peeradvcap: conditional_factual_precision_bps must be in 0..10000")
	// ErrInvalidWeightsLicense indicates an empty, oversized, or unsafe WeightsLicense string.
	ErrInvalidWeightsLicense = errors.New("peeradvcap: invalid weights_license")
	// ErrCustomPythonPluginForbidden hard-rejects receipts requiring custom Python plugins (CWE-94).
	ErrCustomPythonPluginForbidden = errors.New("peeradvcap: custom python plugin execution required is forbidden (CWE-94)")
	// ErrInvalidWorkload indicates an unknown workload class.
	ErrInvalidWorkload = errors.New("peeradvcap: invalid workload")
	// ErrTooManyAdverts indicates candidate advert slice exceeds MaxCandidateAdverts.
	ErrTooManyAdverts = errors.New("peeradvcap: candidate adverts exceed cap")
	// ErrDuplicatePeerID indicates duplicate PeerID values in a selection input.
	ErrDuplicatePeerID = errors.New("peeradvcap: duplicate peer_id")
)

var allowedKVQuants = map[string]bool{
	"FP32":     true,
	"FP16":     true,
	"BF16":     true,
	"FP8":      true,
	"Q8_0":     true,
	"Q4_0_QAT": true,
	"Q4_0":     true,
}

var allowedWorkloads = map[string]bool{
	WorkloadGeneral:       true,
	WorkloadExactQuoteRAG: true,
	WorkloadMultiAgent:    true,
}

// PeerCapabilityAdvert describes advanced inference and KV-cache capabilities
// advertised by a single P2P peer.
type PeerCapabilityAdvert struct {
	PeerID            string `json:"peer_id"`
	SharedPrefixGQA   bool   `json:"shared_prefix_gqa"`
	LastKVOptIn       bool   `json:"last_kv_opt_in"`
	LoopKPools        []int  `json:"loop_k_pools"`
	MaxSafeKVQuant    string `json:"max_safe_kv_quant"`
	UsesLossyKVHelper bool   `json:"uses_lossy_kv_helper"`
}

// ValidatePeerAdvert strictly validates a PeerCapabilityAdvert against closed
// KV-quantization allow-lists, identifier bounds, and unique bounded loop-k pools.
func ValidatePeerAdvert(a PeerCapabilityAdvert) error {
	if !validPeerID(a.PeerID) {
		return ErrInvalidPeerID
	}
	if !allowedKVQuants[a.MaxSafeKVQuant] {
		return fmt.Errorf("%w: %q", ErrInvalidKVQuant, a.MaxSafeKVQuant)
	}
	if len(a.LoopKPools) > MaxLoopKPools {
		return fmt.Errorf("%w: count %d exceeds %d", ErrInvalidLoopKPool, len(a.LoopKPools), MaxLoopKPools)
	}
	seen := make(map[int]struct{}, len(a.LoopKPools))
	for _, k := range a.LoopKPools {
		if k < MinLoopK || k > MaxLoopK {
			return fmt.Errorf("%w: %d not in %d..%d", ErrInvalidLoopKPool, k, MinLoopK, MaxLoopK)
		}
		if _, dup := seen[k]; dup {
			return fmt.Errorf("%w: %d", ErrDuplicateLoopK, k)
		}
		seen[k] = struct{}{}
	}
	return nil
}

// UmfsLoopedModelReceipt records safety, benchmark provenance, and licensing
// metadata for a looped-model UMFS receipt.
type UmfsLoopedModelReceipt struct {
	UnrolledLoopPasses             int    `json:"unrolled_loop_passes"`
	MakerRunBenchmarkOnly          bool   `json:"maker_run_benchmark_only"`
	ConditionalFactualPrecisionBps int    `json:"conditional_factual_precision_bps"`
	ClosedRuntimeLicense           bool   `json:"closed_runtime_license"`
	CustomPythonPluginRequired     bool   `json:"custom_python_plugin_required"`
	WeightsLicense                 string `json:"weights_license"`
}

// UmfsLoopedReceiptReport summarizes validation outcomes and non-fatal caveats
// for a looped-model UMFS receipt.
type UmfsLoopedReceiptReport struct {
	Allowed  bool     `json:"allowed"`
	Warnings []string `json:"warnings,omitempty"`
}

// ValidateUmfsLoopedReceipt validates a looped-model receipt. It hard-rejects
// CustomPythonPluginRequired (CWE-94), rejects invalid pass/precision/license
// bounds, and flags MakerRunBenchmarkOnly and ClosedRuntimeLicense as warnings.
func ValidateUmfsLoopedReceipt(r UmfsLoopedModelReceipt) (UmfsLoopedReceiptReport, error) {
	if r.CustomPythonPluginRequired {
		return UmfsLoopedReceiptReport{}, ErrCustomPythonPluginForbidden
	}
	if r.UnrolledLoopPasses < MinLoopK || r.UnrolledLoopPasses > MaxUnrolledLoopPasses {
		return UmfsLoopedReceiptReport{}, fmt.Errorf("%w: got %d", ErrInvalidUnrolledPasses, r.UnrolledLoopPasses)
	}
	if r.ConditionalFactualPrecisionBps < 0 || r.ConditionalFactualPrecisionBps > MaxBasisPoints {
		return UmfsLoopedReceiptReport{}, fmt.Errorf("%w: got %d", ErrInvalidPrecisionBps, r.ConditionalFactualPrecisionBps)
	}
	if !validLicense(r.WeightsLicense) {
		return UmfsLoopedReceiptReport{}, ErrInvalidWeightsLicense
	}

	var warnings []string
	if r.MakerRunBenchmarkOnly {
		warnings = append(warnings, "maker_run_benchmark_only: maker-run benchmark only; independent replay required")
	}
	if r.ClosedRuntimeLicense {
		warnings = append(warnings, "closed_runtime_license: closed runtime license; restrict deployment per license policy")
	}
	return UmfsLoopedReceiptReport{
		Allowed:  true,
		Warnings: warnings,
	}, nil
}

// WorkloadRequirement specifies safety and pool-isolation constraints used to
// filter and rank advertised peers for a request.
type WorkloadRequirement struct {
	Workload            string `json:"workload"`
	RequestedLoopK      int    `json:"requested_loop_k"`
	RequireExactQuotes  bool   `json:"require_exact_quotes"`
	RequireSharedPrefix bool   `json:"require_shared_prefix"`
}

// SelectPeersForWorkload validates all candidate adverts and the workload
// requirement, enforces exact-quote KV safety (rejecting non-QAT Q4_0 and lossy
// KV helpers) and homogeneous Dory 2.0 loop-k matching, and prefers
// SharedPrefixGQA peers for multi_agent workloads.
func SelectPeersForWorkload(adverts []PeerCapabilityAdvert, req WorkloadRequirement) ([]PeerCapabilityAdvert, error) {
	if len(adverts) > MaxCandidateAdverts {
		return nil, fmt.Errorf("%w: %d exceeds %d", ErrTooManyAdverts, len(adverts), MaxCandidateAdverts)
	}
	if !allowedWorkloads[req.Workload] {
		return nil, fmt.Errorf("%w: %q", ErrInvalidWorkload, req.Workload)
	}
	if req.RequestedLoopK < 0 || req.RequestedLoopK > MaxLoopK {
		return nil, fmt.Errorf("%w: requested %d not in 0..%d", ErrInvalidLoopKPool, req.RequestedLoopK, MaxLoopK)
	}

	exactQuotes := req.RequireExactQuotes || req.Workload == WorkloadExactQuoteRAG
	seenPeers := make(map[string]struct{}, len(adverts))
	selected := make([]PeerCapabilityAdvert, 0, len(adverts))

	for _, a := range adverts {
		if err := ValidatePeerAdvert(a); err != nil {
			return nil, fmt.Errorf("peer %q: %w", safeLabel(a.PeerID), err)
		}
		if _, dup := seenPeers[a.PeerID]; dup {
			return nil, fmt.Errorf("%w: %q", ErrDuplicatePeerID, a.PeerID)
		}
		seenPeers[a.PeerID] = struct{}{}

		if exactQuotes && (a.MaxSafeKVQuant == "Q4_0" || a.UsesLossyKVHelper) {
			continue
		}
		if req.RequireSharedPrefix && !a.SharedPrefixGQA {
			continue
		}
		if req.RequestedLoopK > 0 && !slices.Contains(a.LoopKPools, req.RequestedLoopK) {
			continue
		}

		cp := a
		if a.LoopKPools != nil {
			cp.LoopKPools = slices.Clone(a.LoopKPools)
		}
		selected = append(selected, cp)
	}

	sort.SliceStable(selected, func(i, j int) bool {
		if req.Workload == WorkloadMultiAgent && selected[i].SharedPrefixGQA != selected[j].SharedPrefixGQA {
			return selected[i].SharedPrefixGQA
		}
		return selected[i].PeerID < selected[j].PeerID
	})
	return selected, nil
}

func validPeerID(s string) bool {
	if s == "" || len(s) > MaxPeerIDBytes {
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

func validLicense(s string) bool {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" || len(s) > MaxLicenseBytes || trimmed != s {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

func safeLabel(s string) string {
	if validPeerID(s) {
		return s
	}
	return "<invalid>"
}
