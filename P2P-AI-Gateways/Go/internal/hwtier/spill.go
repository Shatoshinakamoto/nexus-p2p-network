// FLM-04: MoE spill-mode telemetry, min_free_os_ram_mib eligibility floor,
// and Windows+NVIDIA Ollama use_mmap hint (parity with nexus-router NXR-21
// and FerrousLLM v0.4.1 / Video 33 i29N3HB_o4Q).
package hwtier

import (
	"errors"
	"math"
	"strings"
)

// MinFreeOsRamMiBFloor enforces CCR-1 / CCR-5 OS RAM headroom before routing
// work to a peer reporting live free OS RAM.
const MinFreeOsRamMiBFloor int64 = 1024

// MoeSpillMode describes how a peer serves weights that exceed VRAM.
type MoeSpillMode string

const (
	SpillNone         MoeSpillMode = "none"
	SpillCPUInPlace   MoeSpillMode = "cpu_inplace"
	SpillNVMeDirect   MoeSpillMode = "nvme_direct"
	SpillOSPagedSpill MoeSpillMode = "os_paged_spill"
)

// SpillPenalty returns the exact routing load penalty matching nexus-router NXR-21.
func SpillPenalty(mode MoeSpillMode) (float64, error) {
	switch mode {
	case "", SpillNone:
		return 0.0, nil
	case SpillCPUInPlace:
		return 0.2, nil
	case SpillNVMeDirect:
		return 0.5, nil
	case SpillOSPagedSpill:
		return 2.0, nil
	default:
		return 0, errors.New("unknown moe_spill_mode")
	}
}

// PeerSpillTelemetry carries optional FLM-04 RAM/spill telemetry reported by a peer.
type PeerSpillTelemetry struct {
	HasMinFreeOsRam bool         `json:"has_min_free_os_ram"`
	MinFreeOsRamMiB int64        `json:"min_free_os_ram_mib"`
	MoeSpillMode    MoeSpillMode `json:"moe_spill_mode"`
	InFlight        int          `json:"in_flight"`
	EwmaMS          float64      `json:"ewma_ms"`
}

// SpillEligibility summarizes whether a peer is eligible and its effective Po2C load score.
type SpillEligibility struct {
	Eligible      bool    `json:"eligible"`
	EffectiveLoad float64 `json:"effective_load"`
	SpillPenalty  float64 `json:"spill_penalty"`
	Reason        string  `json:"reason"`
}

// EvaluatePeerSpill checks OS RAM floor and computes effective Po2C load (NXR-21 parity).
func EvaluatePeerSpill(t PeerSpillTelemetry) (SpillEligibility, error) {
	if t.InFlight < 0 || math.IsNaN(t.EwmaMS) || math.IsInf(t.EwmaMS, 0) || t.EwmaMS < 0 {
		return SpillEligibility{}, errors.New("invalid in_flight or ewma_ms")
	}
	pen, err := SpillPenalty(t.MoeSpillMode)
	if err != nil {
		return SpillEligibility{}, err
	}
	if t.HasMinFreeOsRam && t.MinFreeOsRamMiB < MinFreeOsRamMiBFloor {
		return SpillEligibility{
			Eligible:      false,
			SpillPenalty:  pen,
			EffectiveLoad: math.Inf(1),
			Reason:        "min_free_os_ram_mib below 1024 MiB safety floor (CCR-1/CCR-5)",
		}, nil
	}
	load := float64(t.InFlight) + t.EwmaMS/1000.0 + pen
	return SpillEligibility{
		Eligible:      true,
		EffectiveLoad: load,
		SpillPenalty:  pen,
		Reason:        "eligible",
	}, nil
}

// OllamaMmapHint advises Windows+NVIDIA users when Ollama's default use_mmap=false crashes large loads.
type OllamaMmapHint struct {
	SuggestUseMmap bool   `json:"suggest_use_mmap"`
	BypassCache    bool   `json:"bypass_page_cache_recommended"`
	Reason         string `json:"reason"`
}

// RecommendOllamaWindowsMmap returns an opt-in troubleshooting hint (load crash fix, not decode speedup).
func RecommendOllamaWindowsMmap(osName, gpuVendor string, modelSizeGB, vramGB float64) (OllamaMmapHint, error) {
	if math.IsNaN(modelSizeGB) || math.IsInf(modelSizeGB, 0) || modelSizeGB <= 0 ||
		math.IsNaN(vramGB) || math.IsInf(vramGB, 0) || vramGB < 0 {
		return OllamaMmapHint{}, errors.New("model_size_gb must be >0 and vram_gb must be >=0")
	}
	isWin := strings.HasPrefix(strings.ToLower(strings.TrimSpace(osName)), "win")
	isNvidia := strings.Contains(strings.ToLower(gpuVendor), "nvidia")
	spills := modelSizeGB > vramGB
	if isWin && isNvidia && spills {
		return OllamaMmapHint{
			SuggestUseMmap: true,
			BypassCache:    true,
			Reason:         "Windows+NVIDIA spilling model: enable use_mmap=true to avoid Ollama load crash (load fix, not decode speedup).",
		}, nil
	}
	reason := "Model fits in VRAM; default memory mapping is sufficient."
	if spills {
		reason = "Model exceeds VRAM; prefer O_DIRECT / direct SSD bypass where supported to protect min free OS RAM."
	}
	return OllamaMmapHint{
		SuggestUseMmap: false,
		BypassCache:    spills,
		Reason:         reason,
	}, nil
}
