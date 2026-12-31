// =============================================================================
// File: P2P-AI-Gateways/Go/internal/teecfg/profile.go
// Purpose: Confidential GPU TEE serving profile validator (FKyHOTY-9Jg research:
//          Hopper H100 <5% overhead, Blackwell B200 1-3% throughput hit with
//          async pageable staging + command batching vs. 30-40% collapse when
//          stalling on synchronous encrypted H2D bounce buffers).
// Security:
//   - CWE-20 / NIST SC-8: refuses misconfigured synchronous bounce-buffer TEE
//     profiles and unknown hardware classes fail-closed.
// =============================================================================

package teecfg

import (
	"errors"
	"strings"
)

// ErrInvalidProfile is returned for unsafe or misconfigured TEE serving configs.
var ErrInvalidProfile = errors.New("teecfg: invalid GPU TEE serving profile")

// Profile describes an opt-in confidential inference enclave configuration.
type Profile struct {
	Enabled             bool   `json:"enabled"`
	GPUClass            string `json:"gpu_class"`
	AsyncStaging        bool   `json:"async_staging"`
	CommandBatching     bool   `json:"command_batching"`
	SyncBounceBuffers   bool   `json:"sync_bounce_buffers"`
	AttestationRequired bool   `json:"attestation_required"`
}

// Verdict reports whether the TEE profile passes speed and security gates.
type Verdict struct {
	Accepted               bool     `json:"accepted"`
	EstimatedOverheadBand  string   `json:"estimated_overhead_band"`
	Warnings               []string `json:"warnings"`
	RequiresHardwareVerify bool     `json:"requires_hardware_verify"`
}

// ValidateProfile checks confidential GPU TEE configs and rejects the 30-40% bounce-buffer trap.
func ValidateProfile(p Profile) (Verdict, error) {
	if !p.Enabled {
		return Verdict{
			Accepted:               true,
			EstimatedOverheadBand:  "disabled (0%)",
			Warnings:               []string{},
			RequiresHardwareVerify: false,
		}, nil
	}
	cls := strings.ToLower(strings.TrimSpace(p.GPUClass))
	var band string
	switch cls {
	case "h100-cc":
		band = "<5% throughput (when batched & async)"
	case "b200-cc":
		band = "1-3% throughput / 1.2-4.3% TPOT (when batched & async)"
	default:
		return Verdict{}, ErrInvalidProfile
	}
	if !p.AttestationRequired {
		return Verdict{}, ErrInvalidProfile
	}
	warnings := make([]string, 0)
	if p.SyncBounceBuffers || !p.AsyncStaging {
		warnings = append(warnings, "synchronous H2D encrypted bounce buffers risk 30-40% throughput collapse")
		return Verdict{
			Accepted:               false,
			EstimatedOverheadBand:  "30-40% regression (misconfigured bounce buffers)",
			Warnings:               warnings,
			RequiresHardwareVerify: true,
		}, nil
	}
	if !p.CommandBatching {
		warnings = append(warnings, "enable command batching (CUDA graphs equivalent) to keep per-kernel overhead <1%")
	}
	return Verdict{
		Accepted:               true,
		EstimatedOverheadBand:  band,
		Warnings:               warnings,
		RequiresHardwareVerify: true,
	}, nil
}
