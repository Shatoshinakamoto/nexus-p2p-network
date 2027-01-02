// =============================================================================
// File: P2P-AI-Gateways/Go/internal/umfs/manifest.go
// Purpose: NEXUS-UMFS-v1 detached model-format integrity & safety sidecar
//          validator (prevents zero-tail corruption, pickle exploits,
//          undisclosed abliteration, and broken license attribution).
// Security: CWE-20, CWE-345, CWE-494, CWE-502; NIST SI-7/SA-11/SC-12.
// =============================================================================

package umfs

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

const SchemaV1 = "nexus.umfs.v1"

var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

type ModificationReceipt struct {
	Kind                  string `json:"kind"`
	RefusalRateBPS        int    `json:"refusal_rate_bps"`
	KLDivergenceMilli     int    `json:"kl_divergence_milli"`
	ToolVersion           string `json:"tool_version,omitempty"`
	SuperWeightsPreserved bool   `json:"super_weights_preserved"`
}

type Manifest struct {
	Schema              string              `json:"schema"`
	ModelID             string              `json:"model_id"`
	FileSHA256          string              `json:"file_sha256"`
	ChunkMerkleRoot     string              `json:"chunk_merkle_root"`
	Tail4KNonZero       bool                `json:"tail_4k_nonzero"`
	OutputNormCheckOK   bool                `json:"output_norm_check_ok"`
	SerializationSafety string              `json:"serialization_safety"`
	LicenseSPDX         string              `json:"license_spdx"`
	CommercialOK        bool                `json:"commercial_ok"`
	RequiredNotices     []string            `json:"required_notices,omitempty"`
	Modification        ModificationReceipt `json:"modification_receipt"`
}

var allowedModKinds = map[string]bool{
	"none":                true,
	"abliterated_heretic": true,
	"abliterated_native":  true,
	"lora":                true,
	"merged":              true,
	"quantized":           true,
}

func Validate(m Manifest) error {
	if m.Schema != SchemaV1 {
		return fmt.Errorf("schema must be %q", SchemaV1)
	}
	if strings.TrimSpace(m.ModelID) == "" {
		return errors.New("model_id required")
	}
	if !hex64.MatchString(m.FileSHA256) || !hex64.MatchString(m.ChunkMerkleRoot) {
		return errors.New("file_sha256 and chunk_merkle_root must be lowercase 64-hex SHA-256")
	}
	if !m.Tail4KNonZero {
		return errors.New("tail_4k_nonzero=false: truncated or zero-tail corrupted model rejected")
	}
	if !m.OutputNormCheckOK {
		return errors.New("output_norm_check_ok=false: zeroed/corrupted output norm rejected")
	}
	if m.SerializationSafety != "tensors_only_no_pickle" {
		return errors.New("unsafe serialization format rejected; tensors_only_no_pickle required (CWE-502)")
	}
	if strings.TrimSpace(m.LicenseSPDX) == "" {
		return errors.New("license_spdx required")
	}
	if !allowedModKinds[m.Modification.Kind] {
		return fmt.Errorf("invalid modification_receipt.kind %q", m.Modification.Kind)
	}
	if m.Modification.RefusalRateBPS < 0 || m.Modification.RefusalRateBPS > 10_000 {
		return errors.New("refusal_rate_bps must be in 0..10000")
	}
	if m.Modification.KLDivergenceMilli < 0 || m.Modification.KLDivergenceMilli > 1_000_000 {
		return errors.New("kl_divergence_milli out of bounds")
	}
	if m.Modification.Kind != "none" && !m.Modification.SuperWeightsPreserved {
		return errors.New("modified models must attest super_weights_preserved=true")
	}
	return nil
}
