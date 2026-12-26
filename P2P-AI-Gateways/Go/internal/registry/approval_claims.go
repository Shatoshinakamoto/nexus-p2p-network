package registry

// approval_claims.go -- pure node approval limits, claimed hardware struct, and attestation
// status allow-list (moved from package gateway node_approval.go by ADR-051 R-3, PRC-F-28a,
// 2026-12-25; no behaviour change).
//
// Dependencies: standard library only.

// Upper bounds for approved node limits; match the clamps applied to node claims.
const (
	MaxApprovedVRAMGB = 1 << 20
	MaxApprovedRAMGB  = 1 << 20
	MaxApprovedCores  = 4096
)

// ClaimedHardware is what a node reports in its capabilities message (untrusted until limited
// by an approval). AttestationStatus defaults to "self-reported" (PRC-H-06, R-067).
type ClaimedHardware struct {
	VRAMGB            float64
	RAMGB             float64
	CPUCores          int
	AttestationStatus string // "self-reported" | "tpm-attested" | "gpu-attested"
}

// AttestationStatusOf reads the optional "attestation_status" field from a capabilities map,
// falling back to "self-reported" for missing or unknown values (CWE-20, NIST AC-6).
func AttestationStatusOf(caps map[string]any) string {
	s, _ := caps["attestation_status"].(string)
	switch s {
	case "self-reported", "tpm-attested", "gpu-attested":
		return s
	}
	return "self-reported"
}

// Limit caps claimed hardware to the approved limits, reporting whether any field exceeded them.
func (h ClaimedHardware) Limit(maxVRAMGB, maxRAMGB float64, maxCPUCores int) (ClaimedHardware, bool) {
	out := h
	over := false
	if out.VRAMGB > maxVRAMGB {
		out.VRAMGB, over = maxVRAMGB, true
	}
	if out.RAMGB > maxRAMGB {
		out.RAMGB, over = maxRAMGB, true
	}
	if out.CPUCores > maxCPUCores {
		out.CPUCores, over = maxCPUCores, true
	}
	return out, over
}
