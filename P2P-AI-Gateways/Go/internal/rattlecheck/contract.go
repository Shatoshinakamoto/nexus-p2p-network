// =============================================================================
// File: P2P-AI-Gateways/Go/internal/rattlecheck/contract.go
// Purpose: Rattle-inspired formal pre/post-condition contract descriptor
//          validator (anthropics/rattle research pattern): ensures critical
//          math/security/protocol leaves record explicit `requires`, `ensures`,
//          and witness test/proof references without executing arbitrary code.
// Security:
//   - CWE-20 / CWE-400: bounds clause counts/lengths and rejects control chars.
// =============================================================================

package rattlecheck

import (
	"errors"
	"strings"
)

const (
	// MaxClauses caps requires/ensures clauses per leaf descriptor.
	MaxClauses = 32
	// MaxClauseBytes caps one invariant expression length.
	MaxClauseBytes = 256
)

// ErrInvalidSpec is returned when a contract descriptor is incomplete or unsafe.
var ErrInvalidSpec = errors.New("rattlecheck: invalid formal contract descriptor")

// ContractSpec describes the pre/post-conditions and proof witness of one leaf module.
type ContractSpec struct {
	ModulePath string   `json:"module_path"`
	Function   string   `json:"function"`
	Requires   []string `json:"requires"`
	Ensures    []string `json:"ensures"`
	ProofKind  string   `json:"proof_kind"` // property_test | unit_vector | fuzz_target | formal_proof
	WitnessRef string   `json:"witness_ref"`
}

func safeClause(s string, maxLen int) bool {
	t := strings.TrimSpace(s)
	return t != "" && len(t) <= maxLen && !strings.ContainsAny(t, "\x00\r\n")
}

// ValidateSpec verifies a Rattle-style leaf contract descriptor fail-closed.
func ValidateSpec(s ContractSpec) error {
	if !safeClause(s.ModulePath, 160) || strings.Contains(s.ModulePath, "..") || !safeClause(s.Function, 128) {
		return ErrInvalidSpec
	}
	if len(s.Requires) == 0 || len(s.Requires) > MaxClauses || len(s.Ensures) == 0 || len(s.Ensures) > MaxClauses {
		return ErrInvalidSpec
	}
	for _, c := range s.Requires {
		if !safeClause(c, MaxClauseBytes) {
			return ErrInvalidSpec
		}
	}
	for _, c := range s.Ensures {
		if !safeClause(c, MaxClauseBytes) {
			return ErrInvalidSpec
		}
	}
	switch strings.ToLower(strings.TrimSpace(s.ProofKind)) {
	case "property_test", "unit_vector", "fuzz_target", "formal_proof":
	default:
		return ErrInvalidSpec
	}
	if !safeClause(s.WitnessRef, 200) || strings.Contains(s.WitnessRef, "..") {
		return ErrInvalidSpec
	}
	return nil
}
