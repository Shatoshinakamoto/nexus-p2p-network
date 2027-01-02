// =============================================================================
// File: P2P-AI-Gateways/Go/internal/domainpacks/contracts.go
// Purpose: Static needs/fails/provide capability contract validator & optional
//          detached Ed25519 signature verifier for dynamic custom domain packs
//          (anomalyco/blood research synthesis + OWASP Agentic LLM06).
// Security:
//   - CWE-276 / CWE-862: deny-by-default capability allow-list; unknown
//     capabilities or unsafe wildcards are refused fail-closed.
//   - CWE-347: optional detached Ed25519 signature binds raw manifest bytes
//     with domain prefix NEXUS-PACK-MANIFEST-V1.
// =============================================================================

package domainpacks

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

const (
	// PackSignatureDomain separates custom pack signatures from other domains.
	PackSignatureDomain = "NEXUS-PACK-MANIFEST-V1\n"
	// MaxContractEntries caps needs/fails lists per tool or pack contract.
	MaxContractEntries = 32
)

var (
	// ErrInvalidContract indicates an invalid or unauthorized capability clause.
	ErrInvalidContract = errors.New("domainpacks: invalid capability contract")
	// ErrBadSignature indicates a missing or invalid detached manifest signature.
	ErrBadSignature = errors.New("domainpacks: invalid manifest signature")
)

var allowedNeedsCaps = map[string]struct{}{
	"fs.workspace.ro": {},
	"fs.workspace.rw": {},
	"net.none":        {},
	"net.loopback":    {},
	"net.egress.ask":  {},
	"proc.sandbox":    {},
	"gpu.compute":     {},
	"clock.waitboard": {},
	"bench.readonly":  {},
}

// CapabilityContract declares static side-effect needs, failure codes, and
// whether a zero-I/O dry-run test double (`provide`) is available.
type CapabilityContract struct {
	ToolID      string   `json:"tool_id"`
	Needs       []string `json:"needs"`
	Fails       []string `json:"fails"`
	HasDryRun   bool     `json:"has_dry_run"`
	ProvideMock string   `json:"provide_mock"`
}

func safeIdent(s string, maxLen int) bool {
	if s == "" || len(s) > maxLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// ValidateCapabilityContract verifies static needs/fails/provide clauses fail-closed.
func ValidateCapabilityContract(c CapabilityContract) error {
	if !safeIdent(c.ToolID, 64) {
		return fmt.Errorf("%w: invalid tool_id %q", ErrInvalidContract, c.ToolID)
	}
	if len(c.Needs) == 0 || len(c.Needs) > MaxContractEntries {
		return fmt.Errorf("%w: needs must contain 1..%d entries", ErrInvalidContract, MaxContractEntries)
	}
	if len(c.Fails) > MaxContractEntries {
		return fmt.Errorf("%w: fails exceeds %d entries", ErrInvalidContract, MaxContractEntries)
	}
	hasNetNone := false
	hasNetOther := false
	for _, n := range c.Needs {
		capID := strings.ToLower(strings.TrimSpace(n))
		if _, ok := allowedNeedsCaps[capID]; !ok {
			return fmt.Errorf("%w: disallowed capability %q", ErrInvalidContract, n)
		}
		if capID == "net.none" {
			hasNetNone = true
		} else if strings.HasPrefix(capID, "net.") {
			hasNetOther = true
		}
	}
	if hasNetNone && hasNetOther {
		return fmt.Errorf("%w: net.none conflicts with network capability", ErrInvalidContract)
	}
	for _, f := range c.Fails {
		if !safeIdent(f, 64) {
			return fmt.Errorf("%w: invalid failure code %q", ErrInvalidContract, f)
		}
	}
	if c.HasDryRun && !safeIdent(c.ProvideMock, 64) {
		return fmt.Errorf("%w: has_dry_run requires valid provide_mock id", ErrInvalidContract)
	}
	return nil
}

// VerifyManifestSignature checks a detached hex Ed25519 signature over raw manifest bytes.
func VerifyManifestSignature(rawManifest []byte, pubKeyHex, sigHex string) error {
	pkHex := strings.ToLower(strings.TrimSpace(pubKeyHex))
	sHex := strings.ToLower(strings.TrimSpace(sigHex))
	if len(pkHex) != ed25519.PublicKeySize*2 || len(sHex) != ed25519.SignatureSize*2 {
		return ErrBadSignature
	}
	pk, err := hex.DecodeString(pkHex)
	if err != nil || len(pk) != ed25519.PublicKeySize {
		return ErrBadSignature
	}
	sig, err := hex.DecodeString(sHex)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return ErrBadSignature
	}
	msg := make([]byte, 0, len(PackSignatureDomain)+len(rawManifest))
	msg = append(msg, PackSignatureDomain...)
	msg = append(msg, rawManifest...)
	if !ed25519.Verify(ed25519.PublicKey(pk), msg, sig) {
		return ErrBadSignature
	}
	return nil
}
