// =============================================================================
// File: P2P-AI-Gateways/Go/internal/slsaprov/provenance.go
// Purpose: Validates SLSA in-toto provenance envelopes and multi-arch release
//          image subject digests (docs/MASTER-TODO.md:214).
// Security:
//   - CWE-345 / CWE-494: fail-closed checks on predicate type, allow-listed
//     builder ID, exact SHA-256 subject digests, and required architectures.
// =============================================================================

package slsaprov

import (
	"errors"
	"fmt"
	"strings"
)

// PredicateTypeV1 is the canonical SLSA v1.0 provenance predicate URI.
const PredicateTypeV1 = "https://slsa.dev/provenance/v1"

var (
	// ErrInvalidProvenance is returned for malformed or untrusted provenance envelopes.
	ErrInvalidProvenance = errors.New("slsaprov: invalid provenance envelope")
	// ErrMissingArch is returned when required multi-arch digests are absent.
	ErrMissingArch = errors.New("slsaprov: missing required architecture")
)

// Subject binds one release artifact platform to its SHA-256 digest.
type Subject struct {
	Name   string
	Arch   string
	SHA256 string
}

// Envelope represents a minimal parsed SLSA provenance statement.
type Envelope struct {
	PredicateType string
	BuilderID     string
	CommitSHA     string
	Subjects      []Subject
}

func isHex(s string, want int) bool {
	if len(s) != want {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// Verify checks predicate URI, trusted builder allow-list, 40-char commit SHA,
// valid 64-char SHA-256 digests, and coverage of all requiredArches (e.g., linux/amd64, linux/arm64).
func Verify(env Envelope, trustedBuilders map[string]struct{}, requiredArches []string) error {
	if env.PredicateType != PredicateTypeV1 {
		return fmt.Errorf("%w: unexpected predicateType %q", ErrInvalidProvenance, env.PredicateType)
	}
	if _, ok := trustedBuilders[env.BuilderID]; !ok {
		return fmt.Errorf("%w: untrusted builder %q", ErrInvalidProvenance, env.BuilderID)
	}
	if !isHex(strings.ToLower(env.CommitSHA), 40) {
		return fmt.Errorf("%w: invalid commit SHA", ErrInvalidProvenance)
	}
	if len(env.Subjects) == 0 {
		return fmt.Errorf("%w: empty subjects", ErrInvalidProvenance)
	}
	seenArch := make(map[string]struct{}, len(env.Subjects))
	for _, s := range env.Subjects {
		if strings.TrimSpace(s.Name) == "" || !isHex(strings.ToLower(s.SHA256), 64) {
			return fmt.Errorf("%w: invalid subject digest for %q", ErrInvalidProvenance, s.Name)
		}
		seenArch[strings.ToLower(strings.TrimSpace(s.Arch))] = struct{}{}
	}
	for _, arch := range requiredArches {
		if _, ok := seenArch[strings.ToLower(strings.TrimSpace(arch))]; !ok {
			return fmt.Errorf("%w: %s", ErrMissingArch, arch)
		}
	}
	return nil
}
