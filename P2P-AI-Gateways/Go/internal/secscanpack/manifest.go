// =============================================================================
// File: P2P-AI-Gateways/Go/internal/secscanpack/manifest.go
// Purpose: Allow-listed offline `sec-scan` & `diagnostics` rule-bundle manifest
//          validator (docs/features/tool-capability-plan.md:175).
// Security:
//   - CWE-78 / CWE-494: accepts only pinned offline scanner IDs with valid
//     SHA-256 rule bundle digests and refuses remote rule URLs or arbitrary commands.
//   - CWE-20: enforces safe argv flags without shell metacharacters.
// =============================================================================

package secscanpack

import (
	"errors"
	"fmt"
	"strings"
)

var (
	// ErrDisallowedScanner is returned for scanner names outside the reviewed allow-list.
	ErrDisallowedScanner = errors.New("secscanpack: scanner not allowed")
	// ErrInvalidBundle is returned for missing/invalid rule SHA-256, online flags, or unsafe args.
	ErrInvalidBundle = errors.New("secscanpack: invalid offline rule bundle")
)

var allowedScanners = map[string]struct{}{
	"ruff":       {},
	"eslint":     {},
	"shellcheck": {},
	"gosec":      {},
	"bandit":     {},
	"semgrep":    {},
	"gitleaks":   {},
}

// ScannerSpec declares one pinned offline scanner entry.
type ScannerSpec struct {
	ID               string
	Version          string
	RuleBundleSHA256 string
	OfflineOnly      bool
	Args             []string
}

func isSHA256(s string) bool {
	if len(s) != 64 {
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

func safeArg(a string) bool {
	if a == "" || len(a) > 128 {
		return false
	}
	return !strings.ContainsAny(a, ";|&$`\n\r\x00")
}

// ValidateManifest verifies every scanner is allow-listed, offline-only, digest-pinned, and shell-safe.
func ValidateManifest(specs []ScannerSpec) error {
	if len(specs) == 0 {
		return fmt.Errorf("%w: empty manifest", ErrInvalidBundle)
	}
	seen := make(map[string]struct{}, len(specs))
	for _, s := range specs {
		id := strings.ToLower(strings.TrimSpace(s.ID))
		if _, ok := allowedScanners[id]; !ok {
			return fmt.Errorf("%w: %q", ErrDisallowedScanner, s.ID)
		}
		if _, dup := seen[id]; dup {
			return fmt.Errorf("%w: duplicate scanner %q", ErrInvalidBundle, id)
		}
		seen[id] = struct{}{}
		if strings.TrimSpace(s.Version) == "" || !s.OfflineOnly || !isSHA256(strings.ToLower(s.RuleBundleSHA256)) {
			return fmt.Errorf("%w: scanner %q must be versioned, offline-only, and SHA-256 pinned", ErrInvalidBundle, id)
		}
		for _, arg := range s.Args {
			if !safeArg(arg) || strings.Contains(arg, "http://") || strings.Contains(arg, "https://") {
				return fmt.Errorf("%w: unsafe arg %q for scanner %q", ErrInvalidBundle, arg, id)
			}
		}
	}
	return nil
}
