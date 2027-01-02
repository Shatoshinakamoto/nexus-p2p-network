// =============================================================================
// File: P2P-AI-Gateways/Go/internal/monorepo/manifest.go
// Purpose: MONO-TEMPLATE-04 pure Go validator & unity-plan helper matching
//          Nexus-Mono-Repo's templates/monorepo/ security contract.
// Security:
//   - CWE-20: strict repo-ID allow-list ^[a-z0-9][a-z0-9_-]{0,63}$.
//   - CWE-22: clean relative prefix only (no '..', drive letters, '\', leading '/').
//   - CWE-88 / CWE-918: https:// or ssh:// URLs only; branch rejects leading '-'.
//   - Fail-closed: push_allowed=true rejected for read-only / upstream / archived roles.
// =============================================================================

package monorepo

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

var (
	repoIDRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	badCtrlRe = regexp.MustCompile(`[\x00-\x1f\x7f\s]`)
)

// RepoEntry describes one repository inside a context-saving monorepo manifest.
type RepoEntry struct {
	ID            string `json:"id"`
	URL           string `json:"url"`
	Prefix        string `json:"prefix"`
	DefaultBranch string `json:"default_branch"`
	Role          string `json:"role"`
	PushAllowed   bool   `json:"push_allowed"`
}

// Manifest mirrors manifests/repositories.json (minimal validated subset).
type Manifest struct {
	Repositories []RepoEntry `json:"repositories"`
}

// ValidateManifest enforces strict repo-ID, CWE-22 prefix, URL, branch, and RO push guards.
func ValidateManifest(m Manifest) error {
	if len(m.Repositories) == 0 {
		return errors.New("manifest must contain at least one repository")
	}
	if len(m.Repositories) > 512 {
		return errors.New("manifest exceeds 512 repository bound")
	}
	seen := make(map[string]struct{}, len(m.Repositories))
	for _, r := range m.Repositories {
		if !repoIDRe.MatchString(r.ID) {
			return fmt.Errorf("invalid repo id %q", r.ID)
		}
		if _, dup := seen[r.ID]; dup {
			return fmt.Errorf("duplicate repo id %q", r.ID)
		}
		seen[r.ID] = struct{}{}
		if err := validatePrefix(r.Prefix); err != nil {
			return fmt.Errorf("repo %s: %w", r.ID, err)
		}
		if err := validateURL(r.URL); err != nil {
			return fmt.Errorf("repo %s: %w", r.ID, err)
		}
		if err := validateBranch(r.DefaultBranch); err != nil {
			return fmt.Errorf("repo %s: %w", r.ID, err)
		}
		role := strings.ToLower(strings.TrimSpace(r.Role))
		if (role == "read-only" || role == "upstream" || role == "archived") && r.PushAllowed {
			return fmt.Errorf("repo %s: push_allowed must be false for role %q", r.ID, r.Role)
		}
	}
	return nil
}

// PlanUnityTargets returns sibling repo IDs eligible for cross-repo brainstorming.
func PlanUnityTargets(m Manifest, sourceID string) ([]string, error) {
	if err := ValidateManifest(m); err != nil {
		return nil, err
	}
	found := false
	out := make([]string, 0, len(m.Repositories))
	for _, r := range m.Repositories {
		if r.ID == sourceID {
			found = true
			continue
		}
		role := strings.ToLower(strings.TrimSpace(r.Role))
		if role == "archived" {
			continue
		}
		out = append(out, r.ID)
	}
	if !found {
		return nil, fmt.Errorf("unknown source repo %q", sourceID)
	}
	return out, nil
}

func validatePrefix(p string) error {
	if p == "" || len(p) > 256 || strings.Contains(p, `\`) || strings.Contains(p, ":") || strings.HasPrefix(p, "/") || strings.ContainsRune(p, '\x00') {
		return errors.New("prefix must be a clean relative POSIX path")
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return errors.New("prefix contains empty or traversal segment")
		}
	}
	return nil
}

func validateURL(u string) error {
	if u == "" || len(u) > 512 || badCtrlRe.MatchString(u) {
		return errors.New("invalid URL characters or length")
	}
	if !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "ssh://") {
		return errors.New("URL must start with https:// or ssh://")
	}
	return nil
}

func validateBranch(b string) error {
	if b == "" || len(b) > 128 || strings.HasPrefix(b, "-") || strings.Contains(b, "..") || badCtrlRe.MatchString(b) {
		return errors.New("invalid default_branch")
	}
	return nil
}
