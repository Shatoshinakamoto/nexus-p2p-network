// =============================================================================
// File: P2P-AI-Gateways/Go/internal/affectedtest/planner.go
// Purpose: Affected-test-only DAG mapper inspired by anomalyco/blood's
//          incremental `blood test` verification loop (7K14OLdGvu8). Maps
//          changed file paths deterministically to minimal Go, Rust, TS, and
//          docs validation targets without executing shell commands.
// Security:
//   - CWE-22: rejects traversal segments and absolute/drive-prefixed paths.
//   - CWE-78: returns structured target lists only; never constructs shell text.
//   - CWE-400: caps inspected file count at MaxFiles (1024).
// =============================================================================

package affectedtest

import (
	"errors"
	"sort"
	"strings"
)

// MaxFiles caps paths accepted in one planning request (CWE-400).
const MaxFiles = 1024

// ErrInvalidInput is returned when paths exceed bounds or contain traversal.
var ErrInvalidInput = errors.New("affectedtest: invalid file list")

// PlanResult enumerates minimal affected test targets.
type PlanResult struct {
	GoPackages             []string `json:"go_packages"`
	CargoCrates            []string `json:"cargo_crates"`
	FrontendTSC            bool     `json:"frontend_tsc"`
	RequiresAPIDocsCheck   bool     `json:"requires_api_docs_check"`
	RequiresSetupBundleChk bool     `json:"requires_setup_bundle_check"`
	RequiresInventoryCheck bool     `json:"requires_inventory_check"`
}

func safeRelPath(raw string) (string, error) {
	if raw == "" || strings.ContainsRune(raw, '\x00') || strings.Contains(raw, ":") || strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, `\`) {
		return "", ErrInvalidInput
	}
	norm := strings.ReplaceAll(raw, `\`, "/")
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".." {
			return "", ErrInvalidInput
		}
	}
	return strings.TrimPrefix(norm, "./"), nil
}

// Plan maps changed relative paths to the smallest relevant validation targets.
func Plan(paths []string) (PlanResult, error) {
	if len(paths) > MaxFiles {
		return PlanResult{}, ErrInvalidInput
	}
	goSet := make(map[string]struct{})
	cargoSet := make(map[string]struct{})
	res := PlanResult{
		GoPackages:  make([]string, 0),
		CargoCrates: make([]string, 0),
	}

	for _, raw := range paths {
		p, err := safeRelPath(strings.TrimSpace(raw))
		if err != nil {
			return PlanResult{}, err
		}
		switch {
		case strings.HasPrefix(p, "P2P-AI-Gateways/Go/internal/"):
			rest := strings.TrimPrefix(p, "P2P-AI-Gateways/Go/internal/")
			if pkg := strings.SplitN(rest, "/", 2)[0]; pkg != "" {
				goSet["./internal/"+pkg] = struct{}{}
				res.RequiresSetupBundleChk = true
				if pkg == "gateway" {
					res.RequiresAPIDocsCheck = true
				}
			}
		case strings.HasPrefix(p, "crates/"):
			rest := strings.TrimPrefix(p, "crates/")
			if krate := strings.SplitN(rest, "/", 2)[0]; krate != "" {
				cargoSet[krate] = struct{}{}
			}
		case strings.HasPrefix(p, "claude-ui/"), strings.HasPrefix(p, "src/app/"):
			res.FrontendTSC = true
		case strings.HasPrefix(p, "docs/api/"):
			res.RequiresAPIDocsCheck = true
			res.RequiresInventoryCheck = true
		case strings.HasPrefix(p, "docs/"):
			res.RequiresInventoryCheck = true
		}
	}

	for pkg := range goSet {
		res.GoPackages = append(res.GoPackages, pkg)
	}
	sort.Strings(res.GoPackages)
	for k := range cargoSet {
		res.CargoCrates = append(res.CargoCrates, k)
	}
	sort.Strings(res.CargoCrates)
	return res, nil
}
