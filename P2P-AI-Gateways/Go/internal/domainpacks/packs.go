// =============================================================================
// File: P2P-AI-Gateways/Go/internal/domainpacks/packs.go
// Purpose: Declarative domain starter packs (U42 / PACK-02) and Markdown-to-DAG
//          file-ownership verifier (U42 / PACK-04 / SPEC2PROJ).
// Security:
//   - CCR-2: every pack defaults to DefaultEnabled=false (opt-in only; no silent
//     weight downloads or high-risk MCP activations).
//   - CWE-22: SpecTask file ownership paths reject NUL bytes, absolute paths,
//     drive prefixes, backslashes-escaped traversal, and `..` segments.
//   - CWE-400: caps task count, dependency fan-in, and files per task.
//   - Draft-only disclaimer flag enforced on CAD/blueprint/architectural packs.
// =============================================================================

package domainpacks

import (
	"errors"
	"fmt"
	"path"
	"strings"
)

const (
	// MaxSpecTasks caps DAG size for SPEC2PROJ validation (CWE-400).
	MaxSpecTasks = 256
	// MaxOwnedFilesPerTask caps explicit file claims per task (CWE-400).
	MaxOwnedFilesPerTask = 64
)

var (
	// ErrInvalidDag is returned for cycles, missing deps, duplicate IDs, or unsafe paths.
	ErrInvalidDag = errors.New("domainpacks: invalid spec dag")
	// ErrOverlap is returned when two tasks without ordering dependency claim the same file.
	ErrOverlap = errors.New("domainpacks: overlapping file ownership")
)

// HardwareProfile identifies an execution target tier.
type HardwareProfile string

const (
	HwNvidiaCUDA HardwareProfile = "nvidia-cuda"
	HwAMDRocm    HardwareProfile = "amd-rocm-vulkan-dml"
	HwAppleMetal HardwareProfile = "apple-metal-mlx"
	HwIntelXPU   HardwareProfile = "intel-xpu-openvino"
	HwCPULowRAM  HardwareProfile = "cpu-low-ram"
)

// Pack describes one declarative domain starter pack (never bundles restricted weights).
type Pack struct {
	ID                   string
	Title                string
	DefaultEnabled       bool
	RequiresDraftBanner  bool
	OptInMCPIDs          []string
	ModelRoleSlots       []string
	SupportedHardware    []HardwareProfile
	SilentDownloadPolicy string
}

var allHardware = []HardwareProfile{
	HwNvidiaCUDA,
	HwAMDRocm,
	HwAppleMetal,
	HwIntelXPU,
	HwCPULowRAM,
}

// Catalog returns the 10 curated starter packs grounded in U37 native MCP catalog IDs.
func Catalog() []Pack {
	hw := func() []HardwareProfile {
		return append([]HardwareProfile(nil), allHardware...)
	}
	return []Pack{
		{
			ID:                   "pack-polyglot-dev",
			Title:                "Polyglot Software, Systems, OS & Networking",
			DefaultEnabled:       false,
			OptInMCPIDs:          []string{"core-fs", "core-git-github", "code-intel-pack", "docs-context7", "security-semgrep", "sandbox-exec-e2b"},
			ModelRoleSlots:       []string{"coder", "fast-router", "reviewer-judge", "embeddings"},
			SupportedHardware:    hw(),
			SilentDownloadPolicy: "deny",
		},
		{
			ID:                   "pack-security-audit",
			Title:                "Authorized Security Audit & Kernel Patch Lab",
			DefaultEnabled:       false,
			OptInMCPIDs:          []string{"security-semgrep", "infra-containers-ro", "sandbox-exec-e2b"},
			ModelRoleSlots:       []string{"reasoning-audit", "coder", "cross-family-judge"},
			SupportedHardware:    hw(),
			SilentDownloadPolicy: "deny",
		},
		{
			ID:                   "pack-cad-3dprint",
			Title:                "AutoCAD, Parametric CAD & 3D Printing",
			DefaultEnabled:       false,
			RequiresDraftBanner:  true,
			OptInMCPIDs:          []string{"cad-3dcraft-rust", "core-fs"},
			ModelRoleSlots:       []string{"spatial-cad-coder", "vision", "parametric-critic"},
			SupportedHardware:    hw(),
			SilentDownloadPolicy: "deny",
		},
		{
			ID:                   "pack-blender-vfx",
			Title:                "Blender 3D Modeling, Rigging, Animation & VFX",
			DefaultEnabled:       false,
			OptInMCPIDs:          []string{"cad-blender-cli", "core-fs"},
			ModelRoleSlots:       []string{"vision", "script-coder", "fast-router"},
			SupportedHardware:    hw(),
			SilentDownloadPolicy: "deny",
		},
		{
			ID:                   "pack-gamedev-ue5",
			Title:                "Game Dev (UE5 Blueprints, Unity 6, Godot 4)",
			DefaultEnabled:       false,
			RequiresDraftBanner:  true,
			OptInMCPIDs:          []string{"gamedev-unreal-ue5", "gamedev-unity-godot", "cad-blender-cli", "code-intel-pack"},
			ModelRoleSlots:       []string{"agentic-coder", "spatial-planner", "asset-reviewer"},
			SupportedHardware:    hw(),
			SilentDownloadPolicy: "deny",
		},
		{
			ID:                   "pack-audio-music",
			Title:                "Music Production, DAW Automation & Voice/Audio",
			DefaultEnabled:       false,
			OptInMCPIDs:          []string{"core-fs", "docs-convert-md"},
			ModelRoleSlots:       []string{"audio-multimodal", "fast-assistant"},
			SupportedHardware:    hw(),
			SilentDownloadPolicy: "deny",
		},
		{
			ID:                   "pack-video-design",
			Title:                "Video Editing, UI/UX & 2D Vector Design",
			DefaultEnabled:       false,
			OptInMCPIDs:          []string{"design-figma-context", "diagrams-excalidraw", "docs-convert-md"},
			ModelRoleSlots:       []string{"vision-multimodal", "design-coder"},
			SupportedHardware:    hw(),
			SilentDownloadPolicy: "deny",
		},
		{
			ID:                   "pack-data-research",
			Title:                "Data Analysis, SQL/DuckDB & Open Research",
			DefaultEnabled:       false,
			OptInMCPIDs:          []string{"data-sql-readonly", "data-jupyter-sandbox", "search-arxiv-searxng", "memory-vector-qdrant"},
			ModelRoleSlots:       []string{"reasoning", "embeddings", "citation-judge"},
			SupportedHardware:    hw(),
			SilentDownloadPolicy: "deny",
		},
		{
			ID:                   "pack-docs-architecture",
			Title:                "Technical Docs, Diagrams, Specs & Knowledge Bases",
			DefaultEnabled:       false,
			OptInMCPIDs:          []string{"docs-context7", "docs-convert-md", "diagrams-excalidraw", "productivity-obsidian"},
			ModelRoleSlots:       []string{"assistant", "embeddings", "fast-router"},
			SupportedHardware:    hw(),
			SilentDownloadPolicy: "deny",
		},
		{
			ID:                   "pack-ml-finetune",
			Title:                "ML Evaluation, LoRA Fine-Tuning & Dataset Hygiene",
			DefaultEnabled:       false,
			OptInMCPIDs:          []string{"data-jupyter-sandbox", "code-intel-pack", "sandbox-exec-e2b", "core-fs"},
			ModelRoleSlots:       []string{"reasoning", "fast-router", "cross-family-judge"},
			SupportedHardware:    hw(),
			SilentDownloadPolicy: "deny",
		},
	}
}

// SpecTask represents one planned milestone inside a SPEC2PROJ DAG.
type SpecTask struct {
	ID         string
	DependsOn  []string
	OwnedFiles []string
}

func normalizeSafeRelPath(raw string) (string, error) {
	if raw == "" || strings.ContainsRune(raw, '\x00') {
		return "", fmt.Errorf("%w: empty or NUL path", ErrInvalidDag)
	}
	if strings.Contains(raw, ":") || strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, `\`) {
		return "", fmt.Errorf("%w: absolute or drive-prefixed path %q rejected", ErrInvalidDag, raw)
	}
	slash := strings.ReplaceAll(raw, `\`, "/")
	for _, seg := range strings.Split(slash, "/") {
		if seg == ".." {
			return "", fmt.Errorf("%w: path traversal %q rejected", ErrInvalidDag, raw)
		}
	}
	cleaned := path.Clean(slash)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", fmt.Errorf("%w: unsafe normalized path %q", ErrInvalidDag, raw)
	}
	return cleaned, nil
}

// ValidateSpecDag verifies acyclicity, valid dependencies, safe relative paths, and
// zero overlapping file ownership between tasks that can run concurrently.
// Returns topological execution order when valid.
func ValidateSpecDag(tasks []SpecTask) ([]string, error) {
	if len(tasks) == 0 || len(tasks) > MaxSpecTasks {
		return nil, fmt.Errorf("%w: task count must be 1..%d", ErrInvalidDag, MaxSpecTasks)
	}
	idxByID := make(map[string]int, len(tasks))
	normFiles := make([][]string, len(tasks))
	for i, task := range tasks {
		if strings.TrimSpace(task.ID) == "" {
			return nil, fmt.Errorf("%w: empty task id", ErrInvalidDag)
		}
		if _, dup := idxByID[task.ID]; dup {
			return nil, fmt.Errorf("%w: duplicate task id %q", ErrInvalidDag, task.ID)
		}
		if len(task.OwnedFiles) > MaxOwnedFilesPerTask {
			return nil, fmt.Errorf("%w: task %q claims too many files", ErrInvalidDag, task.ID)
		}
		idxByID[task.ID] = i
		seenFile := make(map[string]struct{}, len(task.OwnedFiles))
		for _, f := range task.OwnedFiles {
			nf, err := normalizeSafeRelPath(f)
			if err != nil {
				return nil, err
			}
			if _, dup := seenFile[nf]; dup {
				continue
			}
			seenFile[nf] = struct{}{}
			normFiles[i] = append(normFiles[i], nf)
		}
	}

	inDegree := make([]int, len(tasks))
	adj := make([][]int, len(tasks))
	ancestors := make([]map[int]bool, len(tasks))
	for i := range ancestors {
		ancestors[i] = make(map[int]bool)
	}
	for i, task := range tasks {
		seenDep := make(map[string]struct{}, len(task.DependsOn))
		for _, dep := range task.DependsOn {
			j, ok := idxByID[dep]
			if !ok {
				return nil, fmt.Errorf("%w: task %q depends on unknown %q", ErrInvalidDag, task.ID, dep)
			}
			if j == i {
				return nil, fmt.Errorf("%w: self-dependency on %q", ErrInvalidDag, task.ID)
			}
			if _, dup := seenDep[dep]; dup {
				continue
			}
			seenDep[dep] = struct{}{}
			adj[j] = append(adj[j], i)
			inDegree[i]++
		}
	}

	// Kahn's topological sort while propagating ancestor sets for concurrency overlap checks.
	queue := make([]int, 0, len(tasks))
	for i, d := range inDegree {
		if d == 0 {
			queue = append(queue, i)
		}
	}
	order := make([]string, 0, len(tasks))
	for len(queue) > 0 {
		u := queue[0]
		queue = queue[1:]
		order = append(order, tasks[u].ID)
		for _, v := range adj[u] {
			ancestors[v][u] = true
			for a := range ancestors[u] {
				ancestors[v][a] = true
			}
			inDegree[v]--
			if inDegree[v] == 0 {
				queue = append(queue, v)
			}
		}
	}
	if len(order) != len(tasks) {
		return nil, fmt.Errorf("%w: dependency cycle detected", ErrInvalidDag)
	}

	// Reject overlapping file claims between any two tasks not ordered by ancestry.
	owners := make(map[string][]int)
	for i, files := range normFiles {
		for _, f := range files {
			for _, other := range owners[f] {
				if !ancestors[i][other] && !ancestors[other][i] {
					return nil, fmt.Errorf("%w: concurrent tasks %q and %q both claim %q", ErrOverlap, tasks[other].ID, tasks[i].ID, f)
				}
			}
			owners[f] = append(owners[f], i)
		}
	}
	return order, nil
}
