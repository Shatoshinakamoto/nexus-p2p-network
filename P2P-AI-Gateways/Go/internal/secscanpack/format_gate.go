// =============================================================================
// File: P2P-AI-Gateways/Go/internal/secscanpack/format_gate.go
// Purpose: Non-executable model serialization format allow-list and sandbox
//          default-deny egress profile check (RAND SL3-SL4, LLM supply chain).
// Security:
//   - CWE-502: refuses pickle-capable executable weight formats (.pt, .pth,
//     .bin, .pkl, .ckpt, .joblib) and accepts only non-executable containers.
//   - CWE-22: rejects traversal segments in model filenames.
// =============================================================================

package secscanpack

import (
	"errors"
	"path"
	"strings"
)

// ErrUnsafeModelFormat is returned for executable/pickle or unknown model containers.
var ErrUnsafeModelFormat = errors.New("secscanpack: unsafe or unsupported model format")

var safeModelExts = map[string]struct{}{
	".safetensors": {},
	".gguf":        {},
	".nexus":       {},
	".nxm":         {},
	".nxu":         {},
	".nxdb":        {},
}

var blockedPickleExts = map[string]struct{}{
	".pt":     {},
	".pth":    {},
	".bin":    {},
	".pkl":    {},
	".pickle": {},
	".ckpt":   {},
	".joblib": {},
}

// CheckModelFormatAllowList verifies a model artifact filename uses a safe non-executable format.
func CheckModelFormatAllowList(filename string) (string, error) {
	clean := strings.TrimSpace(strings.ReplaceAll(filename, "\\", "/"))
	if clean == "" || strings.Contains(clean, "\x00") || strings.Contains(clean, "..") {
		return "", ErrUnsafeModelFormat
	}
	ext := strings.ToLower(path.Ext(clean))
	if _, bad := blockedPickleExts[ext]; bad {
		return ext, ErrUnsafeModelFormat
	}
	if _, ok := safeModelExts[ext]; !ok {
		return ext, ErrUnsafeModelFormat
	}
	return ext, nil
}
