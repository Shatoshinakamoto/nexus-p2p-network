// =============================================================================
// File: P2P-AI-Gateways/Go/internal/domainpacks/dynamic.go
// Purpose: Dynamic user-extensible domain starter pack validator (U42,
//          Dynamic-vs-Static Philosophy): lets users and operators submit custom
//          JSON starter pack manifests validated fail-closed alongside the 10
//          compiled-in packs without recompiling.
// Security:
//   - CCR-2: requires default_enabled=false and silent_download_allowed=false.
//   - CWE-20: DisallowUnknownFields, strict pack-* kebab-case IDs, title checks,
//     and MCP ID allow-list derived from Catalog().
//   - CWE-400: caps manifest size (256 KiB) and pack count (64).
// =============================================================================

package domainpacks

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	// CustomPackSchema identifies user-supplied dynamic pack manifests.
	CustomPackSchema = "nexus.custom-domain-packs.v1"
	// MaxCustomPackBytes caps raw JSON bytes for custom pack manifests (CWE-400).
	MaxCustomPackBytes = 256 << 10
	// MaxCustomPacks caps custom packs per manifest (CWE-400).
	MaxCustomPacks = 64
)

// ErrInvalidCustomPack is returned when a dynamic pack manifest fails validation.
var ErrInvalidCustomPack = errors.New("domainpacks: invalid custom pack manifest")

// CustomPackManifest represents a user-defined starter pack JSON document.
type CustomPackManifest struct {
	Schema string             `json:"schema"`
	Packs  []CustomDomainPack `json:"packs"`
}

// CustomDomainPack describes one dynamically registered opt-in domain pack.
type CustomDomainPack struct {
	ID                    string            `json:"id"`
	Title                 string            `json:"title"`
	DefaultEnabled        bool              `json:"default_enabled"`
	SilentDownloadAllowed bool              `json:"silent_download_allowed"`
	RequiresDraftBanner   bool              `json:"requires_draft_banner"`
	OptInMCPIDs           []string          `json:"opt_in_mcp_ids"`
	ModelRoleSlots        []string          `json:"model_role_slots"`
	SupportedHardware     []HardwareProfile `json:"supported_hardware"`
}

func validPackID(id string) bool {
	if len(id) < 6 || len(id) > 64 || !strings.HasPrefix(id, "pack-") || strings.HasSuffix(id, "-") || strings.Contains(id, "--") {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
			return false
		}
	}
	return true
}

func knownMCPIDs() map[string]struct{} {
	out := make(map[string]struct{})
	for _, p := range Catalog() {
		for _, id := range p.OptInMCPIDs {
			out[id] = struct{}{}
		}
	}
	return out
}

func knownHardware() map[HardwareProfile]struct{} {
	out := make(map[HardwareProfile]struct{}, len(allHardware))
	for _, h := range allHardware {
		out[h] = struct{}{}
	}
	return out
}

// ValidateCustomPackJSON strictly parses and validates a dynamic custom pack manifest.
func ValidateCustomPackJSON(raw []byte) (CustomPackManifest, error) {
	if len(raw) > MaxCustomPackBytes {
		return CustomPackManifest{}, fmt.Errorf("%w: exceeds %d bytes", ErrInvalidCustomPack, MaxCustomPackBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var m CustomPackManifest
	if err := dec.Decode(&m); err != nil {
		return CustomPackManifest{}, fmt.Errorf("%w: %v", ErrInvalidCustomPack, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return CustomPackManifest{}, fmt.Errorf("%w: trailing JSON data", ErrInvalidCustomPack)
	}
	if m.Schema != CustomPackSchema {
		return CustomPackManifest{}, fmt.Errorf("%w: unsupported schema %q", ErrInvalidCustomPack, m.Schema)
	}
	if len(m.Packs) == 0 || len(m.Packs) > MaxCustomPacks {
		return CustomPackManifest{}, fmt.Errorf("%w: pack count must be 1..%d", ErrInvalidCustomPack, MaxCustomPacks)
	}

	builtins := make(map[string]struct{})
	for _, p := range Catalog() {
		builtins[p.ID] = struct{}{}
	}
	mcps := knownMCPIDs()
	hws := knownHardware()
	seen := make(map[string]struct{}, len(m.Packs))

	for _, p := range m.Packs {
		if !validPackID(p.ID) {
			return CustomPackManifest{}, fmt.Errorf("%w: invalid pack id %q", ErrInvalidCustomPack, p.ID)
		}
		if _, dup := builtins[p.ID]; dup {
			return CustomPackManifest{}, fmt.Errorf("%w: collides with built-in pack %q", ErrInvalidCustomPack, p.ID)
		}
		if _, dup := seen[p.ID]; dup {
			return CustomPackManifest{}, fmt.Errorf("%w: duplicate pack id %q", ErrInvalidCustomPack, p.ID)
		}
		seen[p.ID] = struct{}{}

		title := strings.TrimSpace(p.Title)
		if title == "" || len(title) > 128 || strings.ContainsAny(title, "\x00\r\n\t") {
			return CustomPackManifest{}, fmt.Errorf("%w: invalid title for %q", ErrInvalidCustomPack, p.ID)
		}
		// SECURITY: enforce deny-by-default and forbid silent downloads (CCR-2).
		if p.DefaultEnabled || p.SilentDownloadAllowed {
			return CustomPackManifest{}, fmt.Errorf("%w: pack %q must keep default_enabled and silent_download_allowed false", ErrInvalidCustomPack, p.ID)
		}
		if len(p.ModelRoleSlots) == 0 || len(p.SupportedHardware) == 0 {
			return CustomPackManifest{}, fmt.Errorf("%w: pack %q requires model_role_slots and supported_hardware", ErrInvalidCustomPack, p.ID)
		}
		for _, hw := range p.SupportedHardware {
			if _, ok := hws[hw]; !ok {
				return CustomPackManifest{}, fmt.Errorf("%w: unknown hardware profile %q", ErrInvalidCustomPack, hw)
			}
		}
		for _, mcp := range p.OptInMCPIDs {
			if _, ok := mcps[mcp]; !ok {
				return CustomPackManifest{}, fmt.Errorf("%w: unknown MCP id %q in %q", ErrInvalidCustomPack, mcp, p.ID)
			}
		}
	}
	return m, nil
}
