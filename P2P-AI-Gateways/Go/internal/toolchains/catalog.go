// =============================================================================
// File: P2P-AI-Gateways/Go/internal/toolchains/catalog.go
// Purpose: Opt-in Phase 1 Blood & FTLC toolchain catalog plus dual-compiler
//          release gate (docs/standards/BLOOD-FTLC-AGENT-WORKFLOW-AND-INTEGRATION-PLAN.md).
// Security:
//   - CCR-2: every entry has DefaultEnabled=false and SilentDownloadAllowed=false.
//   - Dual-compiler safety: ftlc-dev-check and blood-check-exp have
//     ReleaseCompilerAllowed=false and emit SLSA label "dev-check-only".
//   - anomalyco/blood#4980: autofix review warning carried on blood-check-exp.
// =============================================================================

package toolchains

import (
	"errors"
	"fmt"
	"strings"
)

var (
	// ErrUnknownToolchain is returned for IDs outside the curated catalog.
	ErrUnknownToolchain = errors.New("toolchains: unknown toolchain id")
	// ErrReleaseCompilerBlocked is returned when a dev-check-only compiler is requested for release artifacts.
	ErrReleaseCompilerBlocked = errors.New("toolchains: toolchain is forbidden for production release builds")
)

// Toolchain describes one opt-in developer or sandbox peer toolchain.
type Toolchain struct {
	ID                     string   `json:"id"`
	Title                  string   `json:"title"`
	License                string   `json:"license"`
	DefaultEnabled         bool     `json:"default_enabled"`
	SilentDownloadAllowed  bool     `json:"silent_download_allowed"`
	DevCheckOnly           bool     `json:"dev_check_only"`
	ReleaseCompilerAllowed bool     `json:"release_compiler_allowed"`
	ExperimentalOnWindows  bool     `json:"experimental_on_windows"`
	PeerCapabilityTag      string   `json:"peer_capability_tag"`
	AttestationLabel       string   `json:"attestation_label"`
	Warnings               []string `json:"warnings"`
}

// ReleaseCheckVerdict reports whether a toolchain may produce signed release binaries.
type ReleaseCheckVerdict struct {
	ToolchainID            string   `json:"toolchain_id"`
	ReleaseCompilerAllowed bool     `json:"release_compiler_allowed"`
	AttestationLabel       string   `json:"attestation_label"`
	RecommendedFallback    string   `json:"recommended_fallback"`
	Warnings               []string `json:"warnings"`
}

var catalog = []Toolchain{
	{
		ID:                     "blood-check-exp",
		Title:                  "Blood Incremental Checker (Experimental)",
		License:                "MIT",
		DefaultEnabled:         false,
		SilentDownloadAllowed:  false,
		DevCheckOnly:           true,
		ReleaseCompilerAllowed: false,
		ExperimentalOnWindows:  true,
		PeerCapabilityTag:      "toolchain:blood-check-exp",
		AttestationLabel:       "dev-check-only",
		Warnings: []string{
			"Windows support is experimental; keep Rust/Go/TS/Python core runtimes until benchmarks prove parity.",
			"Always inspect `blood lint --fix` diffs (see anomalyco/blood#4980).",
			"Fast ~200 ms checks do not imply faster cold/full native builds.",
		},
	},
	{
		ID:                     "ftlc-dev-check",
		Title:                  "FTLC C/C++ Fast Dev Checker (Dual-Compiler Loop)",
		License:                "MIT-with-runtime-exception",
		DefaultEnabled:         false,
		SilentDownloadAllowed:  false,
		DevCheckOnly:           true,
		ReleaseCompilerAllowed: false,
		ExperimentalOnWindows:  true,
		PeerCapabilityTag:      "toolchain:ftlc-check-dev",
		AttestationLabel:       "dev-check-only",
		Warnings: []string{
			"Strictly dev-check-only: never ship production binaries compiled by FTLC (~8% avg runtime regression, -31% worst case in Lemire benchmarks).",
			"Always build final signed release artifacts with clang-gcc-msvc.",
		},
	},
	{
		ID:                     "bloodv2-bv2ir",
		Title:                  "BloodV2 Polyglot IR & .bv2 Checker (Experimental)",
		License:                "MIT",
		DefaultEnabled:         false,
		SilentDownloadAllowed:  false,
		DevCheckOnly:           true,
		ReleaseCompilerAllowed: false,
		ExperimentalOnWindows:  false,
		PeerCapabilityTag:      "toolchain:bloodv2-bv2ir",
		AttestationLabel:       "dev-check-only",
		Warnings: []string{
			"Public fork of anomalyco/blood (MIT); dev-check/IR-lowering only until full native parity.",
			"Always compile final release artifacts with rust-cargo or clang-gcc-msvc.",
		},
	},
	{
		ID:                     "nexus-polycc",
		Title:                  "nexus-polycc Polyglot Fast-Check Driver (Experimental)",
		License:                "MIT-with-runtime-exception",
		DefaultEnabled:         false,
		SilentDownloadAllowed:  false,
		DevCheckOnly:           true,
		ReleaseCompilerAllowed: false,
		ExperimentalOnWindows:  true,
		PeerCapabilityTag:      "toolchain:nexus-polycc",
		AttestationLabel:       "dev-check-only",
		Warnings: []string{
			"Renamed fork of rysana-os/ftlc; never emit 'FTLC' as nexus-polycc's brand (Rysana, Inc. trademark).",
			"Strictly dev-check-only; release builds must use production compiler (clang-gcc-msvc).",
		},
	},
	{
		ID:                     "rust-cargo",
		Title:                  "Rust / Cargo (Release Toolchain)",
		License:                "MIT-OR-Apache-2.0",
		DefaultEnabled:         false,
		SilentDownloadAllowed:  false,
		DevCheckOnly:           false,
		ReleaseCompilerAllowed: true,
		ExperimentalOnWindows:  false,
		PeerCapabilityTag:      "toolchain:rust-cargo",
		AttestationLabel:       "release-eligible",
		Warnings:               []string{},
	},
	{
		ID:                     "go-toolchain",
		Title:                  "Go Compiler & Vet (Release Toolchain)",
		License:                "BSD-3-Clause",
		DefaultEnabled:         false,
		SilentDownloadAllowed:  false,
		DevCheckOnly:           false,
		ReleaseCompilerAllowed: true,
		ExperimentalOnWindows:  false,
		PeerCapabilityTag:      "toolchain:go",
		AttestationLabel:       "release-eligible",
		Warnings:               []string{},
	},
	{
		ID:                     "clang-gcc-msvc",
		Title:                  "Clang / GCC / MSVC (C/C++ Release Toolchain)",
		License:                "Various-System",
		DefaultEnabled:         false,
		SilentDownloadAllowed:  false,
		DevCheckOnly:           false,
		ReleaseCompilerAllowed: true,
		ExperimentalOnWindows:  false,
		PeerCapabilityTag:      "toolchain:cpp-release",
		AttestationLabel:       "release-eligible",
		Warnings:               []string{},
	},
	{
		ID:                     "node-ts",
		Title:                  "Node.js / TypeScript (tsc --noEmit)",
		License:                "MIT-AND-Apache-2.0",
		DefaultEnabled:         false,
		SilentDownloadAllowed:  false,
		DevCheckOnly:           false,
		ReleaseCompilerAllowed: true,
		ExperimentalOnWindows:  false,
		PeerCapabilityTag:      "toolchain:node-ts",
		AttestationLabel:       "release-eligible",
		Warnings:               []string{},
	},
	{
		ID:                     "python-uv",
		Title:                  "Python / uv / pytest",
		License:                "PSF-AND-MIT-OR-Apache-2.0",
		DefaultEnabled:         false,
		SilentDownloadAllowed:  false,
		DevCheckOnly:           false,
		ReleaseCompilerAllowed: true,
		ExperimentalOnWindows:  false,
		PeerCapabilityTag:      "toolchain:python-uv",
		AttestationLabel:       "release-eligible",
		Warnings:               []string{},
	},
}

// Catalog returns defensive copies of all 9 curated toolchain descriptors.
func Catalog() []Toolchain {
	out := make([]Toolchain, len(catalog))
	for i, tc := range catalog {
		cp := tc
		cp.Warnings = append([]string(nil), tc.Warnings...)
		out[i] = cp
	}
	return out
}

// Lookup returns a toolchain by exact lowercase ID.
func Lookup(id string) (Toolchain, bool) {
	norm := strings.ToLower(strings.TrimSpace(id))
	for _, tc := range catalog {
		if tc.ID == norm {
			cp := tc
			cp.Warnings = append([]string(nil), tc.Warnings...)
			return cp, true
		}
	}
	return Toolchain{}, false
}

// CheckReleaseCompiler fails closed when a dev-check-only toolchain is selected for release builds.
func CheckReleaseCompiler(id string) (ReleaseCheckVerdict, error) {
	tc, ok := Lookup(id)
	if !ok {
		return ReleaseCheckVerdict{}, fmt.Errorf("%w: %q", ErrUnknownToolchain, id)
	}
	fallback := ""
	if !tc.ReleaseCompilerAllowed {
		if tc.ID == "ftlc-dev-check" || tc.ID == "nexus-polycc" {
			fallback = "clang-gcc-msvc"
		} else {
			fallback = "rust-cargo"
		}
		return ReleaseCheckVerdict{
			ToolchainID:            tc.ID,
			ReleaseCompilerAllowed: false,
			AttestationLabel:       tc.AttestationLabel,
			RecommendedFallback:    fallback,
			Warnings:               tc.Warnings,
		}, fmt.Errorf("%w: %s (use %s)", ErrReleaseCompilerBlocked, tc.ID, fallback)
	}
	return ReleaseCheckVerdict{
		ToolchainID:            tc.ID,
		ReleaseCompilerAllowed: true,
		AttestationLabel:       tc.AttestationLabel,
		RecommendedFallback:    fallback,
		Warnings:               tc.Warnings,
	}, nil
}
