// =============================================================================
// File: P2P-AI-Gateways/Go/internal/heretic/adapter.go
// Purpose: Opt-in, arm's-length descriptor for p-e-w/heretic (AGPL-3.0-or-later).
// License boundary: NEVER link or vendor Heretic Python source into Apache-2.0
//   or MIT packages. Offered strictly as a user-consented external CLI job
//   inside an isolated sandbox (CCR-2, CCR-6), alongside native Rust ABLT-01..05.
// Security: CWE-20, CWE-78, CWE-862; NIST CM-7/SI-10.
// =============================================================================

package heretic

import "errors"

type Descriptor struct {
	ID                    string `json:"id"`
	RepoURL               string `json:"repo_url"`
	LicenseSPDX           string `json:"license_spdx"`
	DefaultEnabled        bool   `json:"default_enabled"`
	SilentDownloadAllowed bool   `json:"silent_download_allowed"`
	ArmsLengthCLIOnly     bool   `json:"arms_length_cli_only"`
	RequiresAgplConsent   bool   `json:"requires_agpl_consent"`
	NativeFallback        string `json:"native_fallback"`
}

func DefaultDescriptor() Descriptor {
	return Descriptor{
		ID:                    "heretic-cli-agpl",
		RepoURL:               "https://github.com/p-e-w/heretic",
		LicenseSPDX:           "AGPL-3.0-or-later",
		DefaultEnabled:        false,
		SilentDownloadAllowed: false,
		ArmsLengthCLIOnly:     true,
		RequiresAgplConsent:   true,
		NativeFallback:        "direction_ablate.rs (ABLT-01..05 clean-room MIT/Apache-2.0)",
	}
}

func AuthorizeRun(agplConsentAccepted bool, dualUseAcknowledged bool, sandboxed bool) error {
	if !agplConsentAccepted {
		return errors.New("explicit AGPL-3.0-or-later consent required before invoking external heretic CLI")
	}
	if !dualUseAcknowledged {
		return errors.New("explicit dual-use research acknowledgement required")
	}
	if !sandboxed {
		return errors.New("external heretic CLI must execute inside an isolated sandbox (CCR-6)")
	}
	return nil
}
