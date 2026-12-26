package api

// keys.go -- API key record and monthly metering struct (moved from package gateway core.go
// by ADR-051 R-3, PRC-F-28c, 2026-12-25; no behaviour change).
//
// Security controls:
//   - Hash stores SHA-256 key digests only (CWE-256).
//   - Licence enforces operator-set ceilings that request headers/bodies can only narrow (CWE-863).
// Dependencies: internal/flow only.

import (
	"strings"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/flow"
)

// APIKey is one stored API key record. Only the SHA-256 Hash is kept.
type APIKey struct {
	ID, Name, Role, Hash string
	MonthlyCap           *int64
	RPS                  *float64
	// Models, when not empty, is the allow-list of models this key may list and use.
	Models []string `json:"Models,omitempty"`
	// MinTrust is the lowest node level this key's requests may use ("private", "trusted", or "public").
	MinTrust string `json:"MinTrust,omitempty"`
	// Issuer is the id of the key_issuer key that created this user key, or empty (admin).
	Issuer string `json:"Issuer,omitempty"`
	// MonthlyRequests, ProjectTokens and ProjectRequests are opt-in UTC monthly caps (nil = off, PRC-F-35).
	MonthlyRequests *int64 `json:"MonthlyRequests,omitempty"`
	ProjectTokens   *int64 `json:"ProjectTokens,omitempty"`
	ProjectRequests *int64 `json:"ProjectRequests,omitempty"`
	// Licence is an optional operator-set policy ceiling on this API key (ADR-056 P2).
	Licence *flow.LicenceSettings `json:"Licence,omitempty"`
}

// MayUse reports whether key k may list and use model.
// Admin keys and keys without an allow-list may use every model; otherwise model must match
// an entry (":latest" ignored on both sides) or start with a prefix entry ending in "*".
// Security: single deny-by-default entitlement check for catalog, inference, embeddings, and /api/show (OWASP API5, CWE-639).
func (k *APIKey) MayUse(model string) bool {
	if k == nil {
		return false
	}
	if k.Role == "admin" || len(k.Models) == 0 {
		return true
	}
	b := strings.TrimSuffix(model, ":latest")
	for _, e := range k.Models {
		if strings.HasSuffix(e, "*") {
			if strings.HasPrefix(model, strings.TrimSuffix(e, "*")) {
				return true
			}
			continue
		}
		if strings.TrimSuffix(e, ":latest") == b {
			return true
		}
	}
	return false
}

// Usage counts monthly prompt tokens, completion tokens, and requests for one key or project.
type Usage struct {
	Prompt   int64 `json:"prompt_tokens"`
	Compl    int64 `json:"completion_tokens"`
	Requests int64 `json:"requests"`
}
