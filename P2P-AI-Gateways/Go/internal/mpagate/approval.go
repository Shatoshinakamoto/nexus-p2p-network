// =============================================================================
// File: P2P-AI-Gateways/Go/internal/mpagate/approval.go
// Purpose: Multi-Party Authorization (MPA) k-of-n Ed25519 export gate for
//          high-value assets (model weights, inference/serving code, adapters,
//          trust lists), aligned with RAND SL3-SL4 and separating code vs.
//          weights threat classes (Google Dec 24-25 2026 Form 8-K lesson).
// Security:
//   - CWE-287 / CWE-347: rejects duplicate approver IDs/keys, expired or overly
//     long approval windows, unknown asset classes, and invalid Ed25519 sigs.
//   - CWE-345: domain-separated canonical payload prevents cross-action replay.
// =============================================================================

package mpagate

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	// DomainPrefix separates MPA export signatures from all other signing domains.
	DomainPrefix = "NEXUS-MPA-EXPORT-V1"
	// MaxWindowSecs bounds approval ticket lifetime to 24 hours.
	MaxWindowSecs int64 = 86400
	// MaxApprovers caps the configured approver ring size.
	MaxApprovers = 32
)

// ErrInvalidRequest indicates malformed MPA parameters.
var ErrInvalidRequest = errors.New("mpagate: invalid export authorization request")

// AssetClass distinguishes high-value assets explicitly.
type AssetClass string

const (
	AssetWeights   AssetClass = "weights"
	AssetCode      AssetClass = "code"
	AssetAdapter   AssetClass = "adapter"
	AssetTrustList AssetClass = "trust_list"
)

func validAssetClass(a AssetClass) bool {
	switch a {
	case AssetWeights, AssetCode, AssetAdapter, AssetTrustList:
		return true
	default:
		return false
	}
}

// Approver identifies one operator-owned Ed25519 signer.
type Approver struct {
	ID           string `json:"id"`
	PublicKeyHex string `json:"public_key_hex"`
}

// Signature carries one approver's hex-encoded Ed25519 signature over CanonicalPayload.
type Signature struct {
	ApproverID   string `json:"approver_id"`
	SignatureHex string `json:"signature_hex"`
}

// VerifyRequest holds the export intent, trusted approver ring, and submitted signatures.
type VerifyRequest struct {
	Action        string      `json:"action"`
	AssetClass    AssetClass  `json:"asset_class"`
	AssetSHA256   string      `json:"asset_sha256"`
	Nonce         string      `json:"nonce"`
	ExpiresUnix   int64       `json:"expires_unix"`
	NowUnix       int64       `json:"now_unix"`
	RequiredCount int         `json:"required_count"`
	Approvers     []Approver  `json:"approvers"`
	Signatures    []Signature `json:"signatures"`
}

// VerifyResult reports the verified quorum decision.
type VerifyResult struct {
	Authorized       bool     `json:"authorized"`
	RequiredCount    int      `json:"required_count"`
	ValidApproverIDs []string `json:"valid_approver_ids"`
	RejectedCount    int      `json:"rejected_count"`
	Reason           string   `json:"reason"`
}

func isLowerHex(s string, wantLen int) bool {
	if len(s) != wantLen {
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

func safeToken(s string, maxLen int) bool {
	t := strings.TrimSpace(s)
	return t != "" && len(t) <= maxLen && !strings.ContainsAny(t, "\n\r\t\x00")
}

// CanonicalPayload returns the exact domain-separated message each approver signs.
func CanonicalPayload(action string, assetClass AssetClass, assetSHA256, nonce string, expiresUnix int64) ([]byte, error) {
	if !safeToken(action, 64) || !validAssetClass(assetClass) || !isLowerHex(strings.ToLower(assetSHA256), 64) || !safeToken(nonce, 128) || expiresUnix <= 0 {
		return nil, ErrInvalidRequest
	}
	msg := strings.Join([]string{
		DomainPrefix,
		strings.TrimSpace(action),
		string(assetClass),
		strings.ToLower(assetSHA256),
		strconv.FormatInt(expiresUnix, 10),
		strings.TrimSpace(nonce),
	}, "\n")
	return []byte(msg), nil
}

// Verify checks whether at least RequiredCount distinct authorized approvers signed the export.
func Verify(req VerifyRequest) (VerifyResult, error) {
	payload, err := CanonicalPayload(req.Action, req.AssetClass, req.AssetSHA256, req.Nonce, req.ExpiresUnix)
	if err != nil {
		return VerifyResult{}, err
	}
	if req.NowUnix <= 0 {
		return VerifyResult{}, fmt.Errorf("%w: now_unix must be positive", ErrInvalidRequest)
	}
	if req.RequiredCount < 2 {
		return VerifyResult{}, fmt.Errorf("%w: required_count must be >= 2 for multi-party authorization", ErrInvalidRequest)
	}
	if len(req.Approvers) < req.RequiredCount || len(req.Approvers) > MaxApprovers {
		return VerifyResult{}, fmt.Errorf("%w: approver ring size invalid", ErrInvalidRequest)
	}
	if req.NowUnix > req.ExpiresUnix {
		return VerifyResult{
			Authorized:    false,
			RequiredCount: req.RequiredCount,
			Reason:        "approval_window_expired",
		}, nil
	}
	if req.ExpiresUnix-req.NowUnix > MaxWindowSecs {
		return VerifyResult{}, fmt.Errorf("%w: approval window exceeds %ds", ErrInvalidRequest, MaxWindowSecs)
	}

	ring := make(map[string]ed25519.PublicKey, len(req.Approvers))
	seenPub := make(map[string]struct{}, len(req.Approvers))
	for _, a := range req.Approvers {
		id := strings.TrimSpace(a.ID)
		pkHex := strings.ToLower(strings.TrimSpace(a.PublicKeyHex))
		if !safeToken(id, 64) || !isLowerHex(pkHex, ed25519.PublicKeySize*2) {
			return VerifyResult{}, fmt.Errorf("%w: invalid approver entry", ErrInvalidRequest)
		}
		if _, dup := ring[id]; dup {
			return VerifyResult{}, fmt.Errorf("%w: duplicate approver id %q", ErrInvalidRequest, id)
		}
		if _, dup := seenPub[pkHex]; dup {
			return VerifyResult{}, fmt.Errorf("%w: duplicate approver public key", ErrInvalidRequest)
		}
		raw, err := hex.DecodeString(pkHex)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return VerifyResult{}, fmt.Errorf("%w: malformed public key", ErrInvalidRequest)
		}
		ring[id] = ed25519.PublicKey(raw)
		seenPub[pkHex] = struct{}{}
	}

	used := make(map[string]struct{}, len(req.Signatures))
	validIDs := make([]string, 0, len(req.Signatures))
	rejected := 0
	for _, s := range req.Signatures {
		id := strings.TrimSpace(s.ApproverID)
		pk, ok := ring[id]
		if !ok {
			rejected++
			continue
		}
		if _, dup := used[id]; dup {
			rejected++
			continue
		}
		sigHex := strings.ToLower(strings.TrimSpace(s.SignatureHex))
		if !isLowerHex(sigHex, ed25519.SignatureSize*2) {
			rejected++
			continue
		}
		sigBytes, err := hex.DecodeString(sigHex)
		if err != nil || len(sigBytes) != ed25519.SignatureSize || !ed25519.Verify(pk, payload, sigBytes) {
			rejected++
			continue
		}
		used[id] = struct{}{}
		validIDs = append(validIDs, id)
	}

	auth := len(validIDs) >= req.RequiredCount
	reason := "quorum_met"
	if !auth {
		reason = "insufficient_valid_approvals"
	}
	return VerifyResult{
		Authorized:       auth,
		RequiredCount:    req.RequiredCount,
		ValidApproverIDs: validIDs,
		RejectedCount:    rejected,
		Reason:           reason,
	}, nil
}
