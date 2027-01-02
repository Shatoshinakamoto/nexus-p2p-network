// =============================================================================
// File: P2P-AI-Gateways/Go/internal/acctcopy/acctcopy.go
// Purpose: Policy and state contract for Universal Accounts Phases A4-A5
//          (docs/features/universal-accounts-design.md sections 2.3-2.5, 2.7):
//            1. Home account storage (1 GiB) and project-count (50) quotas.
//            2. Visited-gateway temporary copy admission (public gateways denied
//               unless both gateway and project owner explicitly opt in).
//            3. Memory-only copy key drop (crypto-shredding marker) and
//               deterministic TTL + LRU purge planning (24 h / 2048 MiB).
//            4. Non-destructive conflict branch naming visit/<gateway>/<time>.
//
// Capability contract:
//   - needs: Go standard library only (errors, fmt, math/bits, sort, strings, time)
//   - fails: ErrInvalidConfig, ErrInvalidID, ErrQuotaExceeded,
//            ErrPublicCopyDenied, ErrInvalidTime, ErrTooManyCopies
//   - provide: QuotaPolicy, DefaultQuotaPolicy, QuotaDecision, CheckQuota,
//              CopyPolicy, DefaultCopyPolicy, CopyRequest, CopyRecord,
//              PurgeItem, ValidateCopyAdmission, DropSessionKey, PlanPurges,
//              ConflictBranchName
//
// Security:
//   - CWE-20 / CWE-88: strict allow-list validation of gateway/project/copy IDs
//     for conflict branch names (rejects '-', '..', '/', '\\', '.lock', control
//     chars). Zero command execution or filesystem I/O.
//   - CWE-190: overflow-safe uint64 quota accounting via math/bits.Add64.
//   - CWE-312 / NIST SP 800-88: explicit DropSessionKey marks memory-only copy
//     keys erased and prioritizes crypto-shredded copies for immediate purge.
//   - CWE-400: bounds copy slice length (MaxTrackedCopies), total bytes, and TTL.
//   - Zero integer-width narrowing casts (gosec G115 clean).
// =============================================================================

package acctcopy

import (
	"errors"
	"fmt"
	"math/bits"
	"sort"
	"strings"
	"time"
)

const (
	// DefaultMaxStorageBytes is the 1 GiB default home account storage quota.
	DefaultMaxStorageBytes uint64 = 1 << 30
	// DefaultMaxProjects is the default project limit per universal account.
	DefaultMaxProjects = 50
	// HardMaxProjects caps configurable project quotas (CWE-400).
	HardMaxProjects = 10000

	// DefaultCopyMaxBytes matches GATEWAY_ACCOUNTS_COPY_MAX_MB=2048.
	DefaultCopyMaxBytes uint64 = 2048 << 20
	// DefaultCopyTTL matches GATEWAY_ACCOUNTS_COPY_TTL_HOURS=24.
	DefaultCopyTTL = 24 * time.Hour
	// MaxAllowedCopyTTL caps configurable copy retention (30 days, CWE-400).
	MaxAllowedCopyTTL = 30 * 24 * time.Hour
	// MaxTrackedCopies caps PlanPurges input size (CWE-400).
	MaxTrackedCopies = 4096

	// MaxIDLen caps copy and project identifiers.
	MaxIDLen = 128
	// MaxGatewayIDLen caps sanitized gateway segments used in branch names.
	MaxGatewayIDLen = 63

	// PurgeReasonShredded marks copies whose memory-only session key was dropped.
	PurgeReasonShredded = "key_dropped"
	// PurgeReasonExpired marks copies past the TTL ceiling.
	PurgeReasonExpired = "ttl_expired"
	// PurgeReasonLRU marks oldest copies evicted to stay under MaxTotalBytes.
	PurgeReasonLRU = "max_bytes_lru"

	// TrustPublic marks public gateways denied temporary copies by default.
	TrustPublic = "public"
	// TrustTrusted marks trusted gateways.
	TrustTrusted = "trusted"
	// TrustPrivate marks private gateways.
	TrustPrivate = "private"
)

var (
	// ErrInvalidConfig indicates invalid quota or copy policy values.
	ErrInvalidConfig = errors.New("acctcopy: invalid config")
	// ErrInvalidID indicates a blank, oversized, or unsafe identifier.
	ErrInvalidID = errors.New("acctcopy: invalid identifier")
	// ErrQuotaExceeded indicates storage or project quota exhaustion.
	ErrQuotaExceeded = errors.New("acctcopy: quota exceeded")
	// ErrPublicCopyDenied indicates a public gateway lacked double opt-in.
	ErrPublicCopyDenied = errors.New("acctcopy: temporary copy denied on public gateway")
	// ErrInvalidTime indicates an unset or non-positive timestamp.
	ErrInvalidTime = errors.New("acctcopy: invalid timestamp")
	// ErrTooManyCopies indicates PlanPurges received more than MaxTrackedCopies.
	ErrTooManyCopies = errors.New("acctcopy: tracked copy count exceeds limit")
)

// QuotaPolicy governs home account storage and project counts (design section 2.5).
type QuotaPolicy struct {
	MaxStorageBytes uint64
	MaxProjects     int
}

// DefaultQuotaPolicy returns 1 GiB storage and 50 projects.
func DefaultQuotaPolicy() QuotaPolicy {
	return QuotaPolicy{
		MaxStorageBytes: DefaultMaxStorageBytes,
		MaxProjects:     DefaultMaxProjects,
	}
}

// QuotaDecision reports projected usage after admitting a change.
type QuotaDecision struct {
	Allowed           bool
	ProjectedBytes    uint64
	ProjectedProjects int
	RemainingBytes    uint64
}

// CheckQuota validates that adding addBytes and addProjects stays within policy.
// Uses math/bits.Add64 to prevent wraparound bypasses (CWE-190).
func CheckQuota(pol QuotaPolicy, usedBytes uint64, projectCount int, addBytes uint64, addProjects int) (QuotaDecision, error) {
	if pol.MaxStorageBytes == 0 || pol.MaxProjects < 1 || pol.MaxProjects > HardMaxProjects {
		return QuotaDecision{}, ErrInvalidConfig
	}
	if projectCount < 0 || addProjects < 0 {
		return QuotaDecision{}, ErrInvalidConfig
	}
	nextBytes, carry := bits.Add64(usedBytes, addBytes, 0)
	if carry != 0 || nextBytes > pol.MaxStorageBytes {
		return QuotaDecision{}, fmt.Errorf("%w: storage limit %d bytes exceeded", ErrQuotaExceeded, pol.MaxStorageBytes)
	}
	if projectCount > pol.MaxProjects-addProjects {
		return QuotaDecision{}, fmt.Errorf("%w: project limit %d exceeded", ErrQuotaExceeded, pol.MaxProjects)
	}
	return QuotaDecision{
		Allowed:           true,
		ProjectedBytes:    nextBytes,
		ProjectedProjects: projectCount + addProjects,
		RemainingBytes:    pol.MaxStorageBytes - nextBytes,
	}, nil
}

// CopyPolicy mirrors GATEWAY_ACCOUNTS_COPY_* settings (design section 2.7).
type CopyPolicy struct {
	MaxTotalBytes       uint64
	TTL                 time.Duration
	PublicCopiesEnabled bool
}

// DefaultCopyPolicy returns 2048 MiB, 24 h TTL, and public copies disabled.
func DefaultCopyPolicy() CopyPolicy {
	return CopyPolicy{
		MaxTotalBytes:       DefaultCopyMaxBytes,
		TTL:                 DefaultCopyTTL,
		PublicCopiesEnabled: false,
	}
}

// CopyRequest describes a visited gateway requesting to open a temporary copy.
type CopyRequest struct {
	GatewayTrust            string
	ProjectAllowsPublicCopy bool
	KeyInMemory             bool
	EstimatedBytes          uint64
}

// ValidateCopyAdmission enforces double opt-in for public gateways, memory-only
// copy key presence, and single-copy size bound within policy.MaxTotalBytes.
func ValidateCopyAdmission(pol CopyPolicy, req CopyRequest) error {
	if err := validateCopyPolicy(pol); err != nil {
		return err
	}
	trust := strings.ToLower(strings.TrimSpace(req.GatewayTrust))
	if trust != TrustPrivate && trust != TrustTrusted && trust != TrustPublic {
		return fmt.Errorf("%w: unknown gateway trust %q", ErrInvalidConfig, req.GatewayTrust)
	}
	if !req.KeyInMemory {
		return fmt.Errorf("%w: copy key must be held in memory only", ErrInvalidConfig)
	}
	// SECURITY: public gateways receive no stored copy unless both the operator
	// and the project owner explicitly opt in (design section 2.3, fail closed).
	if trust == TrustPublic && (!pol.PublicCopiesEnabled || !req.ProjectAllowsPublicCopy) {
		return ErrPublicCopyDenied
	}
	if req.EstimatedBytes > pol.MaxTotalBytes {
		return fmt.Errorf("%w: copy size %d exceeds max %d", ErrQuotaExceeded, req.EstimatedBytes, pol.MaxTotalBytes)
	}
	return nil
}

// CopyRecord tracks metadata for one encrypted temporary copy on a visited gateway.
type CopyRecord struct {
	CopyID     string
	GatewayID  string
	ProjectID  string
	Bytes      uint64
	CreatedAt  time.Time
	LastUsedAt time.Time
	KeyPresent bool
}

// PurgeItem names one copy selected for deletion and why.
type PurgeItem struct {
	CopyID string
	Reason string
	Bytes  uint64
}

// DropSessionKey clears the in-memory key presence flag so the copy is marked
// unreadable (crypto-shredded, NIST SP 800-88) and prioritized for purge.
func DropSessionKey(rec *CopyRecord) error {
	if rec == nil {
		return ErrInvalidConfig
	}
	rec.KeyPresent = false
	return nil
}

// PlanPurges deterministically computes copies to delete without mutating inputs:
//  1. Crypto-shredded copies (KeyPresent == false).
//  2. Copies at or past pol.TTL relative to now.
//  3. Oldest remaining copies (LastUsedAt ASC, CopyID ASC) until total <= MaxTotalBytes.
func PlanPurges(pol CopyPolicy, records []CopyRecord, now time.Time) ([]PurgeItem, error) {
	if err := validateCopyPolicy(pol); err != nil {
		return nil, err
	}
	if now.IsZero() {
		return nil, ErrInvalidTime
	}
	if len(records) > MaxTrackedCopies {
		return nil, ErrTooManyCopies
	}

	seen := make(map[string]struct{}, len(records))
	var out []PurgeItem
	survivors := make([]CopyRecord, 0, len(records))
	var totalBytes uint64

	for _, r := range records {
		if !validGenericID(r.CopyID, MaxIDLen) || !validGenericID(r.ProjectID, MaxIDLen) {
			return nil, ErrInvalidID
		}
		if _, err := validGatewaySegment(r.GatewayID); err != nil {
			return nil, err
		}
		if _, dup := seen[r.CopyID]; dup {
			return nil, fmt.Errorf("%w: duplicate copy id %q", ErrInvalidID, r.CopyID)
		}
		seen[r.CopyID] = struct{}{}
		if r.CreatedAt.IsZero() || r.LastUsedAt.IsZero() {
			return nil, ErrInvalidTime
		}

		if !r.KeyPresent {
			out = append(out, PurgeItem{CopyID: r.CopyID, Reason: PurgeReasonShredded, Bytes: r.Bytes})
			continue
		}
		if now.Sub(r.CreatedAt) >= pol.TTL {
			out = append(out, PurgeItem{CopyID: r.CopyID, Reason: PurgeReasonExpired, Bytes: r.Bytes})
			continue
		}
		next, carry := bits.Add64(totalBytes, r.Bytes, 0)
		if carry != 0 {
			// Saturate into forced LRU eviction rather than wrapping around.
			out = append(out, PurgeItem{CopyID: r.CopyID, Reason: PurgeReasonLRU, Bytes: r.Bytes})
			continue
		}
		totalBytes = next
		survivors = append(survivors, r)
	}

	if totalBytes > pol.MaxTotalBytes {
		sort.Slice(survivors, func(i, j int) bool {
			if !survivors[i].LastUsedAt.Equal(survivors[j].LastUsedAt) {
				return survivors[i].LastUsedAt.Before(survivors[j].LastUsedAt)
			}
			return survivors[i].CopyID < survivors[j].CopyID
		})
		for _, s := range survivors {
			if totalBytes <= pol.MaxTotalBytes {
				break
			}
			out = append(out, PurgeItem{CopyID: s.CopyID, Reason: PurgeReasonLRU, Bytes: s.Bytes})
			totalBytes -= s.Bytes
		}
	}

	sort.Slice(out, func(i, j int) bool {
		ri, rj := reasonOrder(out[i].Reason), reasonOrder(out[j].Reason)
		if ri != rj {
			return ri < rj
		}
		return out[i].CopyID < out[j].CopyID
	})
	return out, nil
}

// ConflictBranchName returns the non-destructive branch name for concurrent
// pushes from a visited gateway: visit/<gateway>/<YYYYMMDDTHHMMSSZ> (section 2.4).
func ConflictBranchName(gatewayID string, ts time.Time) (string, error) {
	gw, err := validGatewaySegment(gatewayID)
	if err != nil {
		return "", err
	}
	if ts.IsZero() || ts.Unix() <= 0 {
		return "", ErrInvalidTime
	}
	return "visit/" + gw + "/" + ts.UTC().Format("20060102T150405Z"), nil
}

func validateCopyPolicy(pol CopyPolicy) error {
	if pol.MaxTotalBytes == 0 || pol.TTL <= 0 || pol.TTL > MaxAllowedCopyTTL {
		return ErrInvalidConfig
	}
	return nil
}

func validGatewaySegment(raw string) (string, error) {
	if len(raw) == 0 || len(raw) > MaxGatewayIDLen {
		return "", fmt.Errorf("%w: gateway id length out of [1,%d]", ErrInvalidID, MaxGatewayIDLen)
	}
	if strings.HasPrefix(raw, "-") || strings.HasSuffix(raw, ".lock") || strings.Contains(raw, "..") {
		return "", fmt.Errorf("%w: unsafe gateway id %q", ErrInvalidID, raw)
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
			continue
		}
		return "", fmt.Errorf("%w: invalid character in gateway id %q", ErrInvalidID, raw)
	}
	return raw, nil
}

func validGenericID(raw string, maxLen int) bool {
	if len(raw) == 0 || len(raw) > maxLen {
		return false
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == ':' {
			continue
		}
		return false
	}
	return true
}

func reasonOrder(reason string) int {
	switch reason {
	case PurgeReasonShredded:
		return 0
	case PurgeReasonExpired:
		return 1
	case PurgeReasonLRU:
		return 2
	default:
		return 3
	}
}
