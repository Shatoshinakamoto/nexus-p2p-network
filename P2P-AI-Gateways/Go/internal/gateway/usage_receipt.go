// usage_receipt.go - A10.6 Stage 2: Signed usage receipts, idempotency deduplication, bounded meters,
// and dispute-evidence digest chaining. Strictly informational/accounting evidence: never holds wallets,
// seeds, private keys, or executes automatic withdrawals (CWE-20, CWE-294, CWE-345, CWE-347, CWE-770).
package gateway

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

const (
	UsageReceiptSchema    = "nexus-usage-receipt/v1"
	usageReceiptSigPrefix = "NEXUS-USAGE-RECEIPT-v1\x00"

	maxUsageReceipts       = 50_000
	maxUsageComputeSeconds = int64(31 * 24 * 3600)
	maxUsageStorageGiBHour = int64(1_000_000)
	maxUsageEgressBytes    = int64(100_000_000_000_000) // 100 TB
	maxUsageSandboxSeconds = int64(31 * 24 * 3600)
)

var (
	usageIDRe = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
)

// UsageMeterSnapshot captures bounded integer resource consumption for one session window.
type UsageMeterSnapshot struct {
	ComputeSeconds  int64 `json:"compute_seconds"`
	StorageGiBHours int64 `json:"storage_gib_hours"`
	EgressBytes     int64 `json:"egress_bytes"`
	SandboxSeconds  int64 `json:"sandbox_seconds"`
	EstimatedMicro  int64 `json:"estimated_nexus_credit_micro"`
}

// UsageReceipt binds metered usage and an idempotency key to the preceding receipt digest.
type UsageReceipt struct {
	Schema          string             `json:"schema"`
	ReceiptID       string             `json:"receipt_id"`
	IdempotencyKey  string             `json:"idempotency_key"`
	ProviderID      string             `json:"provider_id"`
	TenantID        string             `json:"tenant_id"`
	SessionID       string             `json:"session_id"`
	WindowStartUnix int64              `json:"window_start_unix"`
	WindowEndUnix   int64              `json:"window_end_unix"`
	Meters          UsageMeterSnapshot `json:"meters"`
	PrevDigestHex   string             `json:"prev_digest_hex"`
	DigestSHA256    string             `json:"digest_sha256"`
	PublicKeyHex    string             `json:"public_key_hex"`
	SignatureB64    string             `json:"signature_b64"`
}

func validateUsageReceiptFields(r UsageReceipt) error {
	if r.Schema != UsageReceiptSchema {
		return errors.New("bad_schema: expected nexus-usage-receipt/v1")
	}
	for name, val := range map[string]string{
		"receipt_id":      r.ReceiptID,
		"idempotency_key": r.IdempotencyKey,
		"provider_id":     r.ProviderID,
		"tenant_id":       r.TenantID,
		"session_id":      r.SessionID,
	} {
		if !usageIDRe.MatchString(val) {
			return errors.New("invalid " + name)
		}
	}
	if r.WindowStartUnix < 0 || r.WindowEndUnix < r.WindowStartUnix || r.WindowEndUnix-r.WindowStartUnix > maxUsageComputeSeconds {
		return errors.New("invalid usage window")
	}
	m := r.Meters
	if m.ComputeSeconds < 0 || m.ComputeSeconds > maxUsageComputeSeconds ||
		m.StorageGiBHours < 0 || m.StorageGiBHours > maxUsageStorageGiBHour ||
		m.EgressBytes < 0 || m.EgressBytes > maxUsageEgressBytes ||
		m.SandboxSeconds < 0 || m.SandboxSeconds > maxUsageSandboxSeconds ||
		m.EstimatedMicro < 0 || m.EstimatedMicro > maxCapacityPriceMicro {
		return errors.New("usage meters out of bounds")
	}
	if r.PrevDigestHex != "" {
		if b, err := hex.DecodeString(r.PrevDigestHex); err != nil || len(b) != sha256.Size {
			return errors.New("invalid prev_digest_hex")
		}
	}
	return nil
}

func canonicalUsagePayload(r UsageReceipt) []byte {
	var b strings.Builder
	b.WriteString(usageReceiptSigPrefix)
	w := func(s string) { b.WriteString(s); b.WriteByte('\n') }
	w(r.Schema)
	w(r.ReceiptID)
	w(r.IdempotencyKey)
	w(r.ProviderID)
	w(r.TenantID)
	w(r.SessionID)
	w(strconv.FormatInt(r.WindowStartUnix, 10))
	w(strconv.FormatInt(r.WindowEndUnix, 10))
	w(strconv.FormatInt(r.Meters.ComputeSeconds, 10))
	w(strconv.FormatInt(r.Meters.StorageGiBHours, 10))
	w(strconv.FormatInt(r.Meters.EgressBytes, 10))
	w(strconv.FormatInt(r.Meters.SandboxSeconds, 10))
	w(strconv.FormatInt(r.Meters.EstimatedMicro, 10))
	w(strings.ToLower(r.PrevDigestHex))
	return []byte(b.String())
}

// SignUsageReceipt computes the SHA-256 dispute-evidence digest and signs the receipt with Ed25519.
func SignUsageReceipt(r UsageReceipt, priv ed25519.PrivateKey) (UsageReceipt, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return UsageReceipt{}, errors.New("invalid Ed25519 private key")
	}
	if err := validateUsageReceiptFields(r); err != nil {
		return UsageReceipt{}, err
	}
	payload := canonicalUsagePayload(r)
	sum := sha256.Sum256(payload)
	r.PrevDigestHex = strings.ToLower(r.PrevDigestHex)
	r.DigestSHA256 = hex.EncodeToString(sum[:])
	r.PublicKeyHex = hex.EncodeToString(priv.Public().(ed25519.PublicKey))
	r.SignatureB64 = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, payload))
	return r, nil
}

// VerifyUsageReceipt validates fields, SHA-256 digest, and Ed25519 signature.
func VerifyUsageReceipt(r UsageReceipt) error {
	if err := validateUsageReceiptFields(r); err != nil {
		return err
	}
	pub, err := hex.DecodeString(strings.TrimSpace(r.PublicKeyHex))
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return errors.New("invalid public_key_hex")
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(r.SignatureB64))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("invalid signature_b64")
	}
	payload := canonicalUsagePayload(r)
	sum := sha256.Sum256(payload)
	if !strings.EqualFold(hex.EncodeToString(sum[:]), r.DigestSHA256) {
		return errors.New("usage receipt digest mismatch")
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), payload, sig) {
		return errors.New("invalid usage receipt signature")
	}
	return nil
}

// UsageReceiptLedger records verified receipts with idempotency deduplication and dispute chain integrity.
// It never performs automatic settlement or withdrawals.
type UsageReceiptLedger struct {
	mu         sync.Mutex
	byIdempKey map[string]UsageReceipt
	tailDigest map[string]string // provider_id -> latest digest_sha256
}

func NewUsageReceiptLedger() *UsageReceiptLedger {
	return &UsageReceiptLedger{
		byIdempKey: make(map[string]UsageReceipt),
		tailDigest: make(map[string]string),
	}
}

// Record verifies and appends a receipt. Identical idempotent retries return (existing, true, nil);
// conflicting payloads reusing an idempotency key or broken prev_digest chains fail closed.
func (l *UsageReceiptLedger) Record(r UsageReceipt) (UsageReceipt, bool, error) {
	if err := VerifyUsageReceipt(r); err != nil {
		return UsageReceipt{}, false, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	// The key is the provider's own: two providers may pick the same one ('/' is not allowed in either part).
	idemp := r.ProviderID + "/" + r.IdempotencyKey
	if prev, ok := l.byIdempKey[idemp]; ok {
		if prev.DigestSHA256 == r.DigestSHA256 && prev.PublicKeyHex == r.PublicKeyHex {
			return prev, true, nil
		}
		return UsageReceipt{}, false, errors.New("idempotency key conflict with different receipt digest")
	}
	if len(l.byIdempKey) >= maxUsageReceipts {
		return UsageReceipt{}, false, errors.New("usage receipt ledger full")
	}
	expectedPrev := l.tailDigest[r.ProviderID]
	if !strings.EqualFold(r.PrevDigestHex, expectedPrev) {
		return UsageReceipt{}, false, errors.New("broken dispute-evidence prev_digest_hex chain")
	}
	l.byIdempKey[idemp] = r
	l.tailDigest[r.ProviderID] = r.DigestSHA256
	return r, false, nil
}
