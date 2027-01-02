// =============================================================================
// File: P2P-AI-Gateways/Go/internal/paydual/paydual.go
// Purpose: Dual-copy P2P usage receipt validator, free-without-wallet mode,
//          opt-in auto-pay spending cap guard, overflow-safe proportional
//          multi-contributor batch settlement, and bounded 13-chain registry
//          with an O(1) receipt index (P2P-NEXT-PAY-01/02/03).
//
// Capability contract:
//   - needs: Go standard library only (bytes, crypto/ed25519, crypto/sha256,
//            encoding/hex, errors, fmt, math/big, math/bits, sort, strconv,
//            strings, sync, time)
//   - fails: ErrInvalidConfig, ErrInvalidID, ErrInvalidDigest, ErrInvalidChain,
//            ErrChainRegistryFull, ErrChainNotRegistered, ErrChainDisabled,
//            ErrReceiptMismatch, ErrSameParty, ErrInvalidSignature,
//            ErrClockSkew, ErrWalletRequired, ErrAutoPayDisabled,
//            ErrSpendingCapExceeded, ErrInvalidSettlement, ErrOverflow,
//            ErrDuplicateReceipt, ErrIndexFull
//   - provide: WalletPolicy, DefaultWalletPolicy, PaymentDecision,
//              CheckPayment, ReservePayment, ChainSpec, ChainRegistry,
//              NewChainRegistry, DefaultChainRegistry, DefaultExchangeIDs,
//              UsageReceipt, ValidatedReceipt, CanonicalReceiptBytes,
//              SignReceipt, ValidateDualReceipt, ReceiptIndex, NewReceiptIndex,
//              ContributorWeight, SettlementSplit, SettleBatch
//
// Security:
//   - CWE-20: allow-list validation of identifiers, chain IDs, wallet strings,
//     64-char lower-hex SHA-256 digests, timestamps, and role labels.
//   - CWE-190: overflow-safe uint64 addition via math/bits and exact arbitrary-
//     precision proportional division via math/big; output invariant verifies
//     sum(splits) == total.
//   - CWE-345 / CWE-347: canonical length-prefixed domain-separated Ed25519
//     signatures from two distinct keys (payer != provider) on both copies.
//   - CWE-400: hard capacity bounds on the 13-chain registry, O(1) receipt
//     index (fail-closed, no silent eviction), and contributor batch size.
// =============================================================================

package paydual

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"math/bits"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// MaxChains caps the bounded chain registry at exactly 13 chains (CWE-400).
	MaxChains = 13
	// DefaultReceiptIndexCapacity is the default O(1) index entry limit.
	DefaultReceiptIndexCapacity = 4096
	// MaxAllowedReceiptIndexCapacity is the hard ceiling for ReceiptIndex.
	MaxAllowedReceiptIndexCapacity = 65536
	// MaxContributors caps contributors per proportional settlement batch.
	MaxContributors = 256
	// MaxIDBytes bounds receipt, request, peer, wallet, and contributor IDs.
	MaxIDBytes = 128
	// MaxChainIDBytes bounds chain identifier strings.
	MaxChainIDBytes = 64
	// MaxChainNameBytes bounds chain display name strings.
	MaxChainNameBytes = 64
	// MaxChainSymbolBytes bounds chain native token symbols.
	MaxChainSymbolBytes = 16
	// DefaultMaxClockSkew bounds acceptable clock drift on issued receipts.
	DefaultMaxClockSkew = 5 * time.Minute
	// MaxAllowedClockSkew is the hard ceiling on configured skew windows.
	MaxAllowedClockSkew = 1 * time.Hour
	// RolePayer identifies the payer-signed copy of a dual receipt.
	RolePayer = "payer"
	// RoleProvider identifies the provider-signed copy of a dual receipt.
	RoleProvider = "provider"
	// ModeFreeNoWallet indicates zero-cost usage allowed without a wallet.
	ModeFreeNoWallet = "free_no_wallet"
	// ModeZeroValue indicates zero-cost usage submitted with a wallet present.
	ModeZeroValue = "zero_value"
	// ModeManualPay indicates non-zero usage authorized explicitly by caller.
	ModeManualPay = "manual_pay"
	// ModeAutoPay indicates non-zero usage authorized under opt-in auto-pay caps.
	ModeAutoPay = "auto_pay"

	receiptDomainTag = "P2PGPU-PAYDUAL-RECEIPT-V1\x00"
	sha256HexLen     = 64
)

var (
	// ErrInvalidConfig indicates invalid policy or index configuration.
	ErrInvalidConfig = errors.New("paydual: invalid configuration")
	// ErrInvalidID indicates a blank, oversized, or malformed identifier.
	ErrInvalidID = errors.New("paydual: invalid identifier")
	// ErrInvalidDigest indicates a malformed or zero SHA-256 hex digest.
	ErrInvalidDigest = errors.New("paydual: invalid sha256 digest")
	// ErrInvalidChain indicates invalid chain metadata fields.
	ErrInvalidChain = errors.New("paydual: invalid chain metadata")
	// ErrChainRegistryFull indicates the 13-chain registry is at capacity.
	ErrChainRegistryFull = errors.New("paydual: chain registry capacity (13) reached")
	// ErrChainNotRegistered indicates a receipt referenced an unknown chain ID.
	ErrChainNotRegistered = errors.New("paydual: chain not registered")
	// ErrChainDisabled indicates a receipt referenced a disabled chain.
	ErrChainDisabled = errors.New("paydual: chain disabled")
	// ErrReceiptMismatch indicates payer and provider copies do not agree.
	ErrReceiptMismatch = errors.New("paydual: dual receipt copy mismatch")
	// ErrSameParty indicates payer and provider share the same ID or public key.
	ErrSameParty = errors.New("paydual: payer and provider must be distinct")
	// ErrInvalidSignature indicates a missing, malformed, or invalid signature.
	ErrInvalidSignature = errors.New("paydual: invalid ed25519 signature")
	// ErrClockSkew indicates receipt timestamp falls outside allowed skew.
	ErrClockSkew = errors.New("paydual: receipt timestamp outside allowed skew")
	// ErrWalletRequired indicates wallet absence is forbidden for this payment.
	ErrWalletRequired = errors.New("paydual: wallet address required")
	// ErrAutoPayDisabled indicates auto-pay was requested without opt-in.
	ErrAutoPayDisabled = errors.New("paydual: auto-pay is disabled by default")
	// ErrSpendingCapExceeded indicates a payment exceeds per-tx or session caps.
	ErrSpendingCapExceeded = errors.New("paydual: spending cap exceeded")
	// ErrInvalidSettlement indicates invalid contributor set or split invariant.
	ErrInvalidSettlement = errors.New("paydual: invalid settlement batch")
	// ErrOverflow indicates unsigned 64-bit arithmetic overflow.
	ErrOverflow = errors.New("paydual: integer overflow")
	// ErrDuplicateReceipt indicates a receipt ID already exists in the index.
	ErrDuplicateReceipt = errors.New("paydual: duplicate receipt id")
	// ErrIndexFull indicates the bounded receipt index is at capacity.
	ErrIndexFull = errors.New("paydual: receipt index full")
)

// WalletPolicy governs free-without-wallet access and opt-in auto-pay caps.
// DefaultWalletPolicy disables auto-pay and permits free zero-cost usage.
type WalletPolicy struct {
	FreeWithoutWallet bool
	AutoPayEnabled    bool
	PerTxCapUnits     uint64
	SessionCapUnits   uint64
	SpentUnits        uint64
}

// DefaultWalletPolicy returns the safe default: free zero-cost usage allowed
// without a wallet, and auto-pay disabled (opt-in only).
func DefaultWalletPolicy() WalletPolicy {
	return WalletPolicy{
		FreeWithoutWallet: true,
		AutoPayEnabled:    false,
		PerTxCapUnits:     0,
		SessionCapUnits:   0,
		SpentUnits:        0,
	}
}

// PaymentDecision describes an admitted payment check result.
type PaymentDecision struct {
	Allowed         bool
	Mode            string
	ChargedUnits    uint64
	ProjectedSpent  uint64
	RemainingBudget uint64
}

// CheckPayment evaluates wallet presence, free-without-wallet mode, and
// opt-in auto-pay spending caps without mutating policy state.
//
// Parameters:
//   - p: wallet policy configuration.
//   - walletAddr: optional wallet identifier (empty permitted only in free mode).
//   - amount: integer atomic units to charge (0 for free requests).
//   - autoPayRequested: true when caller requests automatic wallet debit.
//
// Security:
//   - Fails closed if auto-pay is requested while AutoPayEnabled is false.
//   - Uses math/bits.Add64 to prevent session-cap wraparound (CWE-190).
func CheckPayment(p WalletPolicy, walletAddr string, amount uint64, autoPayRequested bool) (PaymentDecision, error) {
	if p.SpentUnits > p.SessionCapUnits && p.AutoPayEnabled {
		return PaymentDecision{}, ErrInvalidConfig
	}
	if walletAddr != "" && !validID(walletAddr, MaxIDBytes) {
		return PaymentDecision{}, ErrInvalidID
	}

	if amount == 0 {
		// Free-without-wallet mode only admits zero-cost usage.
		if walletAddr == "" {
			if !p.FreeWithoutWallet {
				return PaymentDecision{}, ErrWalletRequired
			}
			return PaymentDecision{
				Allowed:        true,
				Mode:           ModeFreeNoWallet,
				ChargedUnits:   0,
				ProjectedSpent: p.SpentUnits,
			}, nil
		}
		var rem uint64
		if p.SessionCapUnits >= p.SpentUnits {
			rem = p.SessionCapUnits - p.SpentUnits
		}
		return PaymentDecision{
			Allowed:         true,
			Mode:            ModeZeroValue,
			ChargedUnits:    0,
			ProjectedSpent:  p.SpentUnits,
			RemainingBudget: rem,
		}, nil
	}

	// Non-zero payments always require a valid wallet address.
	if walletAddr == "" {
		return PaymentDecision{}, ErrWalletRequired
	}
	if !autoPayRequested {
		return PaymentDecision{
			Allowed:        true,
			Mode:           ModeManualPay,
			ChargedUnits:   amount,
			ProjectedSpent: p.SpentUnits,
		}, nil
	}

	// SECURITY: auto-pay is strictly opt-in and capped per-tx and per-session.
	if !p.AutoPayEnabled {
		return PaymentDecision{}, ErrAutoPayDisabled
	}
	if amount > p.PerTxCapUnits {
		return PaymentDecision{}, fmt.Errorf("%w: amount %d exceeds per-tx cap %d", ErrSpendingCapExceeded, amount, p.PerTxCapUnits)
	}
	projected, carry := bits.Add64(p.SpentUnits, amount, 0)
	if carry != 0 {
		return PaymentDecision{}, ErrOverflow
	}
	if projected > p.SessionCapUnits {
		return PaymentDecision{}, fmt.Errorf("%w: projected spend %d exceeds session cap %d", ErrSpendingCapExceeded, projected, p.SessionCapUnits)
	}
	return PaymentDecision{
		Allowed:         true,
		Mode:            ModeAutoPay,
		ChargedUnits:    amount,
		ProjectedSpent:  projected,
		RemainingBudget: p.SessionCapUnits - projected,
	}, nil
}

// ReservePayment checks a payment against policy and updates p.SpentUnits only
// when an opt-in auto-pay debit is approved.
func ReservePayment(p *WalletPolicy, walletAddr string, amount uint64, autoPayRequested bool) (PaymentDecision, error) {
	if p == nil {
		return PaymentDecision{}, ErrInvalidConfig
	}
	decision, err := CheckPayment(*p, walletAddr, amount, autoPayRequested)
	if err != nil {
		return PaymentDecision{}, err
	}
	if decision.Mode == ModeAutoPay {
		p.SpentUnits = decision.ProjectedSpent
	}
	return decision, nil
}

// ChainSpec describes a settlement network registered in ChainRegistry.
type ChainSpec struct {
	ID               string
	Name             string
	NativeSymbol     string
	MinConfirmations uint32
	Enabled          bool
}

// ChainRegistry holds at most MaxChains (13) settlement chains with O(1) lookup.
type ChainRegistry struct {
	mu     sync.RWMutex
	chains map[string]ChainSpec
}

// NewChainRegistry returns an empty registry capped at MaxChains (13).
func NewChainRegistry() *ChainRegistry {
	return &ChainRegistry{
		chains: make(map[string]ChainSpec, MaxChains),
	}
}

// DefaultChainRegistry returns a pre-populated registry containing the exact
// 13 supported settlement chains matching gateway/dual_ledger.go and Desktop
// core/src/crypto_ledger.rs (pure metadata, no network endpoints).
func DefaultChainRegistry() *ChainRegistry {
	reg := NewChainRegistry()
	specs := []ChainSpec{
		{ID: "ethereum", Name: "Ethereum Mainnet", NativeSymbol: "ETH", MinConfirmations: 12, Enabled: true},
		{ID: "polygon", Name: "Polygon PoS", NativeSymbol: "POL", MinConfirmations: 32, Enabled: true},
		{ID: "arbitrum", Name: "Arbitrum One", NativeSymbol: "ETH", MinConfirmations: 10, Enabled: true},
		{ID: "optimism", Name: "OP Mainnet", NativeSymbol: "ETH", MinConfirmations: 10, Enabled: true},
		{ID: "base", Name: "Base", NativeSymbol: "ETH", MinConfirmations: 10, Enabled: true},
		{ID: "avalanche", Name: "Avalanche C-Chain", NativeSymbol: "AVAX", MinConfirmations: 10, Enabled: true},
		{ID: "kite_l1", Name: "Kite L1", NativeSymbol: "KITE", MinConfirmations: 10, Enabled: true},
		{ID: "bnb_smart_chain", Name: "BNB Smart Chain", NativeSymbol: "BNB", MinConfirmations: 15, Enabled: true},
		{ID: "sui", Name: "Sui", NativeSymbol: "SUI", MinConfirmations: 1, Enabled: true},
		{ID: "solana", Name: "Solana", NativeSymbol: "SOL", MinConfirmations: 32, Enabled: true},
		{ID: "zksync_era", Name: "zkSync Era", NativeSymbol: "ETH", MinConfirmations: 10, Enabled: true},
		{ID: "linea", Name: "Linea", NativeSymbol: "ETH", MinConfirmations: 10, Enabled: true},
		{ID: "scroll", Name: "Scroll", NativeSymbol: "ETH", MinConfirmations: 10, Enabled: true},
	}
	for _, spec := range specs {
		_ = reg.Register(spec)
	}
	return reg
}

// DefaultExchangeIDs returns a defensive copy of the 12 public exchange IDs
// matching gateway/dual_ledger.go and Desktop core/src/crypto_ledger.rs.
func DefaultExchangeIDs() []string {
	return []string{
		"coinbase", "binance", "kraken", "okx", "bybit", "kucoin",
		"gate_io", "bitfinex", "htx", "bitget", "mexc", "crypto_com",
	}
}

// Register adds a chain spec if it is valid, unique, and within the 13-chain cap.
func (r *ChainRegistry) Register(spec ChainSpec) error {
	if r == nil {
		return ErrInvalidConfig
	}
	if !validChainID(spec.ID) || !validPrintable(spec.Name, MaxChainNameBytes) || !validChainSymbol(spec.NativeSymbol) {
		return ErrInvalidChain
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.chains[spec.ID]; exists {
		return fmt.Errorf("%w: duplicate chain %q", ErrInvalidChain, spec.ID)
	}
	// SECURITY: hard cap prevents unbounded registry growth (CWE-400).
	if len(r.chains) >= MaxChains {
		return ErrChainRegistryFull
	}
	r.chains[spec.ID] = spec
	return nil
}

// Lookup returns a registered chain in O(1) time.
func (r *ChainRegistry) Lookup(id string) (ChainSpec, bool) {
	if r == nil {
		return ChainSpec{}, false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	spec, ok := r.chains[id]
	return spec, ok
}

// Count returns the number of registered chains.
func (r *ChainRegistry) Count() int {
	if r == nil {
		return 0
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.chains)
}

// List returns all registered chains sorted deterministically by ID.
func (r *ChainRegistry) List() []ChainSpec {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	out := make([]ChainSpec, 0, len(r.chains))
	for _, spec := range r.chains {
		out = append(out, spec)
	}
	r.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// UsageReceipt represents one signed copy (payer or provider) of a usage receipt.
type UsageReceipt struct {
	ReceiptID    string
	RequestID    string
	ChainID      string
	PayerID      string
	ProviderID   string
	ModelDigest  string
	InputTokens  uint64
	OutputTokens uint64
	TotalUnits   uint64
	IssuedAtUnix int64
	CopyRole     string
	SignerPubKey []byte
	Signature    []byte
}

// ValidatedReceipt summarizes a verified dual-copy receipt ready for indexing.
type ValidatedReceipt struct {
	ReceiptID    string
	RequestID    string
	ChainID      string
	PayerID      string
	ProviderID   string
	ModelDigest  string
	DigestSHA256 string
	TotalUnits   uint64
	IssuedAtUnix int64
}

// CanonicalReceiptBytes encodes the shared signed fields of a usage receipt
// using netstring length-prefixed framing and a domain separation tag.
// CopyRole, SignerPubKey, and Signature are excluded so both copies sign the
// exact same byte sequence. Zero integer-width narrowing casts (gosec G115).
func CanonicalReceiptBytes(r UsageReceipt) ([]byte, error) {
	if err := validateReceiptFields(r); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	buf.WriteString(receiptDomainTag)
	writeLenPrefixed(&buf, r.ReceiptID)
	writeLenPrefixed(&buf, r.RequestID)
	writeLenPrefixed(&buf, r.ChainID)
	writeLenPrefixed(&buf, r.PayerID)
	writeLenPrefixed(&buf, r.ProviderID)
	writeLenPrefixed(&buf, r.ModelDigest)
	writeLenPrefixed(&buf, strconv.FormatUint(r.InputTokens, 10))
	writeLenPrefixed(&buf, strconv.FormatUint(r.OutputTokens, 10))
	writeLenPrefixed(&buf, strconv.FormatUint(r.TotalUnits, 10))
	writeLenPrefixed(&buf, strconv.FormatInt(r.IssuedAtUnix, 10))
	return buf.Bytes(), nil
}

// SignReceipt produces a copy of r signed with the given Ed25519 private key.
func SignReceipt(r UsageReceipt, priv ed25519.PrivateKey) (UsageReceipt, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return UsageReceipt{}, ErrInvalidSignature
	}
	if r.CopyRole != RolePayer && r.CopyRole != RoleProvider {
		return UsageReceipt{}, ErrReceiptMismatch
	}
	canonical, err := CanonicalReceiptBytes(r)
	if err != nil {
		return UsageReceipt{}, err
	}
	pub := priv.Public().(ed25519.PublicKey)
	out := r
	out.SignerPubKey = append([]byte(nil), pub...)
	out.Signature = ed25519.Sign(priv, canonical)
	return out, nil
}

// ValidateDualReceipt verifies that payer and provider receipt copies match
// identically on every usage field, target an enabled registered chain, fall
// within allowed clock skew, and carry valid Ed25519 signatures from two
// distinct keys.
func ValidateDualReceipt(
	payerCopy, providerCopy UsageReceipt,
	payerPub, providerPub ed25519.PublicKey,
	reg *ChainRegistry,
	now time.Time,
	maxSkew time.Duration,
) (ValidatedReceipt, error) {
	if reg == nil {
		return ValidatedReceipt{}, ErrInvalidConfig
	}
	if maxSkew == 0 {
		maxSkew = DefaultMaxClockSkew
	}
	if maxSkew < 0 || maxSkew > MaxAllowedClockSkew {
		return ValidatedReceipt{}, ErrInvalidConfig
	}
	if len(payerPub) != ed25519.PublicKeySize || len(providerPub) != ed25519.PublicKeySize {
		return ValidatedReceipt{}, ErrInvalidSignature
	}
	// SECURITY: prevent a single key from forging both sides of the receipt.
	if bytes.Equal(payerPub, providerPub) {
		return ValidatedReceipt{}, ErrSameParty
	}
	if payerCopy.CopyRole != RolePayer || providerCopy.CopyRole != RoleProvider {
		return ValidatedReceipt{}, ErrReceiptMismatch
	}
	if err := validateReceiptFields(payerCopy); err != nil {
		return ValidatedReceipt{}, err
	}
	if err := validateReceiptFields(providerCopy); err != nil {
		return ValidatedReceipt{}, err
	}
	if !receiptsMatch(payerCopy, providerCopy) {
		return ValidatedReceipt{}, ErrReceiptMismatch
	}

	chain, ok := reg.Lookup(payerCopy.ChainID)
	if !ok {
		return ValidatedReceipt{}, ErrChainNotRegistered
	}
	if !chain.Enabled {
		return ValidatedReceipt{}, ErrChainDisabled
	}

	issued := time.Unix(payerCopy.IssuedAtUnix, 0).UTC()
	nowUTC := now.UTC()
	if issued.After(nowUTC.Add(maxSkew)) || nowUTC.Sub(issued) > maxSkew {
		return ValidatedReceipt{}, ErrClockSkew
	}

	canonical, err := CanonicalReceiptBytes(payerCopy)
	if err != nil {
		return ValidatedReceipt{}, err
	}
	if !verifyCopySig(payerCopy, payerPub, canonical) || !verifyCopySig(providerCopy, providerPub, canonical) {
		return ValidatedReceipt{}, ErrInvalidSignature
	}

	sum := sha256.Sum256(canonical)
	return ValidatedReceipt{
		ReceiptID:    payerCopy.ReceiptID,
		RequestID:    payerCopy.RequestID,
		ChainID:      payerCopy.ChainID,
		PayerID:      payerCopy.PayerID,
		ProviderID:   payerCopy.ProviderID,
		ModelDigest:  payerCopy.ModelDigest,
		DigestSHA256: hex.EncodeToString(sum[:]),
		TotalUnits:   payerCopy.TotalUnits,
		IssuedAtUnix: payerCopy.IssuedAtUnix,
	}, nil
}

// ReceiptIndex provides a bounded, concurrency-safe O(1) lookup index for
// validated receipts. It fails closed when full to avoid losing audit records.
type ReceiptIndex struct {
	mu      sync.RWMutex
	maxSize int
	entries map[string]ValidatedReceipt
}

// NewReceiptIndex creates a bounded index; zero capacity uses DefaultReceiptIndexCapacity.
func NewReceiptIndex(maxSize int) (*ReceiptIndex, error) {
	if maxSize == 0 {
		maxSize = DefaultReceiptIndexCapacity
	}
	if maxSize < 0 || maxSize > MaxAllowedReceiptIndexCapacity {
		return nil, ErrInvalidConfig
	}
	return &ReceiptIndex{
		maxSize: maxSize,
		entries: make(map[string]ValidatedReceipt),
	}, nil
}

// Add inserts a validated receipt, rejecting duplicate IDs and full-index writes.
func (idx *ReceiptIndex) Add(r ValidatedReceipt) error {
	if idx == nil {
		return ErrInvalidConfig
	}
	if !validID(r.ReceiptID, MaxIDBytes) || !validSHA256Hex(r.DigestSHA256) {
		return ErrInvalidID
	}
	idx.mu.Lock()
	defer idx.mu.Unlock()
	if _, exists := idx.entries[r.ReceiptID]; exists {
		return ErrDuplicateReceipt
	}
	// SECURITY: fail closed instead of evicting financial receipts (CWE-400).
	if len(idx.entries) >= idx.maxSize {
		return ErrIndexFull
	}
	idx.entries[r.ReceiptID] = r
	return nil
}

// Get retrieves a validated receipt by ID in O(1) time.
func (idx *ReceiptIndex) Get(receiptID string) (ValidatedReceipt, bool) {
	if idx == nil {
		return ValidatedReceipt{}, false
	}
	idx.mu.RLock()
	defer idx.mu.RUnlock()
	r, ok := idx.entries[receiptID]
	return r, ok
}

// Len returns the number of indexed receipts.
func (idx *ReceiptIndex) Len() int {
	if idx == nil {
		return 0
	}
	idx.mu.RLock()
	defer idx.mu.RUnlock()
	return len(idx.entries)
}

// ContributorWeight identifies one contributor and their strictly positive weight.
type ContributorWeight struct {
	ContributorID string
	Weight        uint64
}

// SettlementSplit holds the deterministic payout assigned to one contributor.
type SettlementSplit struct {
	ContributorID string
	Units         uint64
}

// SettleBatch allocates totalUnits proportionally across contributors using
// exact arbitrary-precision integer math (largest-remainder tie-break sorted
// by ContributorID ascending). Always guarantees sum(splits) == totalUnits.
func SettleBatch(totalUnits uint64, contributors []ContributorWeight) ([]SettlementSplit, error) {
	if len(contributors) == 0 || len(contributors) > MaxContributors {
		return nil, ErrInvalidSettlement
	}
	seen := make(map[string]struct{}, len(contributors))
	var totalWeight uint64
	for _, c := range contributors {
		if !validID(c.ContributorID, MaxIDBytes) || c.Weight == 0 {
			return nil, ErrInvalidSettlement
		}
		if _, dup := seen[c.ContributorID]; dup {
			return nil, fmt.Errorf("%w: duplicate contributor %q", ErrInvalidSettlement, c.ContributorID)
		}
		seen[c.ContributorID] = struct{}{}
		sum, carry := bits.Add64(totalWeight, c.Weight, 0)
		if carry != 0 {
			return nil, ErrOverflow
		}
		totalWeight = sum
	}

	type workItem struct {
		id  string
		quo uint64
		rem *big.Int
	}

	totalBig := new(big.Int).SetUint64(totalUnits)
	denomBig := new(big.Int).SetUint64(totalWeight)
	items := make([]workItem, len(contributors))
	var allocated uint64

	for i, c := range contributors {
		num := new(big.Int).Mul(totalBig, new(big.Int).SetUint64(c.Weight))
		q, r := new(big.Int).QuoRem(num, denomBig, new(big.Int))
		if !q.IsUint64() {
			return nil, ErrOverflow
		}
		qv := q.Uint64()
		nextAlloc, carry := bits.Add64(allocated, qv, 0)
		if carry != 0 {
			return nil, ErrOverflow
		}
		allocated = nextAlloc
		items[i] = workItem{id: c.ContributorID, quo: qv, rem: r}
	}

	if allocated > totalUnits {
		return nil, ErrInvalidSettlement
	}
	leftover := totalUnits - allocated

	// Deterministic Hamilton largest-remainder allocation: rem DESC, id ASC.
	sort.Slice(items, func(i, j int) bool {
		if cmp := items[i].rem.Cmp(items[j].rem); cmp != 0 {
			return cmp > 0
		}
		return items[i].id < items[j].id
	})
	for i := uint64(0); i < leftover; i++ {
		next, carry := bits.Add64(items[i].quo, 1, 0)
		if carry != 0 {
			return nil, ErrOverflow
		}
		items[i].quo = next
	}

	// Deterministic output order by ContributorID ASC.
	sort.Slice(items, func(i, j int) bool { return items[i].id < items[j].id })
	splits := make([]SettlementSplit, len(items))
	var verifySum uint64
	for i, it := range items {
		splits[i] = SettlementSplit{ContributorID: it.id, Units: it.quo}
		next, carry := bits.Add64(verifySum, it.quo, 0)
		if carry != 0 {
			return nil, ErrOverflow
		}
		verifySum = next
	}
	if verifySum != totalUnits {
		return nil, ErrInvalidSettlement
	}
	return splits, nil
}

func validateReceiptFields(r UsageReceipt) error {
	if !validID(r.ReceiptID, MaxIDBytes) ||
		!validID(r.RequestID, MaxIDBytes) ||
		!validChainID(r.ChainID) ||
		!validID(r.PayerID, MaxIDBytes) ||
		!validID(r.ProviderID, MaxIDBytes) {
		return ErrInvalidID
	}
	if strings.EqualFold(r.PayerID, r.ProviderID) {
		return ErrSameParty
	}
	if !validSHA256Hex(r.ModelDigest) {
		return ErrInvalidDigest
	}
	if r.IssuedAtUnix <= 0 {
		return ErrClockSkew
	}
	return nil
}

func receiptsMatch(a, b UsageReceipt) bool {
	return a.ReceiptID == b.ReceiptID &&
		a.RequestID == b.RequestID &&
		a.ChainID == b.ChainID &&
		a.PayerID == b.PayerID &&
		a.ProviderID == b.ProviderID &&
		a.ModelDigest == b.ModelDigest &&
		a.InputTokens == b.InputTokens &&
		a.OutputTokens == b.OutputTokens &&
		a.TotalUnits == b.TotalUnits &&
		a.IssuedAtUnix == b.IssuedAtUnix
}

func verifyCopySig(r UsageReceipt, expectedPub ed25519.PublicKey, canonical []byte) bool {
	if len(r.SignerPubKey) != ed25519.PublicKeySize || !bytes.Equal(r.SignerPubKey, expectedPub) {
		return false
	}
	if len(r.Signature) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(expectedPub, canonical, r.Signature)
}

// writeLenPrefixed uses unambiguous netstring framing (no int->uint32 cast, gosec G115).
func writeLenPrefixed(buf *bytes.Buffer, s string) {
	buf.WriteString(strconv.Itoa(len(s)))
	buf.WriteByte(':')
	buf.WriteString(s)
	buf.WriteByte(',')
}

func validID(s string, maxLen int) bool {
	if s == "" || len(s) > maxLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == ':' {
			continue
		}
		return false
	}
	return true
}

func validChainID(s string) bool {
	if s == "" || len(s) > MaxChainIDBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return true
}

func validChainSymbol(s string) bool {
	if s == "" || len(s) > MaxChainSymbolBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			continue
		}
		return false
	}
	return true
}

func validPrintable(s string, maxLen int) bool {
	if s == "" || len(s) > maxLen || strings.TrimSpace(s) == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return false
		}
	}
	return true
}

func validSHA256Hex(s string) bool {
	if len(s) != sha256HexLen {
		return false
	}
	allZero := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
			if c != '0' {
				allZero = false
			}
			continue
		}
		return false
	}
	return !allZero
}
