package paydual

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"
)

const testDigest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func genKeypair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return pub, priv
}

func baseReceipt(role string, now time.Time) UsageReceipt {
	return UsageReceipt{
		ReceiptID:    "rcpt-001",
		RequestID:    "req-001",
		ChainID:      "base",
		PayerID:      "peer-payer",
		ProviderID:   "peer-provider",
		ModelDigest:  testDigest,
		InputTokens:  120,
		OutputTokens: 240,
		TotalUnits:   500,
		IssuedAtUnix: now.Unix(),
		CopyRole:     role,
	}
}

func TestWalletPolicyFreeAndAutoPay(t *testing.T) {
	pol := DefaultWalletPolicy()
	if pol.AutoPayEnabled {
		t.Fatalf("expected AutoPayEnabled=false by default")
	}
	if !pol.FreeWithoutWallet {
		t.Fatalf("expected FreeWithoutWallet=true by default")
	}

	dec, err := CheckPayment(pol, "", 0, false)
	if err != nil || !dec.Allowed || dec.Mode != ModeFreeNoWallet {
		t.Fatalf("free-without-wallet failed: dec=%+v err=%v", dec, err)
	}

	if _, err := CheckPayment(pol, "", 10, false); !errors.Is(err, ErrWalletRequired) {
		t.Fatalf("expected ErrWalletRequired, got %v", err)
	}
	if _, err := CheckPayment(pol, "wallet-1", 10, true); !errors.Is(err, ErrAutoPayDisabled) {
		t.Fatalf("expected ErrAutoPayDisabled, got %v", err)
	}

	pol.FreeWithoutWallet = false
	if _, err := CheckPayment(pol, "", 0, false); !errors.Is(err, ErrWalletRequired) {
		t.Fatalf("expected ErrWalletRequired when free mode disabled, got %v", err)
	}

	pol.AutoPayEnabled = true
	pol.PerTxCapUnits = 50
	pol.SessionCapUnits = 80
	dec, err = ReservePayment(&pol, "wallet-1", 40, true)
	if err != nil || dec.Mode != ModeAutoPay || pol.SpentUnits != 40 || dec.RemainingBudget != 40 {
		t.Fatalf("unexpected reserve result: dec=%+v spent=%d err=%v", dec, pol.SpentUnits, err)
	}
	if _, err := ReservePayment(&pol, "wallet-1", 51, true); !errors.Is(err, ErrSpendingCapExceeded) {
		t.Fatalf("expected per-tx cap failure, got %v", err)
	}
	if _, err := ReservePayment(&pol, "wallet-1", 41, true); !errors.Is(err, ErrSpendingCapExceeded) {
		t.Fatalf("expected session cap failure, got %v", err)
	}
	if pol.SpentUnits != 40 {
		t.Fatalf("spent mutated on rejected payment: %d", pol.SpentUnits)
	}

	// Overflow-safe session spend check.
	overflowPol := WalletPolicy{
		AutoPayEnabled:  true,
		PerTxCapUnits:   100,
		SessionCapUnits: math.MaxUint64,
		SpentUnits:      math.MaxUint64 - 5,
	}
	if _, err := CheckPayment(overflowPol, "wallet-1", 10, true); !errors.Is(err, ErrOverflow) {
		t.Fatalf("expected ErrOverflow, got %v", err)
	}
}

func TestChainRegistryBounded13(t *testing.T) {
	reg := DefaultChainRegistry()
	if got := reg.Count(); got != MaxChains {
		t.Fatalf("expected %d default chains, got %d", MaxChains, got)
	}
	if _, ok := reg.Lookup("base"); !ok {
		t.Fatalf("expected base chain registered")
	}
	extra := ChainSpec{ID: "chain-14", Name: "Extra", NativeSymbol: "EXT", MinConfirmations: 1, Enabled: true}
	if err := reg.Register(extra); !errors.Is(err, ErrChainRegistryFull) {
		t.Fatalf("expected ErrChainRegistryFull, got %v", err)
	}
	list := reg.List()
	if len(list) != MaxChains || list[0].ID > list[len(list)-1].ID {
		t.Fatalf("expected deterministically sorted 13-chain list")
	}

	// Exact parity with gateway/dual_ledger.go and Desktop core/src/crypto_ledger.rs.
	wantChains := []string{
		"arbitrum", "avalanche", "base", "bnb_smart_chain", "ethereum",
		"kite_l1", "linea", "optimism", "polygon", "scroll", "solana",
		"sui", "zksync_era",
	}
	for i, want := range wantChains {
		if list[i].ID != want {
			t.Fatalf("chain[%d] = %q, want %q", i, list[i].ID, want)
		}
	}
	ex1 := DefaultExchangeIDs()
	if len(ex1) != 12 {
		t.Fatalf("expected 12 default exchanges, got %d", len(ex1))
	}
	ex1[0] = "mutated"
	if DefaultExchangeIDs()[0] != "coinbase" {
		t.Fatalf("DefaultExchangeIDs must return a defensive copy")
	}

	// Netstring framing prevents boundary-shift collisions across adjacent fields.
	now := time.Now().UTC().Truncate(time.Second)
	a := baseReceipt(RolePayer, now)
	a.ReceiptID, a.RequestID = "ab", "c"
	b := baseReceipt(RolePayer, now)
	b.ReceiptID, b.RequestID = "a", "bc"
	ca, errA := CanonicalReceiptBytes(a)
	cb, errB := CanonicalReceiptBytes(b)
	if errA != nil || errB != nil || string(ca) == string(cb) {
		t.Fatalf("netstring framing failed to separate adjacent receipt fields: errA=%v errB=%v", errA, errB)
	}

	empty := NewChainRegistry()
	if err := empty.Register(ChainSpec{ID: "BAD ID", Name: "Bad", NativeSymbol: "BAD"}); !errors.Is(err, ErrInvalidChain) {
		t.Fatalf("expected ErrInvalidChain, got %v", err)
	}
	if err := empty.Register(ChainSpec{ID: "ok-chain", Name: "OK", NativeSymbol: "OK", Enabled: true}); err != nil {
		t.Fatalf("unexpected register error: %v", err)
	}
	if err := empty.Register(ChainSpec{ID: "ok-chain", Name: "Dup", NativeSymbol: "OK", Enabled: true}); !errors.Is(err, ErrInvalidChain) {
		t.Fatalf("expected duplicate error, got %v", err)
	}
}

func TestValidateDualReceiptAndIndex(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	payerPub, payerPriv := genKeypair(t)
	provPub, provPriv := genKeypair(t)
	reg := DefaultChainRegistry()

	pCopy, err := SignReceipt(baseReceipt(RolePayer, now), payerPriv)
	if err != nil {
		t.Fatalf("SignReceipt payer: %v", err)
	}
	vCopy, err := SignReceipt(baseReceipt(RoleProvider, now), provPriv)
	if err != nil {
		t.Fatalf("SignReceipt provider: %v", err)
	}

	val, err := ValidateDualReceipt(pCopy, vCopy, payerPub, provPub, reg, now, 2*time.Minute)
	if err != nil {
		t.Fatalf("ValidateDualReceipt failed: %v", err)
	}
	if val.TotalUnits != 500 || val.ChainID != "base" || len(val.DigestSHA256) != 64 {
		t.Fatalf("unexpected validated receipt: %+v", val)
	}

	// Same key rejected.
	if _, err := ValidateDualReceipt(pCopy, vCopy, payerPub, payerPub, reg, now, 0); !errors.Is(err, ErrSameParty) {
		t.Fatalf("expected ErrSameParty, got %v", err)
	}

	// Tampered usage field rejected.
	badUnits := baseReceipt(RoleProvider, now)
	badUnits.TotalUnits = 999
	badVCopy, _ := SignReceipt(badUnits, provPriv)
	if _, err := ValidateDualReceipt(pCopy, badVCopy, payerPub, provPub, reg, now, 0); !errors.Is(err, ErrReceiptMismatch) {
		t.Fatalf("expected ErrReceiptMismatch, got %v", err)
	}

	// Wrong signature rejected.
	tamperedSig := pCopy
	tamperedSig.Signature = append([]byte(nil), pCopy.Signature...)
	tamperedSig.Signature[0] ^= 0xff
	if _, err := ValidateDualReceipt(tamperedSig, vCopy, payerPub, provPub, reg, now, 0); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature, got %v", err)
	}

	// Unregistered and disabled chains rejected.
	unknown := baseReceipt(RolePayer, now)
	unknown.ChainID = "ghost"
	uP, _ := SignReceipt(unknown, payerPriv)
	unknown.CopyRole = RoleProvider
	uV, _ := SignReceipt(unknown, provPriv)
	if _, err := ValidateDualReceipt(uP, uV, payerPub, provPub, reg, now, 0); !errors.Is(err, ErrChainNotRegistered) {
		t.Fatalf("expected ErrChainNotRegistered, got %v", err)
	}

	disReg := NewChainRegistry()
	_ = disReg.Register(ChainSpec{ID: "base", Name: "Base", NativeSymbol: "ETH", Enabled: false})
	if _, err := ValidateDualReceipt(pCopy, vCopy, payerPub, provPub, disReg, now, 0); !errors.Is(err, ErrChainDisabled) {
		t.Fatalf("expected ErrChainDisabled, got %v", err)
	}

	// Clock skew rejected.
	if _, err := ValidateDualReceipt(pCopy, vCopy, payerPub, provPub, reg, now.Add(10*time.Minute), 2*time.Minute); !errors.Is(err, ErrClockSkew) {
		t.Fatalf("expected ErrClockSkew, got %v", err)
	}

	// Bounded O(1) ReceiptIndex.
	idx, err := NewReceiptIndex(1)
	if err != nil {
		t.Fatalf("NewReceiptIndex: %v", err)
	}
	if err := idx.Add(val); err != nil {
		t.Fatalf("Add: %v", err)
	}
	if got, ok := idx.Get(val.ReceiptID); !ok || got.DigestSHA256 != val.DigestSHA256 {
		t.Fatalf("Get mismatch: ok=%v got=%+v", ok, got)
	}
	if err := idx.Add(val); !errors.Is(err, ErrDuplicateReceipt) {
		t.Fatalf("expected ErrDuplicateReceipt, got %v", err)
	}
	second := val
	second.ReceiptID = "rcpt-002"
	if err := idx.Add(second); !errors.Is(err, ErrIndexFull) {
		t.Fatalf("expected ErrIndexFull, got %v", err)
	}
}

func TestSettleBatchOverflowSafe(t *testing.T) {
	splits, err := SettleBatch(100, []ContributorWeight{
		{ContributorID: "c", Weight: 1},
		{ContributorID: "a", Weight: 1},
		{ContributorID: "b", Weight: 1},
	})
	if err != nil {
		t.Fatalf("SettleBatch: %v", err)
	}
	if splits[0].ContributorID != "a" || splits[0].Units != 34 || splits[1].Units != 33 || splits[2].Units != 33 {
		t.Fatalf("unexpected equal split: %+v", splits)
	}

	// Extreme uint64 totalUnits must not overflow and must sum exactly.
	bigTotal := uint64(math.MaxUint64)
	bigSplits, err := SettleBatch(bigTotal, []ContributorWeight{
		{ContributorID: "n1", Weight: 3},
		{ContributorID: "n2", Weight: 5},
		{ContributorID: "n3", Weight: 11},
	})
	if err != nil {
		t.Fatalf("SettleBatch MaxUint64: %v", err)
	}
	var sum uint64
	for _, s := range bigSplits {
		sum += s.Units
	}
	if sum != bigTotal {
		t.Fatalf("sum %d != total %d", sum, bigTotal)
	}

	// Zero total still validates and returns all zeros.
	zeroSplits, err := SettleBatch(0, []ContributorWeight{{ContributorID: "n1", Weight: 2}})
	if err != nil || zeroSplits[0].Units != 0 {
		t.Fatalf("zero total failed: %+v err=%v", zeroSplits, err)
	}

	// Weight sum overflow rejected.
	if _, err := SettleBatch(10, []ContributorWeight{
		{ContributorID: "n1", Weight: math.MaxUint64},
		{ContributorID: "n2", Weight: 1},
	}); !errors.Is(err, ErrOverflow) {
		t.Fatalf("expected ErrOverflow, got %v", err)
	}

	// Duplicate, zero-weight, empty, and oversized contributor sets rejected.
	if _, err := SettleBatch(10, nil); !errors.Is(err, ErrInvalidSettlement) {
		t.Fatalf("expected ErrInvalidSettlement for empty list, got %v", err)
	}
	if _, err := SettleBatch(10, []ContributorWeight{{ContributorID: "n1", Weight: 0}}); !errors.Is(err, ErrInvalidSettlement) {
		t.Fatalf("expected ErrInvalidSettlement for zero weight, got %v", err)
	}
	if _, err := SettleBatch(10, []ContributorWeight{{ContributorID: "n1", Weight: 1}, {ContributorID: "n1", Weight: 2}}); !errors.Is(err, ErrInvalidSettlement) {
		t.Fatalf("expected ErrInvalidSettlement for duplicate, got %v", err)
	}
	tooMany := make([]ContributorWeight, MaxContributors+1)
	for i := range tooMany {
		tooMany[i] = ContributorWeight{ContributorID: fmt.Sprintf("c-%d", i), Weight: 1}
	}
	if _, err := SettleBatch(100, tooMany); !errors.Is(err, ErrInvalidSettlement) {
		t.Fatalf("expected ErrInvalidSettlement for >MaxContributors, got %v", err)
	}
	if _, err := SettleBatch(10, []ContributorWeight{{ContributorID: strings.Repeat("a", MaxIDBytes+1), Weight: 1}}); !errors.Is(err, ErrInvalidSettlement) {
		t.Fatalf("expected ErrInvalidSettlement for oversized id, got %v", err)
	}
}
