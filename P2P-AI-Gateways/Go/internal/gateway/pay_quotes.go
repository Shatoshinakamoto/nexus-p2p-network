package gateway

// pay_quotes.go -- gateway-signed x402 price quotes for paid network use (NSR-31).
//
// Purpose: free use of the network stays the default and needs no wallet. When a person chooses paid
// capacity, the client (9Router's network wallet, NSR-32; the Desktop app; any x402 client) first needs a
// price it can trust before any money moves. This file gives the gateway that price:
//   - POST /v1/p2p/pay/quotes      (any API key) -> an x402 v2 "PaymentRequired" object for one job
//     (model + token limits): the accepted chains with asset, pay-to address and atomic amount, plus a
//     "nexus-quote" extension carrying the gateway's Ed25519 signature over every field;
//   - GET  /v1/p2p/pay/quote-key   (any API key) -> the quote public key, so clients can pin it;
//   - writePaymentRequired          -> the HTTP 402 answer (PAYMENT-REQUIRED header, base64 JSON, as in
//     the x402 v2 HTTP transport) that the paid chat path (NSR-33) sends when a paid request has no proof;
//   - takeQuote                     -> one-time use of a quote id by the settlement step (NSR-33).
//
// Off by default (GATEWAY_PAY_QUOTES=off): the routes answer 404 pay_quotes_off and nothing else changes.
//
// Inputs / trust boundaries: the request body comes from any API key holder (untrusted). The price list
// (GATEWAY_PAY_QUOTES_FILE) is operator-written and checked at start (fail closed). The output is public:
// a quote is an offer, bound to the asking key, the job, the price and a short expiry, never a secret.
//
// Security controls:
//   - CWE-347 / CWE-345: every quote field is covered by one Ed25519 signature over a domain-separated,
//     versioned canonical string ("NEXUS-PAY-QUOTE-v1\0", fields one per line in a fixed order). The gateway
//     verifies its own signature before answering (fail closed). Clients in other languages rebuild the same
//     string; a shared vector (testdata/pay-quote-vector.json) keeps them in step.
//   - NIST SP 800-57 Pt 1 s5.2 (key usage): the quote key is its own file and must differ from the plan and
//     node-command keys by path and by value, so a quote signature is never valid as a plan or a command.
//   - CWE-294 (replay): random 128-bit quote ids from crypto/rand, short expiry (GATEWAY_PAY_QUOTE_TTL,
//     30-600 s, default 120), quote bound to the asking key's id and a job hash, one-time use (takeQuote).
//   - CWE-20 / ASVS V5.1: strict JSON (unknown fields refused), model name allow-list, token limits 1-2,000,000,
//     per-family address formats for asset and pay-to; only the 13 supported chains (dual_ledger.go).
//   - CWE-190: price and atomic-amount maths are checked for overflow; an overflowing price is refused.
//   - Honest pricing: assets the operator marks USD-pegged (stablecoins) convert at 1 micro-USD = 10^(decimals-6)
//     atomic units. Any other asset needs a price_feed (NSR-37, pay_prices.go): the median of fresh public exchange
//     tickers, rounded up; an option whose feed is stale or split is left out of the quote (fail closed).
//   - CWE-770 / CWE-400: at most 10,000 open quotes; expired ones are pruned; past the cap the route answers 503.
//   - NIST AU-2 / AU-12: each quote is logged with key id, quote id, price and expiry (never key material).
//
// Dependencies: Go standard library only (crypto/ed25519, crypto/rand, crypto/sha256, encoding/base64).

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"math/bits"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/rsmath"
)

const (
	payQuotePrefix       = "NEXUS-PAY-QUOTE-v1\x00" // domain separation + version (CWE-347)
	payQuoteExtension    = "nexus-quote"            // x402 v2 extension key carrying the signed fields
	payQuoteMaxOpen      = 10000                    // open quotes held at once (CWE-770)
	payQuoteMaxTokens    = 2_000_000                // per-field token limit in a quote request
	payQuoteMaxAccepts   = 32                       // payment options in the price list
	payQuoteFileLimit    = 64 * 1024                // price list file size limit
	payQuoteDefaultTTL   = 120
	payQuoteMinTTL       = 30
	payQuoteMaxTTL       = 600
	payQuoteRequestLimit = 4 * 1024

	// PayMaxTakeRateBPS caps protocol/gateway take-rate at 15% (Whitepaper v6.0 §2.18).
	PayMaxTakeRateBPS = 1500
	// PayMaxOverageMultBPS caps overage multiplier at 1.15x (11500 bps; Whitepaper v6.0 §2.18).
	PayMaxOverageMultBPS = 11500
	// PayAlwaysFreeCore records that free core network access stays mandatory beside optional paid quotes.
	PayAlwaysFreeCore = true
)

// payChainNetworks maps each supported chain (dual_ledger.go supportedCryptoChains) to its CAIP-2 network id,
// the form x402 v2 uses in "network". EVM ids are the public chain ids (Kite AI mainnet 2366 per
// docs.gokite.ai, checked 2026-12-19); Solana uses its mainnet genesis-hash id; Sui its named network.
var payChainNetworks = map[string]string{
	"ethereum":        "eip155:1",
	"polygon":         "eip155:137",
	"arbitrum":        "eip155:42161",
	"optimism":        "eip155:10",
	"base":            "eip155:8453",
	"avalanche":       "eip155:43114",
	"bnb_smart_chain": "eip155:56",
	"zksync_era":      "eip155:324",
	"linea":           "eip155:59144",
	"scroll":          "eip155:534352",
	"kite_l1":         "eip155:2366",
	"solana":          "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
	"sui":             "sui:mainnet",
}

// Address formats per chain family (CWE-20). EVM: 20-byte hex. Solana: base58 public key / mint.
// Sui: 32-byte hex address; coin type "0xPACKAGE::module::NAME".
var (
	payEVMAddrRe    = regexp.MustCompile(`^0x[0-9a-fA-F]{40}$`)
	paySolanaAddrRe = regexp.MustCompile(`^[1-9A-HJ-NP-Za-km-z]{32,44}$`)
	paySuiAddrRe    = regexp.MustCompile(`^0x[0-9a-fA-F]{64}$`)
	paySuiCoinRe    = regexp.MustCompile(`^0x[0-9a-fA-F]{1,64}::[A-Za-z_][A-Za-z0-9_]{0,63}::[A-Za-z_][A-Za-z0-9_]{0,63}$`)
	paySymbolRe     = regexp.MustCompile(`^[A-Za-z0-9.]{1,16}$`)
	payQuoteIDRe    = regexp.MustCompile(`^q_[0-9a-f]{32}$`)
)

// payChainFamily returns "evm", "solana" or "sui" for a supported chain, "" otherwise.
func payChainFamily(chain string) string {
	switch {
	case chain == "solana":
		return "solana"
	case chain == "sui":
		return "sui"
	case strings.HasPrefix(payChainNetworks[chain], "eip155:"):
		return "evm"
	}
	return ""
}

// PayAccept is one payment option in the operator's price list (GATEWAY_PAY_QUOTES_FILE).
type PayAccept struct {
	Chain       string `json:"chain"`        // one of supportedCryptoChains
	Asset       string `json:"asset"`        // token contract / mint / coin type
	AssetSymbol string `json:"asset_symbol"` // shown to people, e.g. USDC
	Decimals    int    `json:"decimals"`     // token decimals, 6-18
	PayTo       string `json:"pay_to"`       // operator's receiving address on that chain
	USDPegged   bool   `json:"usd_pegged"`   // true: priced 1:1 in USD (stablecoins); false: needs PriceFeed
	// PriceFeed prices a non-pegged asset from public exchange tickers (NSR-37, pay_prices.go). Required when
	// usd_pegged is false, refused when it is true.
	PriceFeed *PayPriceFeed `json:"price_feed,omitempty"`
	// EIP712Name / EIP712Version are the token's EIP-712 domain (e.g. USDC: "USD Coin" / "2"), required for EVM
	// chains: x402 "exact" EVM payments are EIP-3009 authorizations signed over that domain (extra.name/version).
	EIP712Name    string `json:"eip712_name,omitempty"`
	EIP712Version string `json:"eip712_version,omitempty"`
	// FeePayer and TokenProgram are required for Solana (NSR-36): x402 "exact" SVM payments are transactions the
	// payer signs and the facilitator's sponsor key (extra.feePayer) co-signs as fee payer; TransferChecked must
	// name the mint's token program (spl-token or token-2022). Must be empty on other chains.
	FeePayer     string `json:"fee_payer,omitempty"`
	TokenProgram string `json:"token_program,omitempty"`
}

// paySolanaTokenPrograms maps the allowed token_program words to their program ids (CWE-20: fixed list).
var paySolanaTokenPrograms = map[string]string{
	"spl-token":  "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
	"token-2022": "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb",
}

// payEIP712Re allow-lists EIP-712 domain strings (printable ASCII, no "|" or quotes; CWE-20).
var payEIP712Re = regexp.MustCompile(`^[A-Za-z0-9 ._()-]{1,64}$`)

// PayFairCorridorPolicy holds optional Whitepaper v6.0 fair-corridor metadata for paid quotes.
// When omitted from payQuotesFile, existing default quote behavior is unchanged.
// All amounts and ratios use exact integers (CWE-681: no floats in money files).
type PayFairCorridorPolicy struct {
	UnitCostMicroUSDPer1M uint64 `json:"unit_cost_micro_usd_per_1m"`
	FeeBPS                int    `json:"fee_bps"`
	OverageMultBPS        int    `json:"overage_mult_bps"`
	AlwaysFreeCore        bool   `json:"always_free_core"`
	RefundableUnused      bool   `json:"refundable_unused"`
	SoftThrottle          bool   `json:"soft_throttle"`
}

// CheckPayQuoteFairCorridor validates explicit integer pricing metadata against
// rsmath.CheckFairCorridorMicroUSD and caps fee_bps at PayMaxTakeRateBPS (1500 = 15%),
// failing closed on any violation.
func CheckPayQuoteFairCorridor(policy PayFairCorridorPolicy, priceMicroUSDPer1M uint64) (rsmath.CorridorResult, error) {
	if policy.UnitCostMicroUSDPer1M == 0 {
		return rsmath.CorridorResult{}, errors.New("unit_cost_micro_usd_per_1m must be > 0")
	}
	if policy.FeeBPS < 0 || policy.FeeBPS > 10000 {
		return rsmath.CorridorResult{}, fmt.Errorf("fee_bps must be in 0..%d", PayMaxTakeRateBPS)
	}
	if policy.OverageMultBPS < 0 {
		return rsmath.CorridorResult{}, fmt.Errorf("overage_mult_bps must be in 0..%d", PayMaxOverageMultBPS)
	}
	res, err := rsmath.CheckFairCorridorMicroUSD(
		policy.UnitCostMicroUSDPer1M,
		priceMicroUSDPer1M,
		policy.FeeBPS,
		policy.OverageMultBPS,
		policy.AlwaysFreeCore,
		policy.RefundableUnused,
		policy.SoftThrottle,
	)
	if err != nil {
		return res, err
	}
	if !res.InViableCorridor {
		return res, fmt.Errorf("fair corridor violation: %s", strings.Join(res.Violations, ", "))
	}
	return res, nil
}

// payFeeExceedsTakeRateCap checks fee/total > PayMaxTakeRateBPS/10000 without float rounding or uint64 overflow.
func payFeeExceedsTakeRateCap(fee, total uint64) bool {
	if fee == 0 {
		return false
	}
	if total == 0 {
		return true
	}
	lhsHi, lhsLo := bits.Mul64(fee, 10000)
	rhsHi, rhsLo := bits.Mul64(total, PayMaxTakeRateBPS)
	return lhsHi > rhsHi || (lhsHi == rhsHi && lhsLo > rhsLo)
}

// payQuotesFile is the operator price list: the default rate card (node rate cards replace it when NSR-33
// routes a job to a node that publishes one), the gateway fee (default 0) and the accepted payment options.
type payQuotesFile struct {
	RateCard           ProviderRateCard `json:"rate_card"`
	GatewayFeeMicroUSD uint64           `json:"gateway_fee_micro_usd"`
	Accepts            []PayAccept      `json:"accepts"`
	// PriceRefreshS is how often exchange tickers are read (10-300 s, default 30); only used with price feeds.
	PriceRefreshS int `json:"price_refresh_s,omitempty"`
	// Units prices work that is not counted in tokens, in micro-USD for one unit; absent or 0 is free (pay_units.go).
	Units map[string]uint64 `json:"units,omitempty"`
	// FairCorridor optionally enables Whitepaper v6.0 anti-greed / sustainability checks (batch54).
	FairCorridor *PayFairCorridorPolicy `json:"fair_corridor,omitempty"`
}

// loadPayQuotesFile reads and validates the price list. Any problem stops the start (fail closed, NIST CM-6).
func loadPayQuotesFile(path string) (*payQuotesFile, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("cannot read GATEWAY_PAY_QUOTES_FILE")
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, payQuoteFileLimit+1))
	if err != nil || len(raw) > payQuoteFileLimit {
		return nil, errors.New("GATEWAY_PAY_QUOTES_FILE is unreadable or larger than 64 KiB")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields() // SECURITY: a misspelt key must not silently fall back to a default (CWE-20)
	var pf payQuotesFile
	if err := dec.Decode(&pf); err != nil {
		return nil, fmt.Errorf("GATEWAY_PAY_QUOTES_FILE: %v", err)
	}
	if err := pf.validate(); err != nil {
		return nil, fmt.Errorf("GATEWAY_PAY_QUOTES_FILE: %w", err)
	}
	return &pf, nil
}

// validate checks every price list entry with allow-lists (CWE-20).
func (pf *payQuotesFile) validate() error {
	switch strings.ToLower(strings.TrimSpace(pf.RateCard.Strategy)) {
	case "free", "per_token_linear", "per_token_block", "flat_per_run", "hybrid_token_and_tool":
	default:
		// per_tool_call / per_sandbox_second cannot be priced before the job runs; quotes cover tokens + flat.
		return errors.New(`rate_card.strategy must be free, per_token_linear, per_token_block, flat_per_run or hybrid_token_and_tool`)
	}
	if err := validPayUnits(pf.Units); err != nil {
		return err
	}
	if pf.PriceRefreshS == 0 {
		pf.PriceRefreshS = payPriceDefaultRefresh
	}
	if pf.PriceRefreshS < payPriceMinRefresh || pf.PriceRefreshS > payPriceMaxRefresh {
		return fmt.Errorf("price_refresh_s must be %d-%d", payPriceMinRefresh, payPriceMaxRefresh)
	}
	if len(pf.Accepts) == 0 || len(pf.Accepts) > payQuoteMaxAccepts {
		return fmt.Errorf("accepts must hold 1-%d payment options", payQuoteMaxAccepts)
	}
	seen := map[string]bool{}
	for i, a := range pf.Accepts {
		fam := payChainFamily(a.Chain)
		if fam == "" {
			return fmt.Errorf("accepts[%d].chain %q is not a supported chain", i, a.Chain)
		}
		switch {
		case a.USDPegged && a.PriceFeed != nil:
			return fmt.Errorf("accepts[%d]: a USD-pegged asset must not have a price_feed", i)
		case !a.USDPegged && a.PriceFeed == nil:
			return fmt.Errorf("accepts[%d]: an asset that is not USD-pegged needs a price_feed (exchange tickers)", i)
		case a.PriceFeed != nil:
			if err := pf.Accepts[i].PriceFeed.validate(); err != nil {
				return fmt.Errorf("accepts[%d]: %w", i, err)
			}
		}
		if a.Decimals < 6 || a.Decimals > 18 {
			return fmt.Errorf("accepts[%d].decimals must be 6-18", i)
		}
		if !paySymbolRe.MatchString(a.AssetSymbol) {
			return fmt.Errorf("accepts[%d].asset_symbol must be 1-16 letters, digits or dots", i)
		}
		if fam == "evm" && (!payEIP712Re.MatchString(a.EIP712Name) || !payEIP712Re.MatchString(a.EIP712Version) || len(a.EIP712Version) > 16) {
			return fmt.Errorf("accepts[%d]: EVM chains need eip712_name and eip712_version of the token (e.g. \"USD Coin\" and \"2\")", i)
		}
		if fam == "solana" {
			if !paySolanaAddrRe.MatchString(a.FeePayer) || paySolanaTokenPrograms[a.TokenProgram] == "" {
				return fmt.Errorf("accepts[%d]: Solana needs fee_payer (the facilitator's sponsor key) and token_program (spl-token or token-2022)", i)
			}
		} else if a.FeePayer != "" || a.TokenProgram != "" {
			return fmt.Errorf("accepts[%d]: fee_payer and token_program are for Solana only", i)
		}
		var assetOK, payOK bool
		switch fam {
		case "evm":
			assetOK, payOK = payEVMAddrRe.MatchString(a.Asset), payEVMAddrRe.MatchString(a.PayTo)
		case "solana":
			assetOK, payOK = paySolanaAddrRe.MatchString(a.Asset), paySolanaAddrRe.MatchString(a.PayTo)
		case "sui":
			assetOK, payOK = paySuiCoinRe.MatchString(a.Asset), paySuiAddrRe.MatchString(a.PayTo)
		}
		if !assetOK || !payOK {
			return fmt.Errorf("accepts[%d]: asset or pay_to is not a valid %s address", i, fam)
		}
		key := a.Chain + "|" + strings.ToLower(a.Asset)
		if seen[key] {
			return fmt.Errorf("accepts[%d]: chain %s with this asset is listed twice", i, a.Chain)
		}
		seen[key] = true
	}
	if pf.FairCorridor != nil {
		fc := *pf.FairCorridor
		strategy := strings.ToLower(strings.TrimSpace(pf.RateCard.Strategy))
		if strategy == "per_token_linear" && pf.RateCard.OutputPer1MMicroUSD > 0 {
			if _, err := CheckPayQuoteFairCorridor(fc, pf.RateCard.OutputPer1MMicroUSD); err != nil {
				return fmt.Errorf("fair_corridor: %w", err)
			}
		} else {
			if fc.UnitCostMicroUSDPer1M == 0 {
				return errors.New("fair_corridor: unit_cost_micro_usd_per_1m must be > 0")
			}
			if fc.FeeBPS < 0 || fc.FeeBPS > PayMaxTakeRateBPS {
				return fmt.Errorf("fair_corridor: fee_bps must be in 0..%d", PayMaxTakeRateBPS)
			}
			if !fc.AlwaysFreeCore {
				return errors.New("fair_corridor: always_free_core must be true")
			}
			if !fc.RefundableUnused {
				return errors.New("fair_corridor: refundable_unused must be true")
			}
			if !fc.SoftThrottle {
				return errors.New("fair_corridor: soft_throttle must be true")
			}
			if fc.OverageMultBPS < 0 || fc.OverageMultBPS > PayMaxOverageMultBPS {
				return fmt.Errorf("fair_corridor: overage_mult_bps must be in 0..%d", PayMaxOverageMultBPS)
			}
		}
	}
	return nil
}

// PayQuoteAccept is one x402 v2 PaymentRequirements entry ("accepts" item).
type PayQuoteAccept struct {
	Scheme            string            `json:"scheme"`  // always "exact": the amount is fixed by the quote
	Network           string            `json:"network"` // CAIP-2
	Amount            string            `json:"amount"`  // atomic units, decimal string
	Asset             string            `json:"asset"`
	PayTo             string            `json:"payTo"`
	MaxTimeoutSeconds int               `json:"maxTimeoutSeconds"`
	Extra             map[string]string `json:"extra,omitempty"`
}

// PayQuote holds the signed fields. The canonical string (payQuoteCanonical) covers all of them.
type PayQuote struct {
	QuoteID             string           `json:"quote_id"`
	GatewayID           string           `json:"gateway_id"`
	KeyID               string           `json:"key_id"`
	JobHash             string           `json:"job_hash"`
	Model               string           `json:"model"`
	MaxPromptTokens     uint64           `json:"max_prompt_tokens"`
	MaxCompletionTokens uint64           `json:"max_completion_tokens"`
	PriceMicroUSD       uint64           `json:"price_micro_usd"`
	FeeMicroUSD         uint64           `json:"fee_micro_usd"`
	IssuedAt            int64            `json:"issued_at"`
	ExpiresAt           int64            `json:"expires_at"`
	Accepts             []PayQuoteAccept `json:"accepts"`
	Signature           string           `json:"signature"`      // hex Ed25519 over payQuoteCanonical
	GatewayPublicKey    string           `json:"gateway_pubkey"` // hex; clients compare with their pinned key
}

// payJobHash binds a quote to who asked and for what (CWE-294): sha256 of key id, model and both limits.
func payJobHash(keyID, model string, maxPrompt, maxCompletion uint64) string {
	h := sha256.Sum256([]byte(keyID + "\n" + model + "\n" + strconv.FormatUint(maxPrompt, 10) + "\n" +
		strconv.FormatUint(maxCompletion, 10)))
	return hex.EncodeToString(h[:])
}

// payQuoteCanonical is the exact byte string the gateway signs: the prefix, then each field on its own line
// in this fixed order, then one line per accept "network|asset|payTo|amount|maxTimeoutSeconds". Field values
// are allow-listed (no "\n" or "|"), so the encoding is unambiguous.
func payQuoteCanonical(q PayQuote) []byte {
	var b strings.Builder
	b.WriteString(payQuotePrefix)
	lines := []string{
		q.QuoteID, q.GatewayID, q.KeyID, q.JobHash, q.Model,
		strconv.FormatUint(q.MaxPromptTokens, 10), strconv.FormatUint(q.MaxCompletionTokens, 10),
		strconv.FormatUint(q.PriceMicroUSD, 10), strconv.FormatUint(q.FeeMicroUSD, 10),
		strconv.FormatInt(q.IssuedAt, 10), strconv.FormatInt(q.ExpiresAt, 10),
		strconv.Itoa(len(q.Accepts)),
	}
	for _, a := range q.Accepts {
		lines = append(lines, a.Network+"|"+a.Asset+"|"+a.PayTo+"|"+a.Amount+"|"+strconv.Itoa(a.MaxTimeoutSeconds))
	}
	b.WriteString(strings.Join(lines, "\n"))
	return []byte(b.String())
}

// verifyPayQuote checks a quote's signature against pub and its expiry against now. It returns "" when the
// quote is valid, else a short reason. Clients and the settlement step (NSR-33) use the same check.
func verifyPayQuote(q PayQuote, pub ed25519.PublicKey, now time.Time) string {
	if !payQuoteIDRe.MatchString(q.QuoteID) {
		return "bad quote id"
	}
	sig, err := hex.DecodeString(q.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return "bad quote signature"
	}
	if len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, payQuoteCanonical(q), sig) {
		return "quote signature does not verify"
	}
	if q.ExpiresAt <= q.IssuedAt || now.Unix() >= q.ExpiresAt {
		return "quote expired"
	}
	return ""
}

// payAtomic converts micro-USD to atomic units of a USD-pegged token with the given decimals (6-18).
// Returns false on overflow (CWE-190).
func payAtomic(microUSD uint64, decimals int) (string, bool) {
	mul := uint64(1)
	for i := 6; i < decimals; i++ {
		hi, lo := bits.Mul64(mul, 10)
		if hi != 0 {
			return "", false
		}
		mul = lo
	}
	hi, lo := bits.Mul64(microUSD, mul)
	if hi != 0 {
		return "", false
	}
	return strconv.FormatUint(lo, 10), true
}

// payQuoter holds the quote key, price list and open quotes.
type payQuoter struct {
	priv      ed25519.PrivateKey
	pub       ed25519.PublicKey
	gatewayID string
	ttl       time.Duration
	prices    *payQuotesFile
	book      *payPriceBook // exchange prices for non-pegged assets; nil when none is listed (NSR-37)
	now       func() time.Time

	mu   sync.Mutex
	open map[string]int64 // quote id -> expires_at (unix); one-time use via takeQuote
}

// newPayQuoter loads (or creates, 0600) the quote key and the price list. otherPubs are the plan / node
// public keys in use; the same key value is refused (NIST SP 800-57 key separation).
func newPayQuoter(cfg Config, otherPubs ...ed25519.PublicKey) (*payQuoter, error) {
	prices, err := loadPayQuotesFile(cfg.PayQuotesFile)
	if err != nil {
		return nil, err
	}
	priv, err := loadOrCreateSeedKey(cfg.PayQuoteKeyFile, "pay quote key file")
	if err != nil {
		return nil, err
	}
	pub := priv.Public().(ed25519.PublicKey)
	for _, o := range otherPubs {
		if o != nil && bytes.Equal(pub, o) {
			return nil, errors.New("GATEWAY_PAY_QUOTE_KEY_FILE must hold its own key, not the plan or node key")
		}
	}
	var feeds []*PayPriceFeed
	for _, a := range prices.Accepts {
		if a.PriceFeed != nil {
			feeds = append(feeds, a.PriceFeed)
		}
	}
	return &payQuoter{
		priv: priv, pub: pub, gatewayID: cfg.GatewayID, prices: prices, now: time.Now,
		book: newPayPriceBook(feeds, prices.PriceRefreshS),
		ttl:  time.Duration(cfg.PayQuoteTTL) * time.Second, open: map[string]int64{},
	}, nil
}

// validPayQuotesConfig is the start-up check of the GATEWAY_PAY_QUOTE* settings (config.go chain).
func validPayQuotesConfig(c *Config) error {
	if c.PayQuoteTTL < payQuoteMinTTL || c.PayQuoteTTL > payQuoteMaxTTL {
		return fmt.Errorf("GATEWAY_PAY_QUOTE_TTL must be %d-%d seconds", payQuoteMinTTL, payQuoteMaxTTL)
	}
	if !c.PayQuotes {
		return nil
	}
	if c.PayQuoteKeyFile == "" || c.PayQuotesFile == "" {
		return errors.New("GATEWAY_PAY_QUOTES=on needs GATEWAY_PAY_QUOTE_KEY_FILE and GATEWAY_PAY_QUOTES_FILE")
	}
	if !planIDRe.MatchString(c.GatewayID) {
		return errors.New("GATEWAY_ID must match [A-Za-z0-9._:-]{1,128} when GATEWAY_PAY_QUOTES=on")
	}
	// SECURITY: key separation by path as well as by value (NIST SP 800-57).
	for _, other := range []string{c.NodeKeyFile, c.PlanKeyFile, c.FederationKeyFile} {
		if other != "" && filepath.Clean(other) == filepath.Clean(c.PayQuoteKeyFile) {
			return errors.New("GATEWAY_PAY_QUOTE_KEY_FILE must be its own file (not the node, plan or federation key)")
		}
	}
	return nil
}

// payQuoteRequest is the strict request body of POST /v1/p2p/pay/quotes.
type payQuoteRequest struct {
	Model               string `json:"model"`
	MaxPromptTokens     uint64 `json:"max_prompt_tokens"`
	MaxCompletionTokens uint64 `json:"max_completion_tokens"`

	units []UnitLine // work that is not counted in tokens (pay_units.go); never read from a body
	path  string     // the route such work is paid at
}

// errPayQuoteFull is answered as 503 when too many quotes are open (CWE-770).
var errPayQuoteFull = errors.New("too many open quotes")

// quote prices one job for keyID and signs it. A zero price returns (nil, nil): the job is free.
func (pq *payQuoter) quote(keyID string, req payQuoteRequest) (*PayQuote, error) {
	price, fee, err := pq.priceOf(req)
	if err != nil {
		return nil, err
	}
	if price+fee == 0 { // priceOf already refused an overflowing sum
		return nil, nil
	}
	return pq.signQuote(keyID, req, price, fee)
}

// priceOf is the job's price from the rate card and the gateway fee, both in micro-USD (overflow-checked, CWE-190).
// Session draws (pay_session.go) use it to charge a job against a prepaid balance without a stored quote.
func (pq *payQuoter) priceOf(req payQuoteRequest) (uint64, uint64, error) {
	if req.units != nil {
		price, err := payUnitsPrice(req.units)
		if err != nil || price == 0 { // free work has no fee
			return 0, 0, err
		}
		if _, carry := bits.Add64(price, pq.prices.GatewayFeeMicroUSD, 0); carry != 0 {
			return 0, 0, errors.New("price overflow")
		}
		return price, pq.prices.GatewayFeeMicroUSD, nil
	}
	card := pq.prices.RateCard
	// SECURITY: overflow-checked price (CWE-190). ComputeChargeMicroUSD multiplies tokens by per-1M rates;
	// with tokens <= 2e6 the product fits when the rate is below MaxUint64/2e6, checked here first.
	limit := uint64(math.MaxUint64 / (payQuoteMaxTokens + 1))
	if card.InputPer1MMicroUSD > limit || card.OutputPer1MMicroUSD > limit ||
		card.InputPerBlockMicroUSD > limit || card.OutputPerBlockMicroUSD > limit {
		return 0, 0, errors.New("rate card too large")
	}
	price := card.ComputeChargeMicroUSD(req.MaxPromptTokens, req.MaxCompletionTokens, 0, 0)
	if _, carry := bits.Add64(price, pq.prices.GatewayFeeMicroUSD, 0); carry != 0 {
		return 0, 0, errors.New("price overflow")
	}
	if pq.prices.FairCorridor != nil {
		total := price + pq.prices.GatewayFeeMicroUSD
		if total > 0 && payFeeExceedsTakeRateCap(pq.prices.GatewayFeeMicroUSD, total) {
			return 0, 0, fmt.Errorf("fair corridor violation: gateway fee exceeds %d bps take-rate cap", PayMaxTakeRateBPS)
		}
	}
	return price, pq.prices.GatewayFeeMicroUSD, nil
}

// signQuote builds, signs and registers a quote of price + fee micro-USD for req (one accept per priced option).
// The caller has checked that price + fee does not overflow and is above zero.
func (pq *payQuoter) signQuote(keyID string, req payQuoteRequest, price, fee uint64) (*PayQuote, error) {
	total := price + fee
	now := pq.now()
	q := PayQuote{
		GatewayID: pq.gatewayID, KeyID: keyID, Model: req.Model,
		JobHash:         req.hash(keyID),
		MaxPromptTokens: req.MaxPromptTokens, MaxCompletionTokens: req.MaxCompletionTokens,
		PriceMicroUSD: price, FeeMicroUSD: fee,
		IssuedAt: now.Unix(), ExpiresAt: now.Add(pq.ttl).Unix(),
		GatewayPublicKey: hex.EncodeToString(pq.pub),
	}
	// OMS-N1: one dated copy of the exchange rates for the whole quote.
	var rates payRates
	if pq.book != nil {
		rates = pq.book.snapshot()
	}
	for _, a := range pq.prices.Accepts {
		var amt, usdPrice string
		var rate payRate
		if a.PriceFeed == nil {
			var okAmt bool
			if amt, okAmt = payAtomic(total, a.Decimals); !okAmt {
				return nil, errors.New("amount overflow")
			}
		} else {
			// NSR-37: median of fresh exchange prices; a stale or split feed drops this option only (fail closed).
			if pq.book == nil {
				continue
			}
			var err error
			if rate, err = rates.usd(a.PriceFeed); err != nil {
				log.Printf("pay quote option skipped chain=%s asset=%s reason=%v", a.Chain, a.AssetSymbol, err)
				continue
			}
			// Solana and Sui amounts are u64; EVM amounts are uint256 (CWE-190).
			maxBits := 256
			if payChainFamily(a.Chain) != "evm" {
				maxBits = 64
			}
			var okAmt bool
			if amt, okAmt = payAtomicFromUSD(total, a.Decimals, rate.usd, maxBits); !okAmt {
				log.Printf("pay quote option skipped chain=%s asset=%s reason=amount out of range", a.Chain, a.AssetSymbol)
				continue
			}
			// FloatString is an exact decimal rounding of the fraction, for display; no float is involved.
			usdPrice = strings.TrimRight(strings.TrimRight(rate.usd.FloatString(12), "0"), ".")
		}
		// x402 convention: extra.name/version = the token's EIP-712 domain on EVM chains.
		extra := map[string]string{"symbol": a.AssetSymbol, "chain": a.Chain, "name": a.AssetSymbol}
		// NSR-37: the exchange rate used, for people and wallets to show (not signed: the signed amount and USD
		// price already fix what is paid).
		if usdPrice != "" {
			extra["usdPrice"], extra["priceSources"] = usdPrice, strconv.Itoa(rate.sources)
			extra["ratesAsOf"] = rate.asOf.UTC().Format(time.RFC3339) // OMS-N1: when that rate was read
		}
		if a.EIP712Name != "" {
			extra["name"], extra["version"] = a.EIP712Name, a.EIP712Version
		}
		// x402 "exact" SVM: the sponsor that pays the network fee, plus what the payer needs to build
		// TransferChecked without an extra lookup (token program id and mint decimals). The memo is set below.
		if a.FeePayer != "" {
			extra["feePayer"] = a.FeePayer
			extra["tokenProgram"] = paySolanaTokenPrograms[a.TokenProgram]
			extra["decimals"] = strconv.Itoa(a.Decimals)
		}
		q.Accepts = append(q.Accepts, PayQuoteAccept{
			Scheme: "exact", Network: payChainNetworks[a.Chain], Amount: amt, Asset: a.Asset, PayTo: a.PayTo,
			MaxTimeoutSeconds: int(pq.ttl / time.Second),
			Extra:             extra,
		})
	}
	if len(q.Accepts) == 0 {
		return nil, errPayPriceUnavailable
	}
	var idb [16]byte
	// SECURITY: CSPRNG quote id (CWE-338); unguessable, so a quote cannot be taken by someone else.
	if _, err := rand.Read(idb[:]); err != nil {
		return nil, errors.New("random source failed")
	}
	q.QuoteID = "q_" + hex.EncodeToString(idb[:])
	// NSR-36: Solana payments carry the quote id as their memo (x402 SVM extra.memo), so the transfer on chain names
	// the quote it pays, and two payments for one quote cannot look alike.
	for i := range q.Accepts {
		if q.Accepts[i].Extra["feePayer"] != "" {
			q.Accepts[i].Extra["memo"] = q.QuoteID
		}
	}
	q.Signature = hex.EncodeToString(ed25519.Sign(pq.priv, payQuoteCanonical(q)))
	// SECURITY: self-check before answering (fail closed, CWE-347).
	if msg := verifyPayQuote(q, pq.pub, now); msg != "" {
		return nil, errors.New("quote self-check failed")
	}
	pq.mu.Lock()
	defer pq.mu.Unlock()
	nowUnix := now.Unix()
	if len(pq.open) >= payQuoteMaxOpen {
		for id, exp := range pq.open {
			if exp <= nowUnix {
				delete(pq.open, id)
			}
		}
	}
	if len(pq.open) >= payQuoteMaxOpen {
		return nil, errPayQuoteFull
	}
	pq.open[q.QuoteID] = q.ExpiresAt
	return &q, nil
}

// takeQuote marks a quote id as used. It returns false when the id is unknown, already used or expired,
// so one payment proof can settle one job only (CWE-294). Used by the settlement step (NSR-33).
func (pq *payQuoter) takeQuote(id string, now time.Time) bool {
	pq.mu.Lock()
	defer pq.mu.Unlock()
	exp, found := pq.open[id]
	if !found {
		return false
	}
	delete(pq.open, id)
	return now.Unix() < exp
}

// giveBack makes a quote that takeQuote has taken usable again until it expires. Only for a payment that ended before
// the charge was asked for: then the same signed payment may be sent once more.
func (pq *payQuoter) giveBack(q PayQuote) {
	pq.mu.Lock()
	defer pq.mu.Unlock()
	pq.open[q.QuoteID] = q.ExpiresAt
}

// paymentRequired wraps a quote in the x402 v2 PaymentRequired object; the signed quote travels in the
// "nexus-quote" extension so x402 clients that ignore it still see standard "accepts".
func paymentRequired(q *PayQuote, resourcePath, reason string) map[string]any {
	return map[string]any{
		"x402Version": 2,
		"error":       reason,
		"resource": map[string]any{
			"url":         resourcePath,
			"description": "Paid NEXUS network job (" + q.Model + ")",
			"mimeType":    "application/json",
			"serviceName": "NEXUS P2P network",
		},
		"accepts": q.Accepts,
		"extensions": map[string]any{
			payQuoteExtension: map[string]any{
				"info": q,
				"schema": map[string]any{
					"type":     "object",
					"required": []string{"quote_id", "signature", "gateway_pubkey", "expires_at"},
				},
			},
		},
	}
}

// writePaymentRequired answers HTTP 402 with the x402 v2 PAYMENT-REQUIRED header (base64 JSON) and the same
// object as the body, for clients that read either. Used by the paid chat path (NSR-33).
func writePaymentRequired(w http.ResponseWriter, q *PayQuote, resourcePath, reason string) {
	sendPaymentRequired(w, paymentRequired(q, resourcePath, reason))
}

// sendPaymentRequired writes a 402 with its header.
func sendPaymentRequired(w http.ResponseWriter, pr map[string]any) {
	raw, _ := json.Marshal(pr)
	send(w, http.StatusPaymentRequired, raw, map[string]string{
		"PAYMENT-REQUIRED": base64.StdEncoding.EncodeToString(raw),
		"Cache-Control":    "no-store",
	})
}

// payQuotesRoute serves the quote routes. Off unless GATEWAY_PAY_QUOTES=on.
func (g *Gateway) payQuotesRoute(w http.ResponseWriter, r *http.Request, ip string) (bool, *apiErr) {
	p := r.URL.Path
	if p != "/v1/p2p/pay/quotes" && p != "/v1/p2p/pay/quote-key" {
		return false, nil
	}
	// SECURITY: authenticate before revealing whether the feature is on (CWE-200, deny by default).
	k, e := g.auth(ip, r, false)
	if e != nil {
		return true, e
	}
	if g.payQuotes == nil {
		return true, newErr(404, "paid quotes are off on this gateway (GATEWAY_PAY_QUOTES)", "pay_quotes_off")
	}
	switch p {
	case "/v1/p2p/pay/quote-key":
		if r.Method != http.MethodGet {
			return true, newErr(405, "method not allowed", "method_not_allowed")
		}
		return true, ok(w, map[string]any{
			"gateway_id":       g.payQuotes.gatewayID,
			"gateway_pubkey":   hex.EncodeToString(g.payQuotes.pub),
			"canonical_prefix": strings.TrimSuffix(payQuotePrefix, "\x00"),
			"ttl_seconds":      int(g.payQuotes.ttl / time.Second),
		})
	default:
		if r.Method != http.MethodPost {
			return true, newErr(405, "method not allowed", "method_not_allowed")
		}
		body, e := g.readBodyLimit(w, r, payQuoteRequestLimit)
		if e != nil {
			return true, e
		}
		raw, err := json.Marshal(body)
		if err != nil {
			return true, newErr(400, "invalid quote request", "bad_request")
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields() // SECURITY: strict body (CWE-20)
		var req payQuoteRequest
		if err := dec.Decode(&req); err != nil {
			return true, newErr(400, "invalid quote request: expected {model, max_prompt_tokens, max_completion_tokens}", "bad_request")
		}
		if !modelNameRe.MatchString(req.Model) {
			return true, newErr(400, "invalid model name", "bad_request")
		}
		if req.MaxPromptTokens < 1 || req.MaxPromptTokens > payQuoteMaxTokens ||
			req.MaxCompletionTokens < 1 || req.MaxCompletionTokens > payQuoteMaxTokens {
			return true, newErr(400, "max_prompt_tokens and max_completion_tokens must be 1-2000000", "bad_request")
		}
		q, err := g.payQuotes.quote(k.ID, req)
		switch {
		case errors.Is(err, errPayQuoteFull):
			return true, newErr(503, "too many open quotes; try again shortly", "pay_quotes_busy")
		case errors.Is(err, errPayPriceUnavailable):
			return true, newErr(503, "no exchange price is available right now; try again shortly", "pay_price_unavailable")
		case err != nil:
			// SECURITY: no internals in the answer (CWE-209); the reason goes to the log only.
			log.Printf("pay quote failed key=%s: %v", k.ID, err)
			return true, newErr(500, "quote could not be made", "internal")
		case q == nil:
			return true, ok(w, map[string]any{"x402Version": 2, "free": true, "model": req.Model})
		}
		// SECURITY: audit trail without key material (NIST AU-2, AU-12).
		log.Printf("pay quote issued key=%s quote=%s model=%s price_micro_usd=%d fee_micro_usd=%d expires_at=%d",
			k.ID, q.QuoteID, q.Model, q.PriceMicroUSD, q.FeeMicroUSD, q.ExpiresAt)
		return true, ok(w, paymentRequired(q, "/v1/chat/completions", "payment needed for this job"))
	}
}
