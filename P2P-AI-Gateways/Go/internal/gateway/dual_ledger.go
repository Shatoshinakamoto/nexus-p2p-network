package gateway

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/paydual"
)

// DualLedgerMode selects between the original internal credit ledger ("credits, no money")
// and the opt-in multi-chain & 12-exchange crypto settlement + dual-copy P2P receipt ledger.
type DualLedgerMode string

const (
	DualLedgerCredits DualLedgerMode = "internal_credits"
	DualLedgerCrypto  DualLedgerMode = "crypto_settlement"
	DualLedgerHybrid  DualLedgerMode = "hybrid"
)

var supportedCryptoChains = []string{
	"ethereum", "polygon", "arbitrum", "optimism", "base", "avalanche",
	"kite_l1", "bnb_smart_chain", "sui", "solana", "zksync_era", "linea", "scroll",
}

var publicCryptoExchanges = []string{
	"coinbase", "binance", "kraken", "okx", "bybit", "kucoin",
	"gate_io", "bitfinex", "htx", "bitget", "mexc", "crypto_com",
}

type PaymentPreferences struct {
	WalletConnected   bool     `json:"wallet_connected"`
	AutoPayEnabled    bool     `json:"auto_pay_enabled"`
	AllowFreeNoWallet bool     `json:"allow_free_without_wallet"`
	SettleAfterEnd    bool     `json:"settle_after_session_end"`
	AcceptedTypes     []string `json:"accepted_types"`
	AcceptedChains    []string `json:"accepted_chains"`
	AcceptedExchanges []string `json:"accepted_exchanges"`
}

type PaymentMatchRequest struct {
	Consumer       PaymentPreferences  `json:"consumer"`
	Provider       PaymentPreferences  `json:"provider"`
	ConsumerFilter *ConsumerRateFilter `json:"consumer_filter,omitempty"`
	ProviderRates  *ProviderRateCard   `json:"provider_rates,omitempty"`
}

type ProviderRateCard struct {
	Strategy               string `json:"strategy"`
	InputPer1MMicroUSD     uint64 `json:"input_per_1m_micro_usd"`
	OutputPer1MMicroUSD    uint64 `json:"output_per_1m_micro_usd"`
	TokenBlockSize         uint64 `json:"token_block_size"`
	InputPerBlockMicroUSD  uint64 `json:"input_per_block_micro_usd"`
	OutputPerBlockMicroUSD uint64 `json:"output_per_block_micro_usd"`
	PerToolCallMicroUSD    uint64 `json:"per_tool_call_micro_usd"`
	PerSandboxSecMicroUSD  uint64 `json:"per_sandbox_sec_micro_usd"`
	FlatPerRunMicroUSD     uint64 `json:"flat_per_run_micro_usd"`
}

type ConsumerRateFilter struct {
	AllowedStrategies        []string `json:"allowed_strategies"`
	MaxInputPer1MMicroUSD    *uint64  `json:"max_input_per_1m_micro_usd,omitempty"`
	MaxOutputPer1MMicroUSD   *uint64  `json:"max_output_per_1m_micro_usd,omitempty"`
	MaxPerToolCallMicroUSD   *uint64  `json:"max_per_tool_call_micro_usd,omitempty"`
	MaxPerSandboxSecMicroUSD *uint64  `json:"max_per_sandbox_sec_micro_usd,omitempty"`
	MaxFlatRunMicroUSD       *uint64  `json:"max_flat_run_micro_usd,omitempty"`
}

func (c ProviderRateCard) ComputeChargeMicroUSD(inputTokens, outputTokens, toolCalls, sandboxSecs uint64) uint64 {
	linear := (inputTokens*c.InputPer1MMicroUSD)/1_000_000 + (outputTokens*c.OutputPer1MMicroUSD)/1_000_000
	bs := c.TokenBlockSize
	if bs == 0 {
		bs = 1_000
	}
	inBlocks := (inputTokens + bs - 1) / bs
	outBlocks := (outputTokens + bs - 1) / bs
	blockCost := inBlocks*c.InputPerBlockMicroUSD + outBlocks*c.OutputPerBlockMicroUSD
	toolCost := toolCalls * c.PerToolCallMicroUSD
	sbxCost := sandboxSecs * c.PerSandboxSecMicroUSD

	switch strings.ToLower(strings.TrimSpace(c.Strategy)) {
	case "", "free":
		return 0
	case "per_token_linear":
		return linear
	case "per_token_block":
		return blockCost
	case "per_tool_call":
		return toolCost
	case "per_sandbox_second":
		return sbxCost
	case "flat_per_run":
		return c.FlatPerRunMicroUSD
	case "hybrid_token_and_tool":
		return linear + blockCost + toolCost + sbxCost + c.FlatPerRunMicroUSD
	default:
		return 0
	}
}

func matchesRateFilter(filter *ConsumerRateFilter, card *ProviderRateCard) bool {
	if filter == nil || card == nil {
		return true
	}
	if len(filter.AllowedStrategies) > 0 && !containsFold(filter.AllowedStrategies, card.Strategy) {
		return false
	}
	if filter.MaxInputPer1MMicroUSD != nil && card.InputPer1MMicroUSD > *filter.MaxInputPer1MMicroUSD {
		return false
	}
	if filter.MaxOutputPer1MMicroUSD != nil && card.OutputPer1MMicroUSD > *filter.MaxOutputPer1MMicroUSD {
		return false
	}
	if filter.MaxPerToolCallMicroUSD != nil && card.PerToolCallMicroUSD > *filter.MaxPerToolCallMicroUSD {
		return false
	}
	if filter.MaxPerSandboxSecMicroUSD != nil && card.PerSandboxSecMicroUSD > *filter.MaxPerSandboxSecMicroUSD {
		return false
	}
	if filter.MaxFlatRunMicroUSD != nil && card.FlatPerRunMicroUSD > *filter.MaxFlatRunMicroUSD {
		return false
	}
	return true
}

type PaymentMatchResult struct {
	Compatible       bool   `json:"compatible"`
	SelectedType     string `json:"selected_type,omitempty"`
	SelectedChain    string `json:"selected_chain,omitempty"`
	SelectedExchange string `json:"selected_exchange,omitempty"`
	Reason           string `json:"reason"`
}

type DualLedgerReceipt struct {
	ReceiptID         string         `json:"receipt_id"`
	Mode              DualLedgerMode `json:"mode"`
	ProviderPubkeyHex string         `json:"provider_pubkey_hex"`
	ConsumerPubkeyHex string         `json:"consumer_pubkey_hex"`
	PromptTokens      uint64         `json:"prompt_tokens"`
	CompletionTokens  uint64         `json:"completion_tokens"`
	CreditsDelta      int64          `json:"credits_delta"`
	CryptoMicroUSD    uint64         `json:"crypto_micro_usd"`
	Chain             string         `json:"chain,omitempty"`
	Exchange          string         `json:"exchange,omitempty"`
	TxHash            string         `json:"tx_hash,omitempty"`
	ProviderSigHex    string         `json:"provider_sig_hex"`
	ConsumerSigHex    string         `json:"consumer_sig_hex"`
}

type dualLedgerState struct {
	mu             sync.RWMutex
	receipts       []DualLedgerReceipt
	creditReceipts []DualLedgerReceipt
	seen           map[string]bool // receipt ids held, so a replayed receipt is refused
	servedByReq    map[string]bool // job/request ids already emitted idempotently (PAY-01)
	chainReg       *paydual.ChainRegistry
	receiptIdx     *paydual.ReceiptIndex
	wallets        map[string]*paydual.WalletPolicy
}

func (s *dualLedgerState) ensureInitLocked() {
	if s.seen == nil {
		s.seen = map[string]bool{}
	}
	if s.servedByReq == nil {
		s.servedByReq = map[string]bool{}
	}
	if s.chainReg == nil {
		s.chainReg = paydual.DefaultChainRegistry()
	}
	if s.receiptIdx == nil {
		idx, _ := paydual.NewReceiptIndex(paydual.DefaultReceiptIndexCapacity)
		s.receiptIdx = idx
	}
	if s.wallets == nil {
		s.wallets = map[string]*paydual.WalletPolicy{}
	}
}

// receiptCanonicalPrefix domain-separates dual-receipt signatures from every other Ed25519
// signature the same keys make (fit cards, grants), so one can never be replayed as another.
const receiptCanonicalPrefix = "NEXUS-DUAL-RECEIPT-v1\x00"

var (
	receiptIDRe = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	txHashRe    = regexp.MustCompile(`^[A-Za-z0-9]{16,128}$`)
)

// receiptCanonical is the exact byte string both parties sign: the prefix, then every field
// except the two signatures, one per line, in this fixed order. Clients in other languages
// (P2P-AI-Desktop core, 9Router) build the same string; the format is versioned by the prefix.
func receiptCanonical(r DualLedgerReceipt) []byte {
	parts := []string{
		r.ReceiptID, string(r.Mode), strings.ToLower(r.ProviderPubkeyHex), strings.ToLower(r.ConsumerPubkeyHex),
		strconv.FormatUint(r.PromptTokens, 10), strconv.FormatUint(r.CompletionTokens, 10),
		strconv.FormatInt(r.CreditsDelta, 10), strconv.FormatUint(r.CryptoMicroUSD, 10),
		r.Chain, r.Exchange, r.TxHash,
	}
	return []byte(receiptCanonicalPrefix + strings.Join(parts, "\n"))
}

// verifyDualReceipt checks the receipt's shape and BOTH Ed25519 signatures. It returns a fixed
// refusal text ("" = valid) that never echoes client input (CWE-209).
//
// SECURITY: before 2026-12-19 the route stored any receipt whose signature fields were merely
// non-empty, so any API key could forge usage/earnings records (CWE-347). Now each party's
// signature must verify against its own public key over receiptCanonical (NIST SC-13, IA-7).
func verifyDualReceipt(r DualLedgerReceipt) string {
	if !receiptIDRe.MatchString(r.ReceiptID) {
		return "receipt_id must be 1-128 letters, digits, '.', '_', ':' or '-'"
	}
	switch r.Mode {
	case DualLedgerCredits, DualLedgerCrypto, DualLedgerHybrid:
	default:
		return "mode must be internal_credits, crypto_settlement or hybrid"
	}
	if r.Chain != "" && !isSupportedChain(r.Chain) {
		return "unsupported chain"
	}
	if r.Exchange != "" && !isSupportedExchange(r.Exchange) {
		return "unsupported exchange"
	}
	if r.TxHash != "" && !txHashRe.MatchString(strings.TrimPrefix(r.TxHash, "0x")) {
		return "tx_hash must be 16-128 letters or digits (optional 0x prefix)"
	}
	pp, err1 := hex.DecodeString(r.ProviderPubkeyHex)
	cp, err2 := hex.DecodeString(r.ConsumerPubkeyHex)
	if err1 != nil || err2 != nil || len(pp) != ed25519.PublicKeySize || len(cp) != ed25519.PublicKeySize {
		return "provider_pubkey_hex and consumer_pubkey_hex must be 32-byte Ed25519 keys in hex"
	}
	if strings.EqualFold(r.ProviderPubkeyHex, r.ConsumerPubkeyHex) {
		return "provider and consumer keys must differ"
	}
	ps, err1 := hex.DecodeString(r.ProviderSigHex)
	cs, err2 := hex.DecodeString(r.ConsumerSigHex)
	if err1 != nil || err2 != nil || len(ps) != ed25519.SignatureSize || len(cs) != ed25519.SignatureSize {
		return "provider_sig_hex and consumer_sig_hex must be 64-byte Ed25519 signatures in hex"
	}
	msg := receiptCanonical(r)
	if !ed25519.Verify(ed25519.PublicKey(pp), msg, ps) || !ed25519.Verify(ed25519.PublicKey(cp), msg, cs) {
		return "receipt signatures do not verify"
	}
	return ""
}

var globalDualLedger = &dualLedgerState{}

func isSupportedChain(chain string) bool {
	c := strings.ToLower(strings.TrimSpace(chain))
	globalDualLedger.mu.Lock()
	globalDualLedger.ensureInitLocked()
	reg := globalDualLedger.chainReg
	globalDualLedger.mu.Unlock()
	spec, ok := reg.Lookup(c)
	return ok && spec.Enabled
}

func isSupportedExchange(ex string) bool {
	e := strings.ToLower(strings.TrimSpace(ex))
	for _, s := range publicCryptoExchanges {
		if s == e {
			return true
		}
	}
	return false
}

func containsFold(list []string, target string) bool {
	for _, item := range list {
		if strings.EqualFold(strings.TrimSpace(item), strings.TrimSpace(target)) {
			return true
		}
	}
	return false
}

func firstIntersection(a, b []string) string {
	for _, x := range a {
		if containsFold(b, x) {
			return strings.ToLower(strings.TrimSpace(x))
		}
	}
	return ""
}

func matchPaymentPreferences(consumer, provider PaymentPreferences) PaymentMatchResult {
	for _, pt := range consumer.AcceptedTypes {
		t := strings.ToLower(strings.TrimSpace(pt))
		if !containsFold(provider.AcceptedTypes, t) {
			continue
		}
		switch t {
		case "free":
			if consumer.AllowFreeNoWallet || consumer.WalletConnected {
				return PaymentMatchResult{
					Compatible:   true,
					SelectedType: "free",
					Reason:       "matched free tier (no wallet required)",
				}
			}
		case "internal_credits":
			return PaymentMatchResult{
				Compatible:   true,
				SelectedType: "internal_credits",
				Reason:       "matched internal credits ledger (no wallet required)",
			}
		case "auto_pay_session_batch":
			if !consumer.AutoPayEnabled || !consumer.WalletConnected {
				continue
			}
			chain := firstIntersection(consumer.AcceptedChains, provider.AcceptedChains)
			ex := firstIntersection(consumer.AcceptedExchanges, provider.AcceptedExchanges)
			if chain != "" || ex != "" {
				return PaymentMatchResult{
					Compatible:       true,
					SelectedType:     t,
					SelectedChain:    chain,
					SelectedExchange: ex,
					Reason:           "matched auto-pay post-session batch rail",
				}
			}
		case "crypto_wallet", "prepaid_escrow":
			if !consumer.WalletConnected {
				continue
			}
			chain := firstIntersection(consumer.AcceptedChains, provider.AcceptedChains)
			ex := firstIntersection(consumer.AcceptedExchanges, provider.AcceptedExchanges)
			if chain != "" || ex != "" {
				return PaymentMatchResult{
					Compatible:       true,
					SelectedType:     t,
					SelectedChain:    chain,
					SelectedExchange: ex,
					Reason:           "matched crypto payment rail",
				}
			}
		}
	}
	return PaymentMatchResult{
		Compatible: false,
		Reason:     "no mutually compatible payment type, chain, or exchange",
	}
}

func (g *Gateway) recordServedDualReceipt(reqID string, n *Node, body, res Map, isCheck bool) {
	if isCheck || strings.TrimSpace(reqID) == "" || n == nil {
		return
	}
	toks := creditTokens(body, res)
	var pt, ct uint64
	if rawPt, ok := res["prompt_eval_count"].(float64); ok && rawPt > 0 {
		pt = uint64(rawPt)
	}
	if rawCt, ok := res["eval_count"].(float64); ok && rawCt > 0 {
		ct = uint64(rawCt)
	}
	if pt == 0 && ct == 0 && toks > 0 {
		ct = uint64(toks)
	}
	receiptID := "served:" + reqID
	if len(receiptID) > paydual.MaxIDBytes {
		receiptID = receiptID[:paydual.MaxIDBytes]
	}
	modelName, _ := body["model"].(string)
	modelDigest := sha256Hex([]byte(modelName))
	payerID := "gateway"
	providerID := n.Name
	if providerID == "" || strings.EqualFold(providerID, payerID) {
		providerID = "node-worker"
	}
	rec := DualLedgerReceipt{
		ReceiptID:         receiptID,
		Mode:              DualLedgerCredits,
		ProviderPubkeyHex: "",
		ConsumerPubkeyHex: "",
		PromptTokens:      pt,
		CompletionTokens:  ct,
		CreditsDelta:      toks,
		Chain:             "base",
	}
	canonSum := sha256.Sum256(receiptCanonical(rec))

	globalDualLedger.mu.Lock()
	defer globalDualLedger.mu.Unlock()
	globalDualLedger.ensureInitLocked()
	// SECURITY: emit exactly once per served job ID; retries add none (PAY-01, CWE-294).
	if globalDualLedger.servedByReq[reqID] {
		return
	}
	if len(globalDualLedger.servedByReq) >= 4096 {
		return
	}
	globalDualLedger.servedByReq[reqID] = true
	if len(globalDualLedger.creditReceipts) < 2000 {
		globalDualLedger.creditReceipts = append(globalDualLedger.creditReceipts, rec)
	}
	_ = globalDualLedger.receiptIdx.Add(paydual.ValidatedReceipt{
		ReceiptID:    receiptID,
		RequestID:    reqID,
		ChainID:      "base",
		PayerID:      payerID,
		ProviderID:   providerID,
		ModelDigest:  modelDigest,
		DigestSHA256: hex.EncodeToString(canonSum[:]),
		TotalUnits:   pt + ct,
		IssuedAtUnix: time.Now().Unix(),
	})
}

func (g *Gateway) dualLedgerRoute(w http.ResponseWriter, r *http.Request, ip string) (bool, *apiErr) {
	switch r.URL.Path {
	case "/v1/p2p/ledger/dual":
		k, e := g.auth(ip, r, false)
		if e != nil {
			return true, e
		}
		if r.Method != http.MethodGet {
			return true, newErr(405, "method not allowed", "method_not_allowed")
		}
		globalDualLedger.mu.Lock()
		globalDualLedger.ensureInitLocked()
		chains := globalDualLedger.chainReg.List()
		chainIDs := make([]string, 0, len(chains))
		for _, c := range chains {
			chainIDs = append(chainIDs, c.ID)
		}
		// SECURITY: GET /v1/p2p/ledger/dual exposes only DUAL_LEDGER_KEYS (strict parity with
		// waitDagGateway.ts). Extended credit/index diagnostics stay on GET /v1/p2p/receipts.
		out := map[string]any{
			"supported_chains":    chainIDs,
			"supported_exchanges": paydual.DefaultExchangeIDs(),
			"receipt_count":       len(globalDualLedger.receipts) + len(globalDualLedger.creditReceipts),
		}
		// SECURITY: receipts name both parties' keys, token counts and amounts; only an admin key
		// sees the list. Others get counts and the chain/exchange registry (CWE-200, NIST AC-6).
		if k != nil && k.Role == "admin" {
			recs := globalDualLedger.receipts
			if recs == nil {
				recs = []DualLedgerReceipt{}
			}
			out["receipts"] = recs
		}
		globalDualLedger.mu.Unlock()
		return true, ok(w, out)

	case "/v1/p2p/payment/match":
		if _, e := g.auth(ip, r, false); e != nil {
			return true, e
		}
		if r.Method != http.MethodPost {
			return true, newErr(405, "method not allowed", "method_not_allowed")
		}
		body, e := g.readBodyLimit(w, r, 64*1024)
		if e != nil {
			return true, e
		}
		raw, err := json.Marshal(body)
		if err != nil {
			return true, newErr(400, "invalid match request", "bad_request")
		}
		var req PaymentMatchRequest
		if err := json.Unmarshal(raw, &req); err != nil {
			return true, newErr(400, "invalid match request", "bad_request")
		}
		if !matchesRateFilter(req.ConsumerFilter, req.ProviderRates) {
			return true, ok(w, PaymentMatchResult{
				Compatible: false,
				Reason:     "provider rate card outside consumer charging strategy or target range",
			})
		}
		return true, ok(w, matchPaymentPreferences(req.Consumer, req.Provider))

	case "/v1/p2p/payment/settle":
		k, e := g.auth(ip, r, false)
		if e != nil {
			return true, e
		}
		if r.Method != http.MethodPost {
			return true, newErr(405, "method not allowed", "method_not_allowed")
		}
		body, e := g.readBodyLimit(w, r, 64*1024)
		if e != nil {
			return true, e
		}
		raw, err := json.Marshal(body)
		if err != nil {
			return true, newErr(400, "invalid settle json", "bad_request")
		}
		var req struct {
			WalletAddr        string `json:"wallet_addr"`
			AmountUnits       uint64 `json:"amount_units"`
			AutoPayRequested  bool   `json:"auto_pay_requested"`
			AllowAutoPayOptIn bool   `json:"allow_auto_pay_opt_in"`
			PerTxCapUnits     uint64 `json:"per_tx_cap_units"`
			SessionCapUnits   uint64 `json:"session_cap_units"`
			Contributors      []struct {
				ContributorID string `json:"contributor_id"`
				Weight        uint64 `json:"weight"`
			} `json:"contributors"`
		}
		if err := json.Unmarshal(raw, &req); err != nil {
			return true, newErr(400, "invalid settle request", "bad_request")
		}
		contribs := make([]paydual.ContributorWeight, len(req.Contributors))
		for i, c := range req.Contributors {
			contribs[i] = paydual.ContributorWeight{
				ContributorID: c.ContributorID,
				Weight:        c.Weight,
			}
		}
		globalDualLedger.mu.Lock()
		globalDualLedger.ensureInitLocked()
		pol, exists := globalDualLedger.wallets[k.ID]
		if !exists {
			def := paydual.DefaultWalletPolicy()
			pol = &def
			globalDualLedger.wallets[k.ID] = pol
		}
		// SECURITY: auto-pay stays off by default; only an explicit opt-in with bounded caps enables it (PAY-02).
		checkPol := *pol
		if req.AllowAutoPayOptIn {
			checkPol.AutoPayEnabled = true
			checkPol.PerTxCapUnits = req.PerTxCapUnits
			checkPol.SessionCapUnits = req.SessionCapUnits
		}
		decision, err := paydual.ReservePayment(&checkPol, req.WalletAddr, req.AmountUnits, req.AutoPayRequested)
		if err != nil {
			globalDualLedger.mu.Unlock()
			return true, newErr(403, err.Error(), "payment_refused")
		}
		splits, err := paydual.SettleBatch(req.AmountUnits, contribs)
		if err != nil {
			globalDualLedger.mu.Unlock()
			return true, newErr(400, err.Error(), "bad_settlement")
		}
		pol.SpentUnits = checkPol.SpentUnits
		globalDualLedger.mu.Unlock()
		return true, ok(w, map[string]any{
			"allowed":          decision.Allowed,
			"mode":             decision.Mode,
			"charged_units":    decision.ChargedUnits,
			"remaining_budget": decision.RemainingBudget,
			"splits":           splits,
		})

	case "/v1/p2p/receipts":
		k, e := g.auth(ip, r, false)
		if e != nil {
			return true, e
		}
		if r.Method == http.MethodGet {
			globalDualLedger.mu.Lock()
			globalDualLedger.ensureInitLocked()
			out := map[string]any{
				"receipt_count":        len(globalDualLedger.receipts),
				"credit_receipt_count": len(globalDualLedger.creditReceipts),
				"index_len":            globalDualLedger.receiptIdx.Len(),
			}
			if k != nil && k.Role == "admin" {
				out["receipts"] = globalDualLedger.receipts
				out["credit_receipts"] = globalDualLedger.creditReceipts
				if qid := strings.TrimSpace(r.URL.Query().Get("receipt_id")); qid != "" {
					if hit, okHit := globalDualLedger.receiptIdx.Get(qid); okHit {
						out["lookup"] = hit
					}
				}
			}
			globalDualLedger.mu.Unlock()
			return true, ok(w, out)
		}
		if r.Method != http.MethodPost {
			return true, newErr(405, "method not allowed", "method_not_allowed")
		}
		body, e := g.readBodyLimit(w, r, 64*1024)
		if e != nil {
			return true, e
		}
		raw, err := json.Marshal(body)
		if err != nil {
			return true, newErr(400, "invalid receipt json", "bad_request")
		}
		var rec DualLedgerReceipt
		if err := json.Unmarshal(raw, &rec); err != nil {
			return true, newErr(400, "invalid receipt json", "bad_request")
		}
		if msg := verifyDualReceipt(rec); msg != "" {
			return true, newErr(400, msg, "bad_request")
		}
		canonSum := sha256.Sum256(receiptCanonical(rec))
		chainID := strings.ToLower(strings.TrimSpace(rec.Chain))
		if chainID == "" {
			chainID = "base"
		}
		globalDualLedger.mu.Lock()
		globalDualLedger.ensureInitLocked()
		// SECURITY: a receipt id is recorded once; a replay would double-count usage (CWE-294).
		if globalDualLedger.seen[rec.ReceiptID] {
			globalDualLedger.mu.Unlock()
			return true, newErr(409, "receipt already recorded", "conflict")
		}
		if len(globalDualLedger.receipts) >= 2000 {
			delete(globalDualLedger.seen, globalDualLedger.receipts[0].ReceiptID)
			globalDualLedger.receipts = globalDualLedger.receipts[1:]
		}
		globalDualLedger.seen[rec.ReceiptID] = true
		globalDualLedger.receipts = append(globalDualLedger.receipts, rec)
		_ = globalDualLedger.receiptIdx.Add(paydual.ValidatedReceipt{
			ReceiptID:    rec.ReceiptID,
			RequestID:    rec.ReceiptID,
			ChainID:      chainID,
			PayerID:      rec.ConsumerPubkeyHex,
			ProviderID:   rec.ProviderPubkeyHex,
			ModelDigest:  hex.EncodeToString(canonSum[:]),
			DigestSHA256: hex.EncodeToString(canonSum[:]),
			TotalUnits:   rec.PromptTokens + rec.CompletionTokens,
			IssuedAtUnix: time.Now().Unix(),
		})
		count := len(globalDualLedger.receipts)
		idxLen := globalDualLedger.receiptIdx.Len()
		globalDualLedger.mu.Unlock()
		return true, ok(w, map[string]any{
			"recorded":      true,
			"receipt_id":    rec.ReceiptID,
			"receipt_count": count,
			"index_len":     idxLen,
		})
	default:
		return false, nil
	}
}
