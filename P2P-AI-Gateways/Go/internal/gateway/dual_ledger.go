package gateway

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync"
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
	Consumer PaymentPreferences `json:"consumer"`
	Provider PaymentPreferences `json:"provider"`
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
	mu       sync.RWMutex
	receipts []DualLedgerReceipt
}

var globalDualLedger = &dualLedgerState{}

func isSupportedChain(chain string) bool {
	c := strings.ToLower(strings.TrimSpace(chain))
	for _, s := range supportedCryptoChains {
		if s == c {
			return true
		}
	}
	return false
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

func (g *Gateway) dualLedgerRoute(w http.ResponseWriter, r *http.Request, ip string) (bool, *apiErr) {
	switch r.URL.Path {
	case "/v1/p2p/ledger/dual":
		if _, e := g.auth(ip, r, false); e != nil {
			return true, e
		}
		if r.Method != http.MethodGet {
			return true, newErr(405, "method not allowed", "method_not_allowed")
		}
		globalDualLedger.mu.RLock()
		defer globalDualLedger.mu.RUnlock()
		return true, ok(w, map[string]any{
			"supported_chains":    supportedCryptoChains,
			"supported_exchanges": publicCryptoExchanges,
			"receipt_count":       len(globalDualLedger.receipts),
			"receipts":            globalDualLedger.receipts,
		})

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
		return true, ok(w, matchPaymentPreferences(req.Consumer, req.Provider))

	case "/v1/p2p/receipts":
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
			return true, newErr(400, "invalid receipt json", "bad_request")
		}
		var rec DualLedgerReceipt
		if err := json.Unmarshal(raw, &rec); err != nil {
			return true, newErr(400, "invalid receipt json", "bad_request")
		}
		if strings.TrimSpace(rec.ReceiptID) == "" || strings.TrimSpace(rec.ProviderSigHex) == "" || strings.TrimSpace(rec.ConsumerSigHex) == "" {
			return true, newErr(400, "receipt_id, provider_sig_hex, and consumer_sig_hex are required", "bad_request")
		}
		if rec.Chain != "" && !isSupportedChain(rec.Chain) {
			return true, newErr(400, "unsupported chain", "bad_request")
		}
		if rec.Exchange != "" && !isSupportedExchange(rec.Exchange) {
			return true, newErr(400, "unsupported exchange", "bad_request")
		}
		globalDualLedger.mu.Lock()
		if len(globalDualLedger.receipts) >= 2000 {
			globalDualLedger.receipts = globalDualLedger.receipts[1:]
		}
		globalDualLedger.receipts = append(globalDualLedger.receipts, rec)
		count := len(globalDualLedger.receipts)
		globalDualLedger.mu.Unlock()
		return true, ok(w, map[string]any{
			"recorded":      true,
			"receipt_id":    rec.ReceiptID,
			"receipt_count": count,
		})
	default:
		return false, nil
	}
}
