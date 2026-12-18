package gateway

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync"
)

// DualLedgerMode selects between the original internal credit ledger ("credits, no money")
// and the opt-in ZettaBlock/Kite-inspired crypto settlement + dual-copy P2P receipt ledger.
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

type DualLedgerReceipt struct {
	ReceiptID          string         `json:"receipt_id"`
	Mode               DualLedgerMode `json:"mode"`
	ProviderPubkeyHex  string         `json:"provider_pubkey_hex"`
	ConsumerPubkeyHex  string         `json:"consumer_pubkey_hex"`
	PromptTokens       uint64         `json:"prompt_tokens"`
	CompletionTokens   uint64         `json:"completion_tokens"`
	CreditsDelta       int64          `json:"credits_delta"`
	CryptoMicroUSD     uint64         `json:"crypto_micro_usd"`
	Chain              string         `json:"chain,omitempty"`
	TxHash             string         `json:"tx_hash,omitempty"`
	ProviderSigHex     string         `json:"provider_sig_hex"`
	ConsumerSigHex     string         `json:"consumer_sig_hex"`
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
			"supported_chains": supportedCryptoChains,
			"receipt_count":    len(globalDualLedger.receipts),
			"receipts":         globalDualLedger.receipts,
		})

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
