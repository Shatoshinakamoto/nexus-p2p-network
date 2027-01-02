package gateway

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/paydual"
)

func TestPayDualServedReceiptsIndexAndSettlement(t *testing.T) {
	globalDualLedger.mu.Lock()
	globalDualLedger.receipts = nil
	globalDualLedger.seen = nil
	globalDualLedger.servedByReq = nil
	globalDualLedger.creditReceipts = nil
	globalDualLedger.chainReg = paydual.DefaultChainRegistry()
	idx, err := paydual.NewReceiptIndex(paydual.DefaultReceiptIndexCapacity)
	if err != nil {
		globalDualLedger.mu.Unlock()
		t.Fatalf("new index: %v", err)
	}
	globalDualLedger.receiptIdx = idx
	globalDualLedger.wallets = nil
	globalDualLedger.mu.Unlock()

	gw, adminTok, userTok, _ := newWaveN14TestGateway(t)

	// PAY-03: unknown chain refused by ChainRegistry lookup.
	if isSupportedChain("bogus_chain_xyz") {
		t.Fatal("unknown chain must be refused")
	}
	if !isSupportedChain("solana") {
		t.Fatal("registered chain solana must be accepted")
	}

	// PAY-01: idempotent served request emits one dual-ledger receipt and one credit entry; retry adds none.
	node := &Node{Name: "node-pay-1"}
	body := Map{"model": "llama-test"}
	res := Map{"prompt_eval_count": 12.0, "eval_count": 8.0}
	gw.recordServedDualReceipt("req-idem-1", node, body, res, false)
	gw.recordServedDualReceipt("req-idem-1", node, body, res, false)

	reqAdmin := httptest.NewRequest(http.MethodGet, "/v1/p2p/receipts", nil)
	reqAdmin.Header.Set("Authorization", "Bearer "+adminTok)
	wAdmin := httptest.NewRecorder()
	gw.Handler().ServeHTTP(wAdmin, reqAdmin)
	if wAdmin.Code != 200 {
		t.Fatalf("admin GET receipts failed: %d %s", wAdmin.Code, wAdmin.Body.String())
	}
	var adminOut map[string]any
	if err := json.Unmarshal(wAdmin.Body.Bytes(), &adminOut); err != nil {
		t.Fatalf("decode admin receipts: %v", err)
	}
	if got := adminOut["credit_receipt_count"]; got != float64(1) {
		t.Fatalf("expected exactly 1 credit receipt after retry, got %v", got)
	}
	if got := adminOut["index_len"]; got != float64(1) {
		t.Fatalf("expected index_len=1 after retry, got %v", got)
	}

	// Non-admin sees counts only, not raw receipt entries (CWE-200).
	reqUser := httptest.NewRequest(http.MethodGet, "/v1/p2p/receipts", nil)
	reqUser.Header.Set("Authorization", "Bearer "+userTok)
	wUser := httptest.NewRecorder()
	gw.Handler().ServeHTTP(wUser, reqUser)
	if wUser.Code != 200 {
		t.Fatalf("user GET receipts failed: %d %s", wUser.Code, wUser.Body.String())
	}
	var userOut map[string]any
	_ = json.Unmarshal(wUser.Body.Bytes(), &userOut)
	if _, leaked := userOut["receipts"]; leaked {
		t.Fatal("non-admin must not receive raw receipts list")
	}

	// GET /v1/p2p/ledger/dual enforces strict DUAL_LEDGER_KEYS parity and reports real receipt_count=1.
	reqDual := httptest.NewRequest(http.MethodGet, "/v1/p2p/ledger/dual", nil)
	reqDual.Header.Set("Authorization", "Bearer "+userTok)
	wDual := httptest.NewRecorder()
	gw.Handler().ServeHTTP(wDual, reqDual)
	if wDual.Code != 200 {
		t.Fatalf("user GET dual ledger failed: %d %s", wDual.Code, wDual.Body.String())
	}
	var dualOut map[string]any
	if err := json.Unmarshal(wDual.Body.Bytes(), &dualOut); err != nil {
		t.Fatalf("decode dual ledger: %v", err)
	}
	if got := dualOut["receipt_count"]; got != float64(1) {
		t.Fatalf("expected dual ledger receipt_count=1, got %v", got)
	}
	for _, forbidden := range []string{"credit_receipt_count", "index_len", "credit_receipts", "receipts"} {
		if _, exists := dualOut[forbidden]; exists {
			t.Fatalf("dual ledger user reply must omit key %q: %v", forbidden, dualOut)
		}
	}
	reqDualAdm := httptest.NewRequest(http.MethodGet, "/v1/p2p/ledger/dual", nil)
	reqDualAdm.Header.Set("Authorization", "Bearer "+adminTok)
	wDualAdm := httptest.NewRecorder()
	gw.Handler().ServeHTTP(wDualAdm, reqDualAdm)
	if wDualAdm.Code != 200 {
		t.Fatalf("admin GET dual ledger failed: %d %s", wDualAdm.Code, wDualAdm.Body.String())
	}
	var dualAdmOut map[string]any
	if err := json.Unmarshal(wDualAdm.Body.Bytes(), &dualAdmOut); err != nil {
		t.Fatalf("decode admin dual ledger: %v", err)
	}
	if _, ok := dualAdmOut["receipts"].([]any); !ok {
		t.Fatalf("admin dual ledger must include receipts array: %v", dualAdmOut)
	}
	for _, forbidden := range []string{"credit_receipt_count", "index_len", "credit_receipts"} {
		if _, exists := dualAdmOut[forbidden]; exists {
			t.Fatalf("dual ledger admin reply must omit extra key %q: %v", forbidden, dualAdmOut)
		}
	}

	// PAY-02: auto-pay disabled by default -> refused (403); opt-in capped batch splits sum exactly to total.
	settle := func(payload string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/v1/p2p/payment/settle", bytes.NewBufferString(payload))
		req.Header.Set("Authorization", "Bearer "+userTok)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		gw.Handler().ServeHTTP(w, req)
		return w
	}
	wOff := settle(`{"wallet_addr":"wallet-1","amount_units":100,"auto_pay_requested":true,"contributors":[{"contributor_id":"c1","weight":1},{"contributor_id":"c2","weight":2}]}`)
	if wOff.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when auto-pay off by default, got %d %s", wOff.Code, wOff.Body.String())
	}
	wOver := settle(`{"wallet_addr":"wallet-1","amount_units":150,"auto_pay_requested":true,"allow_auto_pay_opt_in":true,"per_tx_cap_units":100,"session_cap_units":200,"contributors":[{"contributor_id":"c1","weight":1}]}`)
	if wOver.Code != http.StatusForbidden {
		t.Fatalf("expected 403 over per-tx cap, got %d %s", wOver.Code, wOver.Body.String())
	}
	wOK := settle(`{"wallet_addr":"wallet-1","amount_units":100,"auto_pay_requested":true,"allow_auto_pay_opt_in":true,"per_tx_cap_units":100,"session_cap_units":200,"contributors":[{"contributor_id":"c1","weight":1},{"contributor_id":"c2","weight":2}]}`)
	if wOK.Code != http.StatusOK {
		t.Fatalf("expected 200 on capped opt-in settle, got %d %s", wOK.Code, wOK.Body.String())
	}
	var okOut struct {
		Splits []paydual.SettlementSplit `json:"splits"`
		Total  uint64                    `json:"charged_units"`
	}
	if err := json.Unmarshal(wOK.Body.Bytes(), &okOut); err != nil {
		t.Fatalf("decode settle ok: %v", err)
	}
	var sum uint64
	for _, sp := range okOut.Splits {
		sum += sp.Units
	}
	if sum != 100 || okOut.Total != 100 {
		t.Fatalf("splits sum mismatch: sum=%d total=%d splits=%+v", sum, okOut.Total, okOut.Splits)
	}
}
