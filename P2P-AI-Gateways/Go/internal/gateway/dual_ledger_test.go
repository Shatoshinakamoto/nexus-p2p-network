package gateway

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"testing"
)

func TestSupportedCryptoChainsAndExchanges(t *testing.T) {
	if len(supportedCryptoChains) < 12 {
		t.Fatalf("expected >= 12 chains, got %d", len(supportedCryptoChains))
	}
	if len(publicCryptoExchanges) != 12 {
		t.Fatalf("expected 12 public exchanges, got %d", len(publicCryptoExchanges))
	}
	if !isSupportedChain("kite_l1") || !isSupportedChain("base") {
		t.Fatalf("expected kite_l1 and base to be supported")
	}
	if !isSupportedExchange("coinbase") || !isSupportedExchange("kraken") {
		t.Fatalf("expected coinbase and kraken to be supported")
	}
	if isSupportedChain("unknown_chain") || isSupportedExchange("unknown_exchange") {
		t.Fatalf("unexpectedly accepted unknown chain or exchange")
	}
}

func TestPaymentMatchingFreeWithoutWalletAndAutoPay(t *testing.T) {
	consumer := PaymentPreferences{
		WalletConnected:   false,
		AllowFreeNoWallet: true,
		AcceptedTypes:     []string{"free", "crypto_wallet"},
		AcceptedChains:    []string{"base"},
	}
	provider := PaymentPreferences{
		WalletConnected: true,
		AcceptedTypes:   []string{"free", "crypto_wallet"},
		AcceptedChains:  []string{"base"},
	}
	res := matchPaymentPreferences(consumer, provider)
	if !res.Compatible || res.SelectedType != "free" {
		t.Fatalf("expected free tier match without wallet, got %+v", res)
	}

	autoConsumer := PaymentPreferences{
		WalletConnected:   true,
		AutoPayEnabled:    true,
		SettleAfterEnd:    true,
		AcceptedTypes:     []string{"auto_pay_session_batch"},
		AcceptedExchanges: []string{"coinbase"},
	}
	autoProvider := PaymentPreferences{
		WalletConnected:   true,
		AcceptedTypes:     []string{"auto_pay_session_batch"},
		AcceptedExchanges: []string{"coinbase", "kraken"},
	}
	res2 := matchPaymentPreferences(autoConsumer, autoProvider)
	if !res2.Compatible || res2.SelectedExchange != "coinbase" {
		t.Fatalf("expected auto_pay_session_batch match on coinbase, got %+v", res2)
	}
}

func TestProviderRateCardAndConsumerFilter(t *testing.T) {
	block := ProviderRateCard{
		Strategy:               "per_token_block",
		TokenBlockSize:         1000,
		InputPerBlockMicroUSD:  500,
		OutputPerBlockMicroUSD: 1000,
	}
	if got := block.ComputeChargeMicroUSD(1500, 500, 0, 0); got != 2000 {
		t.Fatalf("expected 2000 micro_usd, got %d", got)
	}
	toolOnly := ProviderRateCard{
		Strategy:            "per_tool_call",
		PerToolCallMicroUSD: 250,
	}
	if got := toolOnly.ComputeChargeMicroUSD(0, 0, 4, 0); got != 1000 {
		t.Fatalf("expected 1000 micro_usd for 4 tool calls, got %d", got)
	}
	maxTool := uint64(300)
	filter := &ConsumerRateFilter{
		AllowedStrategies:      []string{"free", "per_tool_call"},
		MaxPerToolCallMicroUSD: &maxTool,
	}
	if !matchesRateFilter(filter, &toolOnly) {
		t.Fatalf("expected toolOnly to match filter")
	}
	if matchesRateFilter(filter, &block) {
		t.Fatalf("expected block card to be rejected by filter")
	}
}

func TestDualLedgerHTTPAndReceiptIndexCache(t *testing.T) {
	dir := t.TempDir()
	cfg := DefaultConfig()
	cfg.AdminKey = "admin-dual-ledger-test-key-0123456789"
	cfg.GatewayID = "gw-dual-ledger-test"
	cfg.AttachmentDir = filepath.Join(dir, "attachments")
	cfg.WorkspaceDir = filepath.Join(dir, "workspaces")
	cfg.StateFile = filepath.Join(dir, "state.json")

	gw := New(cfg)
	if err := gw.InitErr(); err != nil {
		t.Fatalf("gateway init err: %v", err)
	}
	defer gw.Close()

	srv := httptest.NewServer(gw.Handler())
	defer srv.Close()

	// 1. POST /v1/p2p/payment/match enforces rate filter & free-without-wallet.
	matchReq, _ := json.Marshal(PaymentMatchRequest{
		Consumer: PaymentPreferences{
			AllowFreeNoWallet: true,
			AcceptedTypes:     []string{"free", "crypto_wallet"},
		},
		Provider: PaymentPreferences{
			AcceptedTypes: []string{"free"},
		},
	})
	reqM, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/p2p/payment/match", bytes.NewReader(matchReq))
	reqM.Header.Set("Authorization", "Bearer "+cfg.AdminKey)
	respM, err := http.DefaultClient.Do(reqM)
	if err != nil {
		t.Fatalf("POST payment/match: %v", err)
	}
	defer respM.Body.Close()
	if respM.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on payment/match, got %d", respM.StatusCode)
	}
	var mRes PaymentMatchResult
	if err := json.NewDecoder(respM.Body).Decode(&mRes); err != nil {
		t.Fatalf("decode match: %v", err)
	}
	if !mRes.Compatible || mRes.SelectedType != "free" {
		t.Fatalf("expected free match, got %+v", mRes)
	}

	// 2. A signed receipt is stored and found again by id and by chain, for an admin key only.
	resetDualLedger()
	_, user, err := gw.Keys.Create("u", "user", nil, nil)
	if err != nil {
		t.Fatalf("create key: %v", err)
	}
	call := func(method, key, query string, body []byte) (int, map[string]any) {
		t.Helper()
		req, _ := http.NewRequest(method, srv.URL+"/v1/p2p/receipts"+query, bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+key)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s receipts%s: %v", method, query, err)
		}
		defer resp.Body.Close()
		var m map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&m)
		return resp.StatusCode, m
	}
	rec, _ := json.Marshal(signedTestReceipt(t, "rcpt-http-index-01"))
	if c, m := call(http.MethodPost, user, "", rec); c != 200 {
		t.Fatalf("record receipt: status %d %v", c, m)
	}
	for _, q := range []string{"", "?receipt_id=rcpt-http-index-01", "?chain=base"} {
		// SECURITY: another party's keys and amounts must not reach an ordinary key (CWE-200).
		if c, m := call(http.MethodGet, user, q, nil); c != 403 || m["receipts"] != nil || m["receipt"] != nil {
			t.Fatalf("user key reads %q: status %d %v", q, c, m)
		}
	}
	c, m := call(http.MethodGet, cfg.AdminKey, "?receipt_id=rcpt-http-index-01", nil)
	if got, _ := m["receipt"].(map[string]any); c != 200 || got["chain"] != "base" {
		t.Fatalf("lookup by id: status %d %v", c, m)
	}
	for q, want := range map[string]float64{"": 1, "?chain=BASE": 1, "?chain=solana": 0} {
		if c, m := call(http.MethodGet, cfg.AdminKey, q, nil); c != 200 || m["receipt_count"] != want {
			t.Fatalf("list %q: status %d %v", q, c, m)
		}
	}
	for q, want := range map[string]int{"?receipt_id=does-not-exist": 404, "?chain=not_a_chain": 400} {
		if c, _ := call(http.MethodGet, cfg.AdminKey, q, nil); c != want {
			t.Fatalf("list %q: want %d, got %d", q, want, c)
		}
	}
}

// The index and the list must agree after the oldest receipts leave, and a held id stays refused.
func TestDualLedgerRecordEvictsOldestFromIndex(t *testing.T) {
	s := &dualLedgerState{byID: map[string]DualLedgerReceipt{}, byChain: map[string][]string{}}
	chains := []string{"base", "solana", ""}
	for i := 0; i < maxDualLedgerReceipts+3; i++ {
		r := DualLedgerReceipt{ReceiptID: "r" + strconv.Itoa(i), Chain: chains[i%3]}
		if _, ok := s.record(r); !ok {
			t.Fatalf("receipt %d refused", i)
		}
	}
	if len(s.receipts) != maxDualLedgerReceipts || len(s.byID) != maxDualLedgerReceipts {
		t.Fatalf("sizes: list %d, index %d", len(s.receipts), len(s.byID))
	}
	if _, found := s.lookupByID("r0"); found {
		t.Fatal("evicted receipt still found")
	}
	if got := s.listByChain("base"); got[0].ReceiptID != "r3" {
		t.Fatalf("oldest base receipt: %s", got[0].ReceiptID)
	}
	indexed := 0
	for _, r := range s.receipts {
		if r.Chain != "" {
			indexed++
		}
	}
	if n := len(s.listByChain("base")) + len(s.listByChain("solana")); n != indexed {
		t.Fatalf("chain index holds %d, list holds %d", n, indexed)
	}
	if n, ok := s.record(DualLedgerReceipt{ReceiptID: "r3", Chain: "solana"}); ok || n != maxDualLedgerReceipts {
		t.Fatalf("repeated id: recorded=%v count=%d", ok, n)
	}
}
