package gateway

// pay_settle_test.go -- tests for paid chat jobs (pay_settle.go, NSR-33) against a fake x402 facilitator:
// free path unchanged, 402 challenge, pay-and-run with receipts, completion limit pinned, refused/edited/reused
// payments, facilitator refusals with safe reason codes, refund_due when the job fails, own-only receipt list,
// ledger reload and tamper refusal, facilitator URL and config checks.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

// fakeFacilitator answers /verify and /settle; verdicts can be changed per test.
type fakeFacilitator struct {
	srv          *httptest.Server
	mu           sync.Mutex
	verifyValid  bool
	verifyReason string
	settleOK     bool
	settleReason string
	calls        []string
	lastAuth     string
	onVerify     func()                // runs before /verify answers; set it before use, like the next one
	onSettle     func(context.Context) // runs before /settle answers, with the context of that call
}

func newFakeFacilitator(t *testing.T) *fakeFacilitator {
	f := &fakeFacilitator{verifyValid: true, settleOK: true}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req struct {
			X402Version         int            `json:"x402Version"`
			PaymentRequirements PayQuoteAccept `json:"paymentRequirements"`
		}
		_ = json.Unmarshal(body, &req)
		if r.URL.Path == "/verify" && f.onVerify != nil {
			f.onVerify()
		}
		if r.URL.Path == "/settle" && f.onSettle != nil {
			f.onSettle(r.Context())
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		f.calls = append(f.calls, r.URL.Path)
		f.lastAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/verify":
			_ = json.NewEncoder(w).Encode(map[string]any{"isValid": f.verifyValid, "invalidReason": f.verifyReason, "payer": testEVMPayTo})
		case "/settle":
			tx := "0x" + strings.Repeat("ab", 32)
			if !f.settleOK {
				tx = ""
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"success": f.settleOK, "errorReason": f.settleReason, "transaction": tx,
				"network": req.PaymentRequirements.Network, "payer": "0x857b06519E91e3A54538791bDbb0E22373e36b66"})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func paidEnv(t *testing.T) (*env, *fakeFacilitator, string) {
	t.Helper()
	fac := newFakeFacilitator(t)
	dir := t.TempDir()
	prices := filepath.Join(dir, "prices.json")
	writeJSONFile(t, prices, testPriceList())
	tok := filepath.Join(dir, "fac.token")
	if err := os.WriteFile(tok, []byte("test-facilitator-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ledger := filepath.Join(dir, "pay-ledger.jsonl")
	e := setup(t, func(c *Config) {
		c.PayQuotes, c.PayQuotesFile, c.PayQuoteKeyFile = true, prices, filepath.Join(dir, "quote.key")
		c.PayFacilitatorURL, c.PayFacilitatorTokenFile, c.PayLedgerFile = fac.srv.URL, tok, ledger
		c.KeyRateRPS, c.KeyRateBurst = 1000, 1000 // the flow makes many calls with one key
	})
	if err := e.gw.InitErr(); err != nil {
		t.Fatalf("init: %v", err)
	}
	return e, fac, ledger
}

// challenge decodes the PAYMENT-REQUIRED header of a 402 answer into the signed quote.
func challenge(t *testing.T, r resp) PayQuote {
	t.Helper()
	if r.status != 402 {
		t.Fatalf("want 402, got %d %s", r.status, r.text)
	}
	raw, err := base64.StdEncoding.DecodeString(r.h.Get("PAYMENT-REQUIRED"))
	if err != nil {
		t.Fatal(err)
	}
	var pr struct {
		Extensions map[string]struct {
			Info PayQuote `json:"info"`
		} `json:"extensions"`
	}
	if err := json.Unmarshal(raw, &pr); err != nil {
		t.Fatal(err)
	}
	return pr.Extensions[payQuoteExtension].Info
}

// paymentHeader builds the client's PAYMENT-SIGNATURE for option i of q (payload contents are the facilitator's
// business; the fake accepts anything).
func paymentHeader(q PayQuote, i int) string {
	pp := map[string]any{
		"x402Version": 2, "accepted": q.Accepts[i],
		"payload":    map[string]any{"signature": "0xsig", "authorization": map[string]string{"nonce": "0x01"}},
		"extensions": map[string]any{payQuoteExtension: map[string]any{"info": q}},
	}
	b, _ := json.Marshal(pp)
	return base64.StdEncoding.EncodeToString(b)
}

func decodeReceipt(t *testing.T, h http.Header) PayReceipt {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(h.Get("X-P2P-Pay-Receipt"))
	if err != nil {
		t.Fatal(err)
	}
	var rec PayReceipt
	if err := json.Unmarshal(raw, &rec); err != nil {
		t.Fatal(err)
	}
	return rec
}

func TestPaidChatFlow(t *testing.T) {
	e, fac, ledger := paidEnv(t)
	n := e.addNode("n1", 24, nil)
	k := e.userKey(-1)
	body := chat("hello", Map{"max_tokens": 50})

	// Free path unchanged: no opt-in header, no payment.
	if r := e.call("POST", "/v1/chat/completions", k, body); r.status != 200 {
		t.Fatalf("free chat: %d %s", r.status, r.text)
	}
	if r := e.call("POST", "/v1/chat/completions", k, body, "X-P2P-Pay", "yes"); r.status != 400 {
		t.Fatalf("bad opt-in value: want 400, got %d", r.status)
	}
	// Paid without payment: 402 with a quote for this key and job.
	q := challenge(t, e.call("POST", "/v1/chat/completions", k, body, "X-P2P-Pay", "paid"))
	if q.MaxCompletionTokens != 50 || len(q.Accepts) != 3 {
		t.Fatalf("quote: %+v", q)
	}
	// An edited option (cheaper amount) is refused before the facilitator is called.
	edited := q
	edited.Accepts = append([]PayQuoteAccept(nil), q.Accepts...)
	edited.Accepts[0].Amount = "1"
	if r := e.call("POST", "/v1/chat/completions", k, body, "X-P2P-Pay", "paid", "PAYMENT-SIGNATURE", paymentHeader(edited, 0)); r.status != 402 {
		t.Fatalf("edited quote: want 402, got %d", r.status)
	}
	// Another job (different max_tokens) can't use this quote.
	if r := e.call("POST", "/v1/chat/completions", k, chat("hello", Map{"max_tokens": 51}), "X-P2P-Pay", "paid", "PAYMENT-SIGNATURE", paymentHeader(q, 0)); r.status != 402 || !strings.Contains(r.text, "quote_other_job") {
		t.Fatalf("other job: want 402 quote_other_job, got %d %s", r.status, r.text)
	}
	if len(fac.calls) != 0 {
		t.Fatalf("facilitator called for refused payments: %v", fac.calls)
	}
	// Pay with option 1 (Solana) and run.
	r := e.call("POST", "/v1/chat/completions", k, body, "X-P2P-Pay", "paid", "PAYMENT-SIGNATURE", paymentHeader(q, 1))
	if r.status != 200 {
		t.Fatalf("paid chat: %d %s", r.status, r.text)
	}
	if strings.Join(fac.calls, ",") != "/verify,/settle" || fac.lastAuth != "Bearer test-facilitator-token" {
		t.Fatalf("facilitator calls %v auth %q", fac.calls, fac.lastAuth)
	}
	if r.h.Get("PAYMENT-RESPONSE") == "" {
		t.Fatal("no PAYMENT-RESPONSE header")
	}
	rec := decodeReceipt(t, r.h)
	if rec.Status != "settled" || rec.QuoteID != q.QuoteID || rec.Network != q.Accepts[1].Network || rec.Amount != q.Accepts[1].Amount {
		t.Fatalf("receipt: %+v", rec)
	}
	if !verifyPayReceipt(rec, e.gw.payQuotes.pub) {
		t.Fatal("receipt signature does not verify")
	}
	n.mu.Lock()
	opts, _ := n.lastBody["options"].(Map)
	n.mu.Unlock()
	if opts != nil && opts["num_predict"] != nil && opts["num_predict"] != 50.0 {
		t.Fatalf("completion limit not pinned to the quote: %v", opts["num_predict"])
	}
	// Reusing the same payment/quote is refused.
	if r := e.call("POST", "/v1/chat/completions", k, body, "X-P2P-Pay", "paid", "PAYMENT-SIGNATURE", paymentHeader(q, 1)); r.status != 402 || !strings.Contains(r.text, "quote_used_or_expired") {
		t.Fatalf("replay: want 402 quote_used_or_expired, got %d %s", r.status, r.text)
	}
	// Another key can't use this key's quote, and sees none of its receipts.
	k2 := e.userKey(-1)
	if r := e.call("POST", "/v1/chat/completions", k2, body, "X-P2P-Pay", "paid", "PAYMENT-SIGNATURE", paymentHeader(q, 0)); r.status != 402 {
		t.Fatalf("other key: want 402, got %d", r.status)
	}
	if l := e.call("GET", "/v1/p2p/pay/receipts", k2, nil); len(l.json["data"].([]any)) != 0 {
		t.Fatalf("other key sees receipts: %s", l.text)
	}
	if l := e.call("GET", "/v1/p2p/pay/receipts", k, nil); len(l.json["data"].([]any)) != 1 {
		t.Fatalf("own receipts: %s", l.text)
	}
	if l := e.call("GET", "/v1/p2p/pay/receipts", adminKey, nil); len(l.json["data"].([]any)) != 1 {
		t.Fatalf("admin receipts: %s", l.text)
	}

	// Facilitator refusals: verify invalid -> 402 with the safe reason; hostile reason text -> generic code.
	fac.mu.Lock()
	fac.verifyValid, fac.verifyReason = false, "insufficient_funds"
	fac.mu.Unlock()
	q2 := challenge(t, e.call("POST", "/v1/chat/completions", k, body, "X-P2P-Pay", "paid"))
	if r := e.call("POST", "/v1/chat/completions", k, body, "X-P2P-Pay", "paid", "PAYMENT-SIGNATURE", paymentHeader(q2, 0)); r.status != 402 || !strings.Contains(r.text, "insufficient_funds") {
		t.Fatalf("verify refused: %d %s", r.status, r.text)
	}
	fac.mu.Lock()
	fac.verifyReason = "<script>alert(1)</script>"
	fac.mu.Unlock()
	q3 := challenge(t, e.call("POST", "/v1/chat/completions", k, body, "X-P2P-Pay", "paid"))
	if r := e.call("POST", "/v1/chat/completions", k, body, "X-P2P-Pay", "paid", "PAYMENT-SIGNATURE", paymentHeader(q3, 0)); strings.Contains(r.text, "alert") || !strings.Contains(r.text, "payment_refused") {
		t.Fatalf("facilitator text echoed: %s", r.text)
	}
	// Settle failure -> 402, nothing recorded.
	fac.mu.Lock()
	fac.verifyValid, fac.verifyReason, fac.settleOK, fac.settleReason = true, "", false, "invalid_transaction_state"
	fac.mu.Unlock()
	q4 := challenge(t, e.call("POST", "/v1/chat/completions", k, body, "X-P2P-Pay", "paid"))
	if r := e.call("POST", "/v1/chat/completions", k, body, "X-P2P-Pay", "paid", "PAYMENT-SIGNATURE", paymentHeader(q4, 0)); r.status != 402 {
		t.Fatalf("settle refused: %d %s", r.status, r.text)
	}

	// Job fails after payment (node down) -> settled + refund_due, both signed.
	fac.mu.Lock()
	fac.settleOK, fac.settleReason = true, ""
	fac.mu.Unlock()
	n.mu.Lock()
	n.fail = true
	n.mu.Unlock()
	q5 := challenge(t, e.call("POST", "/v1/chat/completions", k, body, "X-P2P-Pay", "paid"))
	if r := e.call("POST", "/v1/chat/completions", k, body, "X-P2P-Pay", "paid", "PAYMENT-SIGNATURE", paymentHeader(q5, 0)); r.status == 200 {
		t.Fatalf("failing node answered 200: %s", r.text)
	}
	list := e.gw.pay.ledger.list("", true, 10) // only key k paid in this test
	if len(list) != 3 || list[0].Status != "refund_due" || list[1].Status != "settled" || list[0].QuoteID != q5.QuoteID {
		t.Fatalf("ledger after failed job: %+v", list)
	}

	// The ledger file reloads and verifies; a tampered line stops the start.
	reloaded, err := openPayLedger(ledger, e.gw.payQuotes.pub)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if err := reloaded.close(); err != nil {
		t.Fatalf("close reloaded ledger: %v", err)
	}
	raw, _ := os.ReadFile(ledger)
	bad := filepath.Join(t.TempDir(), "bad.jsonl")
	_ = os.WriteFile(bad, []byte(strings.Replace(string(raw), `"amount":"`, `"amount":"9`, 1)), 0o600)
	if _, err := openPayLedger(bad, e.gw.payQuotes.pub); err == nil {
		t.Fatal("tampered ledger accepted")
	}
	_, other, _ := ed25519.GenerateKey(nil)
	if _, err := openPayLedger(ledger, other.Public().(ed25519.PublicKey)); err == nil {
		t.Fatal("ledger accepted under another key")
	}
	// Paid tool runs are refused.
	if r := e.call("POST", "/v1/chat/completions", k, chat("x", Map{"p2p": Map{}}), "X-P2P-Pay", "paid"); r.status != 400 {
		t.Fatalf("paid tool run: want 400, got %d", r.status)
	}
}

func TestPaidChatOff(t *testing.T) {
	e := setup(t, nil)
	e.addNode("n1", 24, nil)
	k := e.userKey(-1)
	if r := e.call("POST", "/v1/chat/completions", k, chat("hi", nil), "X-P2P-Pay", "paid"); r.status != 404 || !strings.Contains(r.text, "pay_off") {
		t.Fatalf("off: want 404 pay_off, got %d %s", r.status, r.text)
	}
	if r := e.call("GET", "/v1/p2p/pay/receipts", k, nil); r.status != 404 {
		t.Fatalf("receipts off: want 404, got %d", r.status)
	}
}

func TestPaySettleConfig(t *testing.T) {
	for _, bad := range []string{"ftp://x", "http://facilitator.example", "https://u:p@x.example", "https://x.example/?a=1", "not a url"} {
		if _, err := checkFacilitatorURL(bad); err == nil {
			t.Errorf("facilitator URL %q accepted", bad)
		}
	}
	for _, good := range []string{"https://x402.example/facilitator", "http://127.0.0.1:9999", "http://localhost:1"} {
		if _, err := checkFacilitatorURL(good); err != nil {
			t.Errorf("facilitator URL %q refused: %v", good, err)
		}
	}
	c := DefaultConfig()
	c.PayFacilitatorURL = "https://x402.example"
	if validPaySettleConfig(&c) == nil {
		t.Fatal("facilitator without PAY_QUOTES accepted")
	}
	c.PayQuotes = true
	if validPaySettleConfig(&c) == nil {
		t.Fatal("facilitator without ledger accepted")
	}
	c.PayLedgerFile = "/x/ledger.jsonl"
	if err := validPaySettleConfig(&c); err != nil {
		t.Fatalf("valid settle config refused: %v", err)
	}
	c = DefaultConfig()
	c.PayLedgerFile = "/x/ledger.jsonl"
	if validPaySettleConfig(&c) == nil {
		t.Fatal("ledger without facilitator accepted")
	}
	dir := t.TempDir()
	loose := filepath.Join(dir, "tok")
	_ = os.WriteFile(loose, []byte("t"), 0o644)
	if _, err := readOwnerOnlySmallFile(loose, "x"); err == nil && runtime.GOOS != "windows" {
		t.Fatal("group-readable token file accepted")
	}
}

// TestPayReceiptSharedVector pins the NEXUS-PAY-RECEIPT-v1 canonical bytes and signature for clients in other
// languages (9Router's network wallet verifies receipts with it). Fixed test-only seed, ids and time: the
// Ed25519 signature is deterministic. UPDATE_VECTOR=1 rewrites testdata/pay-receipt-vector.json.
func TestPayReceiptSharedVector(t *testing.T) {
	seed := bytes.Repeat([]byte{0x52}, ed25519.SeedSize)
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	r := PayReceipt{
		ReceiptID: "r_00112233445566778899aabbccddeeff", Status: "settled", QuoteID: "q_00112233445566778899aabbccddeeff",
		GatewayID: "gw-test", KeyID: "key-1", Model: "qwen2.5:7b", PriceMicro: 600, FeeMicro: 0,
		Network: "eip155:8453", Asset: testEVMToken, Amount: "600", PayTo: testEVMPayTo,
		Payer: "0x3333333333333333333333333333333333333333", Transaction: "0x" + strings.Repeat("ab", 32), At: 1_800_000_010,
	}
	canon := payReceiptCanonical(r)
	r.Signature = hex.EncodeToString(ed25519.Sign(priv, canon))
	if !verifyPayReceipt(r, pub) {
		t.Fatal("vector receipt does not verify")
	}
	vec := map[string]any{
		"note":           "Test-only vector for NEXUS-PAY-RECEIPT-v1 (pay_settle.go). The seed is public test data, never a real key.",
		"seed_hex":       hex.EncodeToString(seed),
		"gateway_pubkey": hex.EncodeToString(pub),
		"receipt":        r,
		"canonical_hex":  hex.EncodeToString(canon),
	}
	want, _ := json.MarshalIndent(vec, "", "  ")
	want = append(want, '\n')
	path := filepath.Join("testdata", "pay-receipt-vector.json")
	if os.Getenv("UPDATE_VECTOR") == "1" {
		if err := os.WriteFile(path, want, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read vector (run with UPDATE_VECTOR=1 to create): %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("pay-receipt-vector.json differs from the current canonical form; update clients and re-run with UPDATE_VECTOR=1")
	}
}
