package gateway

// pay_quotes_test.go -- tests for the gateway-signed x402 price quotes (pay_quotes.go, NSR-31):
// price list validation (bad chain, volatile asset, bad addresses, unknown keys), quote signature and
// tamper checks, expiry, one-time use, key separation, the 402 header encoding, overflow guards, the
// off switch and the HTTP route, plus a shared canonical vector for clients in other languages
// (testdata/pay-quote-vector.json; UPDATE_VECTOR=1 rewrites it from fixed test-only seeds).

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	testEVMToken    = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" // USDC on Base (public contract address)
	testEVMPayTo    = "0x1111111111111111111111111111111111111111"
	testSolMint     = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v" // USDC mint on Solana (public)
	testSolPayTo    = "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin"
	testSuiCoin     = "0xdba34672e30cb065b1f93e3ab55318768fd6fef66c15942c9f7cb846e2f900e7::usdc::USDC"
	testSolFeePayer = "2wmVCSfPxGPjrnMMn7rchp4uaeoTqN39mXFC2zhPdri9"
	testSuiPayTo    = "0x2222222222222222222222222222222222222222222222222222222222222222"
)

// testPriceList is a valid price list: per-token pricing, fee 0, one option per chain family.
func testPriceList() payQuotesFile {
	return payQuotesFile{
		RateCard: ProviderRateCard{Strategy: "per_token_linear", InputPer1MMicroUSD: 200_000, OutputPer1MMicroUSD: 800_000},
		Accepts: []PayAccept{
			{Chain: "base", Asset: testEVMToken, AssetSymbol: "USDC", Decimals: 6, PayTo: testEVMPayTo, USDPegged: true, EIP712Name: "USD Coin", EIP712Version: "2"},
			{Chain: "solana", Asset: testSolMint, AssetSymbol: "USDC", Decimals: 6, PayTo: testSolPayTo, USDPegged: true, FeePayer: testSolFeePayer, TokenProgram: "spl-token"},
			{Chain: "sui", Asset: testSuiCoin, AssetSymbol: "USDC", Decimals: 6, PayTo: testSuiPayTo, USDPegged: true},
		},
	}
}

func writeJSONFile(t *testing.T, path string, v any) {
	t.Helper()
	b, _ := json.Marshal(v)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestPayChainNetworksCoverEverySupportedChain(t *testing.T) {
	for _, c := range supportedCryptoChains {
		if payChainNetworks[c] == "" || payChainFamily(c) == "" {
			t.Errorf("chain %s has no CAIP-2 network or family", c)
		}
	}
	if len(payChainNetworks) != len(supportedCryptoChains) {
		t.Errorf("network table has %d entries, registry %d", len(payChainNetworks), len(supportedCryptoChains))
	}
}

func TestPayQuotesFileValidation(t *testing.T) {
	good := testPriceList()
	if err := good.validate(); err != nil {
		t.Fatalf("valid list refused: %v", err)
	}
	bad := map[string]func(*payQuotesFile){
		"unknown chain":       func(p *payQuotesFile) { p.Accepts[0].Chain = "dogecoin" },
		"volatile asset":      func(p *payQuotesFile) { p.Accepts[0].USDPegged = false },
		"bad evm pay_to":      func(p *payQuotesFile) { p.Accepts[0].PayTo = "0x12" },
		"evm address on sol":  func(p *payQuotesFile) { p.Accepts[1].PayTo = testEVMPayTo },
		"bad sui coin":        func(p *payQuotesFile) { p.Accepts[2].Asset = "0x2::sui" },
		"decimals":            func(p *payQuotesFile) { p.Accepts[0].Decimals = 2 },
		"symbol injection":    func(p *payQuotesFile) { p.Accepts[0].AssetSymbol = "USDC\n|x" },
		"duplicate":           func(p *payQuotesFile) { p.Accepts = append(p.Accepts, p.Accepts[0]) },
		"no accepts":          func(p *payQuotesFile) { p.Accepts = nil },
		"unpriceable card":    func(p *payQuotesFile) { p.RateCard.Strategy = "per_tool_call" },
		"unknown strategy":    func(p *payQuotesFile) { p.RateCard.Strategy = "surge" },
		"pipe in evm address": func(p *payQuotesFile) { p.Accepts[0].Asset = testEVMToken[:41] + "|" },
		"evm without eip712":  func(p *payQuotesFile) { p.Accepts[0].EIP712Name = "" },
		"eip712 injection":    func(p *payQuotesFile) { p.Accepts[0].EIP712Version = "2\"|x" },
		"solana no fee payer": func(p *payQuotesFile) { p.Accepts[1].FeePayer = "" },
		"solana bad program":  func(p *payQuotesFile) { p.Accepts[1].TokenProgram = "token-2023" },
		"fee payer on evm":    func(p *payQuotesFile) { p.Accepts[0].FeePayer = testSolFeePayer },
	}
	for name, mutate := range bad {
		p := testPriceList()
		mutate(&p)
		if err := p.validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Unknown JSON keys are refused at load (a typo must not fall back to a default).
	dir := t.TempDir()
	path := filepath.Join(dir, "prices.json")
	if err := os.WriteFile(path, []byte(`{"rate_card":{"strategy":"free"},"acepts":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadPayQuotesFile(path); err == nil {
		t.Error("unknown key accepted")
	}
}

func newTestQuoter(t *testing.T, prices payQuotesFile) *payQuoter {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(nil)
	return &payQuoter{priv: priv, pub: priv.Public().(ed25519.PublicKey), gatewayID: "gw-test", ttl: 120 * time.Second,
		prices: &prices, now: time.Now, open: map[string]int64{}}
}

func TestPayQuoteSignVerifyTamperExpiryOnce(t *testing.T) {
	pq := newTestQuoter(t, testPriceList())
	q, err := pq.quote("key-1", payQuoteRequest{Model: "qwen2.5:7b", MaxPromptTokens: 1000, MaxCompletionTokens: 500})
	if err != nil || q == nil {
		t.Fatalf("quote: %v", err)
	}
	// 1000*0.2 + 500*0.8 micro-USD per token... = 200 + 400 = 600 micro-USD.
	if q.PriceMicroUSD != 600 || q.Accepts[0].Amount != "600" || q.Accepts[0].Network != "eip155:8453" {
		t.Fatalf("price/amount/network wrong: %+v", q)
	}
	if q.JobHash != payJobHash("key-1", "qwen2.5:7b", 1000, 500) {
		t.Fatal("job hash not bound to key and job")
	}
	now := time.Now()
	if msg := verifyPayQuote(*q, pq.pub, now); msg != "" {
		t.Fatalf("valid quote refused: %s", msg)
	}
	tampered := []func(*PayQuote){
		func(x *PayQuote) { x.PriceMicroUSD = 1 },
		func(x *PayQuote) { x.KeyID = "key-2" },
		func(x *PayQuote) { x.ExpiresAt += 3600 },
		func(x *PayQuote) {
			x.Accepts = append([]PayQuoteAccept(nil), x.Accepts...)
			x.Accepts[0].PayTo = "0x9999999999999999999999999999999999999999"
		},
		func(x *PayQuote) { x.Accepts = x.Accepts[:1] },
	}
	for i, m := range tampered {
		c := *q
		m(&c)
		if verifyPayQuote(c, pq.pub, now) == "" {
			t.Errorf("tamper %d verified", i)
		}
	}
	_, otherPriv, _ := ed25519.GenerateKey(nil)
	if verifyPayQuote(*q, otherPriv.Public().(ed25519.PublicKey), now) == "" {
		t.Error("verified under another key")
	}
	if verifyPayQuote(*q, pq.pub, now.Add(121*time.Second)) == "" {
		t.Error("expired quote verified")
	}
	if !pq.takeQuote(q.QuoteID, now) {
		t.Fatal("first take refused")
	}
	if pq.takeQuote(q.QuoteID, now) {
		t.Fatal("second take accepted (replay)")
	}
}

func TestPayQuoteFreeAndOverflowAndCap(t *testing.T) {
	free := testPriceList()
	free.RateCard = ProviderRateCard{Strategy: "free"}
	pq := newTestQuoter(t, free)
	if q, err := pq.quote("k", payQuoteRequest{Model: "m", MaxPromptTokens: 10, MaxCompletionTokens: 10}); err != nil || q != nil {
		t.Fatalf("free job should give no quote: %v %v", q, err)
	}
	huge := testPriceList()
	huge.RateCard.InputPer1MMicroUSD = ^uint64(0)
	if _, err := newTestQuoter(t, huge).quote("k", payQuoteRequest{Model: "m", MaxPromptTokens: 2_000_000, MaxCompletionTokens: 1}); err == nil {
		t.Fatal("overflowing rate card accepted")
	}
	fee := testPriceList()
	fee.GatewayFeeMicroUSD = ^uint64(0)
	if _, err := newTestQuoter(t, fee).quote("k", payQuoteRequest{Model: "m", MaxPromptTokens: 1000, MaxCompletionTokens: 1}); err == nil {
		t.Fatal("overflowing fee accepted")
	}
	if _, ok := payAtomic(^uint64(0), 18); ok {
		t.Fatal("payAtomic overflow not caught")
	}
	if a, ok := payAtomic(5, 18); !ok || a != "5000000000000" {
		t.Fatalf("payAtomic(5,18) = %s", a)
	}
	capped := newTestQuoter(t, testPriceList())
	for i := 0; i < payQuoteMaxOpen; i++ {
		capped.open[strings.Repeat("x", 3)+string(rune('a'+i%26))+hex.EncodeToString([]byte{byte(i), byte(i >> 8)})] = time.Now().Add(time.Hour).Unix()
	}
	if _, err := capped.quote("k", payQuoteRequest{Model: "m", MaxPromptTokens: 1000, MaxCompletionTokens: 1}); err != errPayQuoteFull {
		t.Fatalf("cap not enforced: %v", err)
	}
}

func TestWritePaymentRequiredHeader(t *testing.T) {
	pq := newTestQuoter(t, testPriceList())
	q, _ := pq.quote("k", payQuoteRequest{Model: "m", MaxPromptTokens: 1000, MaxCompletionTokens: 1000})
	rec := httptest.NewRecorder()
	writePaymentRequired(rec, q, "/v1/chat/completions", "payment needed")
	if rec.Code != 402 {
		t.Fatalf("status %d", rec.Code)
	}
	raw, err := base64.StdEncoding.DecodeString(rec.Header().Get("PAYMENT-REQUIRED"))
	if err != nil || !bytes.Equal(raw, rec.Body.Bytes()) {
		t.Fatal("header is not the base64 of the body")
	}
	var pr struct {
		X402Version int              `json:"x402Version"`
		Accepts     []PayQuoteAccept `json:"accepts"`
		Extensions  map[string]struct {
			Info PayQuote `json:"info"`
		} `json:"extensions"`
	}
	if err := json.Unmarshal(raw, &pr); err != nil || pr.X402Version != 2 || len(pr.Accepts) != 3 {
		t.Fatalf("bad PaymentRequired: %v %+v", err, pr)
	}
	if verifyPayQuote(pr.Extensions[payQuoteExtension].Info, pq.pub, time.Now()) != "" {
		t.Fatal("quote from the 402 body does not verify")
	}
}

func TestPayQuotesConfigKeySeparation(t *testing.T) {
	c := DefaultConfig()
	c.PayQuotes = true
	if validPayQuotesConfig(&c) == nil {
		t.Fatal("on without files accepted")
	}
	c.PayQuoteKeyFile, c.PayQuotesFile = "/x/quote.key", "/x/prices.json"
	c.PlanKeyFile = "/x/quote.key"
	if validPayQuotesConfig(&c) == nil {
		t.Fatal("shared plan/quote key path accepted")
	}
	c.PlanKeyFile = ""
	c.PayQuoteTTL = 5
	if validPayQuotesConfig(&c) == nil {
		t.Fatal("TTL 5 accepted")
	}
	// Same key value as the plan key is refused by newPayQuoter.
	dir := t.TempDir()
	prices := filepath.Join(dir, "prices.json")
	writeJSONFile(t, prices, testPriceList())
	keyPath := filepath.Join(dir, "quote.key")
	c = DefaultConfig()
	c.PayQuoteKeyFile, c.PayQuotesFile = keyPath, prices
	pq, err := newPayQuoter(c)
	if err != nil {
		t.Fatalf("newPayQuoter: %v", err)
	}
	if _, err := newPayQuoter(c, pq.pub); err == nil {
		t.Fatal("same key value as another key accepted")
	}
}

func TestPayQuotesRoute(t *testing.T) {
	dir := t.TempDir()
	mk := func(on bool) (*Gateway, *httptest.Server, string) {
		cfg := DefaultConfig()
		cfg.AdminKey = "admin-secret-pay-quotes-test-0123456789"
		cfg.AttachmentDir = filepath.Join(dir, "attachments")
		cfg.WorkspaceDir = filepath.Join(dir, "workspaces")
		cfg.StateFile = filepath.Join(dir, "state.json")
		if on {
			prices := filepath.Join(dir, "prices.json")
			writeJSONFile(t, prices, testPriceList())
			cfg.PayQuotes, cfg.PayQuotesFile, cfg.PayQuoteKeyFile = true, prices, filepath.Join(dir, "quote.key")
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("validate: %v", err)
		}
		gw := New(cfg)
		if err := gw.InitErr(); err != nil {
			t.Fatalf("init: %v", err)
		}
		_, user, err := gw.Keys.Create("u", "user", nil, nil)
		if err != nil {
			t.Fatalf("key: %v", err)
		}
		return gw, httptest.NewServer(gw.Handler()), user
	}
	do := func(srv *httptest.Server, key, method, path, body string) (int, []byte) {
		req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		if key != "" {
			req.Header.Set("Authorization", "Bearer "+key)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(resp.Body)
		return resp.StatusCode, buf.Bytes()
	}

	gwOff, srvOff, userOff := mk(false)
	if c, _ := do(srvOff, "", "POST", "/v1/p2p/pay/quotes", `{}`); c != 401 {
		t.Fatalf("no key: want 401, got %d", c)
	}
	if c, b := do(srvOff, userOff, "POST", "/v1/p2p/pay/quotes", `{}`); c != 404 || !bytes.Contains(b, []byte("pay_quotes_off")) {
		t.Fatalf("off: want 404 pay_quotes_off, got %d %s", c, b)
	}
	srvOff.Close()
	gwOff.Close()

	gw, srv, user := mk(true)
	defer gw.Close()
	defer srv.Close()
	c, b := do(srv, user, "GET", "/v1/p2p/pay/quote-key", "")
	if c != 200 {
		t.Fatalf("quote-key: %d %s", c, b)
	}
	var kinfo struct {
		Pub string `json:"gateway_pubkey"`
	}
	_ = json.Unmarshal(b, &kinfo)
	pub, _ := hex.DecodeString(kinfo.Pub)

	for _, bad := range []string{
		`{"model":"m","max_prompt_tokens":0,"max_completion_tokens":1}`,
		`{"model":"m","max_prompt_tokens":1,"max_completion_tokens":2000001}`,
		`{"model":"bad model\n","max_prompt_tokens":1,"max_completion_tokens":1}`,
		`{"model":"m","max_prompt_tokens":1,"max_completion_tokens":1,"price":0}`,
		`{"model":"m","max_prompt_tokens":-1,"max_completion_tokens":1}`,
	} {
		if c, _ := do(srv, user, "POST", "/v1/p2p/pay/quotes", bad); c != 400 {
			t.Errorf("bad body %s: want 400, got %d", bad, c)
		}
	}
	c, b = do(srv, user, "POST", "/v1/p2p/pay/quotes", `{"model":"qwen2.5:7b","max_prompt_tokens":1000,"max_completion_tokens":500}`)
	if c != 200 {
		t.Fatalf("quote: %d %s", c, b)
	}
	var pr struct {
		Extensions map[string]struct {
			Info PayQuote `json:"info"`
		} `json:"extensions"`
	}
	if err := json.Unmarshal(b, &pr); err != nil {
		t.Fatal(err)
	}
	q := pr.Extensions[payQuoteExtension].Info
	if msg := verifyPayQuote(q, ed25519.PublicKey(pub), time.Now()); msg != "" {
		t.Fatalf("route quote does not verify with the published key: %s", msg)
	}
	if q.PriceMicroUSD != 600 || len(q.Accepts) != 3 {
		t.Fatalf("unexpected quote: %+v", q)
	}
}

// TestPayQuoteSharedVector pins the canonical bytes and signature for clients in other languages
// (9Router JS, Desktop Rust). Fixed test-only seed, fixed times and id: the signature is deterministic.
func TestPayQuoteSharedVector(t *testing.T) {
	seed := bytes.Repeat([]byte{0x51}, ed25519.SeedSize)
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	q := PayQuote{
		QuoteID: "q_00112233445566778899aabbccddeeff", GatewayID: "gw-test", KeyID: "key-1",
		JobHash: payJobHash("key-1", "qwen2.5:7b", 1000, 500), Model: "qwen2.5:7b",
		MaxPromptTokens: 1000, MaxCompletionTokens: 500, PriceMicroUSD: 600, FeeMicroUSD: 0,
		IssuedAt: 1_800_000_000, ExpiresAt: 1_800_000_120, GatewayPublicKey: hex.EncodeToString(pub),
		Accepts: []PayQuoteAccept{
			{Scheme: "exact", Network: "eip155:8453", Amount: "600", Asset: testEVMToken, PayTo: testEVMPayTo, MaxTimeoutSeconds: 120},
			{Scheme: "exact", Network: payChainNetworks["solana"], Amount: "600", Asset: testSolMint, PayTo: testSolPayTo, MaxTimeoutSeconds: 120},
			{Scheme: "exact", Network: "sui:mainnet", Amount: "600", Asset: testSuiCoin, PayTo: testSuiPayTo, MaxTimeoutSeconds: 120},
		},
	}
	canon := payQuoteCanonical(q)
	q.Signature = hex.EncodeToString(ed25519.Sign(priv, canon))
	if msg := verifyPayQuote(q, pub, time.Unix(1_800_000_000, 0)); msg != "" {
		t.Fatalf("vector does not verify: %s", msg)
	}
	vec := map[string]any{
		"note":          "Test-only vector for NEXUS-PAY-QUOTE-v1 (pay_quotes.go). The seed is public test data, never a real key.",
		"seed_hex":      hex.EncodeToString(seed),
		"quote":         q,
		"canonical_hex": hex.EncodeToString(canon),
	}
	want, _ := json.MarshalIndent(vec, "", "  ")
	want = append(want, '\n')
	path := filepath.Join("testdata", "pay-quote-vector.json")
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
		t.Fatal("pay-quote-vector.json differs from the current canonical form; update clients and re-run with UPDATE_VECTOR=1")
	}
}

// TestPayQuoteSolanaExtra checks NSR-36: a Solana option tells the payer the sponsor (feePayer), the token program
// id, the mint decimals and a memo equal to the quote id, as x402 "exact" SVM needs.
func TestPayQuoteSolanaExtra(t *testing.T) {
	pq := newTestQuoter(t, testPriceList())
	q, err := pq.quote("key-1", payQuoteRequest{Model: "qwen2.5:7b", MaxPromptTokens: 1000, MaxCompletionTokens: 500})
	if err != nil {
		t.Fatal(err)
	}
	var sol *PayQuoteAccept
	for i := range q.Accepts {
		if q.Accepts[i].Network == payChainNetworks["solana"] {
			sol = &q.Accepts[i]
		} else if q.Accepts[i].Extra["feePayer"] != "" || q.Accepts[i].Extra["memo"] != "" {
			t.Fatalf("non-Solana option carries Solana extras: %v", q.Accepts[i].Extra)
		}
	}
	if sol == nil {
		t.Fatal("no Solana option")
	}
	want := map[string]string{"feePayer": testSolFeePayer, "tokenProgram": "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA", "decimals": "6", "memo": q.QuoteID}
	for k, v := range want {
		if sol.Extra[k] != v {
			t.Fatalf("extra[%s] = %q, want %q", k, sol.Extra[k], v)
		}
	}
}
