package gateway

// pay_prices_test.go -- tests for exchange price feeds (pay_prices.go, NSR-37): every exchange parser against a
// recorded answer (testdata/pay-prices), request paths, number parsing with hostile values, feed validation,
// the median / spread / staleness rules over a local fake exchange, refused redirects and oversized answers,
// the micro-USD to atomic conversion (rounding up, u64 / uint256 limits), and quotes that carry a priced option
// or leave it out when no fresh price exists. No test reaches the internet.

import (
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// usdPriceOf reads one feed from a fresh snapshot of b.
func usdPriceOf(b *payPriceBook, f *PayPriceFeed) (*big.Rat, int, error) {
	r, err := b.snapshot().usd(f)
	return r.usd, r.sources, err
}

func TestPayPriceParsersOnRecordedAnswers(t *testing.T) {
	if len(payExchanges) != 12 || len(payExchanges) != len(publicCryptoExchanges) {
		t.Fatalf("want the 12 PAY registry exchanges, have %d", len(payExchanges))
	}
	lo, hi := big.NewRat(1400, 1), big.NewRat(1600, 1) // ETH was ~1,490 USD when recorded
	for _, ex := range publicCryptoExchanges {
		raw, err := os.ReadFile(filepath.Join("testdata", "pay-prices", ex+".json"))
		if err != nil {
			t.Fatalf("%s: fixture: %v", ex, err)
		}
		tk, err := payExchanges[ex].parse(raw)
		if err != nil {
			t.Fatalf("%s: parse: %v", ex, err)
		}
		p, ok := tickerPrice(tk)
		if !ok || p.Cmp(lo) < 0 || p.Cmp(hi) > 0 {
			t.Fatalf("%s: price %v ok=%v out of range", ex, p, ok)
		}
		// Error answers and junk must not parse into a price.
		for _, bad := range []string{`{}`, `[]`, `null`, `{"code":"1","data":[]}`, `<html>`, ``} {
			if tk, err := payExchanges[ex].parse([]byte(bad)); err == nil {
				if _, ok := tickerPrice(tk); ok {
					t.Fatalf("%s: junk %q gave a price", ex, bad)
				}
			}
		}
	}
}

func TestPayPricePaths(t *testing.T) {
	cases := map[string]string{
		"coinbase":   "/products/ETH-USD/ticker",
		"kraken":     "/0/public/Ticker?pair=ETHUSD",
		"okx":        "/api/v5/market/ticker?instId=ETH-USD",
		"kucoin":     "/api/v1/market/orderbook/level1?symbol=ETH-USD",
		"gate_io":    "/api/v4/spot/tickers?currency_pair=ETH_USD",
		"bitfinex":   "/v2/ticker/tETHUSD",
		"htx":        "/market/detail/merged?symbol=ethusd",
		"bitget":     "/api/v2/spot/market/tickers?symbol=ETHUSD",
		"mexc":       "/api/v3/ticker/bookTicker?symbol=ETHUSD",
		"crypto_com": "/exchange/v1/public/get-tickers?instrument_name=ETH_USD",
		"binance":    "/api/v3/ticker/bookTicker?symbol=ETHUSD",
		"bybit":      "/v5/market/tickers?category=spot&symbol=ETHUSD",
	}
	for ex, want := range cases {
		if got := payExchanges[ex].path("ETH", "USD"); got != want {
			t.Fatalf("%s: path %q want %q", ex, got, want)
		}
		if strings.Contains(payExchanges[ex].host, "/") || strings.Contains(payExchanges[ex].host, ":") {
			t.Fatalf("%s: host must be a bare constant name", ex)
		}
	}
	if got := payExchanges["bitfinex"].path("ETH", "USDT"); got != "/v2/ticker/tETH:UST" && got != "/v2/ticker/tETHUST" {
		t.Fatalf("bitfinex USDT path %q", got)
	}
	if got := payExchanges["bitfinex"].path("EURC", "USD"); got != "/v2/ticker/tEURC:USD" {
		t.Fatalf("bitfinex long symbol path %q", got)
	}
}

func TestPayPriceNumRefusesHostileValues(t *testing.T) {
	for _, s := range []string{"", "0", "0.0", "-1", "+1", "1e99", "1e12", "1000000000000", "NaN", "Inf", "1,5", " 1", "1/2", "0x10", "1..2"} {
		if _, ok := payPriceNum(s); ok {
			t.Fatalf("%q accepted", s)
		}
	}
	for _, s := range []string{"1490.64", "0.000012", "1.2e-5", "999999999999"} {
		if _, ok := payPriceNum(s); !ok {
			t.Fatalf("%q refused", s)
		}
	}
	// Crossed book falls back to the last trade; mid otherwise.
	if p, _ := tickerPrice(payTicker{bid: "11", ask: "10", last: "10.5"}); p.Cmp(big.NewRat(21, 2)) != 0 {
		t.Fatalf("crossed book: %v", p)
	}
	if p, _ := tickerPrice(payTicker{bid: "10", ask: "12", last: "99"}); p.Cmp(big.NewRat(11, 1)) != 0 {
		t.Fatalf("mid: %v", p)
	}
}

func TestPayPriceFeedValidate(t *testing.T) {
	good := func() *PayPriceFeed {
		return &PayPriceFeed{Sources: []PayPriceSource{{"coinbase", "SOL", "USD"}, {"kraken", "SOL", "USD"}, {"okx", "SOL", "USDT"}}}
	}
	f := good()
	if err := f.validate(); err != nil {
		t.Fatal(err)
	}
	if f.MinSources != 2 || f.MaxSpreadBPS != 100 || f.MaxAgeS != 90 {
		t.Fatalf("defaults: %+v", f)
	}
	bad := map[string]func(*PayPriceFeed){
		"no sources": func(f *PayPriceFeed) { f.Sources = nil },
		"too many": func(f *PayPriceFeed) {
			f.Sources = append(f.Sources, f.Sources...)
			f.Sources = append(f.Sources, f.Sources[0])
		},
		"unknown ex":     func(f *PayPriceFeed) { f.Sources[0].Exchange = "evil.example" },
		"lower base":     func(f *PayPriceFeed) { f.Sources[0].Base = "sol" },
		"path in base":   func(f *PayPriceFeed) { f.Sources[0].Base = "SOL/../" },
		"query in base":  func(f *PayPriceFeed) { f.Sources[0].Base = "SOL&x=1" },
		"EUR quote":      func(f *PayPriceFeed) { f.Sources[0].Quote = "EUR" },
		"duplicate":      func(f *PayPriceFeed) { f.Sources[1] = f.Sources[0] },
		"min too high":   func(f *PayPriceFeed) { f.MinSources = 4 },
		"min negative":   func(f *PayPriceFeed) { f.MinSources = -1 },
		"spread too big": func(f *PayPriceFeed) { f.MaxSpreadBPS = 2001 },
		"age too short":  func(f *PayPriceFeed) { f.MaxAgeS = 5 },
		"age too long":   func(f *PayPriceFeed) { f.MaxAgeS = 601 },
	}
	for name, mut := range bad {
		f := good()
		mut(f)
		if err := f.validate(); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
}

// fakeExchanges serves Coinbase-shaped answers for every path; price per exchange comes from prices.
func fakeExchanges(t *testing.T, prices map[string]string) (*httptest.Server, func(string) string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ex := r.Header.Get("X-Test-Exchange")
		switch prices[ex] {
		case "redirect":
			http.Redirect(w, r, "http://169.254.169.254/latest", http.StatusFound)
		case "huge":
			_, _ = w.Write([]byte(`{"price":"1` + strings.Repeat("0", payPriceAnswerLimit) + `"}`))
		case "500":
			w.WriteHeader(500)
		default:
			_, _ = w.Write([]byte(`{"bid":"` + prices[ex] + `","ask":"` + prices[ex] + `","price":"` + prices[ex] + `"}`))
		}
	}))
	t.Cleanup(srv.Close)
	return srv, func(string) string { return srv.URL }
}

// coinbaseOnly makes every source parse as Coinbase and tags the request with its exchange name.
func testBook(t *testing.T, feed *PayPriceFeed, prices map[string]string) *payPriceBook {
	t.Helper()
	if err := feed.validate(); err != nil {
		t.Fatal(err)
	}
	b := newPayPriceBook([]*PayPriceFeed{feed}, 30)
	_, origin := fakeExchanges(t, prices)
	b.origin = origin
	b.client.Transport = tagTransport{}
	return b
}

// tagTransport adds the exchange name (taken from the path prefix the test server sees) as a header.
type tagTransport struct{}

func (tagTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	for ex, e := range payExchanges {
		if strings.HasPrefix(r.URL.RequestURI(), strings.SplitN(e.path("AAA", "USD"), "AAA", 2)[0]) {
			r.Header.Set("X-Test-Exchange", ex)
		}
	}
	return http.DefaultTransport.RoundTrip(r)
}

func TestPayPriceBookMedianSpreadStale(t *testing.T) {
	// Three Coinbase-shaped exchanges with unique path prefixes: coinbase, kraken uses its own parser, so only
	// exchanges whose answer is Coinbase-shaped are used here via a parser swap.
	orig := payExchanges
	t.Cleanup(func() { payExchanges = orig })
	payExchanges = map[string]payExchange{}
	for k, v := range orig {
		v.parse = orig["coinbase"].parse
		payExchanges[k] = v
	}
	feed := func() *PayPriceFeed {
		return &PayPriceFeed{Sources: []PayPriceSource{{"coinbase", "SOL", "USD"}, {"kraken", "SOL", "USD"}, {"okx", "SOL", "USDT"}}}
	}

	b := testBook(t, feed(), map[string]string{"coinbase": "100", "kraken": "100.4", "okx": "100.2"})
	f := feed()
	_ = f.validate()
	b.refresh()
	p, n, err := usdPriceOf(b, f)
	if err != nil || n != 3 || p.Cmp(big.NewRat(1002, 10)) != 0 {
		t.Fatalf("median: %v %d %v", p, n, err)
	}

	// One manipulated exchange: the sources disagree by more than 1 % -> refused.
	b = testBook(t, feed(), map[string]string{"coinbase": "100", "kraken": "100.4", "okx": "150"})
	b.refresh()
	if _, err := b.snapshot().usd(f); err == nil {
		t.Fatal("split prices accepted")
	}

	// Two of three down (redirect to a metadata address, oversized answer) -> below min_sources -> refused.
	b = testBook(t, feed(), map[string]string{"coinbase": "100", "kraken": "redirect", "okx": "huge"})
	b.refresh()
	if len(b.points) != 1 {
		t.Fatalf("redirect or oversized answer was used: %d points", len(b.points))
	}
	if _, err := b.snapshot().usd(f); err == nil {
		t.Fatal("one fresh price accepted with min_sources 2")
	}

	// Stale: answers older than max_age_s are ignored.
	b = testBook(t, feed(), map[string]string{"coinbase": "100", "kraken": "100", "okx": "500"})
	b.refresh()
	b.now = func() time.Time { return time.Now().Add(91 * time.Second) }
	if _, err := b.snapshot().usd(f); err == nil {
		t.Fatal("stale prices accepted")
	}
}

func TestPayPriceBookStartClose(t *testing.T) {
	var b *payPriceBook
	if newPayPriceBook(nil, 30) != nil {
		t.Fatal("book without feeds")
	}
	b = newPayPriceBook([]*PayPriceFeed{{Sources: []PayPriceSource{{"coinbase", "SOL", "USD"}}}}, 30)
	b.close() // never started: must not block
	_, origin := fakeExchanges(t, map[string]string{"": "100"})
	b.origin = origin
	b.start()
	b.start() // second start is a no-op
	deadline := time.Now().Add(5 * time.Second)
	for {
		b.mu.RLock()
		n := len(b.points)
		b.mu.RUnlock()
		if n == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("refresher did not read the ticker")
		}
		time.Sleep(10 * time.Millisecond)
	}
	b.close()
	b.close()
}

func TestPayAtomicFromUSD(t *testing.T) {
	// 1 USD of ETH at 2,000 USD, 18 decimals = 0.0005 ETH = 5e14 wei.
	if got, ok := payAtomicFromUSD(1_000_000, 18, big.NewRat(2000, 1), 256); !ok || got != "500000000000000" {
		t.Fatalf("eth: %s %v", got, ok)
	}
	// 600 micro-USD of a token at 3 USD with 6 decimals = 200 units exactly; 601 rounds up to 201 (never less).
	if got, _ := payAtomicFromUSD(600, 6, big.NewRat(3, 1), 64); got != "200" {
		t.Fatalf("exact: %s", got)
	}
	if got, _ := payAtomicFromUSD(601, 6, big.NewRat(3, 1), 64); got != "201" {
		t.Fatalf("round up: %s", got)
	}
	// u64 limit on Solana: a tiny price with 18 decimals overflows u64 and is refused; uint256 takes it.
	tiny := big.NewRat(1, 1_000_000_000)
	if _, ok := payAtomicFromUSD(1<<40, 18, tiny, 64); ok {
		t.Fatal("u64 overflow accepted")
	}
	if _, ok := payAtomicFromUSD(1<<40, 18, tiny, 256); !ok {
		t.Fatal("uint256 refused")
	}
	if _, ok := payAtomicFromUSD(0, 6, big.NewRat(1, 1), 64); ok {
		t.Fatal("zero amount accepted")
	}
	if _, ok := payAtomicFromUSD(1, 6, nil, 64); ok {
		t.Fatal("nil price accepted")
	}
}

func TestPayQuoteWithPriceFeed(t *testing.T) {
	prices := testPriceList()
	feed := &PayPriceFeed{Sources: []PayPriceSource{{"coinbase", "SOL", "USD"}, {"kraken", "SOL", "USD"}}}
	prices.Accepts = append(prices.Accepts, PayAccept{Chain: "solana", Asset: "So11111111111111111111111111111111111111112",
		AssetSymbol: "SOL", Decimals: 9, PayTo: testSolPayTo, FeePayer: testSolFeePayer, TokenProgram: "spl-token", PriceFeed: feed})
	if err := prices.validate(); err != nil {
		t.Fatalf("price list with feed refused: %v", err)
	}
	pq := newTestQuoter(t, prices)
	pq.book = newPayPriceBook([]*PayPriceFeed{feed}, prices.PriceRefreshS)
	req := payQuoteRequest{Model: "qwen2.5:7b", MaxPromptTokens: 1000, MaxCompletionTokens: 500} // 600 micro-USD

	// No fresh price yet: the SOL option is left out, stablecoin options remain.
	q, err := pq.quote("key-1", req)
	if err != nil || len(q.Accepts) != 3 {
		t.Fatalf("without price: %v %d", err, len(q.Accepts))
	}

	now := time.Now()
	pq.book.points[feed.Sources[0].key()] = payPricePoint{price: big.NewRat(150, 1), at: now}
	pq.book.points[feed.Sources[1].key()] = payPricePoint{price: big.NewRat(150, 1), at: now}
	q, err = pq.quote("key-1", req)
	if err != nil || len(q.Accepts) != 4 {
		t.Fatalf("with price: %v", err)
	}
	sol := q.Accepts[3]
	// 600 micro-USD / 150 USD per SOL = 0.000004 SOL = 4,000 lamports.
	if sol.Amount != "4000" || sol.Extra["usdPrice"] != "150" || sol.Extra["priceSources"] != "2" || sol.Extra["memo"] != q.QuoteID {
		t.Fatalf("SOL option: %+v", sol)
	}
	if msg := verifyPayQuote(*q, pq.pub, now); msg != "" {
		t.Fatalf("priced quote does not verify: %s", msg)
	}

	// Only priced options and none fresh: the quote is refused with errPayPriceUnavailable (503 to clients).
	only := testPriceList()
	only.Accepts = []PayAccept{prices.Accepts[3]}
	pq2 := newTestQuoter(t, only)
	pq2.book = newPayPriceBook([]*PayPriceFeed{feed}, 30)
	if _, err := pq2.quote("key-1", req); !errors.Is(err, errPayPriceUnavailable) {
		t.Fatalf("want errPayPriceUnavailable, got %v", err)
	}
}

func TestPayPriceListFileWithFeed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "prices.json")
	body := `{"rate_card":{"strategy":"per_token_linear","input_per_1m_micro_usd":1,"output_per_1m_micro_usd":1},
	"price_refresh_s": 15,
	"accepts":[{"chain":"base","asset":"` + testEVMToken + `","asset_symbol":"EURC","decimals":6,"pay_to":"` + testEVMPayTo + `",
	"usd_pegged":false,"eip712_name":"EURC","eip712_version":"2",
	"price_feed":{"sources":[{"exchange":"coinbase","base":"EURC","quote":"USD"},{"exchange":"kraken","base":"EURC","quote":"USD"}],"max_spread_bps":50}}]}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	pf, err := loadPayQuotesFile(path)
	if err != nil || pf.PriceRefreshS != 15 || pf.Accepts[0].PriceFeed.MinSources != 2 {
		t.Fatalf("load: %v %+v", err, pf)
	}
	// Unknown key inside price_feed and a pegged asset with a feed both stop the start.
	for _, bad := range []string{
		strings.Replace(body, `"max_spread_bps":50`, `"max_spread_bps":50,"url":"http://evil"`, 1),
		strings.Replace(body, `"usd_pegged":false`, `"usd_pegged":true`, 1),
		strings.Replace(body, `"price_refresh_s": 15`, `"price_refresh_s": 5`, 1),
	} {
		_ = os.WriteFile(path, []byte(bad), 0o600)
		if _, err := loadPayQuotesFile(path); err == nil {
			t.Fatalf("bad price list accepted: %s", bad)
		}
	}
}

// TestPayPriceLiveExchanges reads the real public tickers (ETH in USD / USDT) when NEXUS_LIVE_PRICES=1. Skipped in
// normal runs so CI never depends on the network. Exchanges that refuse the host's location answer 403/451 and are
// reported, not failed; at least 3 must answer and agree within 1 %.
func TestPayPriceLiveExchanges(t *testing.T) {
	if os.Getenv("NEXUS_LIVE_PRICES") != "1" {
		t.Skip("set NEXUS_LIVE_PRICES=1 to read the real exchange tickers")
	}
	quote := map[string]string{"coinbase": "USD", "kraken": "USD", "bitfinex": "USD", "crypto_com": "USD"}
	var srcs []PayPriceSource
	for _, ex := range publicCryptoExchanges {
		q := quote[ex]
		if q == "" {
			q = "USDT"
		}
		srcs = append(srcs, PayPriceSource{ex, "ETH", q})
	}
	feed := &PayPriceFeed{Sources: srcs[:payPriceMaxSources]}
	feed2 := &PayPriceFeed{Sources: srcs[payPriceMaxSources:]}
	b := newPayPriceBook([]*PayPriceFeed{feed, feed2}, 30)
	b.refresh()
	for _, s := range srcs {
		if p, ok := b.points[s.key()]; ok {
			t.Logf("live %-10s ETH-%-4s = %s", s.Exchange, s.Quote, p.price.FloatString(4))
		} else {
			t.Logf("live %-10s ETH-%-4s = no answer (see log line above)", s.Exchange, s.Quote)
		}
	}
	all := &PayPriceFeed{Sources: srcs[:payPriceMaxSources], MinSources: 3}
	if err := all.validate(); err != nil {
		t.Fatal(err)
	}
	p, n, err := usdPriceOf(b, all)
	if err != nil {
		t.Fatalf("live median of the first six: %v", err)
	}
	t.Logf("live median of %d fresh answers (first six exchanges): %s USD", n, p.FloatString(4))
}
