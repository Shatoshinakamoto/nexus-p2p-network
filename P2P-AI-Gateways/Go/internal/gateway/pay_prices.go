package gateway

// pay_prices.go -- exchange price feeds for paid-network quotes in tokens that are not USD-pegged (NSR-37).
//
// Purpose: pay_quotes.go prices every job in micro-USD. Stablecoins convert 1:1; any other token (a EUR coin,
// SOL, ETH, ...) needs a live USD price. This file reads public ticker APIs of the 12 exchanges in the PAY
// registry (dual_ledger.go publicCryptoExchanges), keeps the latest answer of each in memory, and turns a
// micro-USD total into atomic token units from the median of the fresh answers. Price quoting only: no account,
// no API key, no custody, no orders.
//
// Inputs / trust boundaries:
//   - The operator's price list (GATEWAY_PAY_QUOTES_FILE, "price_feed" per accepted asset) names which exchanges
//     and which base/quote symbols to read. Operator-written, checked at start (fail closed).
//   - Exchange answers are untrusted network input: size-capped, strictly parsed, range-checked, and never
//     trusted alone (median of at least min_sources fresh answers, refused when they disagree).
//   - Output: an atomic amount inside a quote that the gateway then signs (pay_quotes.go).
//
// Security controls:
//   - CWE-918 (SSRF): the host of each exchange is a constant in payExchanges; the operator only chooses
//     symbols, which must match ^[A-Z0-9]{2,10}$ and one of USD/USDT/USDC, so no URL is operator- or
//     attacker-shaped. Redirects are refused. TLS verification is the Go default (never disabled).
//   - CWE-400 / CWE-770: 5 s per request, 64 KiB answer cap, one background refresher, at most
//     payQuoteMaxAccepts*payPriceMaxSources distinct tickers, each read once per refresh.
//   - CWE-20 / CWE-1284: numbers must be plain decimals (optional exponent), 0 < price < 10^12 USD; a crossed
//     book (bid > ask) falls back to the last trade price.
//   - Manipulation of one source (CWE-345 class): the median of >= min_sources fresh answers is used, and the
//     quote option is dropped when (max-min)/median exceeds max_spread_bps. Stale answers (older than max_age_s)
//     are ignored. With too few fresh answers the option is left out of the quote (fail closed, CWE-636).
//   - CWE-681 / CWE-190: all maths in math/big rationals; the amount is rounded up (the payee never gets less
//     than the USD price) and must fit the chain's amount type (u64 on Solana, uint256 elsewhere).
//   - NIST AU-2 / CWE-117: refresh failures are logged with the exchange name and a fixed reason word only;
//     answer bodies are never logged.
//
// Dependencies: Go standard library only (net/http, math/big, encoding/json).

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	payPriceMaxSources     = 6               // sources per price feed
	payPriceAnswerLimit    = 64 * 1024       // bytes read from one ticker answer
	payPriceRequestTimeout = 5 * time.Second // per ticker request
	payPriceDefaultRefresh = 30              // seconds between refreshes
	payPriceMinRefresh     = 10
	payPriceMaxRefresh     = 300
	payPriceDefaultMaxAge  = 90 // seconds an answer stays usable
	payPriceMinMaxAge      = 10
	payPriceMaxMaxAge      = 600
	payPriceDefaultSpread  = 100 // basis points (1 %)
	payPriceMaxSpread      = 2000
)

// errPayPriceUnavailable is answered as 503 when no option of a quote could be priced (all feeds stale or split).
var errPayPriceUnavailable = errors.New("no fresh exchange price for any payment option")

// PayPriceSource is one ticker: an exchange from the PAY registry and a base/quote symbol pair.
type PayPriceSource struct {
	Exchange string `json:"exchange"` // one of payExchanges
	Base     string `json:"base"`     // e.g. ETH, SOL, EURC
	Quote    string `json:"quote"`    // USD, USDT or USDC
}

// PayPriceFeed prices one accepted asset from public exchange tickers (price_feed in the price list).
type PayPriceFeed struct {
	Sources      []PayPriceSource `json:"sources"`                  // 1-6 tickers
	MinSources   int              `json:"min_sources,omitempty"`    // fresh answers needed; default min(2, len)
	MaxSpreadBPS int              `json:"max_spread_bps,omitempty"` // 1-2000; default 100
	MaxAgeS      int              `json:"max_age_s,omitempty"`      // 10-600; default 90
}

var (
	payPriceSymbolRe = regexp.MustCompile(`^[A-Z0-9]{2,10}$`)
	// Plain decimal with an optional small exponent (Bitfinex and HTX answer JSON numbers).
	payPriceNumRe = regexp.MustCompile(`^[0-9]{1,20}(\.[0-9]{1,20})?([eE][-+]?[0-9]{1,2})?$`)
	payPriceMax   = new(big.Rat).SetInt64(1_000_000_000_000) // 10^12 USD per token: anything above is a bad answer
)

// payPriceQuotes are the quote currencies counted as USD. USDT/USDC quotes assume the stablecoin is at par; mixing
// in USD-quoted sources and the spread check catch a de-peg (documented accepted risk in pay-quotes.md).
var payPriceQuotes = map[string]bool{"USD": true, "USDT": true, "USDC": true}

// payTicker is one parsed answer: best bid, best ask and last trade (any may be empty).
type payTicker struct{ bid, ask, last string }

// payExchange describes one exchange's public ticker endpoint. host is fixed (CWE-918); path builds the request
// path from already-validated symbols; parse reads the answer.
type payExchange struct {
	host  string
	path  func(base, quote string) string
	parse func(raw []byte) (payTicker, error)
}

// payExchanges holds the 12 exchanges of dual_ledger.go publicCryptoExchanges. Endpoints and answer shapes were
// checked against live answers on 2026-12-21 (testdata/pay-prices/README.md; Binance and Bybit from their docs).
var payExchanges = map[string]payExchange{
	"coinbase": {"api.exchange.coinbase.com",
		func(b, q string) string { return "/products/" + b + "-" + q + "/ticker" },
		func(raw []byte) (payTicker, error) {
			var a struct{ Bid, Ask, Price json.Number }
			if err := payDecode(raw, &a); err != nil {
				return payTicker{}, err
			}
			return payTicker{a.Bid.String(), a.Ask.String(), a.Price.String()}, nil
		}},
	"kraken": {"api.kraken.com",
		func(b, q string) string { return "/0/public/Ticker?pair=" + b + q },
		func(raw []byte) (payTicker, error) {
			var a struct {
				Error  []string `json:"error"`
				Result map[string]struct {
					A []json.Number `json:"a"`
					B []json.Number `json:"b"`
					C []json.Number `json:"c"`
				} `json:"result"`
			}
			if err := payDecode(raw, &a); err != nil || len(a.Error) != 0 || len(a.Result) != 1 {
				return payTicker{}, errors.New("bad answer")
			}
			for _, r := range a.Result {
				if len(r.A) == 0 || len(r.B) == 0 || len(r.C) == 0 {
					return payTicker{}, errors.New("bad answer")
				}
				return payTicker{r.B[0].String(), r.A[0].String(), r.C[0].String()}, nil
			}
			return payTicker{}, errors.New("bad answer")
		}},
	"okx": {"www.okx.com",
		func(b, q string) string { return "/api/v5/market/ticker?instId=" + b + "-" + q },
		func(raw []byte) (payTicker, error) {
			var a struct {
				Code string                                     `json:"code"`
				Data []struct{ BidPx, AskPx, Last json.Number } `json:"data"`
			}
			if err := payDecode(raw, &a); err != nil || a.Code != "0" || len(a.Data) != 1 {
				return payTicker{}, errors.New("bad answer")
			}
			return payTicker{a.Data[0].BidPx.String(), a.Data[0].AskPx.String(), a.Data[0].Last.String()}, nil
		}},
	"kucoin": {"api.kucoin.com",
		func(b, q string) string { return "/api/v1/market/orderbook/level1?symbol=" + b + "-" + q },
		func(raw []byte) (payTicker, error) {
			var a struct {
				Code string                                         `json:"code"`
				Data *struct{ BestBid, BestAsk, Price json.Number } `json:"data"`
			}
			if err := payDecode(raw, &a); err != nil || a.Code != "200000" || a.Data == nil {
				return payTicker{}, errors.New("bad answer")
			}
			return payTicker{a.Data.BestBid.String(), a.Data.BestAsk.String(), a.Data.Price.String()}, nil
		}},
	"gate_io": {"api.gateio.ws",
		func(b, q string) string { return "/api/v4/spot/tickers?currency_pair=" + b + "_" + q },
		func(raw []byte) (payTicker, error) {
			var a []struct {
				HighestBid json.Number `json:"highest_bid"`
				LowestAsk  json.Number `json:"lowest_ask"`
				Last       json.Number `json:"last"`
			}
			if err := payDecode(raw, &a); err != nil || len(a) != 1 {
				return payTicker{}, errors.New("bad answer")
			}
			return payTicker{a[0].HighestBid.String(), a[0].LowestAsk.String(), a[0].Last.String()}, nil
		}},
	"bitfinex": {"api-pub.bitfinex.com",
		func(b, q string) string {
			if q == "USDT" {
				q = "UST" // Bitfinex's own ticker name for Tether
			}
			if len(b) > 3 || len(q) > 3 {
				return "/v2/ticker/t" + b + ":" + q
			}
			return "/v2/ticker/t" + b + q
		},
		func(raw []byte) (payTicker, error) {
			// [BID, BID_SIZE, ASK, ASK_SIZE, DAILY_CHANGE, DAILY_CHANGE_RELATIVE, LAST_PRICE, VOLUME, HIGH, LOW]
			var a []json.Number
			if err := payDecode(raw, &a); err != nil || len(a) < 7 {
				return payTicker{}, errors.New("bad answer")
			}
			return payTicker{a[0].String(), a[2].String(), a[6].String()}, nil
		}},
	"htx": {"api.huobi.pro",
		func(b, q string) string { return "/market/detail/merged?symbol=" + strings.ToLower(b+q) },
		func(raw []byte) (payTicker, error) {
			var a struct {
				Status string `json:"status"`
				Tick   *struct {
					Close json.Number   `json:"close"`
					Bid   []json.Number `json:"bid"`
					Ask   []json.Number `json:"ask"`
				} `json:"tick"`
			}
			if err := payDecode(raw, &a); err != nil || a.Status != "ok" || a.Tick == nil {
				return payTicker{}, errors.New("bad answer")
			}
			t := payTicker{last: a.Tick.Close.String()}
			if len(a.Tick.Bid) > 0 && len(a.Tick.Ask) > 0 {
				t.bid, t.ask = a.Tick.Bid[0].String(), a.Tick.Ask[0].String()
			}
			return t, nil
		}},
	"bitget": {"api.bitget.com",
		func(b, q string) string { return "/api/v2/spot/market/tickers?symbol=" + b + q },
		func(raw []byte) (payTicker, error) {
			var a struct {
				Code string `json:"code"`
				Data []struct {
					BidPr  json.Number `json:"bidPr"`
					AskPr  json.Number `json:"askPr"`
					LastPr json.Number `json:"lastPr"`
				} `json:"data"`
			}
			if err := payDecode(raw, &a); err != nil || a.Code != "00000" || len(a.Data) != 1 {
				return payTicker{}, errors.New("bad answer")
			}
			return payTicker{a.Data[0].BidPr.String(), a.Data[0].AskPr.String(), a.Data[0].LastPr.String()}, nil
		}},
	"mexc": {"api.mexc.com",
		func(b, q string) string { return "/api/v3/ticker/bookTicker?symbol=" + b + q },
		payParseBookTicker},
	"crypto_com": {"api.crypto.com",
		func(b, q string) string { return "/exchange/v1/public/get-tickers?instrument_name=" + b + "_" + q },
		func(raw []byte) (payTicker, error) {
			var a struct {
				Code   *int `json:"code"`
				Result struct {
					Data []struct {
						B json.Number `json:"b"` // best bid
						K json.Number `json:"k"` // best ask
						A json.Number `json:"a"` // last trade
					} `json:"data"`
				} `json:"result"`
			}
			if err := payDecode(raw, &a); err != nil || a.Code == nil || *a.Code != 0 || len(a.Result.Data) != 1 {
				return payTicker{}, errors.New("bad answer")
			}
			d := a.Result.Data[0]
			return payTicker{d.B.String(), d.K.String(), d.A.String()}, nil
		}},
	"binance": {"api.binance.com",
		func(b, q string) string { return "/api/v3/ticker/bookTicker?symbol=" + b + q },
		payParseBookTicker},
	"bybit": {"api.bybit.com",
		func(b, q string) string { return "/v5/market/tickers?category=spot&symbol=" + b + q },
		func(raw []byte) (payTicker, error) {
			var a struct {
				RetCode *int `json:"retCode"`
				Result  struct {
					List []struct {
						Bid1Price json.Number `json:"bid1Price"`
						Ask1Price json.Number `json:"ask1Price"`
						LastPrice json.Number `json:"lastPrice"`
					} `json:"list"`
				} `json:"result"`
			}
			if err := payDecode(raw, &a); err != nil || a.RetCode == nil || *a.RetCode != 0 || len(a.Result.List) != 1 {
				return payTicker{}, errors.New("bad answer")
			}
			l := a.Result.List[0]
			return payTicker{l.Bid1Price.String(), l.Ask1Price.String(), l.LastPrice.String()}, nil
		}},
}

// payParseBookTicker reads the Binance-style {bidPrice, askPrice} answer (Binance, MEXC).
func payParseBookTicker(raw []byte) (payTicker, error) {
	var a struct {
		BidPrice json.Number `json:"bidPrice"`
		AskPrice json.Number `json:"askPrice"`
	}
	if err := payDecode(raw, &a); err != nil {
		return payTicker{}, err
	}
	return payTicker{bid: a.BidPrice.String(), ask: a.AskPrice.String()}, nil
}

// payDecode parses JSON keeping numbers as text (no float rounding, CWE-681).
func payDecode(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(v); err != nil {
		return errors.New("bad answer")
	}
	return nil
}

// payPriceNum parses one price field; ok is false when it is empty, malformed, <= 0 or >= 10^12.
func payPriceNum(s string) (*big.Rat, bool) {
	if !payPriceNumRe.MatchString(s) {
		return nil, false
	}
	r, ok := new(big.Rat).SetString(s)
	if !ok || r.Sign() <= 0 || r.Cmp(payPriceMax) >= 0 {
		return nil, false
	}
	return r, true
}

// tickerPrice is the mid of bid and ask when both are valid and not crossed, else the last trade.
func tickerPrice(t payTicker) (*big.Rat, bool) {
	bid, okB := payPriceNum(t.bid)
	ask, okA := payPriceNum(t.ask)
	if okB && okA && bid.Cmp(ask) <= 0 {
		mid := new(big.Rat).Add(bid, ask)
		return mid.Quo(mid, big.NewRat(2, 1)), true
	}
	return payPriceNum(t.last)
}

// validate checks one feed and fills in defaults (CWE-20, fail closed at start).
func (f *PayPriceFeed) validate() error {
	if len(f.Sources) == 0 || len(f.Sources) > payPriceMaxSources {
		return fmt.Errorf("price_feed.sources must hold 1-%d tickers", payPriceMaxSources)
	}
	seen := map[string]bool{}
	for i, s := range f.Sources {
		if _, ok := payExchanges[s.Exchange]; !ok {
			return fmt.Errorf("price_feed.sources[%d].exchange %q is not one of the 12 supported exchanges", i, s.Exchange)
		}
		if !payPriceSymbolRe.MatchString(s.Base) || !payPriceQuotes[s.Quote] {
			return fmt.Errorf("price_feed.sources[%d]: base must be 2-10 capital letters or digits and quote USD, USDT or USDC", i)
		}
		if seen[s.key()] {
			return fmt.Errorf("price_feed.sources[%d] is listed twice", i)
		}
		seen[s.key()] = true
	}
	if f.MinSources == 0 {
		f.MinSources = min(2, len(f.Sources))
	}
	if f.MinSources < 1 || f.MinSources > len(f.Sources) {
		return errors.New("price_feed.min_sources must be 1 to the number of sources")
	}
	if f.MaxSpreadBPS == 0 {
		f.MaxSpreadBPS = payPriceDefaultSpread
	}
	if f.MaxSpreadBPS < 1 || f.MaxSpreadBPS > payPriceMaxSpread {
		return fmt.Errorf("price_feed.max_spread_bps must be 1-%d", payPriceMaxSpread)
	}
	if f.MaxAgeS == 0 {
		f.MaxAgeS = payPriceDefaultMaxAge
	}
	if f.MaxAgeS < payPriceMinMaxAge || f.MaxAgeS > payPriceMaxMaxAge {
		return fmt.Errorf("price_feed.max_age_s must be %d-%d", payPriceMinMaxAge, payPriceMaxMaxAge)
	}
	return nil
}

func (s PayPriceSource) key() string { return s.Exchange + "|" + s.Base + "|" + s.Quote }

// payPricePoint is the last good answer of one ticker.
type payPricePoint struct {
	price *big.Rat
	at    time.Time
}

// payPriceBook keeps the latest price of every ticker the price list names and refreshes them in the background.
type payPriceBook struct {
	sources []PayPriceSource
	client  *http.Client
	origin  func(exchange string) string // "https://" + host; tests point it at a local server
	now     func() time.Time
	every   time.Duration

	mu     sync.RWMutex
	points map[string]payPricePoint

	started atomic.Bool
	stop    chan struct{}
	done    chan struct{}
}

// newPayPriceBook collects the distinct tickers of all feeds. It returns nil when no feed is configured.
func newPayPriceBook(feeds []*PayPriceFeed, refreshS int) *payPriceBook {
	seen := map[string]bool{}
	var srcs []PayPriceSource
	for _, f := range feeds {
		for _, s := range f.Sources {
			if !seen[s.key()] {
				seen[s.key()] = true
				srcs = append(srcs, s)
			}
		}
	}
	if len(srcs) == 0 {
		return nil
	}
	return &payPriceBook{
		sources: srcs,
		client: &http.Client{
			Timeout: payPriceRequestTimeout,
			// SECURITY: no redirects, so a ticker answer can never send us to another host (CWE-918, CWE-601).
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		origin: func(ex string) string { return "https://" + payExchanges[ex].host },
		now:    time.Now,
		every:  time.Duration(refreshS) * time.Second,
		points: map[string]payPricePoint{},
		stop:   make(chan struct{}),
		done:   make(chan struct{}),
	}
}

// start reads every ticker once, then again every refresh interval until close.
func (b *payPriceBook) start() {
	if !b.started.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer close(b.done)
		t := time.NewTicker(b.every)
		defer t.Stop()
		for {
			b.refresh()
			select {
			case <-b.stop:
				return
			case <-t.C:
			}
		}
	}()
}

// close stops the refresher and waits for it (at most one refresh round, bounded by the request timeout).
func (b *payPriceBook) close() {
	if !b.started.Load() {
		return
	}
	select {
	case <-b.stop:
		return
	default:
	}
	close(b.stop)
	<-b.done
}

// refresh reads all tickers in parallel; a failed read keeps the previous point, which then ages out.
func (b *payPriceBook) refresh() {
	var wg sync.WaitGroup
	for _, s := range b.sources {
		wg.Add(1)
		go func(s PayPriceSource) {
			defer wg.Done()
			p, reason := b.fetch(s)
			if reason != "" {
				// SECURITY: fixed reason words only; the answer body is never logged (CWE-117, CWE-532).
				log.Printf("pay price read failed exchange=%s pair=%s-%s reason=%s", s.Exchange, s.Base, s.Quote, reason)
				return
			}
			b.mu.Lock()
			b.points[s.key()] = payPricePoint{price: p, at: b.now()}
			b.mu.Unlock()
		}(s)
	}
	wg.Wait()
}

// fetch reads one ticker. It returns the price or a short reason word.
func (b *payPriceBook) fetch(s PayPriceSource) (*big.Rat, string) {
	ex := payExchanges[s.Exchange]
	req, err := http.NewRequest(http.MethodGet, b.origin(s.Exchange)+ex.path(s.Base, s.Quote), nil)
	if err != nil {
		return nil, "request"
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "nexus-gateway-price/1") // generic client name, no operator details
	resp, err := b.client.Do(req)
	if err != nil {
		return nil, "unreachable"
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Sprintf("http_%d", resp.StatusCode)
	}
	// SECURITY: bounded read (CWE-400).
	raw, err := io.ReadAll(io.LimitReader(resp.Body, payPriceAnswerLimit+1))
	if err != nil || len(raw) > payPriceAnswerLimit {
		return nil, "too_large"
	}
	t, err := ex.parse(raw)
	if err != nil {
		return nil, "bad_answer"
	}
	p, ok := tickerPrice(t)
	if !ok {
		return nil, "bad_price"
	}
	return p, ""
}

// payRates is a dated copy of every price the book holds at one moment (OMS-N1). All options of a quote are converted
// from the same payRates, so a refresh that lands in the middle of a quote cannot mix old and new rates in it.
type payRates struct {
	taken  time.Time
	points map[string]payPricePoint
}

// payRate is one conversion rate and the moment it stands for.
type payRate struct {
	usd     *big.Rat  // exact USD price of one whole token
	sources int       // how many fresh exchange answers it is the median of
	asOf    time.Time // when the OLDEST of those answers was read: the rate is no newer than this
}

// snapshot copies the book's prices. The *big.Rat values are never changed after they are stored, so sharing them is
// safe.
func (b *payPriceBook) snapshot() payRates {
	b.mu.RLock()
	defer b.mu.RUnlock()
	r := payRates{taken: b.now(), points: make(map[string]payPricePoint, len(b.points))}
	for k, p := range b.points {
		r.points[k] = p
	}
	return r
}

// usd is the USD price of one whole token for a feed: the median of the snapshot's fresh answers, or an error when
// fewer than min_sources are fresh or they disagree by more than max_spread_bps (fail closed).
func (r payRates) usd(f *PayPriceFeed) (payRate, error) {
	cutoff := r.taken.Add(-time.Duration(f.MaxAgeS) * time.Second)
	var ps []*big.Rat
	var asOf time.Time
	for _, s := range f.Sources {
		if p, ok := r.points[s.key()]; ok && !p.at.Before(cutoff) {
			ps = append(ps, p.price)
			if asOf.IsZero() || p.at.Before(asOf) {
				asOf = p.at
			}
		}
	}
	if len(ps) < f.MinSources {
		return payRate{}, fmt.Errorf("%d fresh prices, %d needed", len(ps), f.MinSources)
	}
	sort.Slice(ps, func(i, j int) bool { return ps[i].Cmp(ps[j]) < 0 })
	med := new(big.Rat).Set(ps[len(ps)/2])
	if len(ps)%2 == 0 {
		med.Add(ps[len(ps)/2-1], ps[len(ps)/2])
		med.Quo(med, big.NewRat(2, 1))
	}
	// SECURITY: refuse when sources disagree (one manipulated or broken exchange, or a de-pegged quote coin).
	spread := new(big.Rat).Sub(ps[len(ps)-1], ps[0])
	spread.Quo(spread, med)
	if spread.Cmp(big.NewRat(int64(f.MaxSpreadBPS), 10000)) > 0 {
		return payRate{}, errors.New("prices disagree")
	}
	return payRate{usd: med, sources: len(ps), asOf: asOf}, nil
}

// payAtomicFromUSD converts micro-USD to atomic units of a token priced at usdPerToken, rounding up so the payee
// never receives less than the USD price. maxBits is 64 for Solana (u64 amounts) and 256 for EVM (uint256).
func payAtomicFromUSD(microUSD uint64, decimals int, usdPerToken *big.Rat, maxBits int) (string, bool) {
	if usdPerToken == nil || usdPerToken.Sign() <= 0 || microUSD == 0 {
		return "", false
	}
	num := new(big.Int).Mul(new(big.Int).SetUint64(microUSD), new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(decimals)), nil))
	// atomic = microUSD * 10^decimals / (usdPerToken * 10^6) = num * den(p) / (num(p) * 10^6)
	n := new(big.Int).Mul(num, usdPerToken.Denom())
	d := new(big.Int).Mul(usdPerToken.Num(), big.NewInt(1_000_000))
	q, r := new(big.Int).QuoRem(n, d, new(big.Int))
	if r.Sign() != 0 {
		q.Add(q, big.NewInt(1))
	}
	if q.Sign() <= 0 || q.BitLen() > maxBits {
		return "", false
	}
	return q.String(), true
}
