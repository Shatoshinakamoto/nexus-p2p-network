package gateway

// exact_money_test.go -- property tests of exact money (OMS-N1): a bonus split always sums to its pool, a million
// ledger movements lose and create nothing, a price never drifts from the exact fraction, one quote uses one dated
// set of rates, and token counts are read without rounding. Fixed seeds: test inputs, not secrets.
// Security: CWE-681, CWE-190, CWE-682, CWE-367 (NIST SI-10, AU-10).

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"math"
	"math/big"
	"math/rand/v2"
	"strings"
	"testing"
	"time"
)

func TestBonusSplitSumsToPool(t *testing.T) {
	r := rand.New(rand.NewPCG(11, 63))
	pcts := []float64{0.1, 0.3, 1, 3.3, 7.77, 10, 12.5, 33.333, 50}
	for i := range 20_000 {
		var ps []*bonusParty
		for k := range 1 + r.IntN(8) {
			w := 1 + r.Int64N(1<<uint(1+r.IntN(39)))
			ps = append(ps, &bonusParty{key: fmt.Sprintf("k%d", r.IntN(4)), node: fmt.Sprintf("n%d", k), tier: r.IntN(4) - 1, weight: w})
		}
		tl := tallyOf(ps...)
		if tl.tokens == 0 {
			tl.tokens = 1 + r.Int64N(maxBonusTokens)
		}
		pct := pcts[i%len(pcts)]
		pool, sum := bonusPool(tl.tokens, pct), int64(0)
		for _, g := range splitBonus(tl, pct) {
			if g.tokens <= 0 {
				t.Fatalf("a grant of %d", g.tokens)
			}
			sum += g.tokens
		}
		if sum != pool {
			t.Fatalf("run %d: split %d of a pool of %d (pct %v, parties %d)", i, sum, pool, pct, len(tl.parties))
		}
	}
	// 0.3 % of 1,000 is 3; in binary floating point 1000*0.3/100 can fall just below a whole number.
	for _, c := range []struct {
		tokens int64
		pct    float64
		want   int64
	}{{1000, 0.3, 3}, {700, 1.1, 7}, {1 << 40, 50, 1 << 39}, {99, 1, 0}, {0, 10, 0}} {
		if got := bonusPool(c.tokens, c.pct); got != c.want {
			t.Errorf("bonusPool(%d, %v) = %d, want %d", c.tokens, c.pct, got, c.want)
		}
	}
}

// Every token that entered the ledger is in exactly one place: spendable, waiting, spent or voided.
func TestLedgerConservesAMillionMovements(t *testing.T) {
	l, now := ledgerAt(1, "")
	r := rand.New(rand.NewPCG(5, 8))
	keys := []string{"a", "b", "c", "d"}
	in, overage := map[string]int64{}, map[string]int64{} // overage: tokens over the monthly cap so far, as server.go passes it
	check := func(at int) {
		t.Helper()
		for _, k := range keys {
			v := l.view(k)
			if v == nil {
				continue
			}
			n := func(f string) int64 { return v[f].(int64) }
			if n("balance")+n("pending")+n("spent")+n("voided") != in[k] {
				t.Fatalf("after %d movements key %s holds %v, %d went in", at, k, v, in[k])
			}
			if n("spent") > overage[k] || n("balance") < 0 {
				t.Fatalf("after %d movements key %s paid %d for an overage of %d: %v", at, k, n("spent"), overage[k], v)
			}
		}
	}
	const movements = 1_000_000
	for i := range movements {
		k := keys[r.IntN(len(keys))]
		amount := 1 + r.Int64N(5000)
		switch p := r.IntN(100); {
		case p < 60:
			l.served(k, fmt.Sprintf("n%d", r.IntN(3)), amount)
			in[k] += amount
		case p < 70:
			l.bonus(k, "n0", amount)
			in[k] += amount
		case p < 99:
			overage[k] += amount
			l.cover(k, overage[k])
		default:
			if r.IntN(50) == 0 {
				l.void(fmt.Sprintf("n%d", r.IntN(3)))
			}
			*now = now.Add(time.Duration(r.IntN(7200)) * time.Second)
		}
		if i%100_000 == 0 {
			check(i)
		}
	}
	check(movements)
}

// Prices: rounding is up, by less than one atomic unit per transfer, also after a million transfers.
func TestPriceConversionHasNoDrift(t *testing.T) {
	rate, _ := new(big.Rat).SetString("148.7312345")
	r := rand.New(rand.NewPCG(9, 9))
	paid, exact := new(big.Int), new(big.Int) // exact: micro-USD total
	const transfers = 1_000_000
	// SetString on a million amounts is the slow part; amounts repeat, so each distinct one is converted once.
	cache := map[uint64]*big.Int{}
	for range transfers {
		usd := 1 + r.Uint64N(20_000)
		a := cache[usd]
		if a == nil {
			s, ok := payAtomicFromUSD(usd, 9, rate, 64)
			if !ok {
				t.Fatal("refused")
			}
			a, _ = new(big.Int).SetString(s, 10)
			cache[usd] = a
		}
		paid.Add(paid, a)
		exact.Add(exact, new(big.Int).SetUint64(usd))
	}
	// exact atomic = micro-USD * 10^9 / (rate * 10^6)
	want := new(big.Rat).SetInt(exact.Mul(exact, big.NewInt(1000)))
	want.Quo(want, rate)
	over := new(big.Rat).Sub(new(big.Rat).SetInt(paid), want)
	if over.Sign() < 0 || over.Cmp(big.NewRat(transfers, 1)) >= 0 {
		t.Fatalf("the payee is off by %s atomic units over %d transfers", over.FloatString(3), transfers)
	}
}

// SECURITY: a refresh that lands after the snapshot changes nothing in the quote being made (CWE-367), and the rate
// is dated with its oldest answer.
func TestRatesSnapshotIsDatedAndFrozen(t *testing.T) {
	feed := &PayPriceFeed{Sources: []PayPriceSource{{"coinbase", "SOL", "USD"}, {"kraken", "SOL", "USD"}}}
	if err := feed.validate(); err != nil {
		t.Fatal(err)
	}
	b := newPayPriceBook([]*PayPriceFeed{feed}, 30)
	now := time.Now().Truncate(time.Second)
	b.now = func() time.Time { return now }
	old := now.Add(-40 * time.Second)
	b.points[feed.Sources[0].key()] = payPricePoint{price: big.NewRat(150, 1), at: old}
	b.points[feed.Sources[1].key()] = payPricePoint{price: big.NewRat(150, 1), at: now}
	snap := b.snapshot()
	b.points[feed.Sources[0].key()] = payPricePoint{price: big.NewRat(151, 1), at: now}
	b.points[feed.Sources[1].key()] = payPricePoint{price: big.NewRat(151, 1), at: now}
	rate, err := snap.usd(feed)
	if err != nil || rate.usd.Cmp(big.NewRat(150, 1)) != 0 || !rate.asOf.Equal(old) || rate.sources != 2 {
		t.Fatalf("snapshot rate %+v %v", rate, err)
	}
	pq := newTestQuoter(t, func() payQuotesFile {
		p := testPriceList()
		p.Accepts = append(p.Accepts, PayAccept{Chain: "solana", Asset: "So11111111111111111111111111111111111111112", AssetSymbol: "SOL",
			Decimals: 9, PayTo: testSolPayTo, FeePayer: testSolFeePayer, TokenProgram: "spl-token", PriceFeed: feed})
		return p
	}())
	pq.book = b
	q, err := pq.quote("key-1", payQuoteRequest{Model: "qwen2.5:7b", MaxPromptTokens: 1000, MaxCompletionTokens: 500})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range q.Accepts {
		at := a.Extra["ratesAsOf"]
		if (a.Extra["usdPrice"] != "") != (at != "") {
			t.Fatalf("a converted option without its date, or a pegged one with one: %v", a.Extra)
		}
		if at != "" && at != now.UTC().Format(time.RFC3339) {
			t.Fatalf("ratesAsOf %q", at)
		}
	}
}

func TestCountOfReadsWholeTokens(t *testing.T) {
	for _, c := range []struct {
		in   any
		want int64
	}{{12.0, 12}, {12.9, 12}, {-1.0, 0}, {math.NaN(), 0}, {math.Inf(1), 0}, {1e300, maxCountedTokens}, {7, 7}, {-7, 0},
		{int64(math.MaxInt64), maxCountedTokens}, {"9", 0}, {nil, 0}, {float64(1<<53 - 1), 1<<53 - 1}} {
		if got := countOf(c.in); got != c.want {
			t.Errorf("countOf(%v) = %d, want %d", c.in, got, c.want)
		}
	}
}

// SECURITY: keeps floats out of the money path (CWE-681). The functions named here are the only ones in these files
// that may name a float type, with the reason; a new one fails this test and needs a look.
func TestNoFloatInMoneyFiles(t *testing.T) {
	allowed := map[string]string{
		"newCreditLedger": "holding period in days", "countOf": "reads the JSON number, once",
		"bonusPool": "reads the operator's percent as its decimal text", "splitBonus": "passes that percent on",
		"view": "shows the holding period in days",
	}
	jsonReaders := map[string]bool{"pay_served.go": true, "pay_session.go": true, "pay_settle.go": true} // JSON token counts, no amounts
	for _, f := range []string{"credits.go", "credits_shared.go", "run_bonus.go", "dual_ledger.go", "bench_credits.go", "pay_prices.go",
		"pay_quotes.go", "pay_paid.go", "pay_federation.go", "pay_served.go", "pay_session.go", "pay_settle.go"} {
		file, err := parser.ParseFile(token.NewFileSet(), f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range file.Decls {
			name := "a declaration"
			if fn, ok := d.(*ast.FuncDecl); ok {
				name = fn.Name.Name
			}
			ast.Inspect(d, func(n ast.Node) bool {
				if id, ok := n.(*ast.Ident); ok && strings.HasPrefix(id.Name, "float") && allowed[name] == "" && !jsonReaders[f] {
					t.Errorf("%s: %s uses %s", f, name, id.Name)
				}
				return true
			})
		}
	}
}
