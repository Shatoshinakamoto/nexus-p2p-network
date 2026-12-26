package gateway

// run_bonus_test.go — P11-8 tests: the 21:63:16 split, renormalisation when a role is absent, hostile percentages,
// "solved" only with a completed run whose last test passed, the ledger effect, and config validation.

import (
	"math"
	"testing"
	"time"
)

func tallyOf(parties ...*bonusParty) *runTally {
	t := &runTally{parties: map[string]*bonusParty{}, created: time.Now()}
	for _, p := range parties {
		t.addParty(p.key, p.node, p.tier, p.weight)
		if p.tier >= 0 {
			t.tokens += p.weight
		}
	}
	return t
}

func grantsByKey(gs []bonusGrant) map[string]int64 {
	m := map[string]int64{}
	for _, g := range gs {
		m[g.key] += g.tokens
	}
	return m
}

func TestSplitBonusThreeRoles(t *testing.T) {
	// small model 7,500 tokens on tier 0, top tier 2,500 tokens on tier 2, tools node 10 calls; pool 10 % = 1,000.
	tl := tallyOf(&bonusParty{key: "small", node: "a", tier: 0, weight: 7500},
		&bonusParty{key: "apex", node: "b", tier: 2, weight: 2500},
		&bonusParty{key: "tools", node: "c", tier: -1, weight: 10})
	got := grantsByKey(splitBonus(tl, 10))
	want := map[string]int64{"small": 213, "apex": 625, "tools": 162}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("%s: got %d want %d (all %v)", k, got[k], v, got)
		}
	}
}

func TestSplitBonusRenormalisesAndSplitsInsideRoles(t *testing.T) {
	// No tools node and one tier only: every model party is "top tier" and the whole pool follows tokens.
	tl := tallyOf(&bonusParty{key: "k1", node: "a", tier: 1, weight: 3000}, &bonusParty{key: "k2", node: "b", tier: 1, weight: 1000})
	got := grantsByKey(splitBonus(tl, 20)) // pool 800
	if got["k1"] != 600 || got["k2"] != 200 {
		t.Fatalf("got %v", got)
	}
	var sum int64
	for _, v := range got {
		sum += v
	}
	if sum > 800 {
		t.Fatalf("granted %d over the pool", sum)
	}
}

func TestSplitBonusHostileInputs(t *testing.T) {
	tl := tallyOf(&bonusParty{key: "k", node: "a", tier: 0, weight: 100})
	for _, pct := range []float64{0, -1, 51, math.NaN(), math.Inf(1)} {
		if g := splitBonus(tl, pct); g != nil {
			t.Fatalf("pct %v granted %v", pct, g)
		}
	}
	if splitBonus(nil, 10) != nil || splitBonus(tallyOf(), 10) != nil {
		t.Fatal("empty tallies must grant nothing")
	}
	// Saturation: huge weights never overflow.
	big := tallyOf(&bonusParty{key: "k", node: "a", tier: 0, weight: maxBonusTokens})
	big.addParty("k", "a", 0, maxBonusTokens)
	if p := big.parties["k|a|model"]; p.weight != maxBonusTokens {
		t.Fatalf("weight %d not saturated", p.weight)
	}
	// Bounded parties per run.
	many := tallyOf()
	for i := 0; i < maxBonusParties+10; i++ {
		many.addParty("k", string(rune('A'+i%26))+string(rune('a'+i/26)), 0, 1)
	}
	if len(many.parties) != maxBonusParties {
		t.Fatalf("%d parties", len(many.parties))
	}
}

func TestSettleRunBonusOnlyWhenSolved(t *testing.T) {
	g := &Gateway{Cfg: Config{CreditsSolvedBonusPct: 10}, credits: newCreditLedger(1, "")}
	put := func(id string, last int8) {
		runTalliesMu.Lock()
		tl := tallyOf(&bonusParty{key: "kmodel", node: "m1", tier: 0, weight: 1000},
			&bonusParty{key: "ktools", node: "t1", tier: -1, weight: 3})
		tl.lastTest = last
		runTallies[id] = tl
		runTalliesMu.Unlock()
	}
	put("r-fail", -1)
	put("r-none", 0)
	put("r-cancel", 1)
	put("r-ok", 1)
	if g.settleRunBonus("r-fail", true) != 0 || g.settleRunBonus("r-none", true) != 0 || g.settleRunBonus("r-cancel", false) != 0 {
		t.Fatal("unsolved runs must earn no bonus")
	}
	total := g.settleRunBonus("r-ok", true) // pool 100: models 0.625/0.787 = 79.4, tools 0.162/0.787 = 20.6
	if total != 79+21 {                     // OMS-N1: the token lost to rounding goes to the largest remainder, so the pool is paid in full
		t.Fatalf("total %d", total)
	}
	runTalliesMu.Lock()
	left := len(runTallies)
	runTalliesMu.Unlock()
	if left != 0 {
		t.Fatalf("%d tallies left after settling", left)
	}
	v := g.credits.view("ktools")
	if v["bonus"] != int64(21) || v["pending"] != int64(21) || v["balance"] != int64(0) {
		t.Fatalf("tools contributor view %v", v)
	}
	if s := v["served_this_month"].(Map); len(s) != 0 {
		t.Fatalf("a bonus must not count as served work: %v", s)
	}
	// After the hold the bonus becomes balance like any credit.
	g.credits.now = func() time.Time { return time.Now().Add(25 * time.Hour) }
	if v := g.credits.view("kmodel"); v["balance"] != int64(79) || v["pending"] != int64(0) {
		t.Fatalf("matured view %v", v)
	}
}

func TestRunBonusConfig(t *testing.T) {
	for name, mod := range map[string]func(*Config){
		"too high":   func(c *Config) { c.CreditsSolvedBonusPct = 51 },
		"negative":   func(c *Config) { c.CreditsSolvedBonusPct = -1 },
		"nan":        func(c *Config) { c.CreditsSolvedBonusPct = math.NaN() },
		"without on": func(c *Config) { c.CreditsSolvedBonusPct = 10 },
	} {
		c := DefaultConfig()
		c.AdminKey, c.EnrollToken, c.SigningKey = adminKey, enroll, signKey
		mod(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
