package gateway

// bench_credits_test.go — tests for bench_credits.go (NBS-18 follow-up; CWE-20 config bounds, design 5 "no reward
// without a record"): confirmed shards book GATEWAY_BENCH_CREDIT_TOKENS of pending credit to each confirming provider
// key in the contributor ledger, a strike voids the striker's pending benchmark credit, a restart books nothing
// twice, and the option is refused without credits or verification.

import (
	"testing"
)

func benchCreditsEnv(t *testing.T, tokens int) *attachEnv {
	dir := t.TempDir()
	return creditsEnv(t, func(c *Config) {
		benchVerifyCfg(dir, 1000, 1)(c)
		c.Fabric.BenchCreditTokens = tokens
	})
}

// keyCredits is the "credits" block key sees in its own /v1/usage report (nil when it has none).
func keyCredits(e *env, key string) map[string]any {
	c, _ := e.call("GET", "/v1/usage", key, nil).json["credits"].(map[string]any)
	return c
}

func TestBenchCreditsConfirmedShardsEarnAndStrikesVoid(t *testing.T) {
	e := benchCreditsEnv(t, 500)
	sub, a, bk, c := e.userKey(-1), e.userKey(-1), e.userKey(-1), e.userKey(-1)
	// Case 1: A and B agree -> both earn 500 pending.
	benchSubmit(t, e.env, sub, "gsm8k", 1)
	submitRec(t, e.env, a, benchClaim(t, e.env, a), honest, 200)
	if cr := keyCredits(e.env, a); cr != nil {
		t.Fatalf("an unconfirmed shard earned: %v", cr)
	}
	submitRec(t, e.env, bk, benchClaim(t, e.env, bk), honest, 200)
	for _, k := range []string{a, bk} {
		cr := keyCredits(e.env, k)
		if cr == nil || cr["pending"] != float64(500) || cr["bench"] != float64(500) || cr["balance"] != float64(0) {
			t.Fatalf("confirmed shard credit: %v", cr)
		}
	}
	// Case 2: B lies on the next job, C breaks the tie for A; B's strike voids its pending 500.
	benchSubmit(t, e.env, sub, "bbh", 1)
	submitRec(t, e.env, a, benchClaim(t, e.env, a), honest, 200)
	submitRec(t, e.env, bk, benchClaim(t, e.env, bk), liar, 200)
	submitRec(t, e.env, c, benchClaim(t, e.env, c), honest, 200)
	if cr := keyCredits(e.env, a); cr["pending"] != float64(1000) {
		t.Fatalf("A after two confirmed shards: %v", cr)
	}
	if cr := keyCredits(e.env, c); cr["pending"] != float64(500) {
		t.Fatalf("tie-breaker: %v", cr)
	}
	if cr := keyCredits(e.env, bk); cr["pending"] != float64(0) || cr["voided"] != float64(500) {
		t.Fatalf("struck key must lose its pending benchmark credit: %v", cr)
	}
	// Restart: verdicts replay from the queue file and must not book again.
	restartBench(e.env)
	if v := e.call("GET", "/v1/bench/providers/me", a, nil); v.status != 200 {
		t.Fatalf("after restart: %d %s", v.status, v.text)
	}
	if cr := keyCredits(e.env, a); cr["pending"] != float64(1000) || cr["bench"] != float64(1000) {
		t.Fatalf("replay booked twice: %v", cr)
	}
}

func TestBenchCreditsOffByDefaultAndConfig(t *testing.T) {
	e := benchCreditsEnv(t, 0)
	sub, a, bk := e.userKey(-1), e.userKey(-1), e.userKey(-1)
	benchSubmit(t, e.env, sub, "gsm8k", 1)
	submitRec(t, e.env, a, benchClaim(t, e.env, a), honest, 200)
	submitRec(t, e.env, bk, benchClaim(t, e.env, bk), honest, 200)
	if cr := keyCredits(e.env, a); cr != nil {
		t.Fatalf("credits booked with GATEWAY_BENCH_CREDIT_TOKENS=0: %v", cr)
	}
	for name, mod := range map[string]func(*Config){
		"negative": func(c *Config) { c.Fabric.BenchCreditTokens = -1 },
		"too many": func(c *Config) { c.Fabric.BenchCreditTokens = maxBenchCreditTokens + 1 },
		"no credits": func(c *Config) {
			c.Fabric.BenchCreditTokens, c.Fabric.Bench, c.Fabric.BenchVerifyPermille = 5, "on", 1000
		},
		"no verification": func(c *Config) { c.Fabric.BenchCreditTokens, c.Fabric.Bench, c.Credits = 5, "on", true },
		"bench off":       func(c *Config) { c.Fabric.BenchCreditTokens, c.Fabric.BenchVerifyPermille, c.Credits = 5, 1000, true },
	} {
		c := DefaultConfig()
		c.AdminKey, c.EnrollToken, c.SigningKey = adminKey, enroll, signKey
		c.NodeRequireApproval, c.Reputation, c.NodeListen = true, true, "127.0.0.1:0"
		c.Fabric.BenchResultsDir = t.TempDir()
		mod(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
