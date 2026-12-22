package gateway

// bench_credits.go -- NBS-18 follow-up: benchmark work that the gateway CHECKED earns contributor credits.
//
// Security (read first): CWE-20 (the amount is the operator's fixed GATEWAY_BENCH_CREDIT_TOKENS, never a number a
// provider sends), CWE-362 / NIST SC-24 (the ledger's own lock or its Redis transaction books each credit, so replicas
// share one balance), NIST AU-2 (each booking is a log line without secrets). Design rule "no reward without a record"
// (docs/public-network.md section 5): only a provider key whose run of a shard was confirmed by another provider or by
// a reference record earns, the credit waits out GATEWAY_CREDITS_HOLD_DAYS, and a strike voids what is still pending.
//
// Purpose: the benchmark queue (bench_queue.go, bench_verify.go) counts verified shards per provider key, but until
// now that count bought nothing. With GATEWAY_BENCH_CREDIT_TOKENS > 0 every confirmed shard adds that many tokens of
// pending credit to the provider key's record in the contributor ledger (credits.go), the same ledger that served
// chat tokens feed; once mature the credits let the key go past its monthly cap on this gateway. No money.
//
//	verdict verified / corrected / calibration_ok   each confirming provider key K: pending += GATEWAY_BENCH_CREDIT_TOKENS
//	strike against K (lost a tie-break, failed a calibration)   K's pending benchmark credit is voided
//
// Inputs / trust boundaries: the provider key ids come from the gateway's own signed queue log (bench_verify.go
// verdict entries), not from the request. The pending entry is keyed by the pseudo node "bench:<key id>" so a strike
// voids only benchmark credit, never chat credit the same key earned through an approved node.
//
// Replay: verdicts replayed from the queue file at start-up never call these hooks (applyEntry does not), so a
// restart books nothing twice. A verdict whose ledger write fails is lost for credits only (fail closed: no credit).
//
// Dependencies: Go standard library only.

import "log"

// maxBenchCreditTokens bounds GATEWAY_BENCH_CREDIT_TOKENS (CWE-20, CWE-770): one confirmed shard can never earn more
// than this, whatever the operator types.
const maxBenchCreditTokens = 1_000_000

// benchCreditNode is the pseudo node name a benchmark credit is pending under: strikes void it by this name.
func benchCreditNode(key string) string { return "bench:" + key }

// attachBenchCredits wires book b's verdict hooks to the contributor ledger when GATEWAY_BENCH_CREDIT_TOKENS > 0 and
// credits are on. It leaves the hooks nil otherwise (benchmark credits off, the default).
//
// Security: config validation (config.go) already refuses the option without GATEWAY_CREDITS=on and verification on,
// so only checked work can reach the ledger; the check is repeated here so a config built in code fails closed.
func (g *Gateway) attachBenchCredits(b *benchBook) {
	tokens := int64(g.Cfg.Fabric.BenchCreditTokens)
	if b == nil || g.credits == nil || tokens <= 0 || tokens > maxBenchCreditTokens || b.verifyPermille <= 0 {
		return
	}
	ledger := g.credits
	b.onCredit = func(key string) {
		if !contributorKeyRe.MatchString(key) { // SECURITY: the ledger's own key allow-list (CWE-20)
			return
		}
		ledger.benchWork(key, benchCreditNode(key), tokens)
		log.Printf("bench: %d tokens of pending credit for provider key %s (confirmed shard)", tokens, key)
	}
	b.onStrike = func(key string) {
		if !contributorKeyRe.MatchString(key) {
			return
		}
		ledger.void(benchCreditNode(key)) // SECURITY: a strike voids pending benchmark credit (design 5)
	}
}
