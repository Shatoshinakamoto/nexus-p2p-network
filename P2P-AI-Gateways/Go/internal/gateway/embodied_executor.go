package gateway

// File: embodied_executor.go — scored executors for remote hands (ENW-22).
//
// A hands provider may attach to its advert the benchmark card of the model its executor falls back to when a
// replayed skill does not cover a step, and a requester may ask for a minimum benchmark score when it submits a
// task. Why: the ENW-10 study measured that this model decides a large share of success on such steps.
//
// Inputs: the advert's `executor_score` {model, card, results, proof, node_sig} (untrusted, from a provider) and
// the submit body's `min_score` (untrusted, from a requester; same shape as requirements.min_score of a chat
// request, bench_hosts.go). Outputs: a verified card kept with the provider, `executor` in the body directory
// (model tag, model CID and benchmark ids only), and a pass or a fixed refusal word at submit.
//
// Security controls:
//   - Off unless GATEWAY_BENCH_HOSTS=on: an advert with a score, or a submit with min_score, is refused otherwise,
//     never accepted unchecked (CWE-636).
//   - Card, results and proof are verified once at registration with sharepkg (the verifier shared with
//     nexus-engine, CWE-347). The proof must name this hands node id and tag, and node_sig must be the advert's
//     node key over a domain-prefixed text, so a card cannot be copied to, or re-advertised by, another provider
//     (CWE-345, CWE-294).
//   - A hands provider is any key holder, so its own claim is never enough: at least one admitted key
//     (GATEWAY_BENCH_HOST_KEYS) other than the card's must agree, whatever the request says (as NBS-D13 for public
//     nodes).
//   - Bounded: one score per provider, 4 results, 128 KiB (CWE-400, CWE-770). The card's free-text hardware line
//     is never shown or parsed (CWE-20, CWE-359).
//   - Requesters learn a fixed reason word, nothing about other nodes (CWE-200).
//
// What it does not prove: that the executor really calls that model. It is the owner's signed statement, backed by
// someone else's matching measurement of the model; use it to choose between bodies, not as a guarantee.
//
// Dependencies: Go standard library; the node module's sharepkg and embodiedhands (text and size constants).

import (
	"crypto/ed25519"
	"encoding/hex"
	"sort"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedhands"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

// handsExecutor is a provider's verified executor score. It is never changed after it is built.
type handsExecutor struct {
	model   string
	card    *sharepkg.HostCard
	results []*sharepkg.HostResult
}

// parseHandsExecutor verifies the advert's executor_score for the node key nodeKey (64 hex, already checked).
// Any fault is a 400 with the fixed code bad_executor_score: the provider asked to show a score, so a bad one is
// an error, not something to drop silently.
func (g *Gateway) parseHandsExecutor(v any, nodeKey string) (*handsExecutor, *apiErr) {
	bad := func(why string) *apiErr {
		return newErr(400, "executor_score was refused ("+why+"); see docs/features/embodied-hands.md", "bad_executor_score")
	}
	if !g.hostRules().on {
		return nil, newErr(400, "executor_score needs GATEWAY_BENCH_HOSTS=on on this gateway", "min_score_off")
	}
	m, ok := v.(map[string]any)
	if !ok || !fitExactKeys(m, "model", "card", "results", "proof", "node_sig") {
		return nil, bad("bad_format")
	}
	h := sharepkg.HostBundle{}
	h.Model, _ = m["model"].(string)
	h.Card, _ = m["card"].(string)
	h.Proof, _ = m["proof"].(string)
	nodeSig, _ := m["node_sig"].(string)
	rs, _ := m["results"].([]any)
	// SECURITY: the size rules first, before any signature work (CWE-400).
	if len(rs) == 0 || len(rs) > embodiedhands.MaxExecutorResults {
		return nil, bad("too_many_results")
	}
	size := len(h.Card)
	for _, r := range rs {
		s, isStr := r.(string)
		if !isStr {
			return nil, bad("bad_format")
		}
		size += len(s)
		h.Results = append(h.Results, s)
	}
	if size > embodiedhands.MaxExecutorBundleBytes {
		return nil, bad("too_big")
	}
	// SECURITY: card, results and proof are checked for THIS hands node and tag (CWE-345, CWE-347).
	card, results, err := h.Verify(embodiedhands.HandsNodeID(nodeKey), sharepkg.PolicyFromEnv())
	if err != nil {
		return nil, bad(safeWord(err.Error()))
	}
	// SECURITY: the advert's node key itself signed for this card, so a bundle seen elsewhere cannot be
	// advertised by a provider that does not hold that key (CWE-294).
	pub, _ := hex.DecodeString(nodeKey)
	sig, err := hex.DecodeString(nodeSig)
	if err != nil || len(sig) != ed25519.SignatureSize || len(pub) != ed25519.PublicKeySize ||
		!ed25519.Verify(pub, embodiedhands.ExecutorSigText(nodeKey, h.Model, sharepkg.CIDOf([]byte(h.Card))), sig) {
		return nil, bad("bad_node_sig")
	}
	if len(results) == 0 {
		return nil, bad("no_result")
	}
	return &handsExecutor{model: h.Model, card: card, results: results}, nil
}

// safeWord keeps a verifier's refusal code only when it is a short fixed word, so nothing a provider sent is
// echoed (CWE-117, CWE-209).
func safeWord(s string) string {
	if handsErrWordRe.MatchString(s) {
		return s
	}
	return "refused"
}

// view is what the body directory shows of an executor score: the tag, the model CID and the benchmark ids.
func (x *handsExecutor) view() Map {
	seen := map[string]bool{}
	ids := []string{}
	for _, r := range x.results {
		if !seen[r.Benchmark] {
			seen[r.Benchmark] = true
			ids = append(ids, r.Benchmark)
		}
	}
	sort.Strings(ids)
	return Map{"model": x.model, "model_cid": x.card.ModelCID, "benchmarks": ids}
}

// handsScoreCheck judges executor x against floor f. why is "" when it passes, else a fixed reason word
// (no_card, other_model, or a sharepkg.CheckHost code such as below_minimum or not_confirmed).
//
// It reads the node registry and the benchmark queue, so it must be called WITHOUT the hands lock held.
func (g *Gateway) handsScoreCheck(x *handsExecutor, f *scoreFloor) (met *sharepkg.HostMet, why string) {
	if x == nil {
		return nil, "no_card"
	}
	if f.modelCID != "" && f.modelCID != x.card.ModelCID {
		return nil, "other_model"
	}
	// The provider's own results plus every verified result this gateway knows for the same model (other nodes,
	// trusted federation members, its own benchmark queue): the confirming measurement must come from those.
	pool := append([]*sharepkg.HostResult{}, x.results...)
	have := map[string]bool{}
	for _, r := range pool {
		have[r.CID] = true
	}
	for _, r := range g.benchHostResults(x.card.ModelCID) {
		if !have[r.CID] {
			have[r.CID] = true
			pool = append(pool, r)
		}
	}
	req := f.MinScore
	req.Admitted = g.hostRules().keys
	// SECURITY: a provider's own word is never enough (CWE-345).
	req.ConfirmPeers = max(req.ConfirmPeers, 1)
	met, err := sharepkg.CheckHost(x.card, pool, req, time.Now().Unix())
	if err != nil {
		return nil, safeWord(err.Error())
	}
	return met, ""
}
