package gateway

// credits.go -- the contribution ledger and in-network credits (rank 9c of the roadmap; design
// docs/public-network.md section 6; feature page docs/features/contributor-credits.md).
//
// Purpose: people who run nodes for a public network should be able to use it. The owner decided (2026-11-23):
// credits with no money. A node's approval names its contributor's API key; tokens the node serves for users are
// counted in the ledger and become credits after a holding period, and only if the node passed the gateway's checks
// in that time. Credits are spendable only on tokens of this gateway: they let the contributor's key go past its
// monthly cap.
//
//	request served by an approved node with contributor_key K   pending += tokens (bounded, see creditTokens)
//	GATEWAY_CREDITS_HOLD_DAYS later (default 7)                  pending -> balance of K
//	a strike or reputation quarantine of that node meanwhile    its pending credits are voided
//	K's request beyond its monthly cap                          the tokens over the cap are taken from the balance;
//	                                                            with no balance left the cap applies (429)
//
// Inputs / trust boundaries: the token counts come from the node's answer (untrusted), so they are capped by what
// the gateway itself knows of the request (creditTokens, CWE-20). The contributor key is an admin's choice in the
// approval. The ledger file (GATEWAY_CREDITS_FILE) is operator-controlled local state.
//
// Security controls:
//   - "No reward without a record" (design 5): credits wait out a holding period and are voided by a failed check,
//     so a short-lived fake node earns nothing; credits need reputation (config check), so work is audited.
//   - CWE-20: credited tokens per request are bounded by the request's own output budget and prompt size; numbers
//     from a node never become credits unchecked. Tokens a NEXUS node saved by packing the prompt earn only when the
//     operator opts in (GATEWAY_CREDITS_NEXUS_SAVED, owner decision 2026-12-12), only from NEXUS nodes, and inside
//     the same per-request prompt ceiling (nexusSavedCredit), so the option never raises what one request can earn.
//   - CWE-400 / CWE-770: at most maxContributors records and maxPendingCredits pending entries each (the newest
//     entry absorbs the excess, which only delays it); file read capped at maxCreditsFileBytes.
//   - CWE-636: an unreadable or invalid ledger file stops start-up; written atomically and owner-only (CWE-367,
//     CWE-732). With GATEWAY_REDIS_URL the ledger lives in Redis and every change is one optimistic transaction
//     (credits_shared.go, PRC-B-32), so replicas share one balance and it cannot be spent once per replica (CWE-362).
//   - CWE-359: a key sees only its own credits (/v1/usage); admins see all (/v1/admin/usage).
//   - No money: there is no payout path, so no payment data is handled (design 6).
//
// Dependencies: Go standard library only.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"os"
	"regexp"
	"sort"
	"sync"
	"time"
)

const (
	maxContributors     = 10000
	maxPendingCredits   = 1000
	maxCreditsFileBytes = 16 << 20
	// defaultCreditOutput is the output budget assumed when a request sets no num_predict (the gateway's own default
	// for streams is 512; this is generous on purpose, it only bounds a node's claim).
	defaultCreditOutput = 2048
	maxCreditOutput     = 32768
	// maxChargedMonths is how many months of charged overage a record keeps.
	maxChargedMonths = 3
)

// contributorKeyRe is the allow-list for a contributor key id in an approval (CWE-20).
var contributorKeyRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// termsVersionRe is the allow-list for a contributor terms version (GATEWAY_CONTRIBUTOR_TERMS_VERSION, approvals).
var termsVersionRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,32}$`)

// pendingCredit is tokens a node served that are waiting out the holding period.
type pendingCredit struct {
	Node   string `json:"node"`
	Tokens int64  `json:"tokens"`
	At     int64  `json:"at"` // Unix seconds of the newest work in this entry
}

// contribRecord is one contributor key's ledger.
type contribRecord struct {
	Months  map[string]*contribMonth `json:"months"` // served work by month (MonthKey)
	Pending []pendingCredit          `json:"pending"`
	Balance int64                    `json:"balance"`         // earned and not spent
	Earned  int64                    `json:"earned"`          // all time
	Spent   int64                    `json:"spent"`           // all time
	Voided  int64                    `json:"voided"`          // all time
	Bonus   int64                    `json:"bonus,omitempty"` // all time, P11-8 solved-run bonus granted (pending or not)
	// NexusSaved is all-time tokens credited for prompt tokens a NEXUS node saved by packing
	// (GATEWAY_CREDITS_NEXUS_SAVED), pending or not; kept apart so the contributor and admins see what it added.
	NexusSaved int64 `json:"nexus_saved,omitempty"`
	// Bench is all-time tokens credited for benchmark shards the gateway confirmed (GATEWAY_BENCH_CREDIT_TOKENS,
	// bench_credits.go, NBS-18), pending or not; kept apart from Bonus so each source stays visible.
	Bench int64 `json:"bench,omitempty"`
	// Train is all-time tokens this key was paid by requesters whose LoRA jobs it trained (train_credits.go, LTS-6),
	// pending or not. They come out of the requester's balance, so nothing is created.
	Train   int64            `json:"train,omitempty"`
	Charged map[string]int64 `json:"charged"` // overage already taken from the balance, by month
}

type contribMonth struct {
	Tokens   int64 `json:"tokens"`
	Requests int64 `json:"requests"`
}

// creditLedger holds every contributor's record.
type creditLedger struct {
	mu      sync.Mutex
	saveMu  sync.Mutex // one writer of the file at a time, so an older copy never lands on a newer one (CWE-362)
	holdSec int64
	file    string
	recs    map[string]*contribRecord
	dirty   bool
	now     func() time.Time
	// sh is the shared state when the ledger lives in Redis (GATEWAY_REDIS_URL, credits_shared.go, PRC-B-32); nil =
	// this process's memory (and GATEWAY_CREDITS_FILE).
	sh *SharedState
}

func newCreditLedger(holdDays float64, file string) *creditLedger {
	return &creditLedger{holdSec: int64(holdDays * 86400), file: file, recs: map[string]*contribRecord{}, now: time.Now}
}

// recLocked returns key's record, adding one when there is room. Caller holds l.mu.
func (l *creditLedger) recLocked(key string) *contribRecord {
	if r := l.recs[key]; r != nil {
		return r
	}
	if len(l.recs) >= maxContributors {
		return nil
	}
	r := &contribRecord{Months: map[string]*contribMonth{}, Charged: map[string]int64{}}
	l.recs[key] = r
	return r
}

// matureLocked moves r's pending credits older than the holding period into its balance. Caller holds l.mu.
func (l *creditLedger) matureLocked(r *contribRecord, now int64) {
	keep := r.Pending[:0]
	for _, p := range r.Pending {
		if now-p.At >= l.holdSec {
			r.Balance += p.Tokens
			r.Earned += p.Tokens
			l.dirty = true
		} else {
			keep = append(keep, p)
		}
	}
	r.Pending = keep
}

// served records tokens node served for contributor key.
func (l *creditLedger) served(key, node string, tokens int64) { l.servedSaved(key, node, tokens, 0) }

// servedSaved is served plus saved tokens: prompt tokens a NEXUS node saved by packing (GATEWAY_CREDITS_NEXUS_SAVED,
// already bounded by nexusSavedCredit). Both wait out the same holding period in one pending entry and are voided
// together by a strike; only tokens count as served work in the monthly record, saved adds to NexusSaved. Negative
// values count as 0 (CWE-20).
func (l *creditLedger) servedSaved(key, node string, tokens, saved int64) {
	tokens, saved = max(tokens, 0), max(saved, 0)
	if tokens+saved <= 0 || !contributorKeyRe.MatchString(key) {
		return
	}
	l.update(key, true, []string{node}, func(r *contribRecord, now int64) {
		l.matureLocked(r, now)
		mk := MonthKey()
		m := r.Months[mk]
		if m == nil {
			m = &contribMonth{}
			r.Months[mk] = m
			for len(r.Months) > 12 { // a year of served work per record (CWE-770)
				delete(r.Months, oldestKey(r.Months))
			}
		}
		m.Tokens += tokens
		m.Requests++
		r.NexusSaved += saved
		l.addPendingLocked(r, node, tokens+saved, now)
	})
}

// bonus adds tokens of P11-8 solved-run bonus (run_bonus.go) for work node did as pending credit of contributor key.
// Unlike served it does not count as served work in the monthly record; it waits out the same holding period and is
// voided by a strike against node like any pending credit.
func (l *creditLedger) bonus(key, node string, tokens int64) {
	if tokens <= 0 || !contributorKeyRe.MatchString(key) {
		return
	}
	l.update(key, true, []string{node}, func(r *contribRecord, now int64) {
		l.matureLocked(r, now)
		r.Bonus += tokens
		l.addPendingLocked(r, node, tokens, now)
	})
}

// benchWork adds tokens of pending credit for benchmark work node (a "bench:<key>" pseudo node) did for key: a shard
// the gateway confirmed (bench_credits.go). Like bonus it is not served work in the monthly record; it waits out the
// holding period and a strike voids it. Non-positive amounts and keys outside the allow-list do nothing (CWE-20).
func (l *creditLedger) benchWork(key, node string, tokens int64) {
	if tokens <= 0 || !contributorKeyRe.MatchString(key) {
		return
	}
	l.update(key, true, []string{node}, func(r *contribRecord, now int64) {
		l.matureLocked(r, now)
		r.Bench += tokens
		l.addPendingLocked(r, node, tokens, now)
	})
}

// training adds tokens of pending credit that a requester paid key for training its LoRA job (train_credits.go), out of
// credits that reserve took before. It reports whether the ledger booked it.
func (l *creditLedger) training(key, node string, tokens int64) bool {
	if tokens <= 0 || !contributorKeyRe.MatchString(key) {
		return false
	}
	return l.update(key, true, []string{node}, func(r *contribRecord, now int64) {
		l.matureLocked(r, now)
		r.Train += tokens
		l.addPendingLocked(r, node, tokens, now)
	})
}

// reserve takes tokens out of key's balance and reports true, or changes nothing and reports false when the balance is
// too small or the ledger cannot be reached.
//
// SECURITY: check and change are one step under the ledger's lock or Redis transaction, so two jobs cannot spend the
// same credits (CWE-362); fail closed (CWE-636).
func (l *creditLedger) reserve(key string, tokens int64) bool {
	if tokens <= 0 {
		return false
	}
	taken := false
	booked := l.update(key, false, nil, func(r *contribRecord, now int64) {
		l.matureLocked(r, now)
		if taken = r.Balance >= tokens; taken { // assigned on every run: a transaction may run fn again
			r.Balance -= tokens
			r.Spent += tokens
			l.dirty = true
		}
	})
	return booked && taken
}

// refund gives tokens that reserve took back to key's balance and reports whether the ledger booked it.
func (l *creditLedger) refund(key string, tokens int64) bool {
	if tokens <= 0 || !contributorKeyRe.MatchString(key) {
		return false
	}
	return l.update(key, true, nil, func(r *contribRecord, now int64) {
		l.matureLocked(r, now)
		r.Balance += tokens
		r.Spent = max(0, r.Spent-tokens)
		l.dirty = true
	})
}

// update runs fn on key's record under the ledger's lock, at the time now. Local mode: the record in memory (created
// when create is set and there is room). Shared mode (GATEWAY_REDIS_URL, credits_shared.go): the record in Redis,
// read and written back in one optimistic transaction, so every replica sees one balance (PRC-B-32, CWE-362); nodes
// are the node names fn may add pending credit for (indexed so a strike finds the record). It reports whether fn ran.
func (l *creditLedger) update(key string, create bool, nodes []string, fn func(r *contribRecord, now int64)) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.sh != nil {
		return l.sharedUpdateLocked(key, create, nodes, fn)
	}
	r := l.recs[key]
	if r == nil && create {
		r = l.recLocked(key)
	}
	if r == nil {
		return false
	}
	fn(r, l.now().Unix())
	return true
}

// addPendingLocked appends tokens node earned as a pending credit of r. Caller holds l.mu.
func (l *creditLedger) addPendingLocked(r *contribRecord, node string, tokens int64, now int64) {
	// SECURITY: bounded pending list (CWE-770). When full, the newest entry of the same node takes the tokens and
	// its time moves forward: the whole entry then waits the full holding period again (never sooner).
	if n := len(r.Pending); n > 0 && (n >= maxPendingCredits || (r.Pending[n-1].Node == node && now-r.Pending[n-1].At < 3600)) {
		r.Pending[n-1].Tokens += tokens
		r.Pending[n-1].At = now
		if r.Pending[n-1].Node != node {
			r.Pending[n-1].Node = "" // several nodes: a strike of any of them voids it
		}
	} else {
		r.Pending = append(r.Pending, pendingCredit{Node: node, Tokens: tokens, At: now})
	}
	l.dirty = true
}

func oldestKey[V any](m map[string]V) string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks[0]
}

// void drops the pending credits node earned for anyone (a strike or quarantine of that node, design 5).
func (l *creditLedger) void(node string) {
	voidFn := func(r *contribRecord, now int64) {
		l.matureLocked(r, now)
		keep := r.Pending[:0]
		for _, p := range r.Pending {
			if p.Node == node || p.Node == "" {
				r.Voided += p.Tokens
				l.dirty = true
				continue
			}
			keep = append(keep, p)
		}
		r.Pending = keep
	}
	if l.sharedOn() {
		// Shared mode: only the records that hold pending credit of this node (the node index, credits_shared.go).
		for _, key := range l.sharedKeysOfNode(node) {
			l.update(key, false, nil, voidFn)
		}
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now().Unix()
	for _, r := range l.recs {
		voidFn(r, now)
	}
}

// cover takes key's overage (tokens used this month above its cap) from its balance, as far as not taken already,
// and reports whether the whole overage is covered with some balance left for the next request.
// SECURITY: in shared mode a Redis error answers false, so the cap applies (fail closed, CWE-636).
func (l *creditLedger) cover(key string, overage int64) bool {
	covered := false
	l.update(key, false, nil, func(r *contribRecord, now int64) {
		l.matureLocked(r, now)
		mk := MonthKey()
		if delta := overage - r.Charged[mk]; delta > 0 {
			take := min(delta, r.Balance)
			if take > 0 {
				r.Balance -= take
				r.Spent += take
				r.Charged[mk] += take
				l.dirty = true
				for len(r.Charged) > maxChargedMonths {
					delete(r.Charged, oldestKey(r.Charged))
				}
			}
		}
		covered = r.Charged[mk] >= overage && r.Balance > 0
	})
	return covered
}

// view is key's credits for /v1/usage, or nil when it has none.
func (l *creditLedger) view(key string) Map {
	l.mu.Lock()
	defer l.mu.Unlock()
	var r *contribRecord
	if l.sh != nil {
		// Shared mode: a copy read from Redis; maturing it here changes only the copy (the next write matures it).
		r = l.sharedGetLocked(key)
	} else {
		r = l.recs[key]
	}
	if r == nil {
		return nil
	}
	l.matureLocked(r, l.now().Unix())
	pending := int64(0)
	for _, p := range r.Pending {
		pending += p.Tokens
	}
	served := Map{}
	if m := r.Months[MonthKey()]; m != nil {
		served = Map{"tokens": m.Tokens, "requests": m.Requests}
	}
	return Map{"balance": r.Balance, "pending": pending, "earned": r.Earned, "spent": r.Spent, "voided": r.Voided, "bonus": r.Bonus,
		"nexus_saved": r.NexusSaved, "bench": r.Bench, "train": r.Train,
		"served_this_month": served, "hold_days": round2(float64(l.holdSec) / 86400)}
}

// creditTokens is how many tokens of one answer may become credits: the node's own counts (untrusted), each capped
// by what the gateway knows of the request (CWE-20): output by the request's num_predict (default
// defaultCreditOutput, at most maxCreditOutput), prompt by twice the gateway's own estimate of the messages.
func creditTokens(body, res Map) int64 {
	if res == nil {
		return 0
	}
	outCap := int64(defaultCreditOutput)
	if o, ok := body["options"].(Map); ok {
		if np := countOf(o["num_predict"]); np > 0 {
			outCap = min(np, maxCreditOutput)
		}
	}
	out := min(countOf(res["eval_count"]), outCap)
	in := min(countOf(res["prompt_eval_count"]), creditPromptCap(body))
	return out + in
}

// creditPromptEstimate is the gateway's own token estimate of the request's messages (never a node's number).
func creditPromptEstimate(body Map) int64 {
	msgs, _ := body["messages"].([]Map)
	return int64(EstimateTokens(msgText(msgs)))
}

// creditPromptCap is the most prompt-side tokens one request may credit: twice the gateway's own estimate plus 64.
func creditPromptCap(body Map) int64 { return 2*creditPromptEstimate(body) + 64 }

// nexusSavedCredit is how many tokens a NEXUS node's prompt packing adds to one answer's credits when
// GATEWAY_CREDITS_NEXUS_SAVED is on (owner decision 2026-12-12). n served body; res is its final answer.
//
// Security: `saved` is untrusted node input (CWE-20). nexusTokensOf has already required whole numbers in range and
// saved <= original. Here only a NEXUS node or a native nexus/ model counts, the same rule as the receipts inspector
// (noteNexus, CWE-345), and saved is capped twice: by the gateway's own estimate of the request's prompt plus 64 (a
// node cannot claim to have saved more than the request held), and by what is left of creditPromptCap after the
// prompt tokens creditTokens already credited. So a request can never earn more with the option on than the most
// it could earn with it off.
func nexusSavedCredit(n *Node, body, res Map) int64 {
	if n == nil || res == nil {
		return 0
	}
	model, _ := body["model"].(string)
	// SECURITY: only NEXUS reports packing; an ordinary node's nexus_tokens field earns nothing (CWE-345).
	if n.ModelEngine != "nexus-proxy" && !isNativeModel(model) {
		return 0
	}
	t := nexusTokensOf(res[nexusTokensField])
	if t == nil {
		return 0
	}
	promptCap := creditPromptCap(body)
	in := min(countOf(res["prompt_eval_count"]), promptCap)
	saved := min(countOf(t["saved"]), creditPromptEstimate(body)+64) // SECURITY: no more than the request held
	return max(0, min(saved, promptCap-in))                          // SECURITY: the per-request ceiling stays
}

// maxCountedTokens is the largest token count read from an answer: every whole number up to it is exact in a JSON
// float64, so nothing is rounded on the way into the ledger (CWE-681).
const maxCountedTokens = int64(1) << 53

// countOf reads a token count as whole tokens: a JSON number (float64, from an HTTP node) or an int (attached nodes'
// answers are built in-process, node_attach.go chatChunk). A fraction is cut off, a count above maxCountedTokens is
// taken as that, and anything else, negative, NaN or infinite is 0 (CWE-20). This is the one place where a float
// becomes a credit amount; after it the ledger works on int64 only (OMS-N1).
func countOf(v any) int64 {
	switch x := v.(type) {
	case float64:
		switch {
		case !(x > 0) || math.IsInf(x, 0):
			return 0
		case x >= float64(maxCountedTokens):
			return maxCountedTokens
		}
		return int64(x)
	case int:
		return min(max(0, int64(x)), maxCountedTokens)
	case int64:
		return min(max(0, x), maxCountedTokens)
	}
	return 0
}

// creditServed books the answer res that node n gave for body to n's contributor, when credits are on and n's
// approval names one. Checks (canaries, duplicates) earn nothing.
func (g *Gateway) creditServed(n *Node, body, res Map, isCheck bool) {
	if isCheck {
		return
	}
	if key := g.contributorOf(n); key != "" {
		var saved int64
		if g.Cfg.CreditsNexusSaved { // opt-in, off by default (owner decision 2026-12-12)
			saved = nexusSavedCredit(n, body, res)
		}
		g.credits.servedSaved(key, n.Name, creditTokens(body, res), saved)
	}
}

// contributorOf is the contributor key named in model node n's approval, or "" when credits are off or n earns none
// (not attached, or no contributor in its approval).
//
// A relayed node (n.relayHome set: attached to another replica of THIS deployment, shared_relay.go) earns too, booked
// here, on the replica that holds the user request (PC-RS-4 finding 2026-12-12: behind a round-robin balancer about
// half the credits were lost). It is booked exactly once: the home replica runs a relayed job straight through
// dispatchOrigin (shared_relay.go serve) and never reaches creditServed, and the home-less dispatch
// (shared_node_failover.go) books only on the dispatching replica the same way. The relay needs Redis, so the ledger
// is the shared one (credits_shared.go, PRC-B-32) and the approval read here is the shared approval. Nodes of a
// foreign gateway (federation members) are not Attached and still earn nothing here.
func (g *Gateway) contributorOf(n *Node) string {
	if g.credits == nil || n == nil || g.attach == nil || g.attach.approvals == nil || !n.Attached {
		return ""
	}
	appr, ok := g.attach.approvalOf(n.attachPeer)
	if !ok {
		return ""
	}
	// PRC-B-31: a node bound to a contributor account earns for that account (contributor_accounts.go).
	// SECURITY: the level the node was routed at, not the one in its approval: a node that joined without the token is
	// public whatever the approval says, and "require" gives an unbound public node nothing (CWE-863).
	return g.contribCreditKey(n.attachPeer, appr, n.Trust())
}

// creditsView is key id's credits for the usage reports, or nil when credits are off or it has none.
func (g *Gateway) creditsView(id string) Map {
	if g.credits == nil {
		return nil
	}
	return g.credits.view(id)
}

// ledgerFile is GATEWAY_CREDITS_FILE.
type ledgerFile struct {
	Version int                       `json:"version"`
	Records map[string]*contribRecord `json:"records"`
}

// load reads the ledger file. Missing = empty; anything else wrong stops start-up (CWE-636).
func (l *creditLedger) load() error {
	if l.file == "" {
		return nil
	}
	f, err := os.Open(l.file)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("cannot open the credits file: %w", err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxCreditsFileBytes+1))
	if err != nil {
		return fmt.Errorf("cannot read the credits file: %w", err)
	}
	if len(b) > maxCreditsFileBytes {
		return errors.New("the credits file is larger than 16 MiB")
	}
	var lf ledgerFile
	if err := json.Unmarshal(b, &lf); err != nil || lf.Version != 1 || len(lf.Records) > maxContributors {
		return errors.New("the credits file is not a valid version 1 ledger")
	}
	for k, r := range lf.Records {
		// SECURITY: every record is checked as the live path would build it (CWE-20).
		if r == nil {
			return errors.New("the credits file holds an invalid record") // checked first: a null record (CWE-476)
		}
		ok := contributorKeyRe.MatchString(k) && r.Balance >= 0 && r.Earned >= 0 && r.Spent >= 0 &&
			r.Voided >= 0 && r.NexusSaved >= 0 && len(r.Pending) <= maxPendingCredits && len(r.Months) <= 12 && len(r.Charged) <= maxChargedMonths
		for _, p := range r.Pending {
			ok = ok && p.Tokens >= 0 && len(p.Node) <= 64
		}
		if !ok {
			return errors.New("the credits file holds an invalid record")
		}
		if r.Months == nil {
			r.Months = map[string]*contribMonth{}
		}
		if r.Charged == nil {
			r.Charged = map[string]int64{}
		}
	}
	l.mu.Lock()
	l.recs = lf.Records
	if l.recs == nil {
		l.recs = map[string]*contribRecord{}
	}
	l.mu.Unlock()
	return nil
}

// save writes the ledger when it changed (the maintenance loop and the training board call it); errors are logged.
func (l *creditLedger) save() {
	if l.file == "" {
		return
	}
	l.saveMu.Lock()
	defer l.saveMu.Unlock()
	l.mu.Lock()
	if !l.dirty {
		l.mu.Unlock()
		return
	}
	b, err := json.Marshal(ledgerFile{Version: 1, Records: l.recs})
	l.dirty = false
	l.mu.Unlock()
	if err == nil {
		err = writeFileAtomic(l.file, b) // SECURITY: atomic, owner-only (CWE-367, CWE-732)
	}
	if err != nil {
		log.Printf("gateway: cannot save the credits file: %v", err)
		l.mu.Lock()
		l.dirty = true
		l.mu.Unlock()
	}
}
