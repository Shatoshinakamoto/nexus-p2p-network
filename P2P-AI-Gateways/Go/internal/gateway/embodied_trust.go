package gateway

// embodied_trust.go -- trust signals for remote hands on the embodied P2P-AI network (rows ENW-13 receipt-backed
// reputation, ENW-5 witnessed done and ENW-15 physical rehearsal in docs/roadmap/EMBODIED-NETWORK-PLAN.md; feature page
// docs/features/embodied-trust.md). Part of GATEWAY_EMBODIED_HANDS=on (embodied_hands.go); nothing here runs when
// remote hands are off.
//
//	both:      POST /v1/embodied/hands/tasks/{id}/logged   {sth: {sth, sig, log_key}, index, proof: [hex...]}
//	requester: POST /v1/embodied/hands/tasks/{id}/dispute  {reason: not_done|wrong_result|damage|other}
//	requester: POST /v1/embodied/hands/tasks/{id}/witness  {witness: hp_..., criterion: {kind, url, value}}
//	witness:   GET  /v1/embodied/hands/{hp}/witness                     pending checks for this witness provider
//	witness:   POST /v1/embodied/hands/{hp}/witness/{id}   {verdict: confirmed|rejected, sig}
//	anyone:    GET  /v1/embodied/reputation/{node key hex}              also inside every /v1/embodied/bodies entry
//
// Reputation (ENW-13) counts only what others can check: a finished task is "good" when its receipt digest is proven
// to be in the receipt transparency log (EMB-46, inclusion proof against a tree head signed by a pinned log key,
// GATEWAY_EMBODIED_RECEIPT_LOG_KEYS), the requester did not dispute it, and no witness rejected it. Score = Wilson
// lower bound of good / (done + failed). Self-reports alone never raise the score.
//
// Witnesses (ENW-5): the requester names a second provider that offers witnessing (advert witness=true) and a
// done-criterion a second machine can check by itself (embodiedwitness: url_sha256 | page_contains). The witness's
// node signs its verdict over task + receipt + criterion; the gateway verifies the signature against the witness's
// registered node key and stores the co-signature next to the receipt, where anyone can re-check it.
//
// Rehearsal (ENW-15): a "done" report for a physical capability (robot.move) must name a passing simulator run
// (sim, run digest, result); without one the gateway refuses the report, so a physical "done" always carries the
// rehearsal that preceded the real move. The providing node's helper refuses to move a device without it.
//
// Trust boundaries: proofs, verdicts, criteria and rehearsal records are untrusted input; only the pinned log keys
// (owner configuration) and Ed25519 signatures turn them into facts.
//
// Security controls: deny by default, only the task's requester or provider owner may attach proofs and only the
// requester may dispute or ask a witness (CWE-639, NIST AC-3); a receipt counts for one task, refused already at
// the report (CWE-294);
// witnesses must be independent of the provider and the
// requester (different key and node, CWE-284 collusion limit); Ed25519 domain-separated signatures and RFC 9162 proofs
// (CWE-347, NIST AU-10); fixed words and strict grammars only (CWE-20, CWE-117); bounded lists: 3 witnesses per task,
// 512 outcomes per node, 4,096 nodes (CWE-400, CWE-770); audit lines carry ids and words only (NIST AU-3, CWE-532).
//
// Dependencies: Go standard library; node module packages receiptlog (log verifier) and embodiedwitness (statements).

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedwitness"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/receiptlog"
)

const (
	trustMaxWitnesses  = 3
	trustOutcomesNode  = 512
	trustMaxNodes      = 4096
	trustDisputeWindow = 7 * 24 * time.Hour
	trustAskTTL        = 24 * time.Hour
	trustMaxLogKeys    = 8
)

var (
	handsTaskTrustRe  = regexp.MustCompile(`^/v1/embodied/hands/tasks/(ht_[0-9a-f]{16})/(logged|dispute|witness)$`)
	handsWitnessRe    = regexp.MustCompile(`^/v1/embodied/hands/(hp_[0-9a-f]{16})/witness(?:/(ht_[0-9a-f]{16}))?$`)
	handsReputationRe = regexp.MustCompile(`^/v1/embodied/reputation/([0-9a-f]{64})$`)
	trustDisputeWords = map[string]bool{"not_done": true, "wrong_result": true, "damage": true, "other": true}
)

// handsTrust is the trust state of one task.
type handsTrust struct {
	Logged     bool
	LogSize    uint64
	Disputed   string
	Rehearsal  *embodiedwitness.Rehearsal
	Ask        *witnessAsk
	Witnesses  []witnessRecord
	outcome    *repOutcome
	askedNodes map[string]bool
}

type witnessAsk struct {
	Witness, NodeKey string
	Criterion        embodiedwitness.Criterion
	Created          time.Time
}

type witnessRecord struct {
	NodeKey, Verdict, Sig string
	Criterion             embodiedwitness.Criterion
}

// repOutcome is one finished task in a node's reputation book.
type repOutcome struct {
	Done, Logged, Disputed bool
	WitOK, WitNo           int
	At                     time.Time
	Receipt                string // the receipt digest a done task reported ("" if none); Logged says if it is proven
	// gone is set when the outcome has left the bounded book. Its task may still exist and attach a proof later;
	// that must not put the receipt back into embodiedHands.receipts, where nothing would ever remove it (CWE-770).
	gone bool
}

// parseReceiptLogKeys turns GATEWAY_EMBODIED_RECEIPT_LOG_KEYS into a list. Empty = nil (no proof can be attached, so
// no task ever counts as good: reputation stays at 0 rather than trusting self-reports).
func parseReceiptLogKeys(raw string) ([]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	var out []string
	for _, k := range strings.Split(raw, ",") {
		k = strings.ToLower(strings.TrimSpace(k))
		if !commonsHex64Re.MatchString(k) {
			return nil, errors.New("GATEWAY_EMBODIED_RECEIPT_LOG_KEYS must list 64-hex Ed25519 public keys, comma-separated")
		}
		out = append(out, k)
	}
	if len(out) > trustMaxLogKeys {
		return nil, errors.New("GATEWAY_EMBODIED_RECEIPT_LOG_KEYS lists more than 8 keys")
	}
	return out, nil
}

// validateEmbodiedTrust is the start-up check (fail closed on a bad setting, NIST CM-6).
func (f FabricConfig) validateEmbodiedTrust() error {
	_, err := parseReceiptLogKeys(f.EmbodiedReceiptLogKeys)
	return err
}

// trustView adds the task's trust state to its JSON view.
func (t *handsTask) trustView(m Map) {
	tr := &t.trust
	if tr.Logged {
		m["logged"], m["log_size"] = true, tr.LogSize
	}
	if tr.Disputed != "" {
		m["disputed"] = tr.Disputed
	}
	if tr.Rehearsal != nil {
		m["rehearsal"] = Map{"sim": tr.Rehearsal.Sim, "run": tr.Rehearsal.Run, "result": tr.Rehearsal.Result}
	}
	if tr.Ask != nil {
		m["witness_pending"] = tr.Ask.Witness
	}
	if len(tr.Witnesses) > 0 {
		ws := make([]Map, 0, len(tr.Witnesses))
		for _, w := range tr.Witnesses {
			ws = append(ws, Map{"node_key": w.NodeKey, "verdict": w.Verdict, "sig": w.Sig,
				"criterion": Map{"kind": w.Criterion.Kind, "url": w.Criterion.URL, "value": w.Criterion.Value}})
		}
		m["witnesses"] = ws
	}
}

// handsRehearsalFrom reads the optional rehearsal of a final report (ENW-15).
func handsRehearsalFrom(v any, capability, status string) (*embodiedwitness.Rehearsal, *apiErr) {
	physicalDone := embodiedwitness.IsPhysical(capability) && status == "done"
	if v == nil {
		if physicalDone {
			// SECURITY: a physical "done" without a rehearsal is refused, so it can never enter reputation (ENW-15).
			return nil, newErr(400, "a physical task's done report must name its simulator rehearsal", "rehearsal_required")
		}
		return nil, nil
	}
	m, isMap := v.(Map)
	if !isMap || len(m) != 3 {
		return nil, newErr(400, "rehearsal must be {sim, run, result}", "invalid_request")
	}
	var r embodiedwitness.Rehearsal
	r.Sim, _ = m["sim"].(string)
	r.Run, _ = m["run"].(string)
	r.Result, _ = m["result"].(string)
	if r.Check() != nil {
		return nil, newErr(400, "rehearsal must be {sim: a-z0-9_.- 1-32, run: 64 hex, result: pass|fail}", "invalid_request")
	}
	if physicalDone && r.Result != "pass" {
		return nil, newErr(400, "a physical task cannot be done after a failed rehearsal", "rehearsal_failed")
	}
	return &r, nil
}

// recordOutcomeLocked adds a finished task to its node's reputation book. Refusals, stops and cancels are not the
// provider's work and are not counted.
func (h *embodiedHands) recordOutcomeLocked(t *handsTask) {
	if (t.Status != "done" && t.Status != "failed") || t.trust.outcome != nil || t.NodeKey == "" {
		return
	}
	if h.rep == nil {
		h.rep = map[string][]*repOutcome{}
	}
	book, known := h.rep[t.NodeKey]
	if !known && len(h.rep) >= trustMaxNodes {
		// SECURITY: bounded book (CWE-770): drop the node whose newest outcome is the oldest.
		var oldK string
		var oldT time.Time
		for k, b := range h.rep {
			if last := b[len(b)-1].At; oldK == "" || last.Before(oldT) {
				oldK, oldT = k, last
			}
		}
		h.forgetReceipts(h.rep[oldK])
		delete(h.rep, oldK)
	}
	o := &repOutcome{Done: t.Status == "done", At: h.now()}
	book = append(book, o)
	if len(book) > trustOutcomesNode {
		h.forgetReceipts(book[:len(book)-trustOutcomesNode])
		book = book[len(book)-trustOutcomesNode:]
	}
	h.rep[t.NodeKey] = book
	t.trust.outcome = o
}

// forgetReceipts drops the counted receipts of outcomes that leave the book (bounded with the book, CWE-770) and
// marks those outcomes as gone, so a late proof cannot count the receipt again for an outcome nobody reads.
func (h *embodiedHands) forgetReceipts(gone []*repOutcome) {
	for _, o := range gone {
		o.gone = true
		// Only the outcome that holds the digest frees it (a digest belongs to at most one outcome at a time).
		if o.Receipt != "" && h.receipts[o.Receipt] == o {
			delete(h.receipts, o.Receipt)
		}
	}
}

// reputationLocked is a node's public reputation: counts and a score, never requester ids.
func (h *embodiedHands) reputationLocked(node string) Map {
	var tasks, done, logged, disputed, witnessed, rejected, good int
	for _, o := range h.rep[node] {
		tasks++
		if !o.Done {
			continue
		}
		done++
		if o.Logged {
			logged++
		}
		if o.Disputed {
			disputed++
		}
		if o.WitOK > 0 {
			witnessed++
		}
		if o.WitNo > 0 {
			rejected++
		}
		if o.Logged && !o.Disputed && o.WitNo == 0 {
			good++
		}
	}
	return Map{"tasks": tasks, "done": done, "logged": logged, "disputed": disputed, "witnessed": witnessed,
		"witness_rejected": rejected, "good": good, "score": wilson(good, tasks)}
}

// handsTrustRoute serves the routes above. done=false means the path is not one of them.
func (g *Gateway) handsTrustRoute(w http.ResponseWriter, r *http.Request, k *APIKey, p, m string) (*apiErr, bool) {
	if sm := handsReputationRe.FindStringSubmatch(p); sm != nil {
		if m != http.MethodGet {
			return newErr(405, "method not allowed", "method_not_allowed"), true
		}
		g.hands.mu.Lock()
		rep := g.hands.reputationLocked(sm[1])
		g.hands.mu.Unlock()
		rep["node_key"] = sm[1]
		return ok(w, rep), true
	}
	if sm := handsTaskTrustRe.FindStringSubmatch(p); sm != nil {
		if m != http.MethodPost {
			return newErr(405, "method not allowed", "method_not_allowed"), true
		}
		switch sm[2] {
		case "logged":
			return g.handsLogged(w, r, k, sm[1]), true
		case "dispute":
			return g.handsDispute(w, r, k, sm[1]), true
		default:
			return g.handsWitnessAsk(w, r, k, sm[1]), true
		}
	}
	if sm := handsWitnessRe.FindStringSubmatch(p); sm != nil {
		switch {
		case sm[2] == "" && m == http.MethodGet:
			return g.handsWitnessPoll(w, k, sm[1]), true
		case sm[2] != "" && m == http.MethodPost:
			return g.handsWitnessVerdict(w, r, k, sm[1], sm[2]), true
		}
		return newErr(405, "method not allowed", "method_not_allowed"), true
	}
	return nil, false
}

// handsLogged attaches a receipt-log inclusion proof to a finished task (ENW-13).
func (g *Gateway) handsLogged(w http.ResponseWriter, r *http.Request, k *APIKey, tid string) *apiErr {
	body, e := g.readBodyLimit(w, r, 16<<10)
	if e != nil {
		return e
	}
	if len(body) != 3 || body["sth"] == nil || body["proof"] == nil {
		return newErr(400, "body must be {sth: {sth, sig, log_key}, index, proof}", "invalid_request")
	}
	idx, okIdx := wholeNumber(body["index"])
	pl, isList := body["proof"].([]any)
	if !okIdx || !isList || len(pl) > 128 {
		return newErr(400, "index must be a whole number and proof a list of at most 128 hex hashes", "invalid_request")
	}
	proof := make([]string, 0, len(pl))
	for _, v := range pl {
		s, isStr := v.(string)
		if !isStr || !commonsHex64Re.MatchString(s) {
			return newErr(400, "proof entries must be 64 hex", "invalid_request")
		}
		proof = append(proof, s)
	}
	doc, err := json.Marshal(body["sth"])
	if err != nil {
		return newErr(400, "bad sth", "invalid_request")
	}
	h := g.hands
	if len(h.logKeys) == 0 {
		return newErr(409, "this gateway pins no receipt log key (GATEWAY_EMBODIED_RECEIPT_LOG_KEYS)", "log_not_configured")
	}
	// SECURITY: tree head signed by a pinned log key, then RFC 9162 inclusion of this task's own receipt digest
	// (CWE-345, CWE-347, NIST AU-10). The digest comes from the task, never from the request.
	sth, err := receiptlog.VerifySTH(doc, h.logKeys)
	if err != nil {
		return newErr(400, "the tree head is malformed or not signed by a pinned log key", "bad_sth")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	t, _, e := g.handsTaskForLocked(k, tid)
	if e != nil {
		return e
	}
	if t.Status != "done" || t.Receipt == "" {
		return newErr(409, "only a done task with a receipt digest can be logged", "not_done")
	}
	dg, _ := hex.DecodeString(t.Receipt)
	if !receiptlog.VerifyInclusion(dg, idx, sth.Size, proof, sth.Root) {
		return newErr(400, "the inclusion proof does not prove this receipt", "bad_proof")
	}
	if !t.trust.Logged {
		// SECURITY: one logged receipt counts for one task, whichever machine names it (CWE-294): without this a
		// provider could report the same logged digest for every task and raise its score.
		if o := h.receipts[t.Receipt]; o != nil && o != t.trust.outcome {
			return newErr(409, "this receipt already counts for another task", "receipt_reused")
		}
		t.trust.Logged, t.trust.LogSize = true, sth.Size
		// The receipt was already taken for this outcome at the report (embodied_hands.go handsReport). It is set
		// again here only for an outcome that is still in the book: one that has left it is read by nobody, and
		// nothing would remove its entry again (CWE-770).
		if o := t.trust.outcome; o != nil && !o.gone {
			o.Logged, o.Receipt = true, t.Receipt
			if h.receipts == nil {
				h.receipts = map[string]*repOutcome{}
			}
			h.receipts[t.Receipt] = o
		}
		log.Printf("embodied trust: task %s receipt proven in log (size %d) by key %s", tid, sth.Size, k.ID)
	}
	return ok(w, t.view())
}

// wholeNumber reads a non-negative whole JSON number below 2^53.
func wholeNumber(v any) (uint64, bool) {
	f, isNum := v.(float64)
	if !isNum || f < 0 || f > 1<<53 || f != float64(uint64(f)) {
		return 0, false
	}
	return uint64(f), true
}

// handsDispute records the requester's dispute of a done task (ENW-13). Once per task, within 7 days.
func (g *Gateway) handsDispute(w http.ResponseWriter, r *http.Request, k *APIKey, tid string) *apiErr {
	body, e := g.readBodyLimit(w, r, 1<<10)
	if e != nil {
		return e
	}
	reason, _ := body["reason"].(string)
	// SECURITY: a menu word, never free text (CWE-20, CWE-117).
	if len(body) != 1 || !trustDisputeWords[reason] {
		return newErr(400, "body must be {reason: not_done|wrong_result|damage|other}", "invalid_request")
	}
	h := g.hands
	h.mu.Lock()
	defer h.mu.Unlock()
	t, isReq, e := g.handsTaskForLocked(k, tid)
	if e != nil || !isReq {
		return newErr(404, "no such task", "not_found")
	}
	switch {
	case t.Status != "done":
		return newErr(409, "only a done task can be disputed", "not_done")
	case t.trust.Disputed != "":
		return newErr(409, "this task is already disputed", "already_disputed")
	case h.now().Sub(t.Updated) > trustDisputeWindow:
		return newErr(409, "disputes close 7 days after the task ended", "dispute_closed")
	}
	t.trust.Disputed = reason
	if t.trust.outcome != nil {
		t.trust.outcome.Disputed = true
	}
	log.Printf("embodied trust: key %s disputed task %s (%s)", k.ID, tid, reason)
	return ok(w, t.view())
}

// handsWitnessAsk asks an independent witness provider to check a done task (ENW-5).
func (g *Gateway) handsWitnessAsk(w http.ResponseWriter, r *http.Request, k *APIKey, tid string) *apiErr {
	body, e := g.readBodyLimit(w, r, 2<<10)
	if e != nil {
		return e
	}
	wid, _ := body["witness"].(string)
	cm, isMap := body["criterion"].(Map)
	if len(body) != 2 || !regexp.MustCompile(`^hp_[0-9a-f]{16}$`).MatchString(wid) || !isMap || len(cm) != 3 {
		return newErr(400, "body must be {witness: hp_..., criterion: {kind, url, value}}", "invalid_request")
	}
	var c embodiedwitness.Criterion
	c.Kind, _ = cm["kind"].(string)
	c.URL, _ = cm["url"].(string)
	c.Value, _ = cm["value"].(string)
	if c.Check() != nil {
		return newErr(400, "criterion must be url_sha256 (64 hex) or page_contains (1-200 chars) on a public https URL", "bad_criterion")
	}
	h := g.hands
	h.mu.Lock()
	defer h.mu.Unlock()
	t, isReq, e := g.handsTaskForLocked(k, tid)
	if e != nil || !isReq {
		return newErr(404, "no such task", "not_found")
	}
	if t.Status != "done" || t.Receipt == "" {
		return newErr(409, "only a done task with a receipt digest can be witnessed", "not_done")
	}
	if t.trust.Ask != nil && h.now().Sub(t.trust.Ask.Created) < trustAskTTL {
		return newErr(409, "a witness check is already pending", "witness_pending")
	}
	if len(t.trust.Witnesses) >= trustMaxWitnesses || len(t.trust.askedNodes) >= trustMaxWitnesses*2 {
		return newErr(409, "at most 3 witnesses per task", "witness_limit")
	}
	wp := h.liveLocked(wid)
	if wp == nil || !wp.Advert.Witness {
		return newErr(404, "no such witness provider", "not_found")
	}
	// SECURITY: independence (CWE-284): not the provider's owner or node, not the requester itself, and each witness
	// node at most once per task.
	if wp.Owner == t.ProvOwner || wp.Owner == k.ID || wp.Advert.NodeKey == t.NodeKey || t.trust.askedNodes[wp.Advert.NodeKey] {
		return newErr(400, "the witness must be independent of the provider and the requester", "not_independent")
	}
	if t.trust.askedNodes == nil {
		t.trust.askedNodes = map[string]bool{}
	}
	t.trust.askedNodes[wp.Advert.NodeKey] = true
	t.trust.Ask = &witnessAsk{Witness: wid, NodeKey: wp.Advert.NodeKey, Criterion: c, Created: h.now()}
	log.Printf("embodied trust: key %s asked witness %s for task %s (%s)", k.ID, wid, tid, c.Kind)
	return ok(w, t.view())
}

// handsWitnessPoll lists pending checks for a witness provider (its owner only).
func (g *Gateway) handsWitnessPoll(w http.ResponseWriter, k *APIKey, hp string) *apiErr {
	h := g.hands
	h.mu.Lock()
	defer h.mu.Unlock()
	h.expireLocked()
	p, e := g.handsOwnedLocked(k, hp)
	if e != nil {
		return e
	}
	p.LastPoll = h.now()
	out := []Map{}
	for _, t := range h.tasks {
		a := t.trust.Ask
		if a == nil || a.Witness != hp {
			continue
		}
		if h.now().Sub(a.Created) >= trustAskTTL {
			t.trust.Ask = nil
			continue
		}
		out = append(out, Map{"task": t.ID, "receipt_digest": t.Receipt, "capability": t.Capability,
			"criterion": Map{"kind": a.Criterion.Kind, "url": a.Criterion.URL, "value": a.Criterion.Value}})
	}
	return ok(w, Map{"object": "list", "data": out})
}

// handsWitnessVerdict stores a witness's signed verdict after checking the signature (ENW-5).
func (g *Gateway) handsWitnessVerdict(w http.ResponseWriter, r *http.Request, k *APIKey, hp, tid string) *apiErr {
	body, e := g.readBodyLimit(w, r, 1<<10)
	if e != nil {
		return e
	}
	verdict, _ := body["verdict"].(string)
	sig, _ := body["sig"].(string)
	if len(body) != 2 || (verdict != embodiedwitness.Confirmed && verdict != embodiedwitness.Rejected) || len(sig) != 128 {
		return newErr(400, "body must be {verdict: confirmed|rejected, sig: 128 hex}", "invalid_request")
	}
	h := g.hands
	h.mu.Lock()
	defer h.mu.Unlock()
	p, e := g.handsOwnedLocked(k, hp)
	if e != nil {
		return e
	}
	t := h.tasks[tid]
	if t == nil || t.trust.Ask == nil || t.trust.Ask.Witness != hp {
		return newErr(404, "no pending check for this witness", "not_found")
	}
	a := t.trust.Ask
	st := embodiedwitness.Statement{Task: tid, Receipt: t.Receipt, Criterion: a.Criterion, Verdict: verdict}
	// SECURITY: the verdict counts only when signed by the witness node key that was asked (CWE-347).
	if p.Advert.NodeKey != a.NodeKey || embodiedwitness.Verify(st, a.NodeKey, sig) != nil {
		return newErr(400, "the verdict signature does not verify with the witness node key", "bad_signature")
	}
	t.trust.Witnesses = append(t.trust.Witnesses, witnessRecord{NodeKey: a.NodeKey, Verdict: verdict, Sig: sig, Criterion: a.Criterion})
	t.trust.Ask = nil
	if o := t.trust.outcome; o != nil {
		if verdict == embodiedwitness.Confirmed {
			o.WitOK++
		} else {
			o.WitNo++
		}
	}
	log.Printf("embodied trust: witness %s %s task %s", hp, verdict, tid)
	return ok(w, t.view())
}
