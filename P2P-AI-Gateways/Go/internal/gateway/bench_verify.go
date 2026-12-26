package gateway

// bench_verify.go — NBS-18 (nexus-engine docs/roadmap/NETWORK-BENCHMARK-SCORING-PLAN.md section 8.4, this repo's
// docs/roadmap/NETWORK-BENCHMARK-SCORING.md): making benchmark results hard to fake.
//
//   - Redundancy sampling: with GATEWAY_BENCH_VERIFY_PERMILLE > 0, each submitted primary shard is picked with that
//     probability (crypto/rand) for a re-run by a second provider. The re-run is an ordinary-looking shard (same
//     suite, same item slice, not told it is a re-run) that never goes to a provider who already ran that shard.
//   - Tolerance check: two runs of the same test are compared item by item (`item_scores_micro`); they agree when at
//     least GATEWAY_BENCH_VERIFY_TOLERANCE permille of the item scores are equal (plan: greedy text must give the same
//     answer on at least 95 % of items).
//   - Same test: model, benchmark and its version, item data, settings and number of items are equal
//     (sharepkg.BenchSameTest, the rule the peer network uses too). A run with another seed or another version of the
//     runner may honestly get other answers, so it is no evidence for or against the first one. Checks therefore go to
//     providers with the settings of the first run, as far as they are known (otherTest).
//   - Third run: when the check does not agree, a third provider runs the shard. The two runs of the three that agree
//     decide which record stands and are credited; the odd one out gets a reputation strike if it ran the same test.
//     If no two agree, the shard is `needs_attention` (kept, never dropped).
//   - Calibration jobs: a full admin queues a job with a reference record of known results (POST
//     /v1/bench/calibrations). Providers cannot tell it apart; a run of the same test that does not agree with the
//     reference is a strike.
//   - Strikes and credits: GATEWAY_BENCH_MAX_STRIKES strikes quarantine a provider key (claims answer 403) until a
//     full admin reinstates it; each provider earns one verified-shard credit per shard whose result was confirmed by
//     another provider or by a calibration reference. Every decision is a signed line in the queue log, so strikes
//     and credits survive restarts and can be audited (NIST AU-10).
//
// Routes: GET /v1/bench/providers/me (own standing), GET /v1/bench/providers (full admin), POST
// /v1/bench/providers/{key}/reinstate (full admin), POST /v1/bench/calibrations (full admin).
//
// Trust boundaries and controls: a job that is checked takes only records that verify and name its model and benchmark
// (storeResult in bench_queue.go; CWE-347, CWE-345). They are read back only from the content-addressed results folder
// by the digest in the signed log and re-hashed and verified before use (CWE-345, CWE-22), with a size cap (CWE-400);
// draws use crypto/rand (CWE-330); admin routes need a full admin key (CWE-285); logs carry key ids, job ids and counts
// only (CWE-532).
//
// Dependencies: Go standard library and this repository's sharepkg (record verifier and the shared comparison rules).

import (
	"encoding/base64"
	"errors"
	"log"
	"net/http"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

const (
	// benchOtherTestWait is how long a shard waits for a provider whose settings fit before anyone may run it.
	benchOtherTestWait = 24 * time.Hour
	benchMaxTests      = 64 // benchmarks per provider key whose last settings are remembered (CWE-770)
)

var benchVerdicts = map[string]bool{"unsampled": true, "pending": true, "verified": true, "disputed": true,
	"corrected": true, "needs_attention": true, "calibration_ok": true, "calibration_failed": true}

// ranBy reports whether key ran primary shard of or any re-run of it.
func (j *benchJob) ranBy(of int, key string) bool {
	if of < 0 || of >= len(j.Shards) {
		return false
	}
	if j.Shards[of].Provider == key {
		return true
	}
	for i := j.Primary; i < len(j.Shards); i++ {
		if s := j.Shards[i]; s.Of == of && s.Provider == key {
			return true
		}
	}
	return false
}

// finalState is the state of a job whose shards are all submitted.
func (j *benchJob) finalState() string {
	if !j.Verify && j.Reference == "" {
		return "submitted" // NBS-15 behaviour: nobody checks this job's results
	}
	for i := 0; i < j.Primary; i++ {
		if j.Shards[i].Verdict == "needs_attention" {
			return "needs_attention"
		}
	}
	return "done"
}

// applyVerify applies a "rerun" or "verdict" log entry (new or replayed). Caller holds b.mu or is loading.
func (b *benchBook) applyVerify(j *benchJob, e *benchLogEntry) error {
	switch e.Op {
	case "rerun":
		if e.Shard != len(j.Shards) || e.Of < 0 || e.Of >= j.Primary || (e.Role != "verify" && e.Role != "tiebreak") ||
			len(j.Shards) >= j.Primary*3 {
			return errors.New("bad rerun entry")
		}
		j.Shards = append(j.Shards, &benchShard{State: "queued", Role: e.Role, Of: e.Of})
		return nil
	case "verdict":
		if e.Shard < 0 || e.Shard >= j.Primary || !benchVerdicts[e.Verdict] || e.Use < 0 || e.Use >= len(j.Shards) ||
			len(e.Strike) > 128 || len(e.Credit) > 3 {
			return errors.New("bad verdict entry")
		}
		for _, c := range e.Credit {
			if c == "" || len(c) > 128 {
				return errors.New("bad verdict entry")
			}
		}
		s := j.Shards[e.Shard]
		s.Verdict, s.Use = e.Verdict, e.Use
		if e.Strike != "" {
			b.strikes[e.Strike]++
		}
		for _, c := range e.Credit {
			b.credits[c]++
		}
		return nil
	}
	return errors.New("unknown op")
}

// readRecord returns the verified record with SHA-256 digest (from the signed log), or nil when it is gone or does not
// verify, as records may that were stored before the gateway checked them on arrival.
func (b *benchBook) readRecord(digest string) *sharepkg.BenchResult {
	raw := b.recordBytes(digest) // local copy, else the shared one (bench_queue.go); re-hashed there
	if raw == nil {
		return nil
	}
	r, err := sharepkg.VerifyBenchResult(raw, sharepkg.Policy{}) // a stricter NEXUS_REQUIRE_PQ applied on arrival
	if err != nil {
		return nil
	}
	return r
}

// benchComparable says whether two records are runs of the same test with a score for every item, so that comparing
// them says something about either of them.
//
// Security: a difference that settings can explain is never held against a provider (CWE-345).
func benchComparable(a, c *sharepkg.BenchResult) bool {
	return a != nil && c != nil && len(a.ItemScoresMicro) > 0 && sharepkg.BenchSameTest(a, c)
}

// agree says whether two runs of the same test gave the same score on enough items (tolerance).
func (b *benchBook) agree(a, c *sharepkg.BenchResult) bool {
	return benchComparable(a, c) && sharepkg.BenchAgree(a.ItemScoresMicro, c.ItemScoresMicro, int64(b.tolerance))
}

// learnTest remembers how the record that finished shard s was measured. Memory only: it decides who is asked first,
// never what a result is worth. Caller holds b.mu.
func (b *benchBook) learnTest(j *benchJob, s *benchShard, test string, now time.Time) {
	s.test, s.done = test, now
	p := b.provs[s.Provider]
	if p == nil {
		return
	}
	if p.tests == nil {
		p.tests = map[string]string{}
	}
	if _, has := p.tests[j.Suite]; has || len(p.tests) < benchMaxTests {
		p.tests[j.Suite] = test
	}
}

// otherTest says whether a run of shard s by p would probably not fit the run it has to fit to, because p last used
// other settings for this benchmark: for a re-run that is the run it checks, for the other shards of a job the newest
// one, since only shards with equal settings make up one score. After benchOtherTestWait anyone may run it. Settings
// that are not known (nothing submitted since the last start) fit. Caller holds b.mu.
func (b *benchBook) otherTest(j *benchJob, s *benchShard, p *benchProv, now time.Time) bool {
	mine := p.tests[j.Suite]
	if mine == "" {
		return false
	}
	var fit *benchShard
	if s.Role != "" {
		fit = j.Shards[s.Of]
	} else {
		for _, o := range j.Shards[:j.Primary] {
			if o.State == "submitted" && o.test != "" && (fit == nil || o.done.After(fit.done)) {
				fit = o
			}
		}
	}
	return fit != nil && fit.test != "" && fit.test != mine && now.Sub(fit.done) < benchOtherTestWait
}

// setVerdict records verdict v for primary shard prim of j: use is the shard whose record stands, strike the provider
// key whose run others contradicted ("" for none), credit the keys whose runs agree. Caller holds b.mu.
func (b *benchBook) setVerdict(j *benchJob, prim int, v string, use int, strike string, credit ...string) {
	if err := b.append(&benchLogEntry{Op: "verdict", Job: j.ID, Shard: prim, Verdict: v, Use: use,
		Strike: strike, Credit: credit}); err != nil {
		log.Printf("bench: could not record a verdict for job %s (%v)", j.ID, err)
		return
	}
	if strike != "" {
		log.Printf("bench: strike for provider key %s (job %s shard %d: %s)", strike, j.ID, prim, v)
		if b.onStrike != nil {
			b.onStrike(strike) // SECURITY: a strike voids the key's pending benchmark credit (design 5)
		}
	}
	if b.onCredit != nil {
		for _, c := range credit {
			b.onCredit(c) // live verdict only: replay never calls this, so a restart books nothing twice
		}
	}
}

// rerun queues one more run of primary shard of of j and says whether it could. Caller holds b.mu.
func (b *benchBook) rerun(j *benchJob, of int, role string) bool {
	if err := b.append(&benchLogEntry{Op: "rerun", Job: j.ID, Shard: len(j.Shards), Of: of, Role: role}); err != nil {
		log.Printf("bench: could not queue a re-run for job %s (%v)", j.ID, err)
		return false
	}
	if j.Shards[of].rival {
		j.Shards[len(j.Shards)-1].peerUntil = b.now().Add(benchOfferHold) // the peer's run may be the check, see peerRuns
	}
	return true
}

// askCheck has primary shard i of j, which has a result now, run once more by somebody else, and says whether that could
// be queued. Caller holds b.mu.
func (b *benchBook) askCheck(j *benchJob, i int) bool {
	if !b.rerun(j, i, "verify") {
		return false
	}
	b.setVerdict(j, i, "pending", i, "")
	return true
}

// checkRate is the share of the runs of j that somebody else makes too, in permille: this gateway's own, or that of the
// job when another gateway of the federation asks for more. Among peers without a gateway those who check draw for
// themselves. Caller holds b.mu.
func (b *benchBook) checkRate(j *benchJob) int {
	rate := b.verifyPermille
	if from, peer := strings.CutPrefix(j.KeyID, benchPeerPrefix); peer && benchSyncFromRe.MatchString(from) {
		if x, err := sharepkg.VerifyBenchJob(b.networkRecord(j), sharepkg.Policy{}); err == nil {
			rate = max(rate, int(x.VerifyPermille))
		}
	}
	return rate
}

// afterResult takes the verification step after shard idx of j was submitted. Caller holds b.mu.
func (b *benchBook) afterResult(j *benchJob, idx int) {
	s := j.Shards[idx]
	verdict := func(prim int, v string, use int, strike string, credit ...string) {
		b.setVerdict(j, prim, v, use, strike, credit...)
	}
	if idx < j.Primary {
		switch {
		case j.Reference != "":
			// Calibration: the provider's record must agree with the reference record.
			ref, rec := b.readRecord(j.Reference), b.readRecord(s.Result)
			switch {
			case !benchComparable(ref, rec):
				log.Printf("bench: calibration job %s ran with other settings or items than its reference", j.ID)
				verdict(idx, "needs_attention", idx, "")
			case b.agree(ref, rec):
				verdict(idx, "calibration_ok", idx, "", s.Provider)
			default:
				verdict(idx, "calibration_failed", idx, s.Provider)
			}
		case j.Verify:
			if rate := b.checkRate(j); rate > 0 && b.randIntn(1000) < rate {
				b.askCheck(j, idx)
			} else {
				verdict(idx, "unsampled", idx, "")
			}
		}
		return
	}
	// A check of primary shard p. prev is the check before this one (-1: this is the first); there is never a third.
	p, prev := s.Of, -1
	for i := j.Primary; i < len(j.Shards); i++ {
		if o := j.Shards[i]; i != idx && o.Of == p && o.State == "submitted" {
			prev = i
		}
	}
	prim := j.Shards[p]
	first, rec := b.readRecord(prim.Result), b.readRecord(s.Result)
	if prev < 0 {
		switch {
		case b.agree(first, rec):
			verdict(p, "verified", p, "", prim.Provider, s.Provider)
		case !benchComparable(first, rec):
			log.Printf("bench: job %s shard %d was checked with other settings or items; asking for one more run", j.ID, p)
			b.rerun(j, p, "verify") // the verdict stays "pending"
		case b.rerun(j, p, "tiebreak"):
			verdict(p, "disputed", p, "")
		}
		return
	}
	other := j.Shards[prev]
	second := b.readRecord(other.Result)
	// SECURITY: a strike needs a run of the same test that two others contradict. A provider that ran another test, or
	// whose record this gateway has lost, did nothing wrong (CWE-345).
	strike := func(o *benchShard, r *sharepkg.BenchResult) string {
		if benchComparable(r, rec) {
			return o.Provider
		}
		return ""
	}
	switch withFirst, withSecond := b.agree(first, rec), b.agree(second, rec); {
	case withFirst && withSecond:
		verdict(p, "verified", p, "", prim.Provider, other.Provider, s.Provider)
	case withFirst:
		verdict(p, "verified", p, strike(other, second), prim.Provider, s.Provider)
	case withSecond:
		// The two checks confirm each other but not the first run: the first check's record stands for the shard.
		verdict(p, "corrected", prev, strike(prim, first), other.Provider, s.Provider)
	default:
		verdict(p, "needs_attention", p, "")
	}
}

// verifyView adds verification facts to a job view.
func (b *benchBook) verifyView(j *benchJob, m Map) {
	if !j.Verify && j.Reference == "" {
		return
	}
	verdicts := map[string]int{}
	stands := []Map{}
	for i := 0; i < j.Primary; i++ {
		s := j.Shards[i]
		if s.Verdict != "" {
			verdicts[s.Verdict]++
		}
		if s.State == "submitted" && s.Verdict != "pending" && s.Verdict != "disputed" && s.Verdict != "" {
			stands = append(stands, Map{"shard": i, "result_sha256": j.Shards[s.Use].Result})
		}
	}
	m["verification"] = Map{"verdicts": verdicts, "reruns": len(j.Shards) - j.Primary, "calibration": j.Reference != "",
		"results": stands}
}

// benchVerifyRoutes answers /v1/bench/providers... and /v1/bench/calibrations. Caller holds b.mu.
func (g *Gateway) benchVerifyRoutes(w http.ResponseWriter, r *http.Request, b *benchBook, k *APIKey, p string,
	now time.Time) *apiErr {
	switch {
	case p == "/v1/bench/providers/me" && r.Method == http.MethodGet:
		return ok(w, Map{"object": "bench.provider", "key_id": k.ID, "verified_shards": b.credits[k.ID],
			"strikes": b.strikes[k.ID], "quarantined": b.strikes[k.ID] >= b.maxStrikes, "max_strikes": b.maxStrikes})
	case p == "/v1/bench/providers" && r.Method == http.MethodGet:
		if k.Role != "admin" {
			return newErr(403, "a full admin key is required", "forbidden")
		}
		keys := map[string]bool{}
		for id := range b.credits {
			keys[id] = true
		}
		for id := range b.strikes {
			keys[id] = true
		}
		ids := make([]string, 0, len(keys))
		for id := range keys {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		out := []Map{}
		for _, id := range ids {
			out = append(out, Map{"key_id": id, "verified_shards": b.credits[id], "strikes": b.strikes[id],
				"quarantined": b.strikes[id] >= b.maxStrikes})
		}
		return ok(w, Map{"object": "list", "data": out})
	case strings.HasPrefix(p, "/v1/bench/providers/") && strings.HasSuffix(p, "/reinstate") && r.Method == http.MethodPost:
		if k.Role != "admin" {
			return newErr(403, "a full admin key is required", "forbidden")
		}
		id := strings.TrimSuffix(strings.TrimPrefix(p, "/v1/bench/providers/"), "/reinstate")
		if !benchKeyIDRe.MatchString(id) {
			return newErr(400, "bad key id", "invalid_request")
		}
		if err := b.append(&benchLogEntry{Op: "reinstate", Key: id}); err != nil {
			return newErr(503, "the benchmark queue could not record the change; try again", "unavailable")
		}
		log.Printf("bench: provider key %s reinstated by %s", id, k.ID)
		return ok(w, Map{"object": "bench.provider", "key_id": id, "strikes": 0, "quarantined": false})
	case p == "/v1/bench/calibrations" && r.Method == http.MethodPost:
		return g.benchCalibration(w, r, b, k, now)
	}
	return newErr(404, "not found", "not_found")
}

// benchCalibration queues a calibration job: a reference record with known item results for a model and suite.
func (g *Gateway) benchCalibration(w http.ResponseWriter, r *http.Request, b *benchBook, k *APIKey, now time.Time) *apiErr {
	if k.Role != "admin" {
		return newErr(403, "a full admin key is required", "forbidden")
	}
	if b.resultsDir == "" {
		return newErr(400, "calibration needs GATEWAY_BENCH_RESULTS_DIR", "invalid_request")
	}
	body, e := g.readBodyLimit(w, r, benchBodyMax)
	if e != nil {
		return e
	}
	for key := range body {
		switch key {
		case "model_cid", "suite", "needs", "reference_b64":
		default:
			return newErr(400, "unknown field", "invalid_request")
		}
	}
	model, _ := body["model_cid"].(string)
	suite, _ := body["suite"].(string)
	needs, okN := benchReadNeeds(body["needs"])
	ref, _ := body["reference_b64"].(string)
	if !benchCIDRe.MatchString(model) || !benchSuiteRe.MatchString(suite) || !okN || ref == "" ||
		len(ref) > base64.StdEncoding.EncodedLen(benchMaxResult) {
		return newErr(400, "need model_cid, suite, needs and reference_b64 (a result record, at most 1 MiB)", "invalid_request")
	}
	raw, err := base64.StdEncoding.DecodeString(ref)
	if err != nil {
		return newErr(400, "reference_b64 is not base64", "invalid_request")
	}
	// SECURITY: a reference decides about strikes, so it must be a record like the ones it is compared with (CWE-347).
	if _, why := benchReadResult(raw, model, suite, true); why != "" {
		return newErr(400, "reference_b64 must be a signed result record for this model and suite with item scores ("+why+")", "invalid_request")
	}
	digest := sha256Hex(raw)
	if err := writeFileAtomic(filepath.Join(b.resultsDir, digest+".json"), raw); err != nil {
		return newErr(503, "the reference record could not be stored; try again", "unavailable")
	}
	// The request id ties the job to its reference, so the same reference queued twice joins one job.
	j, created, ae := b.enqueueJob(k.ID, model, suite, "quick", "calib-"+digest[:32], 1, needs, now, false, digest)
	if ae != nil {
		return ae
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
		log.Printf("bench: calibration job %s queued by %s", j.ID, k.ID)
	}
	send(w, status, b.view(j, now), nil)
	return nil
}
