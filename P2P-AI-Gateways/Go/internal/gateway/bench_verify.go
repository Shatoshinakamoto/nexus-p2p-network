package gateway

// bench_verify.go — NBS-18 (nexus-engine docs/roadmap/NETWORK-BENCHMARK-SCORING-PLAN.md section 8.4, this repo's
// docs/roadmap/NETWORK-BENCHMARK-SCORING.md): making benchmark results hard to fake.
//
//   - Redundancy sampling: with GATEWAY_BENCH_VERIFY_PERMILLE > 0, each submitted primary shard is picked with that
//     probability (crypto/rand) for a re-run by a second provider. The re-run is an ordinary-looking shard (same
//     suite, same item slice, not told it is a re-run) that never goes to a provider who already ran that shard.
//   - Tolerance check: the two result records are compared item by item (`item_scores_micro`); they agree when the
//     benchmark, model CID and item count match and at least GATEWAY_BENCH_VERIFY_TOLERANCE permille of the item
//     scores are equal (plan: greedy text must give the same answer on at least 95 % of items).
//   - Tie-break: when the two disagree, a third provider runs it. The side the third agrees with stands; the other
//     provider gets a reputation strike. If nobody agrees, the shard is `needs_attention` (kept, never dropped).
//   - Calibration jobs: a full admin queues a job with a reference record of known results (POST
//     /v1/bench/calibrations). Providers cannot tell it apart; a result that does not agree with the reference is a
//     strike.
//   - Strikes and credits: GATEWAY_BENCH_MAX_STRIKES strikes quarantine a provider key (claims answer 403) until a
//     full admin reinstates it; each provider earns one verified-shard credit per shard whose result was confirmed by
//     another provider or by a calibration reference. Every decision is a signed line in the queue log, so strikes
//     and credits survive restarts and can be audited (NIST AU-10).
//
// Routes: GET /v1/bench/providers/me (own standing), GET /v1/bench/providers (full admin), POST
// /v1/bench/providers/{key}/reinstate (full admin), POST /v1/bench/calibrations (full admin).
//
// Trust boundaries and controls: records are read only from the content-addressed results folder by the digest in
// the signed log, re-hashed before use (CWE-345, CWE-22) and parsed for four fields with a size cap (CWE-400,
// CWE-20); draws use crypto/rand (CWE-330); admin routes need a full admin key (CWE-285); logs carry key ids, job ids
// and counts only (CWE-532).
//
// Dependencies: Go standard library only.

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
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

// benchRec is the part of a nexus-bench-result-v1 record verification reads.
type benchRec struct {
	Benchmark string  `json:"benchmark"`
	ModelCID  string  `json:"model_cid"`
	Items     []int64 `json:"item_scores_micro"`
}

// readRecord loads the stored record of shard s (by the digest in the signed log) and re-hashes it.
func (b *benchBook) readRecord(digest string) *benchRec {
	if b.resultsDir == "" || !benchTokenRe.MatchString(digest) {
		return nil
	}
	raw, err := os.ReadFile(filepath.Join(b.resultsDir, digest+".json")) // SECURITY: name = logged digest (CWE-22)
	if err != nil || len(raw) > benchMaxResult || sha256Hex(raw) != digest {
		return nil
	}
	var r benchRec
	if json.Unmarshal(raw, &r) != nil {
		return nil
	}
	return &r
}

// benchAgree compares two records item by item: same benchmark, model and item count, and at least tol permille
// of the item scores equal.
func benchAgree(a, c *benchRec, tol int) bool {
	if a == nil || c == nil || a.Benchmark != c.Benchmark || a.ModelCID != c.ModelCID || len(a.Items) == 0 ||
		len(a.Items) != len(c.Items) {
		return false
	}
	eq := 0
	for i := range a.Items {
		if a.Items[i] == c.Items[i] {
			eq++
		}
	}
	return eq*1000 >= tol*len(a.Items)
}

// afterResult takes the verification step after shard idx of j was submitted. Caller holds b.mu.
func (b *benchBook) afterResult(j *benchJob, idx int) {
	s := j.Shards[idx]
	verdict := func(prim int, v string, use int, strike string, credit ...string) {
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
	rerun := func(of int, role string) bool {
		if err := b.append(&benchLogEntry{Op: "rerun", Job: j.ID, Shard: len(j.Shards), Of: of, Role: role}); err != nil {
			log.Printf("bench: could not queue a re-run for job %s (%v)", j.ID, err)
			return false
		}
		return true
	}
	if idx < j.Primary {
		switch {
		case j.Reference != "":
			// Calibration: the provider's record must agree with the reference record.
			if benchAgree(b.readRecord(s.Result), b.readRecord(j.Reference), b.tolerance) {
				verdict(idx, "calibration_ok", idx, "", s.Provider)
			} else {
				verdict(idx, "calibration_failed", idx, s.Provider)
			}
		case j.Verify && b.verifyPermille > 0 && b.randIntn(1000) < b.verifyPermille:
			if rerun(idx, "verify") {
				verdict(idx, "pending", idx, "")
			}
		case j.Verify:
			verdict(idx, "unsampled", idx, "")
		}
		return
	}
	p := s.Of
	prim := j.Shards[p]
	recP, recS := b.readRecord(prim.Result), b.readRecord(s.Result)
	if s.Role == "verify" {
		if benchAgree(recP, recS, b.tolerance) {
			verdict(p, "verified", p, "", prim.Provider, s.Provider)
		} else if rerun(p, "tiebreak") {
			verdict(p, "disputed", p, "")
		}
		return
	}
	// Tie-break: find the verify re-run of the same primary.
	vi := -1
	for i := j.Primary; i < len(j.Shards); i++ {
		if j.Shards[i].Of == p && j.Shards[i].Role == "verify" && j.Shards[i].State == "submitted" {
			vi = i
		}
	}
	if vi < 0 {
		verdict(p, "needs_attention", p, "")
		return
	}
	v := j.Shards[vi]
	aP, aV := benchAgree(recP, recS, b.tolerance), benchAgree(b.readRecord(v.Result), recS, b.tolerance)
	switch {
	case aP && aV:
		verdict(p, "verified", p, "", prim.Provider, v.Provider, s.Provider)
	case aP:
		verdict(p, "verified", p, v.Provider, prim.Provider, s.Provider)
	case aV:
		// The primary's result was wrong: the agreeing re-run's record stands for the shard.
		verdict(p, "corrected", vi, prim.Provider, v.Provider, s.Provider)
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
	body, e := g.readBodyLimit(w, r, 2<<20)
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
	var rec benchRec
	if err != nil || json.Unmarshal(raw, &rec) != nil || rec.ModelCID != model || rec.Benchmark != suite ||
		len(rec.Items) == 0 {
		return newErr(400, "reference_b64 must be a result record for this model and suite with item scores", "invalid_request")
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
