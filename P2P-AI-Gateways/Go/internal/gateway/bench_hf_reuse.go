package gateway

// bench_hf_reuse.go — NBS-39: one run answers everybody who asks the developer API (bench_hf.go) for the same benchmark
// of the same pinned Hugging Face model, instead of a new run per API key (nexus-engine
// docs/roadmap/NETWORK-BENCHMARK-SCORING-PLAN.md section 8.8: "existing results are returned at once").
//
//   - Every key keeps its own job, with its own receipt and place in the queue. A shard of it that still waits is finished
//     with the record that stands for the same shard of an equal job. It happens when a developer asks (POST or GET) and
//     when a provider looks for work, so nothing runs in the background.
//   - A job waits for an equal one that was posted before it, up to benchHFWaitFor. Many developers asking for a new model
//     on its first day then cost one run.
//   - `fresh: true` asks for runs that start after the request, at most one job per key, test and UTC day.
//   - Records that other gateways and peers have for the same model and benchmark are listed for information only: a record
//     does not say which part of which job it was, so it can't finish one here.
//
// Inputs / trust boundary: jobs, verdicts and digests from the signed queue log (trusted), records written by providers
// (UNTRUSTED; checked again before each use), records learned from a federation or the peer network (checked on arrival).
// Outputs: signed queue log lines and parts of the JSON answer.
//
// Security controls:
//   - CWE-345: only a record that this queue stands by is passed on (standing), never a run by the key that asks, never an
//     unchecked one when the gateway checks results now, and only runs with equal settings add up to one job. A passed-on
//     record earns nobody a credit or a strike a second time.
//   - CWE-400 / CWE-770: a job can hold back others for a limited time only, so nobody blocks a model by posting a job that
//     a provider of theirs never finishes; at most benchHFFillClaim jobs are finished during one claim.
//   - CWE-639 / CWE-200: an answer names neither the other job nor its key.
//
// Dependencies: Go standard library. Records are read and checked by the score cache of bench_hf.go.

import (
	"crypto/sha256"
	"encoding/hex"
	"log"
	"sort"
	"strings"
	"time"
)

const (
	// benchReusePrefix starts the provider id of a shard that was finished with another job's record; the id of the
	// provider that made the run follows. No API key has such an id: those contain no colon.
	benchReusePrefix   = "reuse:"
	benchHFFreshPrefix = benchHFReqPrefix + "new-" // request ids of jobs that want new runs
	benchHFReuseFor    = 90 * 24 * time.Hour       // how old a run may be when a new request gets its record
	benchHFWaitFor     = 6 * time.Hour             // how long a job waits for the runs of an equal one
	benchHFFillClaim   = 4
	benchHFNetworkMax  = 20 // records of others listed in one answer
)

// benchHFTest is what two jobs must have in common to share runs. shards is part of it because it decides which items a
// shard has.
type benchHFTest struct {
	model, suite, tier string
	shards             int
}

func (j *benchJob) hfTest() benchHFTest { return benchHFTest{j.ModelCID, j.Suite, j.Tier, j.Primary} }

// hfFresh reports whether the job wants runs that start after it was posted.
func (j *benchJob) hfFresh() bool { return strings.HasPrefix(j.RequestID, benchHFFreshPrefix) }

// benchHFFreshID is the request id of a job that wants new runs: the same for all requests of one UTC day, so that a
// repeated POST does not queue a second one.
func benchHFFreshID(repo, commit, suite, tier string, now time.Time) string {
	h := sha256.Sum256([]byte(strings.Join([]string{"nexus-bench-hf-fresh-v1", repo, commit, suite, tier,
		now.UTC().Format("2006-01-02")}, "\x00")))
	return benchHFFreshPrefix + hex.EncodeToString(h[:16])
}

// reused reports whether the shard was finished with another job's record.
func (s *benchShard) reused() bool { return strings.HasPrefix(s.Provider, benchReusePrefix) }

// benchHFTwins are the developer API's jobs for one test, in queue order.
type benchHFTwins struct {
	all  []*benchJob
	runs []*benchJob // those with at least one finished run of their own
}

func (t *benchHFTwins) add(j *benchJob) {
	t.all = append(t.all, j)
	for _, s := range j.Shards[:j.Primary] {
		if s.State == "submitted" && !s.reused() {
			t.runs = append(t.runs, j)
			return
		}
	}
}

// hfTwins sorts the developer API's jobs by test. only limits it to one test (nil: all). Caller holds b.mu.
func (b *benchBook) hfTwins(only *benchJob) map[benchHFTest]*benchHFTwins {
	out := map[benchHFTest]*benchHFTwins{}
	for _, j := range b.order {
		if !j.isHF() || j.Cancelled || (only != nil && (j.ModelCID != only.ModelCID || j.hfTest() != only.hfTest())) {
			continue
		}
		t := out[j.hfTest()]
		if t == nil {
			t = &benchHFTwins{}
			out[j.hfTest()] = t
		}
		t.add(j)
	}
	return out
}

// hfMayUse reports whether run s of another job can answer for j, by who made it and when. It says nothing yet about the
// record.
func (j *benchJob) hfMayUse(s *benchShard) bool {
	since := j.OrderAt // a fresh job takes only runs that started after it was posted
	if !j.hfFresh() {
		since -= benchHFReuseFor.Milliseconds()
	}
	// SECURITY: who asks for a score doesn't make it, in whoever's job (CWE-345).
	return !s.reused() && s.Provider != j.KeyID && s.Leased.UnixMilli() >= since
}

// hfSource finds the run that can finish waiting shard i of j: the one of the newest equal job. It returns the run, its
// checked record and the verdict to pass on, or nil. Caller holds b.mu.
func (b *benchBook) hfSource(j *benchJob, i int, twins *benchHFTwins, c *benchHFScores) (*benchShard, *benchHFScore, string) {
	settings := ""
	for _, s := range j.Shards[:j.Primary] { // shards with other settings don't add up to one score
		if s.State == "submitted" {
			if r, _ := c.score(b, benchHFTodo{digest: s.Result, model: j.ModelCID, suite: j.Suite}); r != nil {
				settings = r.sum.Settings()
				break
			}
		}
	}
	for n := len(twins.runs) - 1; n >= 0; n-- {
		a := twins.runs[n]
		if a == j || a.Cancelled {
			continue
		}
		run, verdict := a.standing(i), a.Shards[i].Verdict
		if verdict == "corrected" {
			verdict = "verified" // the run that stands is the one that a second provider confirmed
		}
		if run == nil || !j.hfMayUse(run) || (j.Verify && verdict == "") {
			continue
		}
		// SECURITY: the record is read, re-hashed and verified (or was, by digest) before anything is written (CWE-347).
		r, why := c.score(b, benchHFTodo{digest: run.Result, model: j.ModelCID, suite: j.Suite})
		if why != "" || (settings != "" && r.sum.Settings() != settings) {
			continue
		}
		return run, r, verdict
	}
	return nil, nil, ""
}

// hfFill finishes the waiting shards of j with records that equal jobs have. It says whether it finished one; the error
// means that the queue could not be written. Caller holds b.mu.
func (b *benchBook) hfFill(j *benchJob, twins *benchHFTwins, c *benchHFScores, now time.Time) (bool, *apiErr) {
	if twins == nil || len(twins.runs) == 0 || j.Cancelled {
		return false, nil
	}
	n := 0
	for i, s := range j.Shards[:j.Primary] {
		if s.State != "queued" {
			continue
		}
		run, r, verdict := b.hfSource(j, i, twins, c)
		if run == nil {
			continue
		}
		for _, e := range []*benchLogEntry{
			// The token is thrown away: nobody can answer for this lease.
			{Op: "lease", Job: j.ID, Shard: i, Key: benchReusePrefix + run.Provider, Token: sha256Hex([]byte(randHex(32))),
				Node: r.sum.ProducerKey},
			{Op: "result", Job: j.ID, Shard: i, Result: run.Result, Bytes: run.Bytes},
		} {
			if err := b.append(e); err != nil {
				log.Printf("bench: could not record a reused result (%v)", err)
				return n > 0, newErr(503, "the benchmark queue could not record a result; try again", "unavailable")
			}
		}
		b.learnTest(j, s, sha256Hex([]byte(r.sum.Settings())), now)
		if verdict != "" {
			b.setVerdict(j, i, verdict, i, "") // SECURITY: no credit and no strike: both were given for the run itself
		}
		n++
	}
	if n > 0 {
		log.Printf("bench: job %s: %d shard(s) finished with existing results", j.ID, n)
	}
	return n > 0, nil
}

// hfHeld says whether waiting shard i of j is left alone because the same shard of an equal job, posted earlier, is about
// to be run, runs, or is being checked. claimer is the key that asks for work: it can't run its own jobs, so those don't
// count. Caller holds b.mu.
func (j *benchJob) hfHeld(i int, twins *benchHFTwins, claimer string, now time.Time) bool {
	// SECURITY: a job whose provider never finishes holds others back for a limited time only (CWE-400).
	if now.UnixMilli()-j.OrderAt >= benchHFWaitFor.Milliseconds() {
		return false
	}
	for _, a := range twins.all {
		if a == j {
			break
		}
		if a.Cancelled || a.KeyID == claimer {
			continue
		}
		switch s := a.Shards[i]; {
		case s.State == "queued":
			return true // it comes first
		case s.State != "submitted", s.Verdict == "pending", s.Verdict == "disputed":
			if j.hfMayUse(s) {
				return true
			}
		}
	}
	return false
}

// benchHFNetwork lists the results that other gateways and peers have for a model and benchmark, newest first. own holds
// the digests that the answer shows already.
//
// Security: these records were verified on arrival. Which part of which job they were is not known, so they are shown
// beside the job's own results and never counted into its score (CWE-345).
func (g *Gateway) benchHFNetwork(model, suite string, own map[string]bool) []Map {
	out := []Map{}
	f := g.benchFed
	if f == nil || !(g.Cfg.Fabric.benchFedAccept() || g.Cfg.Fabric.benchSwarmImport()) {
		return out
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var list []*fedBenchRecord
	for _, x := range f.learned {
		if x.sum.ModelCID == model && x.sum.Benchmark == suite && !own[x.digest] {
			list = append(list, x)
		}
	}
	sort.Slice(list, func(i, k int) bool {
		a, c := list[i], list[k]
		return a.sum.CreatedAt > c.sum.CreatedAt || (a.sum.CreatedAt == c.sum.CreatedAt && a.digest < c.digest)
	})
	for _, x := range list[:min(len(list), benchHFNetworkMax)] {
		s := benchHFScore{sum: *x.sum}
		out = append(out, Map{"from": x.from, "provenance": "N1", "result_sha256": x.digest, "result_bytes": len(x.raw),
			"record_url": "/v1/bench/federated/" + x.digest, "signer_key": x.sum.ProducerKey, "score": s.view()})
	}
	return out
}
