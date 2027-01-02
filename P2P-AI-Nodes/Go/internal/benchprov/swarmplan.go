// =============================================================================
// File: internal/benchprov/swarmplan.go
// Purpose: decides which run `p2pbench swarm-work` may do next (NBS-36; nexus-engine
//
//	docs/roadmap/NETWORK-BENCHMARK-SCORING-PLAN.md section 8.7). No server hands out work: every provider reads
//	the same public records and works out by itself what is open: shards nobody ran yet, results that a draw
//	picked for a second run, and two runs that contradict each other. Pure functions: no I/O and no clock.
//
// Inputs / trust boundaries: verified records of UNTRUSTED peers (benchnet.View) and the operator's own settings.
// Outputs: the runs this provider may claim now, best first, and a reason for every job without one.
// Security controls:
//   - CWE-345 (Sybil): only runs, checks and claims of providers on the operator's admitted list count, and a provider
//     whose runs others contradicted too often is left out. The submitter never runs or checks its own job, and the
//     publisher of a package never scores it.
//   - CWE-362: who runs what follows from public records (sharepkg.BenchClaimWinner), not from a lock.
//   - CWE-400 / CWE-770: a test that was scored a short time ago is not run again, equal jobs wait for the first one,
//     and a job that failed here several times is left alone, so strangers can't keep this machine busy with
//     copies of one job. Packages around the same weights file are copies too, beyond a few of them. The number of
//     re-runs of one result is capped.
//   - CWE-636: fail closed: a job with a need this provider can't meet, or with any doubt, is not run.
//
// Dependencies: benchnet (the records), sharepkg (the rules shared with nexus-bench); standard library otherwise.
// =============================================================================
package benchprov

import (
	"cmp"
	"crypto/ed25519"
	"slices"
	"strconv"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/benchnet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

const (
	swarmJobMaxAge = 30 * 24 * time.Hour
	swarmSkew      = 5 * time.Minute
	// swarmStall is how long a job may stand still before equal jobs stop waiting for it, and before providers with
	// other settings start it over.
	swarmStall = 24 * time.Hour
	// swarmMaxReruns is how many runs of one result are compared before it stays disputed.
	swarmMaxReruns = 7
	// swarmCopies is how many ids of one weights file (its own, and packages around it) get a score of the same test
	// within the time that a score is reused.
	swarmCopies = 3
)

var swarmTiers = map[string]int{"quick": 1, "standard": 2, "full": 3}

// swarmTask is one run that this provider could do.
type swarmTask struct {
	job     *sharepkg.BenchJob
	shard   int64
	role    string   // primary (nobody ran the shard), verify (a draw picked the result) or tiebreak (two runs differ)
	target  string   // re-runs: CID of the result that is run again
	ticket  string   // verify: our draw for target
	exclude []string // keys that can't take it: the submitter and every key that ran this shard
}

// id names the run within one process.
func (t *swarmTask) id() string {
	return t.job.CID + "/" + strconv.FormatInt(t.shard, 10) + "/" + t.role + "/" + t.target
}

// query asks the shared rule who may do the run.
func (t *swarmTask) query(trusted []string, now time.Time) sharepkg.BenchClaimQuery {
	return sharepkg.BenchClaimQuery{JobCID: t.job.CID, Shard: t.shard, Role: t.role, Now: now.Unix(), Exclude: t.exclude,
		Admitted: trusted, ResultCID: t.target, VerifyPermille: t.job.VerifyPermille}
}

// swarmNet is this provider's view of the network, kept between passes.
type swarmNet struct {
	model    string // content id of the model file; the view belongs to it, and another file starts a new one
	packages map[string]*swarmPackage
	askedHub time.Time // when the runtime was last told to look at its hub (swarmpkg.go)
	listedBy time.Time // when what it finds there should be in its catalog
	benchnet.View
}

// swarmTest names the benchmark that a job asks for. Settings of a runner may depend on it.
func swarmTest(j *sharepkg.BenchJob) string { return j.Benchmark + "\n" + j.Tier }

// swarmGoal is what a job leads to: a score of one model id in a benchmark at a tier.
type swarmGoal struct{ model, benchmark, tier string }

func goalOf(j *sharepkg.BenchJob) swarmGoal { return swarmGoal{j.ModelCID, j.Benchmark, j.Tier} }

// covers says whether g is a score in the benchmark of j, at its tier or a larger one.
func (g swarmGoal) covers(j *sharepkg.BenchJob) bool {
	return g.benchmark == j.Benchmark && swarmTiers[g.tier] >= swarmTiers[j.Tier]
}

// swarmPlanner holds what the plan is made from. The first group is set by the caller.
type swarmPlanner struct {
	own        string
	key        ed25519.PrivateKey // signs draws
	suites     []string
	packs      map[string]string // benchmark -> the only test pack this provider has for it
	admitted   []string
	witnesses  int
	ramMB      int64         // memory offered; 0 = no limit
	diskMB     int64         // free disk above the operator's floor
	reuse      time.Duration // a score made this long before a job was posted still answers it
	maxStrikes int           // 0 = strikes change nothing
	settle     time.Duration
	now        time.Time
	net        *swarmNet
	learned    map[string]string     // test -> settings of the last run here
	failed     func(job string) bool // the job failed here several times

	trusted  []string // admitted keys that are not struck
	struck   []string
	jobs     []*sharepkg.BenchJob // for this model, under any of its ids, and these benchmarks
	index    *sharepkg.BenchIndex
	wits     map[string][]*sharepkg.BenchWitness
	claims   map[string][]*sharepkg.BenchClaim
	settings map[string]string // test -> settings of our own newest run
	states   map[string]*sharepkg.BenchState
	scored   map[swarmGoal]int64 // time of the newest complete score
}

// prepare links the records. Call it once, before every other method.
func (p *swarmPlanner) prepare() {
	p.states = map[string]*sharepkg.BenchState{}
	p.settings, p.scored = map[string]string{}, map[swarmGoal]int64{}
	p.wits, p.jobs = map[string][]*sharepkg.BenchWitness{}, nil
	for _, j := range p.net.Jobs.Recs {
		if j != nil && p.net.runs(j.ModelCID) && containsStr(p.suites, j.Benchmark) {
			p.jobs = append(p.jobs, j)
		}
	}
	slices.SortFunc(p.jobs, func(a, b *sharepkg.BenchJob) int { return cmp.Compare(a.CID, b.CID) })
	for _, x := range p.net.Witnesses.Recs {
		if x != nil {
			p.wits[x.JobCID] = append(p.wits[x.JobCID], x)
		}
	}
	p.setClaims()
	results := map[string]*sharepkg.BenchResult{}
	for cid, r := range p.net.Results.Recs {
		// SECURITY: what a publisher says about its own package is no score of it (CWE-345).
		if r != nil && p.net.runs(r.ModelCID) && r.ProducerKey != p.net.publisher(r.ModelCID) {
			results[cid] = r
		}
	}
	var parts []*sharepkg.BenchPart
	newest := map[string]string{} // test -> time of our newest run
	for _, q := range p.net.Parts.Recs {
		if q == nil {
			continue
		}
		parts = append(parts, q)
		r, j := p.net.Results.Recs[q.ResultCID], p.net.Jobs.Recs[q.JobCID]
		// SECURITY: only the producer can say what its result is (CWE-345).
		if r == nil || r.ProducerKey != q.Key {
			continue
		}
		if j != nil && q.Key == p.own && r.CreatedAt > newest[swarmTest(j)] {
			newest[swarmTest(j)], p.settings[swarmTest(j)] = r.CreatedAt, r.Settings()
		}
	}
	for test, s := range p.learned {
		p.settings[test] = s
	}
	p.index = sharepkg.NewBenchIndex(p.jobs, parts, results)
	p.index.NoParts = p.net.NoParts
	p.trusted, p.struck = p.index.Strikes(p.admitted, p.maxStrikes, sharepkg.BenchTolerance)
	for _, j := range p.jobs {
		if s := p.state(j); s.Complete && p.rightPack(j) {
			p.scored[goalOf(j)] = max(p.scored[goalOf(j)], s.Latest)
		}
	}
}

// setClaims groups the claims by job; called again after the claims were read again.
func (p *swarmPlanner) setClaims() {
	p.claims = map[string][]*sharepkg.BenchClaim{}
	for _, c := range p.net.Claims.Recs {
		if c != nil {
			p.claims[c.JobCID] = append(p.claims[c.JobCID], c)
		}
	}
}

// state says how far job j is: which shards have a run by a trusted provider (sharepkg.BenchIndex.State).
func (p *swarmPlanner) state(j *sharepkg.BenchJob) *sharepkg.BenchState {
	s := p.states[j.CID]
	if s == nil {
		st := p.index.State(j.CID, p.trusted, sharepkg.BenchTolerance, p.now.Unix())
		s = &st
		p.states[j.CID] = s
	}
	return s
}

// rightPack says whether j asks for the test pack that this provider has. Without a setting for the benchmark any pack
// is right: then the runner decides which items it uses, and the result says which ones they were.
func (p *swarmPlanner) rightPack(j *sharepkg.BenchJob) bool {
	want := p.packs[j.Benchmark]
	return want == "" || want == j.PackCID
}

// mine says whether j asks for something that this provider could measure.
func (p *swarmPlanner) mine(j *sharepkg.BenchJob) bool {
	return p.net.runs(j.ModelCID) && p.net.publisher(j.ModelCID) != p.own && containsStr(p.suites, j.Benchmark) && p.rightPack(j)
}

// scores returns the ids of this model that have a score of the same test as j, or of a larger one, that is new enough.
func (p *swarmPlanner) scores(j *sharepkg.BenchJob) map[string]bool {
	from, ids := j.PostedAt-int64(max(p.reuse, swarmSkew)/time.Second), map[string]bool{}
	for g, at := range p.scored {
		if g.covers(j) && at >= from {
			ids[g.model] = true
		}
	}
	return ids
}

// answered says whether there is a score already that answers j.
//
// Security: anyone can put one weights file in any number of packages, each with an id of its own. When swarmCopies ids
// of this provider's file have a score, jobs for more of them count as answered, so nobody can keep this machine busy
// that way (CWE-400).
func (p *swarmPlanner) answered(j *sharepkg.BenchJob) bool {
	ids := p.scores(j)
	return ids[j.ModelCID] || len(ids) >= swarmCopies
}

// waits says whether j has to wait for jobs ahead of it in the queue, which will answer it as well (answered).
func (p *swarmPlanner) waits(j *sharepkg.BenchJob, ahead map[swarmGoal]bool) bool {
	if ahead[goalOf(j)] {
		return true
	}
	ids := p.scores(j)
	for g := range ahead {
		if g.covers(j) {
			ids[g.model] = true
		}
	}
	delete(ids, j.ModelCID)
	return len(ids) >= swarmCopies
}

// swarmOrderTime is the time a job takes its place in the queue: the k-th earliest sighting among witnesses from
// distinct keys other than the submitter, never earlier than the job's own time. ok is false until k exist.
//
// Security: one key (the submitter included) can't move a job ahead; the same rule as Rust `order_time` (CWE-345).
func swarmOrderTime(j *sharepkg.BenchJob, wits []*sharepkg.BenchWitness, k int) (int64, bool) {
	first := map[string]int64{}
	for _, x := range wits {
		if x.JobCID != j.CID || x.Key == j.Key {
			continue
		}
		if t, seen := first[x.Key]; !seen || x.SeenAt < t {
			first[x.Key] = x.SeenAt
		}
	}
	if len(first) < k {
		return 0, false
	}
	ts := make([]int64, 0, len(first))
	for _, t := range first {
		ts = append(ts, t)
	}
	slices.Sort(ts)
	return max(ts[k-1], j.PostedAt), true
}

type swarmQueued struct {
	job *sharepkg.BenchJob
	at  int64
}

// queue returns the jobs this provider could work on in the order every peer walks them, and notes why the others
// are left out.
func (p *swarmPlanner) queue(skipped map[string]string) []swarmQueued {
	var out []swarmQueued
	for _, j := range p.net.Jobs.Recs {
		if j == nil {
			continue
		}
		at, ordered := swarmOrderTime(j, p.wits[j.CID], p.witnesses)
		why := ""
		switch {
		case j.Key == p.own:
			why = "own_job" // SECURITY: the submitter never runs its own job (CWE-345)
		case !p.net.runs(j.ModelCID):
			why = "other_model"
		case p.net.publisher(j.ModelCID) == p.own:
			why = "own_package" // SECURITY: nor does anyone score what they published (CWE-345)
		case !containsStr(p.suites, j.Benchmark):
			why = "suite_not_offered"
		case !p.rightPack(j):
			why = "other_pack"
		case j.PostedAt > p.now.Add(swarmSkew).Unix() || p.now.Unix()-j.PostedAt > int64(swarmJobMaxAge/time.Second):
			why = "bad_age"
		case j.VRAMMB > 0 || j.Modality != "text":
			why = "needs_gpu_or_other_modality" // GPU work needs the person's yes; not taken here
		case p.ramMB > 0 && j.RAMMB > p.ramMB:
			why = "needs_more_memory"
		case p.diskMB < j.DiskMB:
			why = "needs_more_disk"
		case !p.state(j).Complete && p.answered(j):
			why = "already_scored" // before the witnesses: a job that needs no place in the queue gets none (swarmwork.go)
		case !ordered:
			why = "waiting_for_witnesses"
		case j.Shards > 1 && p.net.NoParts:
			why = "runtime_without_parts" // nobody could tell which shard a result is
		}
		if why != "" {
			skipped[j.CID] = why
			continue
		}
		out = append(out, swarmQueued{j, at})
	}
	// Queue order: order time, then id.
	slices.SortFunc(out, func(a, b swarmQueued) int {
		return cmp.Or(cmp.Compare(a.at, b.at), cmp.Compare(a.job.CID, b.job.CID))
	})
	return out
}

// swarmPlan is the answer of plan.
type swarmPlan struct {
	tasks   []swarmTask       // runs to claim now, best first
	lost    []string          // jobs whose open runs are all with other providers
	skipped map[string]string // job -> why nothing is done for it
}

// plan returns up to limit runs that this provider may claim now, in queue order. Runs whose id is in tried are left
// out.
func (p *swarmPlanner) plan(limit int, tried map[string]bool) swarmPlan {
	out := swarmPlan{skipped: map[string]string{}}
	ahead := map[swarmGoal]bool{} // what earlier jobs in the queue are being run for
	for _, q := range p.queue(out.skipped) {
		j, st := q.job, p.state(q.job)
		switch {
		case p.failed(j.CID):
			out.skipped[j.CID] = "failed_before"
			continue
		case !st.Complete && p.waits(j, ahead):
			out.skipped[j.CID] = "same_test_queued"
			continue
		}
		// Equal jobs wait for this one while it moves: its score answers them too.
		if !st.Complete && p.now.Unix()-max(q.at, st.Latest) < int64(swarmStall/time.Second) {
			ahead[goalOf(j)] = true
		}
		open, why := p.open(j, st)
		free, taken := 0, 0
		for i := range open {
			switch {
			case tried[open[i].id()]:
			case p.taken(&open[i]):
				taken++
			default:
				free++
				if len(out.tasks) < limit {
					out.tasks = append(out.tasks, open[i])
				}
			}
		}
		switch {
		case free > 0:
		case taken > 0:
			out.lost = append(out.lost, j.CID)
		case len(open) == 0:
			out.skipped[j.CID] = why
		}
	}
	return out
}

// open lists the runs that job j still needs and this provider could do: shards without a run first, then disputes,
// then checks. Without any it says why.
func (p *swarmPlanner) open(j *sharepkg.BenchJob, st *sharepkg.BenchState) ([]swarmTask, string) {
	ran := map[int64][]string{} // shard -> keys that ran it, in any role
	primary := map[string]bool{}
	for _, q := range p.index.Parts(j.CID) {
		ran[q.Shard] = append(ran[q.Shard], q.Key)
		primary[q.ResultCID] = primary[q.ResultCID] || q.Role == "primary"
	}
	have := map[int64]bool{}
	for _, r := range st.Runs {
		have[r.Shard] = true
	}
	// Runs with other settings can't be put together. So the job goes on with the settings most shards have, unless
	// nobody goes on with them.
	mine, foreign := p.settings[swarmTest(j)], false
	if len(st.Runs) > 0 && mine != "" && mine != st.Runs[0].Result.Settings() {
		foreign = p.now.Unix()-st.Latest < int64(swarmStall/time.Second)
	}
	why := "already_done"
	type placed struct {
		swarmTask
		before int // trusted providers that come before us for this shard
		rank   string
	}
	var first []placed
	for s := range j.Shards {
		switch {
		case have[s]:
		case containsStr(ran[s], p.own):
			why = "nothing_left_for_us" // our run of it can't be put together with the others; another one would not either
		case foreign:
			why = "other_settings"
		default:
			t := swarmTask{job: j, shard: s, role: "primary", exclude: append(p.barred(j), ran[s]...)}
			before, rank := p.place(&t)
			first = append(first, placed{t, before, rank})
		}
	}
	// Each provider starts with the shards for which it is first in line, so they rarely want the same one.
	slices.SortFunc(first, func(a, b placed) int {
		return cmp.Or(cmp.Compare(a.before, b.before), cmp.Compare(a.rank, b.rank))
	})
	out := make([]swarmTask, 0, len(first))
	for _, t := range first {
		out = append(out, t.swarmTask)
	}
	if p.net.NoParts {
		return out, why // a check that nobody can see is no check
	}
	var checks []swarmTask
	for _, r := range st.Runs {
		// Only a first run is checked (a run that already replaced a wrong one was compared with others), never our own,
		// never a second time by us, and only with the same settings.
		if (p.index.Filed(r.CID) && !primary[r.CID]) || r.Result.ProducerKey == p.own || containsStr(ran[r.Shard], p.own) ||
			(mine != "" && mine != r.Result.Settings()) || len(r.Result.ItemScoresMicro) == 0 {
			continue
		}
		t := swarmTask{job: j, shard: r.Shard, target: r.CID,
			exclude: append(append(p.barred(j), r.Result.ProducerKey), ran[r.Shard]...)}
		f := p.index.Finding(j.CID, r.CID, p.trusted, sharepkg.BenchTolerance)
		switch {
		case f.Verdict == "disputed" && len(f.For)+len(f.Against) < swarmMaxReruns:
			t.role = "tiebreak"
			out = append(out, t)
		case f.Verdict == "unchecked" && j.VerifyPermille > 0:
			// SECURITY: the draw is a signature over the result, so nobody can choose whom to check (CWE-345).
			t.role, t.ticket = "verify", sharepkg.BenchDraw(p.key, r.CID)
			if sharepkg.BenchDrawWins(p.own, r.CID, t.ticket, j.VerifyPermille) {
				checks = append(checks, t)
			}
		}
	}
	return append(out, checks...), why
}

// barred lists the keys that never run or check j: who posted it, and who published the package it names.
func (p *swarmPlanner) barred(j *sharepkg.BenchJob) []string {
	if k := p.net.publisher(j.ModelCID); k != "" {
		return []string{j.Key, k}
	}
	return []string{j.Key}
}

// place says how many trusted providers come before this one for t, and our own rank.
func (p *swarmPlanner) place(t *swarmTask) (int, string) {
	mine, n := sharepkg.BenchClaimRank(t.job.CID, t.shard, t.role, p.own), 0
	for _, k := range p.trusted {
		if k != p.own && !containsStr(t.exclude, k) && sharepkg.BenchClaimRank(t.job.CID, t.shard, t.role, k) < mine {
			n++
		}
	}
	return n, mine
}

// taken says whether a claim for t would be useless: a provider with a better rank holds it, or another one holds it
// for longer than the settle time and so is running already.
//
// Security: a provider that signs claim after claim without a result does not keep a run for ever: after a few claims
// only its rank counts (sharepkg.BenchClaimStalled, CWE-400).
func (p *swarmPlanner) taken(t *swarmTask) bool {
	win := sharepkg.BenchClaimWinner(p.claims[t.job.CID], t.query(p.trusted, p.now))
	if win == nil || win.NodeKey == p.own {
		return false
	}
	rank := func(k string) string { return sharepkg.BenchClaimRank(t.job.CID, t.shard, t.role, k) }
	if rank(win.NodeKey) < rank(p.own) {
		return true
	}
	// One second more: claims state whole seconds.
	return p.now.Unix()-win.ClaimedAt > int64(p.settle/time.Second)+1 && !sharepkg.BenchClaimStalled(p.claims[t.job.CID], win)
}
