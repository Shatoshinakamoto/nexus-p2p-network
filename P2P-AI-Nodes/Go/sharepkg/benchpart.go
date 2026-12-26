// =============================================================================
// File: sharepkg/benchpart.go
// Purpose: Go side of `nexus-bench-part-v1` (nexus-engine crates/nexus-bench/src/decentral.rs, parts.rs, tally.rs; plan
//
//	rows NBS-33 and NBS-36). A benchmark job can be split into shards that different providers run. A result
//	record names no job, so its producer also signs a part record: "this result is shard 2 of job X", or "it is
//	my re-run of that other result". This file reads part records, links them with their jobs and results, says
//	what the re-runs of a result add up to, and which run counts for each shard. A provider uses it to find work
//	that is still open; a gateway uses it to accept shards that peers ran.
//
// Inputs / trust boundaries: records anyone on the peer network can write. They must have passed the VerifyBench*
//
//	functions; this file checks what links them.
//
// Outputs: verified fields, usable statements per job, one verdict per result. No I/O.
// Security controls (CWE-20, CWE-345, CWE-347, CWE-400; NIST SI-7, SI-10):
//   - CWE-345: a statement counts only when the producer of the result signed it, for a job of the same model and
//     benchmark, and never for the job's own submitter. Two different statements about one result cancel each other.
//   - CWE-347: a `verify` re-run counts only with its signer's winning draw for exactly that result.
//   - CWE-345: re-runs count only from keys the caller trusts, one vote per key, and one key alone rejects nothing.
//     Runs by trusted keys come before runs by strangers, whose keys cost nothing.
//   - CWE-400: size cap before parsing; at most BenchMaxVotes re-runs of each kind are compared with each other.
//
// Dependencies: this package only. The rules are pinned to the Rust code by testdata/bench-part-vectors.json, a copy of
//
//	nexus-engine crates/nexus-bench/tests/data/part-vectors.json.
//
// =============================================================================
package sharepkg

import (
	"cmp"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math/big"
	"slices"
	"sort"
)

const (
	// BenchPartFormat names a producer's statement about its own result.
	BenchPartFormat = "nexus-bench-part-v1"
	// BenchMaxVotes is how many verify re-runs, and how many tiebreak re-runs, of one result are looked at (tally.rs).
	BenchMaxVotes = 32
	// BenchTolerance is the share of equal items, in permille, at which two runs agree (tally.rs DEFAULT_TOLERANCE).
	BenchTolerance = 950
	benchDrawText  = "NEXUS-BENCH-DRAW-V1\n"
)

// BenchPart is a verified part record: Key says that ResultCID is its run of Shard of JobCID.
type BenchPart struct {
	CID       string
	Key       string // signer, lowercase hex; counts only when it also produced the result
	Hybrid    bool
	JobCID    string
	Shard     int64
	Role      string // primary, verify or tiebreak
	ResultCID string
	CreatedAt int64
	Checks    string // re-run roles only: the result that was run again
	Ticket    string // verify only: the signer's draw for Checks
}

// VerifyBenchPart checks part record bytes with every field rule of the Rust writer. Refusal codes as
// VerifyBenchJob, plus `bad_shard`, `bad_role`, `bad_result_cid`, `bad_created_at`, `bad_checks`, `bad_ticket`.
//
// Security: it proves who signed the statement, not that the statement is true; see NewBenchIndex.
func VerifyBenchPart(b []byte, pol Policy) (*BenchPart, error) {
	if len(b) > MaxBenchQueueRecord {
		return nil, errors.New("too_big")
	}
	obj, err := canonicalObject(b)
	if err != nil {
		return nil, err
	}
	if e := keys(obj, []string{"format", "job_cid", "shard", "role", "result_cid", "created_at", "sig"},
		[]string{"checks", "ticket"}); e != nil {
		return nil, e
	}
	str := func(k string) string { s, _ := obj[k].(string); return s }
	if str("format") != BenchPartFormat {
		return nil, errors.New("bad_format")
	}
	p := &BenchPart{JobCID: str("job_cid"), Role: str("role"), ResultCID: str("result_cid")}
	if !ValidCID(p.JobCID) {
		return nil, errors.New("bad_job_cid")
	}
	var ok bool
	if p.Shard, ok = obj["shard"].(int64); !ok || p.Shard < 0 || p.Shard >= benchMaxShards {
		return nil, errors.New("bad_shard")
	}
	if !contains(benchRoles, p.Role) {
		return nil, errors.New("bad_role")
	}
	if !ValidCID(p.ResultCID) {
		return nil, errors.New("bad_result_cid")
	}
	if p.CreatedAt, ok = benchUnix(str("created_at")); !ok {
		return nil, errors.New("bad_created_at")
	}
	// SECURITY: a re-run names the result it checks, never itself; only `verify` carries a draw (CWE-20).
	checks, hasChecks := obj["checks"]
	if p.Checks, _ = checks.(string); hasChecks != (p.Role != "primary") ||
		(hasChecks && (!ValidCID(p.Checks) || p.Checks == p.ResultCID)) {
		return nil, errors.New("bad_checks")
	}
	tic, hasTic := obj["ticket"]
	if p.Ticket, _ = tic.(string); hasTic != (p.Role == "verify") || (hasTic && !benchHex(p.Ticket, 128)) {
		return nil, errors.New("bad_ticket")
	}
	if p.Key, p.Hybrid, err = verifySig(obj, BenchPartFormat, pol); err != nil {
		return nil, err
	}
	p.CID = CIDOf(b)
	return p, nil
}

// BenchDraw signs the draw of key for a result: 128 hex. The signature is the same every time, so nobody can draw
// again until it wins (decentral.rs draw).
func BenchDraw(key ed25519.PrivateKey, resultCID string) string {
	return hex.EncodeToString(ed25519.Sign(key, []byte(benchDrawText+resultCID)))
}

// BenchDrawWins says whether ticket is the draw of nodeKey for resultCID and wins at a rate of permille / 1000.
//
// Security: false for anything that does not verify (fail closed, CWE-347).
func BenchDrawWins(nodeKey, resultCID, ticket string, permille int64) bool {
	k, err1 := hex.DecodeString(nodeKey)
	sig, err2 := hex.DecodeString(ticket)
	if err1 != nil || err2 != nil || len(k) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize ||
		!ed25519.Verify(k, []byte(benchDrawText+resultCID), sig) {
		return false
	}
	d := sha256.Sum256(sig)
	return (int64(d[0])<<8|int64(d[1]))*1000 < min(max(permille, 0), 1000)*65536
}

// Settings is how the result was measured, as one text: benchmark version, digest of the item data, and the settings
// of the run as canonical JSON. Only runs with equal texts can be put together or compared.
func (r *BenchResult) Settings() string {
	return r.BenchmarkVersion + "\n" + r.DataSHA256 + "\n" + r.Config
}

// BenchSameTest says whether b is a run of the same items of the same test as a, with the same settings. Another
// number of items or another seed is another selection of them.
//
// Security: a run with other settings may honestly score other items right, so it is no evidence against a (CWE-345).
func BenchSameTest(a, b *BenchResult) bool {
	return a.ModelCID == b.ModelCID && a.Benchmark == b.Benchmark && a.Settings() == b.Settings() &&
		len(a.ItemScoresMicro) == len(b.ItemScoresMicro)
}

// BenchAgree says whether two runs gave the same score on at least tolPermille / 1000 of the items.
func BenchAgree(a, b []int64, tolPermille int64) bool {
	return benchAgree(a, b, min(tolPermille, 1000))
}

// BenchIndex holds jobs, results and the statements about them that can be believed.
type BenchIndex struct {
	jobs    map[string]*BenchJob
	results map[string]*BenchResult
	said    map[[2]string]*BenchPart // (job, result) -> what the result's producer says about it
	byJob   map[string][]*BenchPart  // the same statements per job, oldest first
	filed   map[string]bool          // results with any statement of their producer, also about jobs not in the index
	byTest  map[[2]string][]string   // (model, benchmark) -> CIDs of the results
	// Unused counts statements that could not be used.
	Unused int
	// NoParts says that the source of the records does not know part records, so that waiting for one is useless (State).
	NoParts bool
}

// NewBenchIndex links statements with their jobs and results, by the rule of nexus-bench parts.rs `Index::build`.
//
// Parameters: verified records; results by the CID of their bytes. Statements about jobs or results that are not in
// the lists are counted in Unused.
//
// Security: see the file header. The caller bounds the number of records (CWE-400); the work grows with it.
func NewBenchIndex(jobs []*BenchJob, parts []*BenchPart, results map[string]*BenchResult) *BenchIndex {
	x := &BenchIndex{jobs: map[string]*BenchJob{}, results: results, said: map[[2]string]*BenchPart{},
		byJob: map[string][]*BenchPart{}, filed: map[string]bool{}, byTest: map[[2]string][]string{}}
	for _, j := range jobs {
		x.jobs[j.CID] = j
	}
	for cid, r := range results {
		k := [2]string{r.ModelCID, r.Benchmark}
		x.byTest[k] = append(x.byTest[k], cid)
	}
	contradicted := map[[2]string]bool{}
	for _, p := range parts {
		j, r := x.jobs[p.JobCID], results[p.ResultCID]
		// SECURITY: only the producer can say what its result is, and only about a job for that model and benchmark;
		// the submitter's own run never counts (CWE-345).
		if r != nil && p.Key == r.ProducerKey {
			x.filed[p.ResultCID] = true
		}
		if j == nil || r == nil || p.Key != r.ProducerKey || p.Key == j.Key || p.Shard >= j.Shards ||
			r.ModelCID != j.ModelCID || r.Benchmark != j.Benchmark {
			x.Unused++
			continue
		}
		k := [2]string{p.JobCID, p.ResultCID}
		old := x.said[k]
		if old == nil {
			x.said[k] = p
		} else if old.Shard != p.Shard || old.Role != p.Role || old.Checks != p.Checks {
			contradicted[k] = true
		}
	}
	// SECURITY: one result can't be two shards of a job, or both a first run and a check (CWE-345).
	for k := range contradicted {
		delete(x.said, k)
		x.Unused++
	}
	for _, p := range x.said {
		x.byJob[p.JobCID] = append(x.byJob[p.JobCID], p)
	}
	for _, l := range x.byJob {
		sort.Slice(l, func(a, b int) bool {
			if l[a].CreatedAt != l[b].CreatedAt {
				return l[a].CreatedAt < l[b].CreatedAt
			}
			return l[a].CID < l[b].CID
		})
	}
	return x
}

// Job returns the job with this CID, or nil.
func (x *BenchIndex) Job(cid string) *BenchJob { return x.jobs[cid] }

// Result returns the result with this CID, or nil.
func (x *BenchIndex) Result(cid string) *BenchResult { return x.results[cid] }

// Filed says whether the producer of a result made any statement about it.
func (x *BenchIndex) Filed(result string) bool { return x.filed[result] }

// Parts returns the usable statements about results of job, oldest first. The caller must not change the slice.
func (x *BenchIndex) Parts(job string) []*BenchPart { return x.byJob[job] }

// BenchFinding is what the re-runs of one result add up to.
type BenchFinding struct {
	// Verdict is `unchecked` (no re-run counts), `confirmed` (its side is larger), `rejected` (at least two re-runs
	// that agree with each other are more than its side) or `disputed` (another re-run is needed).
	Verdict string
	// For and Against are the keys whose re-run agrees or disagrees, sorted.
	For, Against []string
	// ReplacedBy is the CID of the re-run that stands instead of a rejected result.
	ReplacedBy string
	// Strikes are the keys whose run at least two runs of the group that stands contradict, sorted.
	Strikes []string
	// Unused counts statements about re-runs of this result that gave no vote.
	Unused int
}

type benchVote struct {
	key, cid string
	tiebreak bool
	agrees   bool
	items    []int64
}

// Finding says what the re-runs of result target of job add up to. trusted lists the keys whose runs count (nil:
// every key, only for a closed test); tolPermille is the share of equal items at which two runs agree.
//
// It is the rule of nexus-bench tally.rs for part records: target is the result's side together with the re-runs that
// agree with it, and the result itself counts for its side only when its producer is trusted.
//
// Security: a re-run counts only from a trusted key that is neither the producer nor the job's submitter, once per
// key, for the same shard and the same items, not older than the result, and with a winning draw when it is a
// `verify` one (CWE-345, CWE-347). Nothing is rejected by one key alone.
func (x *BenchIndex) Finding(job, target string, trusted []string, tolPermille int64) BenchFinding {
	f := BenchFinding{Verdict: "unchecked"}
	j, t := x.jobs[job], x.results[target]
	if j == nil || t == nil {
		return f
	}
	own := x.said[[2]string{job, target}]
	made, okT := benchUnix(t.CreatedAt)
	admits := func(k string) bool { return trusted == nil || contains(trusted, k) }
	voted := map[string]bool{}
	var votes []benchVote
	count := map[bool]int{}
	for _, p := range x.byJob[job] { // oldest first: a key's first usable re-run is its vote
		if p.Checks != target {
			continue
		}
		r := x.results[p.ResultCID]
		at, okR := benchUnix(r.CreatedAt)
		tie := p.Role == "tiebreak"
		// SECURITY: in a job of several shards the checked result must itself be filed for the same shard, or an honest
		// run of another shard could be used against it (CWE-345).
		sameShard := j.Shards == 1 || (own != nil && own.Role == "primary" && own.Shard == p.Shard)
		if !sameShard || !okT || !okR || at+benchSkewSecs < made || !BenchSameTest(t, r) || p.Key == t.ProducerKey ||
			!admits(p.Key) || len(t.ItemScoresMicro) == 0 || t.ModelCID != j.ModelCID || t.Benchmark != j.Benchmark ||
			(!tie && !BenchDrawWins(p.Key, target, p.Ticket, j.VerifyPermille)) || voted[p.Key] || count[tie] >= BenchMaxVotes {
			f.Unused++
			continue
		}
		voted[p.Key] = true
		count[tie]++
		votes = append(votes, benchVote{p.Key, p.ResultCID, tie, BenchAgree(t.ItemScoresMicro, r.ItemScoresMicro, tolPermille), r.ItemScoresMicro})
	}
	checked, against := false, false
	for _, v := range votes {
		checked = checked || !v.tiebreak
		against = against || (!v.tiebreak && !v.agrees)
	}
	var obj []benchVote
	side := 0
	if admits(t.ProducerKey) { // SECURITY: a stranger's key is free, so it is no voice for its own result (CWE-345)
		side = 1
	}
	var sup []benchVote
	for _, v := range votes {
		switch {
		case v.tiebreak && !against: // without a dispute there is nothing to break
		case v.agrees:
			side++
			sup = append(sup, v)
			f.For = append(f.For, v.key)
		default:
			obj = append(obj, v)
			f.Against = append(f.Against, v.key)
		}
	}
	slices.Sort(f.For)
	slices.Sort(f.Against)
	// The largest group of objectors that agree with one of them (its centre); ties go to the lower record CID.
	var group []benchVote
	centre := ""
	for _, a := range obj {
		var g []benchVote
		for _, b := range obj {
			if a.cid == b.cid || BenchAgree(a.items, b.items, tolPermille) {
				g = append(g, b)
			}
		}
		if centre == "" || len(g) > len(group) || (len(g) == len(group) && a.cid < centre) {
			group, centre = g, a.cid
		}
	}
	mine := benchVote{key: t.ProducerKey, items: t.ItemScoresMicro}
	var standing, outside []benchVote
	switch {
	case !checked:
	case len(obj) == 0 || side > len(obj):
		f.Verdict, standing, outside = "confirmed", sup, obj
		if side > len(sup) {
			standing = append(slices.Clone(sup), mine)
		}
	case len(group) >= 2 && len(group) > side:
		f.Verdict, f.ReplacedBy, standing = "rejected", centre, group
		outside = append(slices.Clone(sup), mine)
		for _, v := range obj {
			if !slices.ContainsFunc(group, func(g benchVote) bool { return g.cid == v.cid }) {
				outside = append(outside, v)
			}
		}
	default:
		f.Verdict = "disputed"
	}
	// SECURITY: a strike needs two runs of the standing group against the run, and more of them against it than with
	// it, so a run inside the tolerance of most of the group is left alone (CWE-345).
	for _, o := range outside {
		n := 0
		for _, s := range standing {
			if !BenchAgree(s.items, o.items, tolPermille) {
				n++
			}
		}
		if n >= 2 && n*2 > len(standing) {
			f.Strikes = append(f.Strikes, o.key)
		}
	}
	slices.Sort(f.Strikes)
	return f
}

// Strikes splits the admitted keys: struck are those whose runs at least most times were contradicted by two others
// (see Finding), trusted are the rest. most = 0 strikes nobody. Both keep the order of admitted.
//
// Security: a provider that is wrong again and again no longer decides anything (CWE-345). Two admitted providers who
// work together can strike a third; the operator picks the list. trusted is never nil, because nil means "every key"
// to the other rules (CWE-636).
func (x *BenchIndex) Strikes(admitted []string, most int, tolPermille int64) (trusted, struck []string) {
	count := map[string]int{}
	for job, parts := range x.byJob {
		seen := map[string]bool{}
		for _, p := range parts {
			if p.Checks == "" || seen[p.Checks] {
				continue
			}
			seen[p.Checks] = true
			for _, k := range x.Finding(job, p.Checks, admitted, tolPermille).Strikes {
				count[k]++
			}
		}
	}
	trusted = []string{}
	for _, k := range admitted {
		if most > 0 && count[k] >= most {
			struck = append(struck, k)
		} else {
			trusted = append(trusted, k)
		}
	}
	return trusted, struck
}

// BenchRun is the run that counts for one shard of a job.
type BenchRun struct {
	Shard   int64
	CID     string // of the result record
	Result  *BenchResult
	Trusted bool // made by a key the caller trusts
	// First is the run that was made for the shard, and Checked what re-runs say about it (Finding; empty without a list
	// of trusted keys). After `rejected` the run above is the one that stands instead of the first one.
	First   string
	Checked BenchFinding
}

// benchMean is the mean of item scores in millionths, rounded half away from zero; false without items.
//
// Security: summed in 128 bits, so scores near the ends of int64 can't wrap around (CWE-190).
func benchMean(items []int64) (int64, bool) {
	if len(items) == 0 {
		return 0, false
	}
	sum := new(big.Int)
	for _, v := range items {
		sum.Add(sum, big.NewInt(v))
	}
	n := big.NewInt(int64(len(items)))
	half := new(big.Int).Set(n)
	if sum.Sign() < 0 {
		half.Neg(half)
	}
	sum.Add(sum.Lsh(sum, 1), half)
	return sum.Quo(sum, n.Lsh(n, 1)).Int64(), true
}

// benchShardLen is how many of n items shard s holds when they are dealt to shards in turns.
func benchShardLen(n, shards, s int64) int64 {
	if n <= s {
		return 0
	}
	return (n - s + shards - 1) / shards
}

// benchListSize is the item count of the whole list that fits the most (shard, item count) pairs: shard s has k
// items exactly when n is in shards*(k-1)+s+1 ..= shards*k+s. Ties go to the larger n; 0 without pairs.
func benchListSize(shards int64, sizes map[[2]int64]bool) int64 {
	type event struct{ at, step int64 }
	events := make([]event, 0, 2*len(sizes))
	for p := range sizes {
		s, k := p[0], p[1]
		events = append(events, event{shards*(k-1) + s + 1, 1}, event{shards*k + s + 1, -1})
	}
	slices.SortFunc(events, func(a, b event) int { return cmp.Compare(a.at, b.at) })
	var open, best, size int64
	for i := 0; i < len(events); {
		at := events[i].at
		for ; i < len(events) && events[i].at == at; i++ {
			open += events[i].step
		}
		if open > 0 && open >= best {
			best, size = open, at
		}
	}
	return size
}

// Runs returns the run that counts for each shard of a job, by shard. All of them were made with the same settings,
// benchmark version and item data, and their item counts fit one list. It is the rule of nexus-bench parts.rs `combine`:
// runs by trusted keys first (nil: all keys alike), then the lowest claim rank, then a producer's latest run; a run
// that trusted re-runs reject is replaced by the re-run that stands.
//
// Security: the value of a run must be the mean of its signed item scores (CWE-20). Strangers can't take a shard from
// a trusted key, nor move the job to settings of their own (CWE-345).
func (x *BenchIndex) Runs(job string, trusted []string, tolPermille int64) []BenchRun {
	j := x.jobs[job]
	if j == nil {
		return nil
	}
	groups := map[string][]BenchRun{} // by settings
	for _, p := range x.byJob[job] {
		if p.Role != "primary" {
			continue
		}
		cid := p.ResultCID
		// SECURITY: without a list of trusted keys no re-run takes a result out (CWE-345).
		var f BenchFinding
		if trusted != nil {
			if f = x.Finding(job, cid, trusted, tolPermille); f.Verdict == "rejected" {
				cid = f.ReplacedBy
			}
		}
		r := x.results[cid]
		if m, ok := benchMean(r.ItemScoresMicro); !ok || m-r.ValueMicro > 1 || r.ValueMicro-m > 1 {
			continue
		}
		k := r.Settings()
		groups[k] = append(groups[k], BenchRun{p.Shard, cid, r, trusted == nil || contains(trusted, r.ProducerKey), p.ResultCID, f})
	}
	var best []BenchRun
	var bestSize [3]int64
	var bestKey string
	for k, runs := range groups {
		chosen := benchChoose(j, runs)
		var size [3]int64 // shards by trusted keys, shards, items
		for _, r := range chosen {
			if r.Trusted {
				size[0]++
			}
			size[1]++
			size[2] += r.Result.NItems
		}
		c := slices.Compare(size[:], bestSize[:])
		// Of equally large groups the one with the smaller text, so every reader picks the same.
		if len(chosen) > 0 && (best == nil || c > 0 || (c == 0 && k < bestKey)) {
			best, bestSize, bestKey = chosen, size, k
		}
	}
	return best
}

// benchChoose picks the run that counts for each shard among runs with equal settings, by shard.
func benchChoose(j *BenchJob, runs []BenchRun) []BenchRun {
	known := slices.ContainsFunc(runs, func(r BenchRun) bool { return r.Trusted })
	sizes := map[[2]int64]bool{}
	for _, r := range runs {
		if r.Trusted || !known {
			sizes[[2]int64{r.Shard, r.Result.NItems}] = true
		}
	}
	n := benchListSize(j.Shards, sizes)
	type place struct {
		run  BenchRun
		rank string // "0" or "1" (a stranger) and the claim rank
	}
	best := map[int64]place{}
	for _, r := range runs {
		if r.Result.NItems != benchShardLen(n, j.Shards, r.Shard) {
			continue
		}
		rank := "1"
		if r.Trusted {
			rank = "0"
		}
		rank += BenchClaimRank(j.CID, r.Shard, "primary", r.Result.ProducerKey)
		old, has := best[r.Shard]
		// Times are one fixed text form, so text order is time order.
		newer := r.Result.CreatedAt > old.run.resultTime() ||
			(r.Result.CreatedAt == old.run.resultTime() && r.CID > old.run.CID)
		if !has || rank < old.rank || (rank == old.rank && newer) {
			best[r.Shard] = place{r, rank}
		}
	}
	out := make([]BenchRun, 0, len(best))
	for _, p := range best {
		out = append(out, p.run)
	}
	slices.SortFunc(out, func(a, b BenchRun) int { return cmp.Compare(a.Shard, b.Shard) })
	return out
}

func (r BenchRun) resultTime() string {
	if r.Result == nil {
		return ""
	}
	return r.Result.CreatedAt
}

// BenchCombine is the score of runs together: the mean over all their items in millionths and the number of items.
// False when there is nothing to score. The runs come from Runs, so they never overlap.
func BenchCombine(runs []BenchRun) (valueMicro, items int64, ok bool) {
	var all []int64
	for _, r := range runs {
		all = append(all, r.Result.ItemScoresMicro...)
	}
	valueMicro, ok = benchMean(all)
	return valueMicro, int64(len(all)), ok
}

// benchUnfiledSecs is how old a result must be before a missing part record means "its producer writes none" and not
// "it is still on its way".
const benchUnfiledSecs = 600

// BenchState says how far a job is.
type BenchState struct {
	Runs     []BenchRun // the run that counts for each shard that has one, by shard
	Complete bool       // every shard has one
	Latest   int64      // when the newest of these runs was made, seconds since 1970
}

// State says how far a job is at time now (seconds since 1970). Only runs by trusted keys finish a shard. Providers and
// gateways use this one rule, so they agree on what is still to be done.
//
// Parameters: trusted must not be nil; tolPermille as in Finding.
func (x *BenchIndex) State(job string, trusted []string, tolPermille, now int64) BenchState {
	var s BenchState
	j := x.jobs[job]
	if j == nil {
		return s
	}
	for _, r := range x.Runs(job, trusted, tolPermille) {
		if r.Trusted { // SECURITY: a stranger's run doesn't finish a shard (CWE-345)
			s.Runs = append(s.Runs, r)
		}
	}
	if len(s.Runs) == 0 && j.Shards == 1 {
		s.Runs = x.whole(j, trusted, tolPermille, now)
	}
	s.Complete = int64(len(s.Runs)) == j.Shards
	for _, r := range s.Runs {
		if at, ok := benchUnix(r.Result.CreatedAt); ok {
			s.Latest = max(s.Latest, at)
		}
	}
	return s
}

// whole finds a run of the whole test for a one-shard job when no part record leads to one: a result filed for the job
// whose value can't be worked out again from its items (very long lists have none), or a result without any part
// record that was made after the job was posted, as older programs and gateways publish them.
//
// Security: never the submitter's own result, and never one that is, or may be, only a shard (CWE-345).
func (x *BenchIndex) whole(j *BenchJob, trusted []string, tolPermille, now int64) []BenchRun {
	filed := map[string]bool{}
	for _, p := range x.byJob[j.CID] {
		filed[p.ResultCID] = filed[p.ResultCID] || p.Role == "primary"
	}
	var best BenchRun
	bestRank := ""
	for _, cid := range x.byTest[[2]string{j.ModelCID, j.Benchmark}] {
		r := x.results[cid]
		if r.ProducerKey == j.Key || !contains(trusted, r.ProducerKey) {
			continue
		}
		at, ok := benchUnix(r.CreatedAt)
		// Waiting for a part record makes sense only when the source of the records could show it.
		free := ok && !x.filed[cid] && at >= j.PostedAt-benchSkewSecs && (x.NoParts || now-at > benchUnfiledSecs)
		if !filed[cid] && !free {
			continue
		}
		// Every reader picks the same one, so checks are made against the same result.
		rank := BenchClaimRank(j.CID, 0, "primary", r.ProducerKey) + cid
		if bestRank == "" || rank < bestRank {
			best, bestRank = BenchRun{CID: cid, Result: r, Trusted: true, First: cid}, rank
		}
	}
	if bestRank == "" {
		return nil
	}
	best.Checked = x.Finding(j.CID, best.CID, trusted, tolPermille)
	return []BenchRun{best}
}
