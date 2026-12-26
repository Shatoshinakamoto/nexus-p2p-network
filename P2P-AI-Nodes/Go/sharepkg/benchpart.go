// =============================================================================
// File: sharepkg/benchpart.go
// Purpose: Go side of `nexus-bench-part-v1` (nexus-engine crates/nexus-bench/src/decentral.rs, parts.rs, tally.rs; plan
//
//	rows NBS-33 and NBS-36). A benchmark job can be split into shards that different providers run. A result
//	record names no job, so its producer also signs a part record: "this result is shard 2 of job X", or "it is
//	my re-run of that other result". This file reads part records, links them with their jobs and results, and
//	says what the re-runs of a result add up to. A provider uses it to find work that is still open; a gateway
//	uses it to accept shards that peers ran.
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
//   - CWE-400: size cap before parsing; at most BenchMaxVotes re-runs of each kind are compared with each other.
//
// Dependencies: this package only. The rules are pinned to the Rust code by testdata/bench-part-vectors.json, a copy of
//
//	nexus-engine crates/nexus-bench/tests/data/part-vectors.json.
//
// =============================================================================
package sharepkg

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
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

// BenchSameTest says whether b is a run of the same items of the same test as a. Another number of items is another
// selection of them.
func BenchSameTest(a, b *BenchResult) bool {
	return a.ModelCID == b.ModelCID && a.Benchmark == b.Benchmark && a.BenchmarkVersion == b.BenchmarkVersion &&
		a.DataSHA256 == b.DataSHA256 && len(a.ItemScoresMicro) == len(b.ItemScoresMicro)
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
	// Unused counts statements that could not be used.
	Unused int
}

// NewBenchIndex links statements with their jobs and results, by the rule of nexus-bench parts.rs `Index::build`.
//
// Parameters: verified records; results by the CID of their bytes. Statements about jobs or results that are not in
// the lists are counted in Unused.
//
// Security: see the file header. The caller bounds the number of records (CWE-400); the work grows with it.
func NewBenchIndex(jobs []*BenchJob, parts []*BenchPart, results map[string]*BenchResult) *BenchIndex {
	x := &BenchIndex{jobs: map[string]*BenchJob{}, results: results, said: map[[2]string]*BenchPart{},
		byJob: map[string][]*BenchPart{}}
	for _, j := range jobs {
		x.jobs[j.CID] = j
	}
	contradicted := map[[2]string]bool{}
	for _, p := range parts {
		j, r := x.jobs[p.JobCID], results[p.ResultCID]
		// SECURITY: only the producer can say what its result is, and only about a job for that model and benchmark;
		// the submitter's own run never counts (CWE-345).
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
	for _, v := range votes {
		switch {
		case v.tiebreak && !against: // without a dispute there is nothing to break
		case v.agrees:
			side++
			f.For = append(f.For, v.key)
		default:
			obj = append(obj, v)
			f.Against = append(f.Against, v.key)
		}
	}
	slices.Sort(f.For)
	slices.Sort(f.Against)
	// The largest group of objectors that agree with one of them; ties go to the lower record CID.
	group, centre := 0, ""
	for _, a := range obj {
		n := 0
		for _, b := range obj {
			if a.cid == b.cid || BenchAgree(a.items, b.items, tolPermille) {
				n++
			}
		}
		if centre == "" || n > group || (n == group && a.cid < centre) {
			group, centre = n, a.cid
		}
	}
	switch {
	case !checked:
	case len(obj) == 0 || side > len(obj):
		f.Verdict = "confirmed"
	case group >= 2 && group > side:
		f.Verdict, f.ReplacedBy = "rejected", centre
	default:
		f.Verdict = "disputed"
	}
	return f
}
