// Tests of benchpart.go against answers written by the real Rust code (nexus-engine crates/nexus-bench/tests/job_parts.rs).
//
// SECURITY: Go must accept exactly the part records that Rust accepts, name the same reason for each refusal
// (CWE-20, CWE-347), believe the same statements (CWE-345) and reach the same verdict from the same re-runs.
package sharepkg

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"math"
	"os"
	"slices"
	"testing"
	"time"
)

type benchPartVectors struct {
	Cases []struct {
		Name, Record string
		Said         struct {
			Error       string
			CID, Signer string
			JobCID      string `json:"job_cid"`
			Shard       int64
			Role        string
			ResultCID   string `json:"result_cid"`
			CreatedAt   int64  `json:"created_at"`
			Checks      string
			Ticket      string
		}
	}
	Draws []struct {
		Signer    string
		ResultCID string `json:"result_cid"`
		Ticket    string
		Permille  int64
		Wins      bool
	}
	Agreement []struct {
		A, B      []int64
		Tolerance int64 `json:"tolerance_permille"`
		Agree     bool
	}
	Queue struct {
		Jobs, Parts, Results []string
		Trusted              []string
		WithTrust            benchCombined `json:"with_trust"`
		WithoutTrust         benchCombined `json:"without_trust"`
	}
	Verdicts struct {
		Result    string
		Tolerance int64 `json:"tolerance_permille"`
		Records   map[string]string
		Cases     []struct {
			Name           string
			Job            string
			Parts, Results []string
			Trusted        []string
			Said           struct {
				Verdict    string
				For        []string `json:"votes_for"`
				Against    []string `json:"votes_against"`
				ReplacedBy string   `json:"replaced_by"`
				Strikes    []string
				Unused     int `json:"unused_parts"`
			}
		}
	}
}

// benchCombined is what `nexus-bench queue parts` prints about the shared records.
type benchCombined struct {
	Jobs []struct {
		JobCID     string `json:"job_cid"`
		Have       []int64
		Results    []string
		ValueMicro int64 `json:"value_micro"`
		NItems     int64 `json:"n_items"`
	}
	Unused  int `json:"unused_parts"`
	Members []string
}

func loadBenchPartVectors(t *testing.T) *benchPartVectors {
	t.Helper()
	raw, err := os.ReadFile("testdata/bench-part-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	v := &benchPartVectors{}
	if err := json.Unmarshal(raw, v); err != nil || len(v.Cases) < 16 || len(v.Draws) < 16 || len(v.Verdicts.Cases) < 19 {
		t.Fatalf("vectors: %v", err)
	}
	return v
}

func mustJob(t *testing.T, s string) *BenchJob {
	t.Helper()
	j, err := VerifyBenchJob([]byte(s), Policy{})
	if err != nil {
		t.Fatal(err)
	}
	return j
}

func mustPart(t *testing.T, s string) *BenchPart {
	t.Helper()
	p, err := VerifyBenchPart([]byte(s), Policy{})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func mustResult(t *testing.T, s string) *BenchResult {
	t.Helper()
	r, err := VerifyBenchResult([]byte(s), Policy{})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestBenchPartRecordsAsRustReadsThem(t *testing.T) {
	v := loadBenchPartVectors(t)
	for _, c := range v.Cases {
		p, err := VerifyBenchPart([]byte(c.Record), Policy{})
		if c.Said.Error != "" {
			if err == nil || err.Error() != c.Said.Error {
				t.Errorf("%s: Go says %v, Rust %s", c.Name, err, c.Said.Error)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: refused: %v", c.Name, err)
			continue
		}
		s := c.Said
		if want := (BenchPart{s.CID, s.Signer, false, s.JobCID, s.Shard, s.Role, s.ResultCID, s.CreatedAt, s.Checks, s.Ticket}); *p != want {
			t.Errorf("%s: read as %+v, Rust says %+v", c.Name, *p, want)
		}
	}
	if _, err := VerifyBenchPart([]byte(v.Cases[0].Record), Policy{RequirePQ: true}); err == nil {
		t.Error("an Ed25519-only part record passed the post-quantum rule")
	}
	if _, err := VerifyBenchPart(make([]byte, MaxBenchQueueRecord+1), Policy{}); err == nil || err.Error() != "too_big" {
		t.Errorf("a long record: %v", err)
	}
}

func TestBenchDrawsAndAgreementAsInRust(t *testing.T) {
	v := loadBenchPartVectors(t)
	won := 0
	for i, d := range v.Draws {
		if got := BenchDrawWins(d.Signer, d.ResultCID, d.Ticket, d.Permille); got != d.Wins {
			t.Errorf("draw %d: %v, Rust says %v", i, got, d.Wins)
		} else if got {
			won++
		}
	}
	if won == 0 || won == len(v.Draws) {
		t.Fatal("the draws show nothing")
	}
	for i, a := range v.Agreement {
		if got := BenchAgree(a.A, a.B, a.Tolerance); got != a.Agree {
			t.Errorf("agreement %d: %v", i, got)
		}
	}
	// A draw made here is the one Rust makes for the same key (the key of the vectors is the seed 02 02 02 ...).
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = 2
	}
	k := ed25519.NewKeyFromSeed(seed)
	d := v.Draws[0]
	if hex.EncodeToString(k.Public().(ed25519.PublicKey)) != d.Signer || BenchDraw(k, d.ResultCID) != d.Ticket {
		t.Error("Go draws another ticket than Rust")
	}
	// SECURITY: nothing that is not a full signature by this key wins, at any rate (CWE-347).
	for _, bad := range []string{"", "00", d.Ticket[:126], "zz" + d.Ticket[2:], d.Ticket + "00"} {
		if BenchDrawWins(d.Signer, d.ResultCID, bad, 1000) {
			t.Errorf("ticket %q won", bad)
		}
	}
	if BenchDrawWins(d.Signer, d.ResultCID, d.Ticket, -1) || BenchDrawWins(d.Signer[:62], d.ResultCID, d.Ticket, 1000) {
		t.Error("a bad rate or key won")
	}
}

func TestBenchIndexBelievesWhatRustBelieves(t *testing.T) {
	v := loadBenchPartVectors(t)
	var jobs []*BenchJob
	var parts []*BenchPart
	results := map[string]*BenchResult{}
	for _, s := range v.Queue.Jobs {
		jobs = append(jobs, mustJob(t, s))
	}
	for _, s := range v.Queue.Parts {
		parts = append(parts, mustPart(t, s))
	}
	for _, s := range v.Queue.Results {
		results[CIDOf([]byte(s))] = mustResult(t, s)
	}
	x := NewBenchIndex(jobs, parts, results)
	var members []string
	for _, j := range jobs {
		for _, p := range x.Parts(j.CID) {
			members = append(members, p.ResultCID)
		}
	}
	slices.Sort(members)
	if x.Unused != v.Queue.WithTrust.Unused || !slices.Equal(members, v.Queue.WithTrust.Members) {
		t.Fatalf("unused %d, members %v", x.Unused, members)
	}
	if x.Job(jobs[0].CID) != jobs[0] || x.Job("x") != nil || x.Result(members[0]) == nil || x.Result("x") != nil {
		t.Error("look-ups")
	}
	// Which run counts for each shard, and what they add up to, with and without a list of trusted keys.
	for name, c := range map[string]struct {
		trusted []string
		want    benchCombined
	}{"with trust": {v.Queue.Trusted, v.Queue.WithTrust}, "without": {nil, v.Queue.WithoutTrust}} {
		if len(c.want.Jobs) != 2 {
			t.Fatalf("%s: %d jobs in the vectors", name, len(c.want.Jobs))
		}
		for _, w := range c.want.Jobs {
			runs := x.Runs(w.JobCID, c.trusted, BenchTolerance)
			var have []int64
			var cids []string
			for _, r := range runs {
				have, cids = append(have, r.Shard), append(cids, r.CID)
			}
			value, n, ok := BenchCombine(runs)
			if !ok || value != w.ValueMicro || n != w.NItems || !slices.Equal(have, w.Have) || !slices.Equal(cids, w.Results) {
				t.Errorf("%s: Go puts %v %v together as %d of %d items, Rust says %+v", name, have, cids, value, n, w)
			}
		}
	}
	if x.Runs("x", nil, BenchTolerance) != nil {
		t.Error("an unknown job has runs")
	}
	// SECURITY: a producer that says two things about one result is not believed at all (CWE-345).
	twice := *parts[0]
	twice.Shard = 1
	y := NewBenchIndex(jobs, append(slices.Clone(parts), &twice), results)
	if y.Unused != x.Unused+1 || len(y.Parts(jobs[0].CID)) != len(x.Parts(jobs[0].CID))-1 {
		t.Errorf("a contradiction: unused %d", y.Unused)
	}
	// The same statement signed again later is no contradiction.
	later := *parts[0]
	later.CID, later.CreatedAt = "later", later.CreatedAt+60
	if z := NewBenchIndex(jobs, append(slices.Clone(parts), &later), results); z.Unused != x.Unused {
		t.Errorf("a repeated statement: unused %d", z.Unused)
	}
}

func TestBenchFindingsAsInRust(t *testing.T) {
	v := loadBenchPartVectors(t).Verdicts
	seen := map[string]bool{}
	for _, c := range v.Cases {
		job := mustJob(t, v.Records[c.Job])
		var parts []*BenchPart
		results := map[string]*BenchResult{}
		for _, id := range c.Parts {
			parts = append(parts, mustPart(t, v.Records[id]))
		}
		for _, id := range c.Results {
			results[id] = mustResult(t, v.Records[id])
		}
		for range 2 { // the order of the records must not matter
			x := NewBenchIndex([]*BenchJob{job}, parts, results)
			f := x.Finding(job.CID, v.Result, c.Trusted, v.Tolerance)
			s := c.Said
			if f.Verdict != s.Verdict || !slices.Equal(f.For, s.For) || !slices.Equal(f.Against, s.Against) ||
				f.ReplacedBy != s.ReplacedBy || !slices.Equal(f.Strikes, s.Strikes) || x.Unused+f.Unused != s.Unused {
				t.Errorf("%s: Go says %+v (unused %d), Rust %+v", c.Name, f, x.Unused+f.Unused, s)
			}
			slices.Reverse(parts)
			seen[f.Verdict] = true
		}
	}
	if len(seen) != 4 {
		t.Errorf("the cases reach only %v", seen)
	}
	// Unknown ids are no verdict.
	if f := NewBenchIndex(nil, nil, nil).Finding("a", "b", nil, 950); f.Verdict != "unchecked" {
		t.Errorf("an unknown result: %+v", f)
	}
}

func TestBenchMeanAndListSize(t *testing.T) {
	for _, c := range []struct {
		items []int64
		want  int64
	}{{[]int64{1, 2}, 2}, {[]int64{-1, -2}, -2}, {[]int64{math.MaxInt64, math.MaxInt64}, math.MaxInt64},
		{[]int64{math.MinInt64, math.MinInt64}, math.MinInt64}, {[]int64{1000000, 0, 0}, 333333}} {
		if got, ok := benchMean(c.items); !ok || got != c.want {
			t.Errorf("mean of %v: %d", c.items, got)
		}
	}
	if _, ok := benchMean(nil); ok {
		t.Error("a mean of nothing")
	}
	for _, shards := range []int64{1, 2, 3, 7, 256} {
		for _, n := range []int64{1, 2, 5, 255, 256, 257, 1319} {
			sizes, sum := map[[2]int64]bool{}, int64(0)
			for s := range shards {
				if k := benchShardLen(n, shards, s); k > 0 {
					sizes[[2]int64{s, k}] = true
					sum += k
				}
			}
			size := benchListSize(shards, sizes)
			for p := range sizes {
				if benchShardLen(size, shards, p[0]) != p[1] {
					t.Errorf("%d items in %d shards: shard %d", n, shards, p[0])
				}
			}
			if sum != n {
				t.Errorf("%d items in %d shards add up to %d", n, shards, sum)
			}
		}
	}
	if benchListSize(4, nil) != 0 {
		t.Error("a list without shards")
	}
	// Two shards of a list of about 100 against three of one of about 1000: the larger group wins.
	mixed := map[[2]int64]bool{{0, 25}: true, {1, 25}: true, {1, 250}: true, {2, 250}: true, {3, 250}: true}
	if benchShardLen(benchListSize(4, mixed), 4, 2) != 250 {
		t.Error("the smaller group won")
	}
}

// A verify claim wins only with a winning draw of its own signer for the result under check.
func TestBenchClaimWinnerChecksTheDraw(t *testing.T) {
	v := loadBenchPartVectors(t)
	seed := make([]byte, ed25519.SeedSize)
	seed[0] = 9
	key := ed25519.NewKeyFromSeed(seed)
	pub := hex.EncodeToString(key.Public().(ed25519.PublicKey))
	job, target := mustJob(t, v.Queue.Jobs[0]).CID, v.Draws[0].ResultCID
	now, _ := benchUnix("2026-12-26T12:10:00Z")
	claim := func(ticket string) *BenchClaim {
		b, err := SignRecord(map[string]any{"format": BenchClaimFormat, "job_cid": job, "shard": int64(1), "role": "verify",
			"node_key": pub, "claimed_at": "2026-12-26T12:00:00Z", "expires_at": "2026-12-26T12:30:00Z", "result_cid": target,
			"ticket": ticket}, key, 0)
		if err != nil {
			t.Fatal(err)
		}
		c, err := VerifyBenchClaim(b, Policy{})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	q := BenchClaimQuery{JobCID: job, Shard: 1, Role: "verify", Now: now, ResultCID: target, VerifyPermille: 1000}
	good := claim(BenchDraw(key, target))
	if BenchClaimWinner([]*BenchClaim{good}, q) != good {
		t.Error("a winning draw did not win")
	}
	none := q
	none.VerifyPermille = 0
	if BenchClaimWinner([]*BenchClaim{good}, none) != nil {
		t.Error("a claim won although the job wants no checks")
	}
	// SECURITY: another key's ticket, or a ticket for another result, wins nothing (CWE-347).
	for _, bad := range []string{v.Draws[0].Ticket, BenchDraw(key, job)} {
		if BenchClaimWinner([]*BenchClaim{claim(bad)}, q) != nil {
			t.Error("a foreign ticket won")
		}
	}
	other := q
	other.ResultCID = job
	if BenchClaimWinner([]*BenchClaim{good}, other) != nil {
		t.Error("a claim for another result won")
	}
}

// SignRecord signs jobs and part records and refuses broken ones.
func TestSignJobAndPart(t *testing.T) {
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	id := "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"
	part := map[string]any{"format": BenchPartFormat, "job_cid": id, "shard": int64(0), "role": "primary", "result_cid": id,
		"created_at": "2026-12-26T12:00:00Z"}
	b, err := SignRecord(part, key, 0)
	if err != nil {
		t.Fatal(err)
	}
	if p, err := VerifyBenchPart(b, Policy{}); err != nil || p.CID != CIDOf(b) || p.Checks != "" {
		t.Errorf("own part record: %+v %v", p, err)
	}
	part["role"] = "verify"
	if _, err := SignRecord(part, key, 0); err == nil || err.Error() != "bad_checks" {
		t.Errorf("a check of nothing: %v", err)
	}
	job := map[string]any{"format": BenchJobFormat, "model_cid": id, "pack_cid": id, "benchmark": "gsm8k", "tier": "full",
		"shards": int64(4), "needs": map[string]any{"disk_mb": int64(1), "ram_mb": int64(1), "vram_mb": int64(0), "modality": "text"},
		"verify_permille": int64(100), "posted_at": "2026-12-26T12:00:00Z"}
	if b, err = SignRecord(job, key, 0); err != nil {
		t.Fatal(err)
	}
	if j, err := VerifyBenchJob(b, Policy{}); err != nil || j.Shards != 4 {
		t.Errorf("own job: %+v %v", j, err)
	}
	job["shards"] = int64(0)
	if _, err := SignRecord(job, key, 0); err == nil || err.Error() != "bad_shards" {
		t.Errorf("a job without shards: %v", err)
	}
}

// State: a job is done when every shard has a run by a trusted key; a one-shard job also counts an older program's
// result without a part record, but never one that may be a single shard, or the submitter's own.
func TestBenchState(t *testing.T) {
	const day = 1_800_000_000
	stamp := func(at int64) string { return time.Unix(at, 0).UTC().Format("2006-01-02T15:04:05Z") }
	res := func(key string, at int64) *BenchResult {
		return &BenchResult{ProducerKey: key, ModelCID: "m", Benchmark: "gsm8k", ValueMicro: 500_000, NItems: 2,
			ItemScoresMicro: []int64{0, 1_000_000}, CreatedAt: stamp(at)}
	}
	part := func(job, result, key string, shard int64) *BenchPart {
		return &BenchPart{CID: job + result, Key: key, JobCID: job, Shard: shard, Role: "primary", ResultCID: result, CreatedAt: day}
	}
	one := &BenchJob{CID: "one", Key: "s", ModelCID: "m", Benchmark: "gsm8k", Shards: 1, PostedAt: day}
	two := &BenchJob{CID: "two", Key: "s", ModelCID: "m", Benchmark: "gsm8k", Shards: 2, PostedAt: day}
	trusted := []string{"a", "b", "s"}
	for name, c := range map[string]struct {
		job     *BenchJob
		parts   []*BenchPart
		results map[string]*BenchResult
		noParts bool
		after   int64 // seconds after the job was posted
		runs    int
		done    bool
		latest  int64
	}{
		"nothing yet":                  {job: one, after: 9999},
		"a filed run":                  {one, []*BenchPart{part("one", "r", "a", 0)}, map[string]*BenchResult{"r": res("a", day+5)}, false, 6, 1, true, day + 5},
		"a stranger's run":             {one, []*BenchPart{part("one", "r", "x", 0)}, map[string]*BenchResult{"r": res("x", day+5)}, false, 9999, 0, false, 0},
		"the submitter's own":          {one, nil, map[string]*BenchResult{"r": res("s", day+5)}, false, 9999, 0, false, 0},
		"its part record may come":     {one, nil, map[string]*BenchResult{"r": res("a", day+5)}, false, 600, 0, false, 0},
		"no part record after 10 min":  {one, nil, map[string]*BenchResult{"r": res("a", day+5)}, false, 606, 1, true, day + 5},
		"no part records at all":       {one, nil, map[string]*BenchResult{"r": res("a", day+5)}, true, 6, 1, true, day + 5},
		"made before the job":          {one, nil, map[string]*BenchResult{"r": res("a", day-301)}, true, 9999, 0, false, 0},
		"it is a shard of another job": {one, []*BenchPart{part("two", "r", "a", 1)}, map[string]*BenchResult{"r": res("a", day+5)}, true, 9999, 0, false, 0},
		"one shard of two":             {two, []*BenchPart{part("two", "r", "a", 1)}, map[string]*BenchResult{"r": res("a", day+5)}, false, 9999, 1, false, day + 5},
		"both shards": {two, []*BenchPart{part("two", "r", "a", 1), part("two", "q", "b", 0)},
			map[string]*BenchResult{"r": res("a", day+5), "q": res("b", day+7)}, false, 9, 2, true, day + 7},
	} {
		// The index knows only the job in question, as a reader that asks for some benchmarks does.
		x := NewBenchIndex([]*BenchJob{c.job}, c.parts, c.results)
		x.NoParts = c.noParts
		if st := x.State(c.job.CID, trusted, BenchTolerance, day+c.after); len(st.Runs) != c.runs || st.Complete != c.done || st.Latest != c.latest {
			t.Errorf("%s: %+v", name, st)
		}
	}
	if st := NewBenchIndex(nil, nil, nil).State("one", trusted, BenchTolerance, day); st.Complete || st.Runs != nil {
		t.Errorf("an unknown job: %+v", st)
	}
}

func TestBenchClaimStalled(t *testing.T) {
	win := &BenchClaim{Key: "a", JobCID: "j", Shard: 1, Role: "primary"}
	other := func(f func(c *BenchClaim)) *BenchClaim { c := *win; f(&c); return &c }
	l := []*BenchClaim{win, win, nil, other(func(c *BenchClaim) { c.Key = "b" }), other(func(c *BenchClaim) { c.Shard = 0 }),
		other(func(c *BenchClaim) { c.Role = "verify" }), other(func(c *BenchClaim) { c.JobCID = "k" })}
	if BenchClaimStalled(l, win) {
		t.Error("two claims are no stall")
	}
	if !BenchClaimStalled(append(l, win), win) {
		t.Error("a third claim without a result does not count")
	}
}
