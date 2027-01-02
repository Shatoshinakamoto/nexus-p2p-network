// swarmplan_test.go — tests for swarmplan.go (NBS-36): what providers find open in the same public records, without a
// server and without a runtime. Plain functions over signed test records, so they run on every system.
//
// SECURITY cases: strangers, submitters and struck providers finish nothing, check nothing and hold nothing (CWE-345);
// one shard never passes for a whole run (CWE-636); copies of one job don't make more work (CWE-770).
package benchprov

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/benchnet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharestore"
)

const swarmModel = "weights of the shared model"

var swarmDay = time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC) // "now" of these tests

func swarmTestKey(c string) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed([]byte(strings.Repeat(c, 32)))
}

func pubHex(k ed25519.PrivateKey) string { return hex.EncodeToString(k.Public().(ed25519.PublicKey)) }

// swarmSign signs any record the v1 way (Ed25519 over the canonical bytes without sig).
func swarmSign(key ed25519.PrivateKey, o map[string]any) []byte {
	p, _ := sharepkg.Canonical(o)
	o["sig"] = map[string]any{"public_key": pubHex(key), "signature": hex.EncodeToString(ed25519.Sign(key, p))}
	b, _ := sharepkg.Canonical(o)
	return b
}

func swarmCID(content string) string {
	cid, _, _ := sharestore.FileCID(context.Background(), strings.NewReader(content))
	return cid.String()
}

// swarmJobRec is a signed job; edit may change its fields before that.
func swarmJobRec(key ed25519.PrivateKey, suite string, shards int64, at time.Time, edit func(o map[string]any)) []byte {
	o := map[string]any{"format": sharepkg.BenchJobFormat, "model_cid": swarmCID(swarmModel),
		"pack_cid": "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku", "benchmark": suite, "tier": "quick",
		"shards": shards, "needs": map[string]any{"disk_mb": int64(1), "ram_mb": int64(100), "vram_mb": int64(0), "modality": "text"},
		"verify_permille": int64(0), "posted_at": benchnet.Stamp(at)}
	if edit != nil {
		edit(o)
	}
	return swarmSign(key, o)
}

func swarmJob(key ed25519.PrivateKey, content, suite string, shards int64, at time.Time) []byte {
	return swarmJobRec(key, suite, shards, at, func(o map[string]any) { o["model_cid"] = swarmCID(content) })
}

// swarmResult is a signed result with one point for every item that is 1. seed is a setting of the run.
func swarmResult(key ed25519.PrivateKey, suite string, items []int64, seed int64, at time.Time) []byte {
	return swarmResultOf(key, swarmCID(swarmModel), suite, items, seed, at)
}

func swarmResultOf(key ed25519.PrivateKey, model, suite string, items []int64, seed int64, at time.Time) []byte {
	scores, sum := make([]any, len(items)), int64(0)
	for i, x := range items {
		scores[i] = x * 1_000_000
		sum += x * 1_000_000
	}
	n := int64(len(items))
	return swarmSign(key, map[string]any{"format": sharepkg.BenchResultFormat, "model_cid": model, "model_name": "m",
		"benchmark": suite, "benchmark_version": "1", "data_sha256": strings.Repeat("d", 64), "config": map[string]any{"seed": seed},
		"value_micro": (2*sum + n) / (2 * n), "n_items": n, "item_scores_micro": scores, "hardware": "cpu-test", "created_at": benchnet.Stamp(at)})
}

// swarmPart says that result is key's run of a shard, or its run of the result checks.
func swarmPart(key ed25519.PrivateKey, job []byte, shard int64, role string, result, checks []byte, at time.Time) []byte {
	o := map[string]any{"format": sharepkg.BenchPartFormat, "job_cid": sharepkg.CIDOf(job), "shard": shard, "role": role,
		"result_cid": sharepkg.CIDOf(result), "created_at": benchnet.Stamp(at)}
	if checks != nil {
		o["checks"] = sharepkg.CIDOf(checks)
	}
	if role == "verify" {
		o["ticket"] = sharepkg.BenchDraw(key, sharepkg.CIDOf(checks))
	}
	return swarmSign(key, o)
}

func swarmWitness(key ed25519.PrivateKey, job []byte, at time.Time) []byte {
	return swarmSign(key, map[string]any{"format": sharepkg.BenchWitnessFormat, "job_cid": sharepkg.CIDOf(job), "seen_at": benchnet.Stamp(at)})
}

func swarmClaim(key ed25519.PrivateKey, job []byte, shard int64, from, until time.Time) []byte {
	return swarmSign(key, map[string]any{"format": sharepkg.BenchClaimFormat, "job_cid": sharepkg.CIDOf(job), "shard": shard,
		"role": "primary", "node_key": pubHex(key), "claimed_at": benchnet.Stamp(from), "expires_at": benchnet.Stamp(until)})
}

func swarmKind(raw []byte) string {
	var m struct {
		Format string `json:"format"`
	}
	_ = json.Unmarshal(raw, &m)
	switch m.Format {
	case sharepkg.BenchJobFormat:
		return "job"
	case sharepkg.BenchWitnessFormat:
		return "witness"
	case sharepkg.BenchClaimFormat:
		return "claim"
	case sharepkg.BenchResultFormat:
		return "result"
	case sharepkg.BenchPartFormat:
		return "part"
	case sharepkg.Format:
		return "package"
	}
	return ""
}

// swarmFill verifies records into a view, as reading them from a runtime does.
func swarmFill(t *testing.T, recs ...[]byte) *swarmNet {
	t.Helper()
	n := &swarmNet{model: swarmCID(swarmModel), packages: map[string]*swarmPackage{}}
	n.Jobs.Recs, n.Witnesses.Recs = map[string]*sharepkg.BenchJob{}, map[string]*sharepkg.BenchWitness{}
	n.Claims.Recs, n.Results.Recs = map[string]*sharepkg.BenchClaim{}, map[string]*sharepkg.BenchResult{}
	n.Parts.Recs = map[string]*sharepkg.BenchPart{}
	for _, raw := range recs {
		var err error
		cid, pol := sharepkg.CIDOf(raw), sharepkg.Policy{}
		switch swarmKind(raw) {
		case "job":
			n.Jobs.Recs[cid], err = sharepkg.VerifyBenchJob(raw, pol)
		case "witness":
			n.Witnesses.Recs[cid], err = sharepkg.VerifyBenchWitness(raw, pol)
		case "claim":
			n.Claims.Recs[cid], err = sharepkg.VerifyBenchClaim(raw, pol)
		case "result":
			n.Results.Recs[cid], err = sharepkg.VerifyBenchResult(raw, pol)
		case "part":
			n.Parts.Recs[cid], err = sharepkg.VerifyBenchPart(raw, pol)
		case "package":
			n.packages[cid] = packageOf(raw, n.model, pol, swarmDay)
		default:
			t.Fatalf("a record of no known kind: %.80s", raw)
		}
		if err != nil {
			t.Fatalf("%s: %v", swarmKind(raw), err)
		}
	}
	return n
}

// swarmLook prepares the plan of provider who over the records; every provider in all is admitted.
func swarmLook(t *testing.T, who string, all string, change func(p *swarmPlanner), recs ...[]byte) *swarmPlanner {
	t.Helper()
	p := &swarmPlanner{own: pubHex(swarmTestKey(who)), key: swarmTestKey(who), suites: []string{"gsm8k", "bbh"}, witnesses: 1,
		diskMB: 1 << 20, maxStrikes: 3, settle: 2 * time.Minute, now: swarmDay, net: swarmFill(t, recs...),
		failed: func(string) bool { return false }}
	for _, c := range all {
		p.admitted = append(p.admitted, pubHex(swarmTestKey(string(c))))
	}
	if change != nil {
		change(p)
	}
	p.prepare()
	return p
}

func swarmIDs(l []swarmTask) (out []string) {
	for _, t := range l {
		out = append(out, t.role+" "+string(rune('0'+t.shard)))
	}
	return out
}

func ago(d time.Duration) time.Time { return swarmDay.Add(-d) }

// Every provider starts with other shards of a job, and together they cover all of them.
func TestSwarmPlanSharesTheShards(t *testing.T) {
	job := swarmJobRec(swarmTestKey("S"), "gsm8k", 12, ago(time.Hour), nil)
	first := map[int64]string{}
	for _, who := range []string{"A", "B", "C"} {
		p := swarmLook(t, who, "ABC", nil, job, swarmWitness(swarmTestKey("A"), job, ago(50*time.Minute)))
		plan := p.plan(16, nil)
		if len(plan.tasks) != 12 {
			t.Fatalf("%s may run %d of 12 shards", who, len(plan.tasks))
		}
		last := 0
		for _, x := range plan.tasks {
			before, _ := p.place(&x)
			if before < last {
				t.Errorf("%s: shard %d with %d ahead comes after one with %d", who, x.shard, before, last)
			}
			if last = before; before == 0 {
				if first[x.shard] != "" {
					t.Errorf("shard %d is first for %s and %s", x.shard, first[x.shard], who)
				}
				first[x.shard] = who
			}
		}
		if got := p.plan(2, nil); len(got.tasks) != 2 {
			t.Errorf("%d tasks with a limit of 2", len(got.tasks))
		}
		if got := p.plan(16, map[string]bool{plan.tasks[0].id(): true}); len(got.tasks) != 11 {
			t.Errorf("a run that was tried is offered again")
		}
	}
	if len(first) != 12 {
		t.Errorf("only %d of 12 shards have a provider that is first in line", len(first))
	}
}

func TestSwarmPlanFollowsTheSettingsOfTheJob(t *testing.T) {
	a, b, sub := swarmTestKey("A"), swarmTestKey("B"), swarmTestKey("S")
	job := swarmJobRec(sub, "gsm8k", 3, ago(3*time.Hour), nil)
	seen := swarmWitness(a, job, ago(3*time.Hour))
	r0 := swarmResult(b, "gsm8k", []int64{1, 0}, 1, ago(2*time.Hour))
	base := [][]byte{job, seen, r0, swarmPart(b, job, 0, "primary", r0, nil, ago(2*time.Hour))}
	open := func(change func(p *swarmPlanner), more ...[]byte) ([]string, string) {
		p := swarmLook(t, "A", "AB", change, append(slices.Clone(base), more...)...)
		plan := p.plan(9, nil)
		ids := swarmIDs(plan.tasks)
		slices.Sort(ids)
		return ids, plan.skipped[sharepkg.CIDOf(job)]
	}
	if got, _ := open(nil); !slices.Equal(got, []string{"primary 1", "primary 2"}) {
		t.Errorf("with shard 0 done: %v", got)
	}
	// Our own run of shard 1 used another seed: shard 1 is still open, but not for us, and we can't add shard 2 either.
	r1 := swarmResult(a, "gsm8k", []int64{1, 1}, 7, ago(100*time.Minute))
	mine := [][]byte{r1, swarmPart(a, job, 1, "primary", r1, nil, ago(100*time.Minute))}
	if got, why := open(nil, mine...); got != nil || why != "other_settings" {
		t.Errorf("with other settings: %v %q", got, why)
	}
	// Nobody went on with the job for a day: then its other shards are run with our settings, and as soon as most of the
	// shards have these, shard 0 too.
	late := func(p *swarmPlanner) { p.now = swarmDay.Add(23 * time.Hour) }
	if got, _ := open(late, mine...); !slices.Equal(got, []string{"primary 2"}) {
		t.Errorf("after a day: %v", got)
	}
	r2 := swarmResult(a, "gsm8k", []int64{0, 1}, 7, swarmDay)
	if got, _ := open(late, append(slices.Clone(mine), r2, swarmPart(a, job, 2, "primary", r2, nil, swarmDay))...); !slices.Equal(got, []string{"primary 0"}) {
		t.Errorf("with most shards ours: %v", got)
	}
	// What the last run here used counts more than older records.
	if got, _ := open(func(p *swarmPlanner) {
		p.learned = map[string]string{"gsm8k\nquick": p.net.Results.Recs[sharepkg.CIDOf(r0)].Settings()}
	}, mine...); !slices.Equal(got, []string{"primary 2"}) {
		t.Errorf("after the settings were changed: %v", got)
	}
	// Settings of another tier say nothing about this one.
	if got, _ := open(func(p *swarmPlanner) { p.learned = map[string]string{"gsm8k\nfull": "x"} }); len(got) != 2 {
		t.Errorf("settings of another tier: %v", got)
	}
}

func TestSwarmPlanChecksAndTiebreaks(t *testing.T) {
	a, b, c, d, sub := swarmTestKey("A"), swarmTestKey("B"), swarmTestKey("C"), swarmTestKey("D"), swarmTestKey("S")
	at := ago(2 * time.Hour)
	always := func(o map[string]any) { o["verify_permille"] = int64(1000) }
	job := swarmJobRec(sub, "gsm8k", 2, ago(3*time.Hour), always)
	seen := swarmWitness(a, job, ago(3*time.Hour))
	r0, r1 := swarmResult(b, "gsm8k", []int64{1, 0, 1}, 1, at), swarmResult(c, "gsm8k", []int64{0, 0, 1}, 1, at)
	done := [][]byte{job, seen, r0, r1, swarmPart(b, job, 0, "primary", r0, nil, at), swarmPart(c, job, 1, "primary", r1, nil, at)}
	plan := func(who string, more ...[]byte) swarmPlan {
		return swarmLook(t, who, "ABCD", nil, append(slices.Clone(done), more...)...).plan(9, nil)
	}
	check := func(name string, got swarmPlan, want ...string) {
		t.Helper()
		ids := swarmIDs(got.tasks)
		if !slices.Equal(ids, want) {
			t.Errorf("%s: %v, want %v (%v)", name, ids, want, got.skipped)
		}
	}
	check("somebody who ran nothing", plan("A"), "verify 0", "verify 1")
	check("the producer of shard 0", plan("B"), "verify 1") // SECURITY: nobody checks his own result (CWE-345)
	got := plan("A").tasks[0]
	if got.target != sharepkg.CIDOf(r0) || got.ticket != sharepkg.BenchDraw(a, sharepkg.CIDOf(r0)) ||
		!containsStr(got.exclude, pubHex(b)) || !containsStr(got.exclude, pubHex(sub)) {
		t.Errorf("a check without its result, draw or excluded keys: %+v", got)
	}
	// A agrees with shard 0: nothing is left to check there, and A does not check it twice.
	same := swarmResult(a, "gsm8k", []int64{1, 0, 1}, 1, at.Add(time.Minute))
	yes := [][]byte{same, swarmPart(a, job, 0, "verify", same, r0, at.Add(time.Minute))}
	check("after a check that agrees", plan("D", yes...), "verify 1")
	check("the one who checked", plan("A", yes...), "verify 1")
	// A disagrees: one more run decides, by somebody who ran the shard neither way.
	other := swarmResult(a, "gsm8k", []int64{0, 1, 0}, 1, at.Add(time.Minute))
	no := [][]byte{other, swarmPart(a, job, 0, "verify", other, r0, at.Add(time.Minute))}
	check("a dispute", plan("D", no...), "tiebreak 0", "verify 1")
	check("a dispute, for the one who disagreed", plan("A", no...), "verify 1")
	check("a dispute, for the producer", plan("B", no...), "verify 1")
	// D agrees with A: the first result is replaced, and nothing is left to do for it.
	tie := swarmResult(d, "gsm8k", []int64{0, 1, 0}, 1, at.Add(2*time.Minute))
	no = append(no, tie, swarmPart(d, job, 0, "tiebreak", tie, r0, at.Add(2*time.Minute)))
	check("after the tiebreak", plan("C", no...))
	p := swarmLook(t, "C", "ABCD", nil, append(slices.Clone(done), no...)...)
	if st := p.state(p.index.Job(sharepkg.CIDOf(job))); !st.Complete ||
		(st.Runs[0].CID != sharepkg.CIDOf(other) && st.Runs[0].CID != sharepkg.CIDOf(tie)) {
		t.Errorf("the rejected run still counts: %+v", st.Runs)
	}
	// Our settings differ from those of the results: our run would prove nothing.
	p = swarmLook(t, "A", "ABCD", func(p *swarmPlanner) { p.learned = map[string]string{"gsm8k\nquick": "others"} }, done...)
	check("with other settings", p.plan(9, nil))
	// A job without a checking rate, and draws that lose.
	quiet := swarmJobRec(sub, "gsm8k", 1, ago(3*time.Hour), nil)
	res := swarmResult(b, "gsm8k", []int64{1, 0, 1}, 1, at)
	check("no checks wanted", swarmLook(t, "A", "AB", nil, quiet, swarmWitness(a, quiet, at), res,
		swarmPart(b, quiet, 0, "primary", res, nil, at)).plan(9, nil))
	wins := 0
	for i := range 40 {
		half := swarmJobRec(sub, "gsm8k", 1, ago(3*time.Hour), func(o map[string]any) {
			o["verify_permille"], o["listing_cid"] = int64(500), swarmCID(strings.Repeat("x", i))
		})
		res := swarmResult(b, "gsm8k", []int64{1, 0, int64(i % 2)}, int64(i), at)
		wins += len(swarmLook(t, "A", "AB", nil, half, swarmWitness(a, half, at), res,
			swarmPart(b, half, 0, "primary", res, nil, at)).plan(9, nil).tasks)
	}
	if wins < 8 || wins > 32 {
		t.Errorf("%d of 40 results are checked at a rate of one half", wins)
	}
}

func TestSwarmPlanLeavesStruckProvidersOut(t *testing.T) {
	a, b, c, d, sub := swarmTestKey("A"), swarmTestKey("B"), swarmTestKey("C"), swarmTestKey("D"), swarmTestKey("S")
	var recs [][]byte
	// B is contradicted by C and D in two jobs of different benchmarks.
	for i, suite := range []string{"gsm8k", "bbh"} {
		at := ago(5 * time.Hour)
		job := swarmJobRec(sub, suite, 1, ago(6*time.Hour), func(o map[string]any) { o["verify_permille"] = int64(1000) })
		bad := swarmResult(b, suite, []int64{0, 0, 0}, 1, at)
		rc := swarmResult(c, suite, []int64{1, 1, int64(i)}, 1, at.Add(time.Minute))
		rd := swarmResult(d, suite, []int64{1, 1, int64(i)}, 1, at.Add(time.Minute))
		recs = append(recs, job, swarmWitness(a, job, at), bad, rc, rd, swarmPart(b, job, 0, "primary", bad, nil, at),
			swarmPart(c, job, 0, "verify", rc, bad, at.Add(time.Minute)), swarmPart(d, job, 0, "tiebreak", rd, bad, at.Add(time.Minute)))
	}
	// A third job, run by B alone.
	job := swarmJobRec(sub, "gsm8k", 1, ago(2*time.Hour), func(o map[string]any) { o["tier"] = "full" })
	res := swarmResult(b, "gsm8k", []int64{1, 1, 0}, 1, ago(time.Hour))
	recs = append(recs, job, swarmWitness(a, job, ago(2*time.Hour)), res, swarmPart(b, job, 0, "primary", res, nil, ago(time.Hour)),
		swarmClaim(b, job, 0, ago(time.Minute), swarmDay.Add(50*time.Minute)))
	for _, c := range []struct {
		limit  int
		struck bool
	}{{0, false}, {3, false}, {2, true}} {
		p := swarmLook(t, "A", "ABCD", func(p *swarmPlanner) { p.maxStrikes = c.limit }, recs...)
		if got := containsStr(p.struck, pubHex(b)); got != c.struck {
			t.Errorf("limit %d: struck %v", c.limit, got)
		}
		// SECURITY: a struck provider's run does not finish a job, and its claim holds nothing (CWE-345).
		plan := p.plan(9, nil)
		if open := len(plan.tasks) == 1 && plan.tasks[0].job.CID == sharepkg.CIDOf(job); open != c.struck {
			t.Errorf("limit %d: tasks %v, skipped %v, lost %v", c.limit, swarmIDs(plan.tasks), plan.skipped, plan.lost)
		}
	}
	if p := swarmLook(t, "B", "ABCD", func(p *swarmPlanner) { p.maxStrikes = 2 }, recs...); !containsStr(p.struck, p.own) {
		t.Error("the struck provider does not notice it")
	}
	// With everybody struck nobody is trusted; nil would mean everybody.
	if p := swarmLook(t, "B", "B", func(p *swarmPlanner) { p.maxStrikes = 1 }, recs...); p.trusted == nil {
		t.Error("an empty list of trusted keys must not mean every key")
	}
}

func TestSwarmPlanRunsATestOnce(t *testing.T) {
	a, b, sub := swarmTestKey("A"), swarmTestKey("B"), swarmTestKey("S")
	tier := func(name string) func(o map[string]any) { return func(o map[string]any) { o["tier"] = name } }
	one := swarmJobRec(sub, "gsm8k", 2, ago(5*time.Hour), nil)
	two := swarmJobRec(swarmTestKey("T"), "gsm8k", 1, ago(4*time.Hour), nil)
	full := swarmJobRec(sub, "gsm8k", 1, ago(3*time.Hour), tier("full"))
	var seen [][]byte
	for i, j := range [][]byte{one, two, full} {
		seen = append(seen, j, swarmWitness(a, j, ago(time.Duration(5-i)*time.Hour)))
	}
	plan := func(change func(p *swarmPlanner), more ...[]byte) swarmPlan {
		return swarmLook(t, "A", "AB", change, append(slices.Clone(seen), more...)...).plan(9, nil)
	}
	id := func(j []byte) string { return sharepkg.CIDOf(j) }
	// The second job waits for the first: one score answers both. Another tier is another test.
	got := plan(nil)
	if len(got.tasks) != 3 || got.tasks[0].job.CID != id(one) || got.tasks[1].job.CID != id(one) || got.tasks[2].job.CID != id(full) ||
		got.skipped[id(two)] != "same_test_queued" {
		t.Fatalf("tasks %v, skipped %v", swarmIDs(got.tasks), got.skipped)
	}
	// A day without progress: the second job no longer waits.
	if got = plan(func(p *swarmPlanner) { p.now = swarmDay.Add(20 * time.Hour) }); len(got.tasks) != 4 {
		t.Errorf("after a day %v, skipped %v", swarmIDs(got.tasks), got.skipped)
	}
	// The first job is complete: its score answers the second one, but not the one of the larger tier.
	at := ago(2 * time.Hour)
	r0, r1 := swarmResult(b, "gsm8k", []int64{1, 0}, 1, at), swarmResult(b, "gsm8k", []int64{0, 0}, 1, at)
	parts := [][]byte{r0, r1, swarmPart(b, one, 0, "primary", r0, nil, at), swarmPart(b, one, 1, "primary", r1, nil, at)}
	if got = plan(nil, parts...); len(got.tasks) != 1 || got.tasks[0].job.CID != id(full) || got.skipped[id(two)] != "already_scored" ||
		got.skipped[id(one)] != "already_done" {
		t.Errorf("with a score: %v, skipped %v", swarmIDs(got.tasks), got.skipped)
	}
	// A score of the largest tier answers the smaller ones.
	rf := swarmResult(b, "gsm8k", []int64{1, 0, 0, 0}, 1, at)
	if got = plan(nil, rf, swarmPart(b, full, 0, "primary", rf, nil, at)); len(got.tasks) != 0 || got.skipped[id(one)] != "already_scored" ||
		got.skipped[id(two)] != "already_scored" {
		t.Errorf("with a full score: %v, skipped %v", swarmIDs(got.tasks), got.skipped)
	}
	// Nobody witnesses a job that is answered already, so this is the reason and not the missing witness.
	unseen := swarmJobRec(sub, "gsm8k", 1, ago(3*time.Hour), nil)
	if got = plan(nil, append(slices.Clone(parts), unseen)...); got.skipped[id(unseen)] != "already_scored" {
		t.Errorf("answered, without a witness: %v", got.skipped)
	}
	if got = plan(nil, unseen); got.skipped[id(unseen)] != "waiting_for_witnesses" {
		t.Errorf("open, without a witness: %v", got.skipped)
	}
	// A score from before the job was posted answers it only within the time the operator allows.
	late := swarmJobRec(sub, "gsm8k", 1, ago(time.Minute), nil)
	more := append(slices.Clone(parts), late, swarmWitness(a, late, ago(time.Minute)))
	for _, c := range []struct {
		reuse time.Duration
		want  string
	}{{0, ""}, {time.Hour, ""}, {3 * time.Hour, "already_scored"}} {
		if got = plan(func(p *swarmPlanner) { p.reuse = c.reuse }, more...); got.skipped[id(late)] != c.want {
			t.Errorf("reuse %v: %q", c.reuse, got.skipped[id(late)])
		}
	}
	// A job that failed here is left alone and holds nobody up.
	if got = plan(func(p *swarmPlanner) { p.failed = func(j string) bool { return j == id(one) } }); got.skipped[id(one)] != "failed_before" ||
		len(got.tasks) != 2 || got.tasks[0].job.CID != id(two) {
		t.Errorf("after failures: %v, skipped %v", swarmIDs(got.tasks), got.skipped)
	}
}

func TestSwarmPlanResultsWithoutAPartRecord(t *testing.T) {
	a, b, sub := swarmTestKey("A"), swarmTestKey("B"), swarmTestKey("S")
	job := swarmJobRec(sub, "gsm8k", 1, ago(3*time.Hour), func(o map[string]any) { o["verify_permille"] = int64(1000) })
	base := [][]byte{job, swarmWitness(a, job, ago(3*time.Hour))}
	big := swarmJobRec(sub, "gsm8k", 2, ago(4*time.Hour), func(o map[string]any) { o["tier"] = "full" })
	state := func(more ...[]byte) (string, []string) {
		plan := swarmLook(t, "A", "ABS", nil, append(slices.Clone(base), more...)...).plan(9, nil)
		return plan.skipped[sharepkg.CIDOf(job)], swarmIDs(plan.tasks)
	}
	if _, got := state(); !slices.Equal(got, []string{"primary 0"}) {
		t.Fatalf("an open job: %v", got)
	}
	// An older program publishes no part record: its result answers the job, and can be checked like any other.
	old := swarmResult(b, "gsm8k", []int64{1, 0, 1}, 1, ago(time.Hour))
	if _, got := state(old); !slices.Equal(got, []string{"verify 0"}) {
		t.Errorf("a result without a part record: %v", got)
	}
	for name, more := range map[string][][]byte{
		"made before the job was posted":    {swarmResult(b, "gsm8k", []int64{1, 0, 1}, 1, ago(4*time.Hour))},
		"its part record may be on the way": {swarmResult(b, "gsm8k", []int64{1, 0, 1}, 1, ago(time.Minute))},
		"by a stranger":                     {swarmResult(swarmTestKey("Z"), "gsm8k", []int64{1, 0, 1}, 1, ago(time.Hour))},
		"by the submitter":                  {swarmResult(sub, "gsm8k", []int64{1, 0, 1}, 1, ago(time.Hour))},
		"another benchmark":                 {swarmResult(b, "bbh", []int64{1, 0, 1}, 1, ago(time.Hour))},
		// SECURITY: one shard never passes for a whole run (CWE-636).
		"one shard of another job": {old, big, swarmPart(b, big, 1, "primary", old, nil, ago(time.Hour))},
		"filed for an unknown job": {old, swarmPart(b, []byte("no such job"), 0, "primary", old, nil, ago(time.Hour))},
	} {
		if _, got := state(more...); !slices.Equal(got, []string{"primary 0"}) {
			t.Errorf("%s: %v", name, got)
		}
	}
	// A very long list has no item scores: filed for the job it still answers it, but can't be checked.
	long := swarmSign(b, map[string]any{"format": sharepkg.BenchResultFormat, "model_cid": swarmCID(swarmModel), "model_name": "m",
		"benchmark": "gsm8k", "benchmark_version": "1", "data_sha256": strings.Repeat("d", 64), "config": map[string]any{},
		"value_micro": int64(500000), "n_items": int64(30000), "hardware": "cpu-test", "created_at": benchnet.Stamp(ago(time.Hour))})
	if why, got := state(long, swarmPart(b, job, 0, "primary", long, nil, ago(time.Hour))); why != "already_done" || got != nil {
		t.Errorf("a result without item scores: %q %v", why, got)
	}
}

func TestSwarmPlanClaimsOfOthers(t *testing.T) {
	sub := swarmTestKey("S")
	job := swarmJobRec(sub, "gsm8k", 1, ago(3*time.Hour), nil)
	id := sharepkg.CIDOf(job)
	rank := func(k string) string { return sharepkg.BenchClaimRank(id, 0, "primary", pubHex(swarmTestKey(k))) }
	first, second := "A", "B" // by rank
	if rank(second) < rank(first) {
		first, second = second, first
	}
	soon, end := swarmDay.Add(-time.Minute), swarmDay.Add(30*time.Minute)
	long := swarmDay.Add(-4 * time.Minute)
	claim := func(who string, from, until time.Time) []byte {
		return swarmClaim(swarmTestKey(who), job, 0, from, until)
	}
	for _, c := range []struct {
		name, who string
		free      bool
		claims    [][]byte
	}{
		{"nobody claimed it", second, true, nil},
		{"a provider with a better rank", second, false, [][]byte{claim(first, soon, end)}},
		{"a worse rank that is still waiting", first, true, [][]byte{claim(second, soon, end)}},
		{"a worse rank that is running", first, false, [][]byte{claim(second, long, end)}},
		{"a worse rank that claims for ever", first, true, [][]byte{claim(second, long, end), claim(second, long.Add(-30*time.Minute), long),
			claim(second, long.Add(-time.Hour), long.Add(-30*time.Minute))}},
		{"a claim that ended", second, true, [][]byte{claim(first, long, swarmDay)}},
		{"our own claim", second, true, [][]byte{claim(second, long, end)}},
		// SECURITY: a stranger, or the submitter, holds nothing (CWE-345).
		{"a stranger", second, true, [][]byte{claim("Z", long, end)}},
		{"the submitter", second, true, [][]byte{claim("S", long, end)}},
	} {
		p := swarmLook(t, c.who, "ABS", nil, append([][]byte{job, swarmWitness(swarmTestKey("A"), job, long)}, c.claims...)...)
		plan := p.plan(9, nil)
		if len(plan.tasks) == 1 != c.free || slices.Contains(plan.lost, id) == c.free {
			t.Errorf("%s: %d tasks, lost %v", c.name, len(plan.tasks), plan.lost)
		}
	}
}

func TestSwarmPlanWithAnOlderRuntime(t *testing.T) {
	a, b, sub := swarmTestKey("A"), swarmTestKey("B"), swarmTestKey("S")
	always := func(o map[string]any) { o["verify_permille"] = int64(1000) }
	one, many := swarmJobRec(sub, "gsm8k", 1, ago(3*time.Hour), always), swarmJobRec(sub, "bbh", 2, ago(3*time.Hour), always)
	recs := [][]byte{one, many, swarmWitness(a, one, ago(time.Hour)), swarmWitness(a, many, ago(time.Hour))}
	older := func(p *swarmPlanner) { p.net.NoParts = true }
	plan := swarmLook(t, "A", "AB", older, recs...).plan(9, nil)
	if !slices.Equal(swarmIDs(plan.tasks), []string{"primary 0"}) || plan.skipped[sharepkg.CIDOf(many)] != "runtime_without_parts" {
		t.Errorf("tasks %v, skipped %v", swarmIDs(plan.tasks), plan.skipped)
	}
	recs = append(recs, swarmResult(b, "gsm8k", []int64{1, 0, 1}, 1, ago(time.Hour)))
	if plan = swarmLook(t, "A", "AB", older, recs...).plan(9, nil); len(plan.tasks) != 0 {
		t.Errorf("a check that can't be published: %v", swarmIDs(plan.tasks))
	}
}

func TestSwarmPlanCountsOnlyAdmittedWitnesses(t *testing.T) {
	a, sub := swarmTestKey("A"), swarmTestKey("S")
	job := swarmJobRec(sub, "gsm8k", 1, ago(3*time.Hour), nil)
	j := swarmFill(t, job).Jobs.Recs[sharepkg.CIDOf(job)]
	wit := func(k ed25519.PrivateKey, at time.Time) *sharepkg.BenchWitness {
		x, err := sharepkg.VerifyBenchWitness(swarmWitness(k, job, at), sharepkg.Policy{})
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	early, late := wit(a, ago(5*time.Hour)), wit(swarmTestKey("B"), ago(time.Hour))
	if at, ok := swarmOrderTime(j, []*sharepkg.BenchWitness{early}, 1); !ok || at != j.PostedAt {
		t.Error("a sighting before the job was posted moves it ahead")
	}
	if at, ok := swarmOrderTime(j, []*sharepkg.BenchWitness{late, early, late}, 2); !ok || at != late.SeenAt {
		t.Error("the second sighting is the place in the queue")
	}
	if _, ok := swarmOrderTime(j, []*sharepkg.BenchWitness{early, early, wit(sub, ago(time.Hour))}, 2); ok {
		t.Error("one key counts twice, or the submitter counts")
	}
}
