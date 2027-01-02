// swarmpkg_test.go — tests for swarmpkg.go and for what the planner does with packages (NBS-35/36): which catalog
// packages stand for this provider's weights file, and that many packages around one file don't make endless work.
// Plain functions over signed test records, so they run on every system. The look-up through a runtime is tested in
// swarmpkg_work_test.go.
//
// SECURITY cases: a package with anything that could change the answers is another model (CWE-636); a changed or
// unsigned manifest says nothing (CWE-347); a publisher neither scores nor checks nor holds a job for its own package
// (CWE-345); copies of one file stop counting as new work (CWE-400).
package benchprov

import (
	"crypto/ed25519"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

const swarmPackB = "bafkreiadymqrq26nyqbryrn7iw3fhqj35uzqeiksdhwpr454ohrbxpocye"

type swarmFile struct {
	path, content string
	bytes         int64 // 0: the length of content
}

// swarmPackageRec is a signed catalog package. Its files must be in the order of their paths.
func swarmPackageRec(key ed25519.PrivateKey, name string, edit func(o map[string]any), files ...swarmFile) []byte {
	var l []any
	for _, f := range files {
		n := f.bytes
		if n == 0 {
			n = int64(len(f.content))
		}
		l = append(l, map[string]any{"path": f.path, "bytes": n, "sha256": strings.Repeat("a", 64), "cid": swarmCID(f.content)})
	}
	o := map[string]any{"format": sharepkg.Format, "kind": "model", "name": name, "version": "1.0.0", "title": "T", "summary": "S",
		"categories": []any{"models/chat"}, "tags": []any{}, "licence": "MIT", "files": l, "root_cid": swarmCID(name),
		"labels": map[string]any{"contains_scripts": false, "mature": false}, "pointer_only": false, "created_at": "2026-12-22T04:00:00Z"}
	if edit != nil {
		edit(o)
	}
	return swarmSign(key, o)
}

// swarmPackageOf is a package that holds the weights file of these tests and a readme.
func swarmPackageOf(key ed25519.PrivateKey, name string) []byte {
	return swarmPackageRec(key, name, nil, swarmFile{path: "README.md", content: "a model"}, swarmFile{path: "model.gguf", content: swarmModel})
}

func TestSwarmPackageStandsForTheModelFile(t *testing.T) {
	pub := swarmTestKey("P")
	weights := swarmFile{path: "m/model.gguf", content: swarmModel}
	for _, c := range []struct {
		name  string
		files []swarmFile
		edit  func(o map[string]any)
		ours  bool
	}{
		{"the file alone", []swarmFile{weights}, nil, true},
		{"with a readme and a licence", []swarmFile{{path: "LICENSE", content: "MIT"}, {path: "README.md", content: "a model"}, weights}, nil, true},
		{"another whole-model format", []swarmFile{{path: "MODEL.NXM", content: swarmModel}}, nil, true},
		{"sources instead of a copy", []swarmFile{weights}, func(o map[string]any) { o["pointer_only"] = true }, true},
		{"another model", []swarmFile{{path: "model.gguf", content: "other weights"}}, nil, false},
		{"our file under a name that says nothing", []swarmFile{{path: "model.dat", content: swarmModel}}, nil, false},
		{"our file and another model", []swarmFile{weights, {path: "z.gguf", content: "other weights"}}, nil, false},
		{"another model and our file", []swarmFile{{path: "a.gguf", content: "other weights"}, weights}, nil, false},
		{"our file twice", []swarmFile{weights, {path: "z.gguf", content: swarmModel}}, nil, false},
		{"an adapter", []swarmFile{{path: "adapter.SafeTensors", content: "a"}, weights}, nil, false},
		{"a large file of unknown kind", []swarmFile{{path: "extra", content: "x", bytes: swarmSmallFile + 1}, weights}, nil, false},
		{"a file as large as allowed", []swarmFile{{path: "extra", content: "x", bytes: swarmSmallFile}, weights}, nil, true},
		{"a format with settings in other files", []swarmFile{{path: "model.safetensors", content: swarmModel}}, nil, false},
		{"another kind of package", []swarmFile{weights}, func(o map[string]any) { o["kind"] = "lora" }, false},
	} {
		raw := swarmPackageRec(pub, "p", c.edit, c.files...)
		k := packageOf(raw, swarmCID(swarmModel), sharepkg.Policy{}, swarmDay)
		if k.ours != c.ours || k.publisher != pubHex(pub) || !k.asked.Equal(swarmDay) {
			t.Errorf("%s: %+v", c.name, k)
		}
		n := &swarmNet{model: swarmCID(swarmModel), packages: map[string]*swarmPackage{sharepkg.CIDOf(raw): k}}
		if n.runs(sharepkg.CIDOf(raw)) != c.ours || !n.runs(n.model) || n.runs("other") || n.publisher(n.model) != "" {
			t.Errorf("%s: the ids of this model are wrong", c.name)
		}
	}
	// SECURITY: a changed manifest, one without the second signature that the operator asks for, and none at all say
	// nothing about a package, not even who published it (CWE-347).
	good := swarmPackageOf(pub, "p")
	for name, raw := range map[string][]byte{"changed": []byte(strings.Replace(string(good), `"name":"p"`, `"name":"q"`, 1)), "none": nil} {
		if k := packageOf(raw, swarmCID(swarmModel), sharepkg.Policy{}, swarmDay); k.ours || k.publisher != "" {
			t.Errorf("%s: %+v", name, k)
		}
	}
	if k := packageOf(good, swarmCID(swarmModel), sharepkg.Policy{RequirePQ: true}, swarmDay); k.ours || k.publisher != "" {
		t.Errorf("without a post-quantum signature: %+v", k)
	}
}

// jobFor is a job for one shard of gsm8k that names the package, posted some hours ago, and our sighting of it.
func jobFor(pack []byte, hours int, edit func(o map[string]any)) (job, seen []byte) {
	at := ago(time.Duration(hours) * time.Hour)
	job = swarmJobRec(swarmTestKey("S"), "gsm8k", 1, at, func(o map[string]any) {
		o["model_cid"] = sharepkg.CIDOf(pack)
		if edit != nil {
			edit(o)
		}
	})
	return job, swarmWitness(swarmTestKey("A"), job, at)
}

// The publisher P of a package is a provider like the others, but not for its own package.
func TestSwarmPlanLeavesThePublisherOut(t *testing.T) {
	b, pub := swarmTestKey("B"), swarmTestKey("P")
	pack := swarmPackageOf(pub, "p")
	job, seen := jobFor(pack, 5, func(o map[string]any) { o["verify_permille"] = int64(1000) })
	id, at := sharepkg.CIDOf(job), ago(4*time.Hour)
	base := [][]byte{pack, job, seen}
	look := func(who string, more ...[]byte) (*swarmPlanner, swarmPlan) {
		p := swarmLook(t, who, "ABCP", nil, append(slices.Clone(base), more...)...)
		return p, p.plan(9, nil)
	}
	if _, plan := look("P"); len(plan.tasks) != 0 || plan.skipped[id] != "own_package" {
		t.Errorf("the publisher: %v, %v", swarmIDs(plan.tasks), plan.skipped)
	}
	// Neither its claim nor its rank keeps anyone from the job.
	claim := swarmClaim(pub, job, 0, ago(3*time.Minute), swarmDay.Add(50*time.Minute))
	if _, plan := look("A", claim); len(plan.tasks) != 1 || plan.tasks[0].role != "primary" || !slices.Contains(plan.tasks[0].exclude, pubHex(pub)) {
		t.Errorf("with a claim of the publisher: %v, %v", swarmIDs(plan.tasks), plan.skipped)
	}
	// Its own run is none, with or without a statement about it.
	run := swarmResultOf(pub, sharepkg.CIDOf(pack), "gsm8k", []int64{1, 1, 1}, 1, at)
	for _, recs := range [][][]byte{{run}, {run, swarmPart(pub, job, 0, "primary", run, nil, at)}} {
		if p, plan := look("A", recs...); len(plan.tasks) != 1 || plan.tasks[0].role != "primary" || p.state(p.jobs[0]).Complete {
			t.Errorf("with a run of the publisher: %v, %v", swarmIDs(plan.tasks), plan.skipped)
		}
	}
	// B ran it. The publisher contradicts B, which counts for nothing: A still finds the run unchecked.
	good := swarmResultOf(b, sharepkg.CIDOf(pack), "gsm8k", []int64{0, 0, 1}, 1, at)
	recs := [][]byte{good, swarmPart(b, job, 0, "primary", good, nil, at), run, swarmPart(pub, job, 0, "verify", run, good, ago(3*time.Hour))}
	if p, plan := look("A", recs...); !slices.Equal(swarmIDs(plan.tasks), []string{"verify 0"}) || !slices.Contains(plan.tasks[0].exclude, pubHex(pub)) ||
		p.index.Finding(id, sharepkg.CIDOf(good), p.trusted, sharepkg.BenchTolerance).Verdict != "unchecked" {
		t.Errorf("with a check of the publisher: %v, %v", swarmIDs(plan.tasks), plan.skipped)
	}
}

// One weights file in many packages gets a few scores and not one for every package.
func TestSwarmPlanStopsAtSomeCopies(t *testing.T) {
	b := swarmTestKey("B")
	var recs [][]byte
	var ids []string
	add := func(pack []byte, hours int, edit func(o map[string]any)) []byte {
		job, seen := jobFor(pack, hours, edit)
		recs, ids = append(recs, pack, job, seen), append(ids, sharepkg.CIDOf(job))
		return job
	}
	packs, jobs := [][]byte{}, [][]byte{}
	for i := range 5 {
		pack := swarmPackageOf(swarmTestKey(string(rune('P'+i))), fmt.Sprintf("copy-%d", i))
		packs, jobs = append(packs, pack), append(jobs, add(pack, 20-i, nil))
	}
	file := swarmJobRec(swarmTestKey("S"), "gsm8k", 1, ago(10*time.Hour), nil) // names the weights file itself
	recs = append(recs, file, swarmWitness(swarmTestKey("A"), file, ago(10*time.Hour)))
	plan := func(change func(p *swarmPlanner), more ...[]byte) swarmPlan {
		return swarmLook(t, "A", "AB", change, append(slices.Clone(recs), more...)...).plan(9, nil)
	}
	names := func(l []swarmTask) (out []string) {
		for _, x := range l {
			out = append(out, x.job.CID)
		}
		return out
	}
	// The first ones in the queue are run, the others wait for them.
	got := plan(nil)
	if !slices.Equal(names(got.tasks), ids[:swarmCopies]) || got.skipped[ids[3]] != "same_test_queued" || got.skipped[ids[4]] != "same_test_queued" ||
		got.skipped[sharepkg.CIDOf(file)] != "same_test_queued" {
		t.Fatalf("tasks %v, skipped %v", names(got.tasks), got.skipped)
	}
	// Two of them have a score: a third id still gets one. A score of one package is no score of another.
	scored := func(i int) []([]byte) {
		at := ago(2 * time.Hour)
		r := swarmResultOf(b, sharepkg.CIDOf(packs[i]), "gsm8k", []int64{1, 0, 1}, 1, at)
		return [][]byte{r, swarmPart(b, jobs[i], 0, "primary", r, nil, at)}
	}
	two := slices.Concat(scored(0), scored(1))
	if got = plan(nil, two...); !slices.Equal(names(got.tasks), ids[2:3]) || got.skipped[ids[3]] != "same_test_queued" {
		t.Errorf("with two scores: %v, skipped %v", names(got.tasks), got.skipped)
	}
	// Three of them have one: that has to do, also for the file itself, until the scores are old.
	three := append(two, scored(2)...)
	if got = plan(nil, three...); len(got.tasks) != 0 || got.skipped[ids[3]] != "already_scored" || got.skipped[ids[4]] != "already_scored" ||
		got.skipped[sharepkg.CIDOf(file)] != "already_scored" || got.skipped[ids[0]] != "already_done" {
		t.Errorf("with three scores: %v, skipped %v", names(got.tasks), got.skipped)
	}
	late, seen := jobFor(packs[4], 0, nil) // posted two hours after the scores
	for reuse, want := range map[time.Duration]string{time.Hour: "", 3 * time.Hour: "already_scored"} {
		if got = plan(func(p *swarmPlanner) { p.reuse = reuse }, append(slices.Clone(three), late, seen)...); got.skipped[sharepkg.CIDOf(late)] != want {
			t.Errorf("reuse %v: %q", reuse, got.skipped[sharepkg.CIDOf(late)])
		}
	}
	// Another tier is another test, a score of a larger one is not. A second job for one of the ids makes no new copy.
	more := func(tier string) string {
		job, seen := jobFor(packs[3], 1, func(o map[string]any) { o["tier"] = tier })
		return plan(nil, append(slices.Clone(three), job, seen)...).skipped[sharepkg.CIDOf(job)]
	}
	if got := more("full"); got != "" {
		t.Errorf("a larger test: %q", got)
	}
	again := swarmJobRec(swarmTestKey("T"), "gsm8k", 1, ago(9*time.Hour), func(o map[string]any) { o["model_cid"] = sharepkg.CIDOf(packs[0]) })
	if got = plan(func(p *swarmPlanner) { p.reuse = 0 }, again, swarmWitness(swarmTestKey("A"), again, ago(9*time.Hour))); got.skipped[sharepkg.CIDOf(again)] != "same_test_queued" ||
		!slices.Equal(names(got.tasks), ids[:swarmCopies]) {
		t.Errorf("a second job for one package: %v, skipped %v", names(got.tasks), got.skipped)
	}
}

// With a test pack of its own a provider runs only jobs for that pack, and only their scores answer such a job.
func TestSwarmPlanKeepsToItsTestPack(t *testing.T) {
	b := swarmTestKey("B")
	other := swarmJobRec(swarmTestKey("T"), "gsm8k", 1, ago(5*time.Hour), func(o map[string]any) { o["pack_cid"] = swarmPackB })
	job := swarmJobRec(swarmTestKey("S"), "gsm8k", 1, ago(3*time.Hour), nil)
	run := swarmResult(b, "gsm8k", []int64{1, 1, 1}, 1, ago(4*time.Hour))
	recs := [][]byte{other, job, run, swarmPart(b, other, 0, "primary", run, nil, ago(4*time.Hour)),
		swarmWitness(swarmTestKey("A"), other, ago(5*time.Hour)), swarmWitness(swarmTestKey("A"), job, ago(3*time.Hour))}
	plan := func(pack string) swarmPlan {
		return swarmLook(t, "A", "AB", func(p *swarmPlanner) {
			p.reuse = 30 * 24 * time.Hour
			if pack != "" {
				p.packs = map[string]string{"gsm8k": pack}
			}
		}, recs...).plan(9, nil)
	}
	if got := plan(""); len(got.tasks) != 0 || got.skipped[sharepkg.CIDOf(job)] != "already_scored" {
		t.Errorf("with any pack: %v, %v", swarmIDs(got.tasks), got.skipped)
	}
	j, _ := sharepkg.VerifyBenchJob(job, sharepkg.Policy{})
	if got := plan(j.PackCID); len(got.tasks) != 1 || got.tasks[0].job.CID != j.CID || got.skipped[sharepkg.CIDOf(other)] != "other_pack" {
		t.Errorf("with the pack of the job: %v, %v", swarmIDs(got.tasks), got.skipped)
	}
	if got := plan(swarmPackB); len(got.tasks) != 0 || got.skipped[j.CID] != "other_pack" || got.skipped[sharepkg.CIDOf(other)] != "already_done" {
		t.Errorf("with another pack: %v, %v", swarmIDs(got.tasks), got.skipped)
	}
}
