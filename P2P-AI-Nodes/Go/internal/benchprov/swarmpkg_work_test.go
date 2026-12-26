//go:build !windows

// swarmpkg_work_test.go — tests for the look-up of catalog packages in `p2pbench swarm-work` (swarmpkg.go), with the
// stand-in runtime and the shell runner of swarmwork_test.go.
//
// SECURITY cases: ids that no catalog knows neither hold up a pass nor are asked for again and again (CWE-400); a
// runtime without a catalog stops nothing but the jobs that need it, and does not fill the log (CWE-779).
package benchprov

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

// A hub's job names the package. Two providers that have its weights file finish it, and both name the package too.
func TestSwarmWorkRunsAPackage(t *testing.T) {
	rt := newFakeRuntime(t)
	a, b := newSwarmProv(t, rt, "A", swarmTestKey("B")), newSwarmProv(t, rt, "B", swarmTestKey("A"))
	pack := rt.list(swarmPackageOf(swarmTestKey("P"), "p"))
	foreign := rt.list(swarmPackageRec(swarmTestKey("P"), "q", nil, swarmFile{path: "m.gguf", content: "other weights"}))
	own := rt.list(swarmPackageOf(a.Key, "mine"))
	at := time.Now().Add(-time.Minute)
	post := func(model string, shards int64) string {
		job := swarmJobRec(swarmTestKey("S"), "gsm8k", shards, at, func(o map[string]any) {
			o["model_cid"], o["verify_permille"] = model, int64(1000)
		})
		rt.add(job)
		return sharepkg.CIDOf(job)
	}
	job, strange, mine := post(pack, 2), post(foreign, 1), post(own, 1)
	for _, p := range []*swarmProv{a, b} {
		p.answerFor(pack, "gsm8k", 0, 1, 1, 1)
		p.answerFor(pack, "gsm8k", 1, 0, 1, 0)
		p.answerFor(own, "gsm8k", 0, 1, 1, 0)
	}
	roles := map[string]int{}
	var ra, rb SwarmWorkReport
	for range 5 {
		ra, rb = a.pass(), b.pass()
		for _, r := range append(slices.Clone(ra.Runs), rb.Runs...) {
			if r.Job == job {
				roles[r.Role+strconv.FormatInt(r.Shard, 10)]++
			}
		}
	}
	if len(roles) != 4 || ra.Skipped[job] != "already_done" || rb.Skipped[job] != "already_done" {
		t.Errorf("runs %v; A %+v; B %+v", roles, ra, rb)
	}
	if ra.Skipped[strange] != "other_model" || ra.Skipped[mine] != "own_package" || rb.Skipped[mine] != "already_done" {
		t.Errorf("the other jobs: A %v, B %v", ra.Skipped, rb.Skipped)
	}
	look := swarmLook(t, "A", "AB", func(p *swarmPlanner) {
		p.now = time.Now()
		p.net.packages[pack] = &swarmPackage{ours: true, publisher: pubHex(swarmTestKey("P"))}
		p.net.packages[own] = &swarmPackage{ours: true, publisher: pubHex(a.Key)}
	}, slices.Concat(rt.of("job"), rt.of("result"), rt.of("part"))...)
	if value, n, ok := sharepkg.BenchCombine(look.index.Runs(job, look.trusted, sharepkg.BenchTolerance)); !ok || n != 6 || value != 666667 {
		t.Errorf("score %d over %d items (%v)", value, n, ok)
	}
	// Every manifest was read once by each of them.
	for _, id := range []string{pack, foreign, own} {
		if rt.gets[id] != 2 {
			t.Errorf("a manifest was asked for %d times", rt.gets[id])
		}
	}
}

// The listing arrives after the job. Until then the job is somebody else's; then what others did for it counts at once.
func TestSwarmWorkFindsAPackageLater(t *testing.T) {
	rt := newFakeRuntime(t)
	a := newSwarmProv(t, rt, "A", swarmTestKey("B"))
	now := time.Now()
	a.Now = func() time.Time { return now }
	raw := swarmPackageOf(swarmTestKey("P"), "p")
	pack := sharepkg.CIDOf(raw)
	name := func(o map[string]any) { o["model_cid"] = pack }
	done := swarmJobRec(swarmTestKey("S"), "gsm8k", 1, now.Add(-2*time.Hour), name)
	run := swarmResultOf(swarmTestKey("B"), pack, "gsm8k", []int64{1, 0, 1}, 1, now.Add(-time.Hour))
	rt.add(done, run, swarmPart(swarmTestKey("B"), done, 0, "primary", run, nil, now.Add(-time.Hour)))
	id := sharepkg.CIDOf(done)
	for range 3 {
		if rep := a.pass(); rep.Skipped[id] != "other_model" || len(rep.Ran) != 0 {
			t.Fatalf("without the listing: %+v", rep)
		}
	}
	if rt.gets[pack] != 1 || rt.gets[sharepkg.CIDOf(run)] != 1 {
		t.Errorf("the manifest was asked for %d times, the result fetched %d times", rt.gets[pack], rt.gets[sharepkg.CIDOf(run)])
	}
	rt.list(raw)
	if rep := a.pass(); rep.Skipped[id] != "other_model" {
		t.Errorf("asked again too soon: %+v", rep)
	}
	now = now.Add(swarmLookAgain)
	if rep := a.pass(); rep.Skipped[id] != "already_done" || len(a.runs()) != 0 || rt.gets[pack] != 2 {
		t.Errorf("with the listing: %+v, runner started for %v, manifest asked for %d times", rep, a.runs(), rt.gets[pack])
	}
	now = now.Add(swarmLookAgain)
	if a.pass(); rt.gets[pack] != 2 {
		t.Errorf("a known manifest was asked for again")
	}
}

// The runtime has not heard of a package yet, so it is told to look at its hub, and the job is found soon afterwards.
func TestSwarmWorkAsksTheHub(t *testing.T) {
	rt := newFakeRuntime(t)
	a := newSwarmProv(t, rt, "A")
	now := time.Now()
	a.Now = func() time.Time { return now }
	raw := swarmPackageOf(swarmTestKey("P"), "p")
	pack := sharepkg.CIDOf(raw)
	looks, answer := 0, http.StatusConflict // no hub, or Offline Mode
	rt.hub = func() int { looks++; return answer }
	file := swarmJobRec(swarmTestKey("S"), "gsm8k", 1, now.Add(-time.Hour), nil)
	rt.add(file)
	if rep := a.pass(); len(rep.Ran) != 1 || looks != 0 {
		t.Fatalf("no package is missing, but the hub was asked %d times: %+v", looks, rep)
	}

	job := swarmJobRec(swarmTestKey("S"), "gsm8k", 1, now.Add(-time.Minute), func(o map[string]any) { o["model_cid"] = pack })
	rt.add(job)
	step := func(d time.Duration, wantLooks, wantGets int) SwarmWorkReport {
		t.Helper()
		now = now.Add(d)
		rep := a.pass()
		if looks != wantLooks || rt.gets[pack] != wantGets {
			t.Fatalf("the hub was asked %d times, the runtime %d times; want %d and %d", looks, rt.gets[pack], wantLooks, wantGets)
		}
		return rep
	}
	step(0, 1, 1) // refused: nothing new can come, so the runtime is not asked again and again
	step(time.Minute, 1, 1)
	answer = http.StatusAccepted
	step(swarmHubEvery, 2, 1) // the look has begun
	step(time.Second, 2, 2)   // and is not over yet
	rt.list(raw)
	a.answerFor(pack, "gsm8k", 0, 1, 1, 0)
	if rep := step(time.Second, 2, 3); !slices.Equal(rep.Ran, []string{sharepkg.CIDOf(job)}) {
		t.Errorf("with the listing: %+v", rep)
	}
	step(swarmLookAgain, 2, 3) // nothing is unknown any more
}

// Made-up packages never appear. They cost the hub one question in ten minutes, however many they are.
func TestSwarmWorkMadeUpPackagesAndTheHub(t *testing.T) {
	rt := newFakeRuntime(t)
	a := newSwarmProv(t, rt, "A")
	now := time.Now()
	a.Now = func() time.Time { return now }
	looks := 0
	rt.hub = func() int { looks++; return http.StatusAccepted }
	for i := range 3 {
		rt.add(swarmJobRec(swarmTestKey("S"), "gsm8k", 1, now.Add(-time.Minute), func(o map[string]any) {
			o["model_cid"] = swarmCID("made up " + strconv.Itoa(i))
		}))
	}
	for range 60 { // an hour with a pass every minute
		a.pass()
		now = now.Add(time.Minute)
	}
	if n := rt.gets[swarmCID("made up 0")]; looks != 6 || n != 7 {
		t.Errorf("the hub was asked %d times, the runtime %d times for one package; want 6 and 7", looks, n)
	}
}

func TestSwarmWorkWithoutACatalog(t *testing.T) {
	rt := newFakeRuntime(t)
	rt.noCat = true
	a := newSwarmProv(t, rt, "A")
	var log []string
	a.Log = func(f string, v ...any) { log = append(log, fmt.Sprintf(f, v...)) }
	at := time.Now().Add(-time.Minute)
	pack := swarmPackageOf(swarmTestKey("P"), "p")
	job := swarmJobRec(swarmTestKey("S"), "gsm8k", 1, at, func(o map[string]any) { o["model_cid"] = sharepkg.CIDOf(pack) })
	file := swarmJobRec(swarmTestKey("S"), "gsm8k", 1, at, nil)
	rt.add(job, file)
	rep := a.pass()
	if !slices.Equal(rep.Ran, []string{sharepkg.CIDOf(file)}) || rep.Skipped[sharepkg.CIDOf(job)] != "other_model" {
		t.Fatalf("%+v", rep)
	}
	a.pass()
	said := func() (n int) {
		for _, l := range log {
			if strings.Contains(l, "packages can't be looked up") {
				n++
			}
		}
		return n
	}
	if said() != 1 {
		t.Errorf("said %d times that there is no catalog: %q", said(), log)
	}
	// The catalog is there again: the job is ours at once, because nobody was asked about it.
	rt.noCat = false
	rt.list(pack)
	a.answerFor(sharepkg.CIDOf(pack), "gsm8k", 0, 1, 1, 0)
	if rep = a.pass(); !slices.Equal(rep.Ran, []string{sharepkg.CIDOf(job)}) || said() != 1 {
		t.Errorf("with a catalog: %+v, %q", rep, log)
	}
	// A program that is stopped while it asks does not blame the catalog.
	ctx, stop := context.WithCancel(context.Background())
	rt.onAsk = stop
	rt.add(swarmJobRec(swarmTestKey("S"), "gsm8k", 1, at, func(o map[string]any) { o["model_cid"] = swarmCID("one more package") }))
	if _, err := a.Pass(ctx); err == nil || ctx.Err() == nil || said() != 1 {
		t.Errorf("a stopped pass: %v, %q", err, log)
	}
}

// Many jobs with made-up model ids: a pass asks for some of them only, and forgets those whose jobs are gone.
func TestSwarmWorkLookUpLimit(t *testing.T) {
	rt := newFakeRuntime(t)
	a := newSwarmProv(t, rt, "A")
	now := time.Now()
	a.Now = func() time.Time { return now }
	var jobs [][]byte
	for i := range swarmLookUps + 100 {
		jobs = append(jobs, swarmJobRec(swarmTestKey("S"), "gsm8k", 1, now.Add(-time.Minute), func(o map[string]any) {
			o["model_cid"] = swarmCID("made up " + strconv.Itoa(i))
		}))
	}
	other := swarmJobRec(swarmTestKey("S"), "bbh", 1, now.Add(-time.Minute), func(o map[string]any) { o["model_cid"] = swarmCID("not our benchmark") })
	rt.add(append(jobs, other)...)
	asked := func() (n int) {
		for i := range swarmLookUps + 100 {
			n += rt.gets[swarmCID("made up "+strconv.Itoa(i))]
		}
		return n
	}
	for pass, want := range []int{swarmLookUps, swarmLookUps + 100, swarmLookUps + 100} {
		if a.pass(); asked() != want || len(a.net.packages) != want {
			t.Fatalf("after pass %d: %d look-ups, %d remembered, want %d", pass+1, asked(), len(a.net.packages), want)
		}
	}
	if rt.gets[swarmCID("not our benchmark")] != 0 {
		t.Error("asked for a package that no job of ours names")
	}
	rt.recs = rt.recs[:0:0]
	if a.pass(); len(a.net.packages) != 0 {
		t.Errorf("%d packages of jobs that are gone are remembered", len(a.net.packages))
	}
}
