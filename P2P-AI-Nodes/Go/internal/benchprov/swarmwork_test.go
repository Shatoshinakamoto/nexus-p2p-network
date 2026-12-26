//go:build !windows

// swarmwork_test.go — tests for swarmwork.go (NBS-36) with a stand-in runtime (an in-memory record
// store behind the runtime's three routes) and shell runners. Providers share one store, as peers do after their
// runtimes synced. What is open for whom is tested in swarmplan_test.go.
//
// SECURITY cases: only the claim winner runs (CWE-362); a key that is not admitted, the job's own submitter, a claim
// signed for another key and an altered job never lead to a run (CWE-345, CWE-347); a provider that lies is replaced
// and left out; a result signed with another key or for a swapped model is not published (CWE-367); records of
// strangers are not even fetched, and copies of jobs use up neither claims nor witnesses (CWE-770); settings fail
// closed (CWE-636).
package benchprov

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/benchnet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

const swarmTestToken = "test-token-0123456789abcdef"

type fakeRecord struct {
	cid, kind, signer string
	raw               []byte
}

// fakeRuntime keeps records in arrival order and serves the list, get and add routes.
type fakeRuntime struct {
	mu    sync.Mutex
	recs  []fakeRecord
	packs map[string]string     // the catalog: signed manifests by content id
	noCat bool                  // the runtime has no catalog
	onAsk func()                // called when a manifest is asked for
	hub   func() int            // a look at the hub was asked for; returns the status. nil: no hub
	gets  map[string]int        // how often each record or manifest was asked for
	older bool                  // a runtime from before part records
	post  func(kind string) int // status for a posted record, 0: take it
	url   string
}

// list puts a package into the runtime's catalog, as following a hub does, and returns its content id.
func (f *fakeRuntime) list(manifest []byte) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	cid := sharepkg.CIDOf(manifest)
	f.packs[cid] = string(manifest)
	return cid
}

func (f *fakeRuntime) add(recs ...[]byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, raw := range recs {
		var o struct {
			Sig struct {
				Key string `json:"public_key"`
			} `json:"sig"`
		}
		_ = json.Unmarshal(raw, &o)
		r := fakeRecord{sharepkg.CIDOf(raw), swarmKind(raw), o.Sig.Key, raw}
		if !slices.ContainsFunc(f.recs, func(x fakeRecord) bool { return x.cid == r.cid }) {
			f.recs = append(f.recs, r)
		}
	}
}

func (f *fakeRuntime) of(kind string) (out [][]byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range f.recs {
		if r.kind == kind {
			out = append(out, r.raw)
		}
	}
	return out
}

func (f *fakeRuntime) count(kind string) int { return len(f.of(kind)) }

func newFakeRuntime(t *testing.T) *fakeRuntime {
	f := &fakeRuntime{gets: map[string]int{}, packs: map[string]string{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+swarmTestToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		q := r.URL.Query()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == benchnet.RecordsPath:
			raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
			kind := swarmKind(raw)
			if kind == "" || (f.older && kind == "part") {
				w.WriteHeader(http.StatusUnprocessableEntity)
				return
			}
			if f.post != nil {
				if code := f.post(kind); code != 0 {
					w.WriteHeader(code)
					return
				}
			}
			f.add(raw)
			fmt.Fprint(w, `{"ok":true}`)
		case r.URL.Path == benchnet.RecordsPath:
			if f.older && q.Get("kind") == "part" {
				w.WriteHeader(http.StatusUnprocessableEntity)
				return
			}
			after, _ := strconv.Atoi(q.Get("after"))
			limit, _ := strconv.Atoi(q.Get("limit"))
			f.mu.Lock()
			var out []map[string]string
			next := after
			for i := after; i < len(f.recs) && len(out) < limit; i++ {
				next = i + 1
				if x := f.recs[i]; x.kind == q.Get("kind") {
					out = append(out, map[string]string{"cid": x.cid, "kind": x.kind, "signer": x.signer})
				}
			}
			f.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "epoch": "00000000000000aa", "next": next, "records": out})
		case r.URL.Path == benchnet.RecordPath:
			f.mu.Lock()
			defer f.mu.Unlock()
			f.gets[q.Get("cid")]++
			for _, x := range f.recs {
				if x.cid == q.Get("cid") {
					_, _ = w.Write(x.raw)
					return
				}
			}
			w.WriteHeader(http.StatusNotFound)
		case r.URL.Path == benchnet.ManifestPath:
			f.mu.Lock()
			defer f.mu.Unlock()
			f.gets[q.Get("cid")]++
			if f.onAsk != nil {
				f.onAsk()
			}
			m, has := f.packs[q.Get("cid")]
			switch {
			case f.noCat:
				w.WriteHeader(http.StatusConflict)
			case !has:
				w.WriteHeader(http.StatusNotFound)
			default:
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "manifest": m, "preview": nil})
			}
		case r.URL.Path == benchnet.SyncPath && r.Method == http.MethodPost && f.hub != nil:
			w.WriteHeader(f.hub())
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	f.url = srv.URL
	return f
}

type swarmProv struct {
	*SwarmWork
	t   *testing.T
	dir string
}

// newSwarmProv makes a provider whose runner hands over the answer that the test laid out for a suite and shard,
// signed with its own key. At first that is a whole run of gsm8k and bbh.
func newSwarmProv(t *testing.T, rt *fakeRuntime, seed string, admitted ...ed25519.PrivateKey) *swarmProv {
	t.Helper()
	p := &swarmProv{t: t, dir: t.TempDir()}
	key := swarmTestKey(seed)
	for _, d := range []string{"scratch", "answers"} {
		if err := os.Mkdir(filepath.Join(p.dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	p.put("token", swarmTestToken+"\n", 0o600)
	p.put("model.gguf", swarmModel, 0o600)
	p.put("run.sh", "#!/bin/sh\nset -eu\necho \"$NEXUS_BENCH_SUITE $NEXUS_BENCH_SHARD/$NEXUS_BENCH_SHARDS $NEXUS_BENCH_TIER $NEXUS_BENCH_PACK_CID\" >> \""+
		p.dir+"/runs\"\ncd \""+p.dir+"/answers\"\nf=\"$NEXUS_BENCH_SUITE-$NEXUS_BENCH_SHARD\"\n"+
		"[ ! -e \"$NEXUS_BENCH_MODEL_CID-$f\" ] || f=\"$NEXUS_BENCH_MODEL_CID-$f\"\ncp \"$f\" \"$NEXUS_BENCH_WORKSPACE/result.json\"\n", 0o700)
	keys := []string{pubHex(key)}
	for _, k := range admitted {
		keys = append(keys, pubHex(k))
	}
	p.SwarmWork = &SwarmWork{Runtime: rt.url, TokenFile: filepath.Join(p.dir, "token"), ModelFile: filepath.Join(p.dir, "model.gguf"),
		Suites: []string{"gsm8k"}, Key: key, Admitted: keys, Witnesses: 1, MaxStrikes: 3, Runner: []string{filepath.Join(p.dir, "run.sh")},
		Scratch: filepath.Join(p.dir, "scratch"), RunTimeout: time.Minute, ClaimFor: 10 * time.Minute, MaxJobs: 1,
		FreeDisk: func(string) int64 { return 100 << 30 }, again: 10 * time.Millisecond}
	p.answer("gsm8k", 0, 1, 1, 0, 1)
	p.answer("bbh", 0, 1, 1, 0, 1)
	if err := p.Check(); err != nil {
		t.Fatal(err)
	}
	return p
}

func (p *swarmProv) put(name, content string, mode os.FileMode) {
	p.t.Helper()
	if err := os.WriteFile(filepath.Join(p.dir, name), []byte(content), mode); err != nil {
		p.t.Fatal(err)
	}
}

// answer lays out what the runner measures from now on; items are 1 (right) or 0.
func (p *swarmProv) answer(suite string, shard int, seed int64, items ...int64) {
	p.put(fmt.Sprintf("answers/%s-%d", suite, shard), string(swarmResult(p.Key, suite, items, seed, time.Now())), 0o600)
}

// answerFor does the same for a job that names a package.
func (p *swarmProv) answerFor(model, suite string, shard int, items ...int64) {
	p.put(fmt.Sprintf("answers/%s-%s-%d", model, suite, shard), string(swarmResultOf(p.Key, model, suite, items, 1, time.Now())), 0o600)
}

// runs lists what the runner was started for.
func (p *swarmProv) runs() []string {
	b, _ := os.ReadFile(filepath.Join(p.dir, "runs"))
	return strings.FieldsFunc(string(b), func(r rune) bool { return r == '\n' })
}

func (p *swarmProv) pass() SwarmWorkReport {
	p.t.Helper()
	rep, err := p.Pass(context.Background())
	if err != nil {
		p.t.Fatal(err)
	}
	return rep
}

func TestSwarmWorkOneProviderRunsAJob(t *testing.T) {
	rt := newFakeRuntime(t)
	a := newSwarmProv(t, rt, "A")
	job := swarmJob(swarmTestKey("S"), swarmModel, "gsm8k", 1, time.Now().Add(-time.Minute))
	cid := sharepkg.CIDOf(job)
	rt.add(job)
	rep := a.pass()
	if rep.Jobs != 1 || rep.Witnessed != 1 || !slices.Equal(rep.Ran, []string{cid}) || len(rep.Runs) != 1 {
		t.Fatalf("first pass: %+v", rep)
	}
	if got, want := a.runs(), []string{"gsm8k 0/1 quick bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"}; !slices.Equal(got, want) {
		t.Fatalf("the runner was started for %q, want %q", got, want)
	}
	for _, kind := range []string{"witness", "claim", "result", "part"} {
		if rt.count(kind) != 1 {
			t.Errorf("%d %s records", rt.count(kind), kind)
		}
	}
	part, err := sharepkg.VerifyBenchPart(rt.of("part")[0], sharepkg.Policy{})
	if err != nil || part.JobCID != cid || part.ResultCID != sharepkg.CIDOf(rt.of("result")[0]) || part.Role != "primary" ||
		rep.Runs[0] != (SwarmRun{Job: cid, Role: "primary", ResultCID: part.ResultCID}) {
		t.Errorf("part record %+v (%v), report %+v", part, err, rep.Runs)
	}
	// The result is there now: the job is done for everyone, and nothing is witnessed or claimed twice.
	rep = a.pass()
	if len(rep.Ran) != 0 || rep.Skipped[cid] != "already_done" || rep.Witnessed != 0 || len(a.runs()) != 1 || rt.count("claim") != 1 {
		t.Fatalf("second pass: %+v", rep)
	}
	if ents, _ := os.ReadDir(a.Scratch); len(ents) != 0 {
		t.Errorf("the workspace was left behind: %d entries", len(ents))
	}
}

// Three providers without a server finish a job of four shards, and each result is run once more by somebody else.
func TestSwarmWorkProvidersFinishAJobTogether(t *testing.T) {
	rt := newFakeRuntime(t)
	keys := []ed25519.PrivateKey{swarmTestKey("A"), swarmTestKey("B"), swarmTestKey("C")}
	job := swarmJobRec(swarmTestKey("S"), "gsm8k", 4, time.Now().Add(-time.Minute),
		func(o map[string]any) { o["verify_permille"] = int64(1000) })
	cid := sharepkg.CIDOf(job)
	rt.add(job)
	items := [][]int64{{1, 1, 1}, {1, 0, 1}, {0, 0, 1}, {1, 1}}
	var provs []*swarmProv
	for _, c := range []string{"A", "B", "C"} {
		p := newSwarmProv(t, rt, c, keys...)
		p.Admitted = p.Admitted[1:] // the own key is in keys
		for s, l := range items {
			p.answer("gsm8k", s, 1, l...)
		}
		provs = append(provs, p)
	}
	all := map[string]int{}
	for round := range 6 {
		for i, p := range provs {
			rep := p.pass()
			for _, r := range rep.Runs {
				all[r.Role+strconv.FormatInt(r.Shard, 10)]++
			}
			if round == 5 && (len(rep.Runs) != 0 || rep.Skipped[cid] != "already_done") {
				t.Errorf("provider %d is not finished: %+v", i, rep)
			}
		}
	}
	if len(all) != 8 || rt.count("result") != 8 || rt.count("part") != 8 || rt.count("claim") != 8 {
		t.Errorf("runs %v, %d results, %d parts, %d claims", all, rt.count("result"), rt.count("part"), rt.count("claim"))
	}
	for i, p := range provs {
		if n := len(p.runs()); n < 1 || n > 4 {
			t.Errorf("provider %d did %d of 8 runs", i, n)
		}
	}
	// Everybody can put the score together from the public records: 8 of 11 items.
	look := swarmLook(t, "A", "ABC", func(p *swarmPlanner) { p.now = time.Now() }, slices.Concat(rt.of("job"), rt.of("result"), rt.of("part"))...)
	value, n, ok := sharepkg.BenchCombine(look.index.Runs(cid, look.trusted, sharepkg.BenchTolerance))
	if !ok || n != 11 || value != 727273 {
		t.Errorf("score %d over %d items (%v)", value, n, ok)
	}
	for _, r := range look.state(look.jobs[0]).Runs {
		if f := look.index.Finding(cid, r.CID, look.trusted, sharepkg.BenchTolerance); f.Verdict != "confirmed" || len(f.For) != 1 {
			t.Errorf("shard %d: %+v", r.Shard, f)
		}
	}
}

// A provider that publishes wrong answers is checked, outvoted and left out; honest ones do its shards again.
func TestSwarmWorkReplacesAProviderThatLies(t *testing.T) {
	rt := newFakeRuntime(t)
	keys := []ed25519.PrivateKey{swarmTestKey("A"), swarmTestKey("B"), swarmTestKey("C")}
	var jobs [][]byte
	for i, suite := range []string{"gsm8k", "bbh"} {
		jobs = append(jobs, swarmJobRec(swarmTestKey("S"), suite, 2, time.Now().Add(time.Duration(i-10)*time.Minute),
			func(o map[string]any) { o["verify_permille"] = int64(1000) }))
	}
	rt.add(jobs...)
	var provs []*swarmProv
	for _, c := range []string{"A", "B", "C"} {
		p := newSwarmProv(t, rt, c, keys...)
		p.Admitted, p.Suites, p.MaxStrikes = p.Admitted[1:], []string{"gsm8k", "bbh"}, 2
		for _, suite := range p.Suites {
			for s := range 2 {
				if p.answer(suite, s, 1, 1, 1, 1, int64(s)); c == "B" {
					p.answer(suite, s, 1, 0, 0, 0, int64(1-s))
				}
			}
		}
		provs = append(provs, p)
	}
	a, b, c := provs[0], provs[1], provs[2]
	// B is alone at first and runs everything.
	for range 4 {
		if rep := b.pass(); len(rep.Runs) != 1 || rep.Runs[0].Role != "primary" {
			t.Fatalf("B: %+v", rep)
		}
	}
	roles := map[string]int{}
	var last [2]SwarmWorkReport
	for range 12 {
		for i, p := range []*swarmProv{a, c} {
			last[i] = p.pass()
			for _, r := range last[i].Runs {
				roles[r.Role]++
			}
		}
	}
	for i := range last {
		if len(last[i].Runs) != 0 || !slices.Equal(last[i].Struck, []string{pubHex(b.Key)}) {
			t.Errorf("at the end: %+v", last[i])
		}
	}
	if roles["verify"] < 2 || roles["tiebreak"] < 2 {
		t.Errorf("runs by role: %v", roles)
	}
	look := swarmLook(t, "A", "ABC", func(p *swarmPlanner) { p.now = time.Now(); p.maxStrikes = 2 },
		slices.Concat(rt.of("job"), rt.of("result"), rt.of("part"))...)
	for _, j := range look.jobs {
		st := look.state(j)
		if value, _, ok := sharepkg.BenchCombine(st.Runs); !st.Complete || !ok || value != 875000 {
			t.Errorf("%s: complete %v, score %d", j.Benchmark, st.Complete, value)
		}
		for _, r := range st.Runs {
			if r.Result.ProducerKey == pubHex(b.Key) {
				t.Errorf("%s shard %d: the wrong run still counts", j.Benchmark, r.Shard)
			}
		}
	}
	// SECURITY: the machine whose runs were contradicted stops by itself (CWE-636).
	before := len(b.runs())
	if _, err := b.Pass(context.Background()); err == nil || !strings.Contains(err.Error(), "contradicted") || len(b.runs()) != before {
		t.Errorf("B goes on: %v", err)
	}
}

// A check with other settings would be about other questions: it is not published, and not repeated every minute.
func TestSwarmWorkChecksWithTheSameSettingsOnly(t *testing.T) {
	rt := newFakeRuntime(t)
	ka, kb := swarmTestKey("A"), swarmTestKey("B")
	a := newSwarmProv(t, rt, "A", kb)
	at := time.Now().Add(-time.Minute)
	job := swarmJobRec(swarmTestKey("S"), "gsm8k", 1, at, func(o map[string]any) { o["verify_permille"] = int64(1000) })
	cid := sharepkg.CIDOf(job)
	res := swarmResult(kb, "gsm8k", []int64{0, 0, 0}, 9, at)
	rt.add(job, swarmWitness(ka, job, at), res, swarmPart(kb, job, 0, "primary", res, nil, at))
	if rep := a.pass(); rep.Skipped[cid] != "not_comparable" || len(a.runs()) != 1 || rt.count("result") != 1 || rt.count("part") != 1 {
		t.Fatalf("a check with another seed: %+v, %d results", rep, rt.count("result"))
	}
	if rep := a.pass(); len(a.runs()) != 1 || rep.Skipped[cid] != "already_done" {
		t.Fatalf("the check is repeated: %+v", rep)
	}
	// After the operator corrected the runner (and started the program again) the check is done.
	b := newSwarmProv(t, rt, "A", kb)
	b.answer("gsm8k", 0, 9, 0, 0, 0)
	if rep := b.pass(); len(rep.Runs) != 1 || rep.Runs[0].Role != "verify" {
		t.Fatalf("with the same settings: %+v", rep)
	}
	part, err := sharepkg.VerifyBenchPart(rt.of("part")[1], sharepkg.Policy{})
	if err != nil || part.Checks != sharepkg.CIDOf(res) || part.Ticket != sharepkg.BenchDraw(ka, part.Checks) {
		t.Errorf("the statement about the check: %+v (%v)", part, err)
	}
}

// A finished run is not lost, and not done again, when the runtime does not take its records at once.
func TestSwarmWorkPublishesLater(t *testing.T) {
	for _, kind := range []string{"result", "part"} {
		rt := newFakeRuntime(t)
		a := newSwarmProv(t, rt, "A")
		job := swarmJob(swarmTestKey("S"), swarmModel, "gsm8k", 1, time.Now().Add(-time.Minute))
		cid := sharepkg.CIDOf(job)
		rt.add(job)
		tries := 0
		rt.post = func(k string) int {
			if k != kind {
				return 0
			}
			tries++
			return http.StatusInsufficientStorage
		}
		if rep := a.pass(); rep.Skipped[cid] != "not_published_yet" || len(rep.Ran) != 0 || tries != 3 || len(a.runs()) != 1 {
			t.Fatalf("%s: %+v after %d tries", kind, rep, tries)
		}
		if rep := a.pass(); tries != 4 || len(rep.Runs) != 0 || len(a.runs()) != 1 {
			t.Fatalf("%s, still full: %+v after %d tries", kind, rep, tries)
		}
		rt.post = nil
		if rep := a.pass(); !slices.Equal(rep.Ran, []string{cid}) || len(a.runs()) != 1 || rt.count("result") != 1 || rt.count("part") != 1 {
			t.Fatalf("%s, with room again: %+v", kind, rep)
		}
	}
}

func TestSwarmWorkWithARuntimeThatNeverTakesARecord(t *testing.T) {
	rt := newFakeRuntime(t)
	a := newSwarmProv(t, rt, "A")
	now := time.Now()
	a.Now = func() time.Time { return now }
	job := swarmJob(swarmTestKey("S"), swarmModel, "gsm8k", 2, now.Add(-time.Minute))
	cid := sharepkg.CIDOf(job)
	rt.add(job)
	a.answer("gsm8k", 0, 1, 1, 1)
	a.answer("gsm8k", 1, 1, 1, 0)
	refuse := ""
	rt.post = func(k string) int {
		if k == refuse {
			return http.StatusUnprocessableEntity
		}
		return 0
	}
	// A refused result, or a shard that nobody can recognize, is a failed run.
	refuse = "result"
	if rep := a.pass(); rep.Skipped[cid] != "run_failed" || len(rep.Runs) != 0 || len(a.pending) != 0 {
		t.Fatalf("a refused result: %+v", rep)
	}
	refuse = "part"
	if rep := a.pass(); rep.Skipped[cid] != "run_failed" || len(rep.Runs) != 0 || len(a.pending) != 0 {
		t.Fatalf("a refused statement about a shard: %+v", rep)
	}
	// Finished runs wait at most a day, and no new run starts while many of them wait.
	refuse = ""
	raw := swarmResult(a.Key, "gsm8k", []int64{1}, 1, now)
	for i := range swarmMaxPending {
		a.pending = append(a.pending, &swarmDone{task: strconv.Itoa(i), recs: [][]byte{raw}, since: now})
	}
	rt.post = func(string) int { return http.StatusInsufficientStorage }
	if _, err := a.Pass(context.Background()); err == nil || len(a.pending) != swarmMaxPending {
		t.Errorf("%d runs wait: %v", len(a.pending), err)
	}
	now = now.Add(25 * time.Hour)
	if _, err := a.Pass(context.Background()); err != nil || len(a.pending) != 0 {
		t.Errorf("after a day %d runs wait: %v", len(a.pending), err)
	}
}

// A stop between the two records of a run still publishes both.
func TestSwarmWorkStopAfterARun(t *testing.T) {
	rt := newFakeRuntime(t)
	a := newSwarmProv(t, rt, "A")
	job := swarmJob(swarmTestKey("S"), swarmModel, "gsm8k", 1, time.Now().Add(-time.Minute))
	rt.add(job)
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	rt.post = func(k string) int {
		if k == "result" {
			stop()
		}
		return 0
	}
	if rep, err := a.Pass(ctx); err != nil || len(rep.Runs) != 1 || rt.count("result") != 1 || rt.count("part") != 1 {
		t.Fatalf("%+v, %v: %d results, %d parts", rep, err, rt.count("result"), rt.count("part"))
	}
	// A stop while the runner works is no failure of the job.
	b := newSwarmProv(t, rt, "B")
	b.put("run.sh", "#!/bin/sh\nexec sleep 30\n", 0o700)
	rt.add(swarmJobRec(swarmTestKey("S"), "gsm8k", 1, time.Now().Add(-time.Minute), func(o map[string]any) { o["tier"] = "full" }))
	ctx, stop = context.WithCancel(context.Background())
	defer stop()
	b.Log = func(f string, _ ...any) {
		if strings.Contains(f, "running") {
			time.AfterFunc(100*time.Millisecond, stop)
		}
	}
	if rep, err := b.Pass(ctx); err != nil || len(rep.Runs) != 0 || len(rep.Skipped) != 0 || len(b.fails) != 0 {
		t.Errorf("stopped during a run: %+v, %v, failures %v", rep, err, b.fails)
	}
}

// A failed run keeps its claim: the next pass runs under the same claim instead of signing another (CWE-770). After
// three failures in a day the job is left to others.
func TestSwarmWorkFailures(t *testing.T) {
	rt := newFakeRuntime(t)
	a := newSwarmProv(t, rt, "A")
	now := time.Now()
	a.Now = func() time.Time { return now }
	job := swarmJob(swarmTestKey("S"), swarmModel, "gsm8k", 1, now.Add(-time.Minute))
	cid := sharepkg.CIDOf(job)
	rt.add(job)
	good, _ := os.ReadFile(filepath.Join(a.dir, "run.sh"))
	a.put("run.sh", "#!/bin/sh\necho x >> \""+a.dir+"/runs\"\nexit 1\n", 0o700)
	for i := range 3 {
		if rep := a.pass(); rep.Skipped[cid] != "run_failed" || rt.count("claim") != 1 || len(a.runs()) != i+1 {
			t.Fatalf("failed run %d: %+v, %d claims", i, rep, rt.count("claim"))
		}
	}
	a.put("run.sh", string(good), 0o700)
	if rep := a.pass(); rep.Skipped[cid] != "failed_before" || len(a.runs()) != 3 {
		t.Fatalf("after three failures: %+v", rep)
	}
	now = now.Add(24*time.Hour + time.Second)
	a.put("answers/gsm8k-0", string(swarmResult(a.Key, "gsm8k", []int64{1, 0, 1}, 1, now)), 0o600)
	if rep := a.pass(); len(rep.Ran) != 1 || rt.count("claim") != 2 || rt.count("result") != 1 {
		t.Fatalf("a day later: %+v, %d claims", rep, rt.count("claim"))
	}
}

func TestSwarmWorkOnlyTheWinnerRuns(t *testing.T) {
	rt := newFakeRuntime(t)
	ka, kb := swarmTestKey("A"), swarmTestKey("B")
	a, b := newSwarmProv(t, rt, "A", kb), newSwarmProv(t, rt, "B", ka)
	job := swarmJob(swarmTestKey("S"), swarmModel, "gsm8k", 1, time.Now().Add(-time.Minute))
	cid := sharepkg.CIDOf(job)
	rt.add(job)
	// Both claim before either looks at the winner (the settle time of real peers): the lower rank must run.
	a.Settle, b.Settle = 300*time.Millisecond, 300*time.Millisecond
	var ra, rb SwarmWorkReport
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); ra, _ = a.Pass(context.Background()) }()
	go func() { defer wg.Done(); rb, _ = b.Pass(context.Background()) }()
	wg.Wait()
	aWins := sharepkg.BenchClaimRank(cid, 0, "primary", pubHex(ka)) < sharepkg.BenchClaimRank(cid, 0, "primary", pubHex(kb))
	win, lose, wr, lr := a, b, ra, rb
	if !aWins {
		win, lose, wr, lr = b, a, rb, ra
	}
	if len(wr.Ran) != 1 || len(win.runs()) != 1 || len(lose.runs()) != 0 || len(lr.Ran) != 0 {
		t.Fatalf("winner %+v (runs %v), loser %+v (runs %v)", wr, win.runs(), lr, lose.runs())
	}
	if len(lr.Lost) != 1 && lr.Skipped[cid] != "already_done" {
		t.Errorf("the loser reports neither lost nor already done: %+v", lr)
	}
	if rt.count("result") != 1 {
		t.Errorf("%d results for one job", rt.count("result"))
	}
	// A better-ranked live claim is on the network before the worse-ranked provider looks: it signs no claim.
	rt2 := newFakeRuntime(t)
	first, second := newSwarmProv(t, rt2, "A", kb), newSwarmProv(t, rt2, "B", ka)
	if !aWins {
		first, second = second, first
	}
	rt2.add(job)
	// The winner's runner fails, so the job stays open with only the winner's claim.
	first.put("run.sh", "#!/bin/sh\nexit 1\n", 0o700)
	if rep := first.pass(); rep.Skipped[cid] != "run_failed" || rt2.count("claim") != 1 {
		t.Fatalf("winner with a failing runner: %+v", rep)
	}
	if rep := second.pass(); !slices.Equal(rep.Lost, []string{cid}) || rep.Skipped[cid] != "" || len(second.runs()) != 0 || rt2.count("claim") != 1 {
		t.Fatalf("worse-ranked provider: %+v, %d claims", rep, rt2.count("claim"))
	}
}

// With several runs per pass the later ones are checked again before they start: the first took time.
func TestSwarmWorkSeveralRunsInOnePass(t *testing.T) {
	rt := newFakeRuntime(t)
	kb := swarmTestKey("B")
	a := newSwarmProv(t, rt, "A", kb)
	a.MaxJobs = 16
	// While A does its first run, B claims a shard for which it comes first. A holds a claim for it too.
	var job []byte
	cid, theirs := "", int64(-1)
	for i := 0; theirs < 0; i++ { // B is first for no shard of about one job in 64
		job = swarmJobRec(swarmTestKey("S"), "gsm8k", 6, time.Now().Add(-time.Minute-time.Duration(i)*time.Second), nil)
		cid = sharepkg.CIDOf(job)
		for s := range int64(6) {
			if sharepkg.BenchClaimRank(cid, s, "primary", pubHex(kb)) < sharepkg.BenchClaimRank(cid, s, "primary", pubHex(a.Key)) {
				theirs = s
			}
		}
	}
	rt.add(job)
	for s := range 6 {
		a.answer("gsm8k", s, 1, slices.Repeat([]int64{1}, s+1)...)
	}
	rt.post = func(k string) int {
		if k == "result" && rt.count("result") == 0 {
			rt.add(swarmClaim(kb, job, theirs, time.Now().Add(-time.Second), time.Now().Add(10*time.Minute)))
		}
		return 0
	}
	rep := a.pass()
	if len(rep.Runs) != 5 || slices.ContainsFunc(rep.Runs, func(r SwarmRun) bool { return r.Shard == theirs }) || len(rep.Lost) != 0 {
		t.Errorf("runs %+v, lost %v; shard %d belongs to B", rep.Runs, rep.Lost, theirs)
	}
	if !slices.Equal(rep.Ran, []string{cid}) || rt.count("claim") != 7 {
		t.Errorf("jobs %v, %d claims", rep.Ran, rt.count("claim"))
	}
}

func TestSwarmWorkSkipsWhatItMustNotRun(t *testing.T) {
	rt := newFakeRuntime(t)
	a := newSwarmProv(t, rt, "A")
	now, sub := time.Now().Add(-time.Minute), swarmTestKey("S")
	need := func(name string, v any) []byte {
		return swarmJobRec(sub, "gsm8k", 1, now, func(o map[string]any) { o["needs"].(map[string]any)[name] = v })
	}
	other := swarmJob(sub, "another model", "gsm8k", 1, now)
	suite := swarmJob(sub, swarmModel, "bbh", 1, now)
	mine := swarmJob(a.Key, swarmModel, "gsm8k", 1, now.Add(-time.Second))
	old := swarmJob(sub, swarmModel, "gsm8k", 1, now.Add(-31*24*time.Hour))
	future := swarmJob(sub, swarmModel, "gsm8k", 1, now.Add(time.Hour))
	gpu, image := need("vram_mb", int64(1000)), need("modality", "image")
	altered := []byte(strings.Replace(string(swarmJob(sub, swarmModel, "gsm8k", 1, now.Add(-2*time.Second))), `"tier":"quick"`, `"tier":"full"`, 1))
	rt.add(other, suite, mine, old, future, gpu, image, altered)
	want := map[string]string{sharepkg.CIDOf(other): "other_model", sharepkg.CIDOf(suite): "suite_not_offered",
		sharepkg.CIDOf(mine): "own_job", sharepkg.CIDOf(old): "bad_age", sharepkg.CIDOf(future): "bad_age",
		sharepkg.CIDOf(gpu): "needs_gpu_or_other_modality", sharepkg.CIDOf(image): "needs_gpu_or_other_modality"}
	rep := a.pass()
	if len(rep.Ran) != 0 || len(a.runs()) != 0 || rep.Refused != 1 || rep.Jobs != len(want) || rt.count("claim") != 0 {
		t.Fatalf("report %+v, runs %v, claims %d", rep, a.runs(), rt.count("claim"))
	}
	for cid, why := range want {
		if rep.Skipped[cid] != why {
			t.Errorf("job %s: %q, want %q", cid, rep.Skipped[cid], why)
		}
	}
	// SECURITY: we never witness our own job (the submitter can't order its own job).
	if rep.Witnessed != len(want)-1 {
		t.Errorf("witnessed %d, want %d", rep.Witnessed, len(want)-1)
	}
	// Needs: memory and disk.
	rt2 := newFakeRuntime(t)
	b := newSwarmProv(t, rt2, "B")
	job := swarmJob(sub, swarmModel, "gsm8k", 1, now)
	rt2.add(job)
	b.RAMMB = 50
	if rep := b.pass(); rep.Skipped[sharepkg.CIDOf(job)] != "needs_more_memory" {
		t.Errorf("memory: %+v", rep)
	}
	b.RAMMB, b.FreeDisk = 0, func(string) int64 { return 0 }
	if rep := b.pass(); rep.Skipped[sharepkg.CIDOf(job)] != "needs_more_disk" || len(b.runs()) != 0 {
		t.Errorf("disk: %+v", rep)
	}
}

func TestSwarmWorkWitnessesAndForeignClaims(t *testing.T) {
	rt := newFakeRuntime(t)
	w, x, sub := swarmTestKey("W"), swarmTestKey("X"), swarmTestKey("S")
	a := newSwarmProv(t, rt, "A", w, sub)
	a.Witnesses = 2 // our own sighting is not enough
	job := swarmJob(sub, swarmModel, "gsm8k", 1, time.Now().Add(-time.Minute))
	cid := sharepkg.CIDOf(job)
	rt.add(job)
	waits := func(name string) {
		t.Helper()
		if rep := a.pass(); rep.Skipped[cid] != "waiting_for_witnesses" || len(a.runs()) != 0 {
			t.Fatalf("%s: %+v", name, rep)
		}
	}
	waits("one witness")
	// SECURITY: neither the submitter's own witness counts, though its key is admitted, nor a stranger's (CWE-345).
	rt.add(swarmWitness(sub, job, time.Now()), swarmWitness(x, job, time.Now()))
	waits("witnesses that don't count")
	rt.add(swarmWitness(w, job, time.Now()))
	// A key that is not admitted claims with a far better chance, and an admitted-looking claim is signed by
	// someone else: neither may stop or replace us.
	forged := swarmSign(x, map[string]any{"format": sharepkg.BenchClaimFormat, "job_cid": cid, "shard": int64(0), "role": "primary",
		"node_key": pubHex(a.Key), "claimed_at": benchnet.Stamp(time.Now()), "expires_at": benchnet.Stamp(time.Now().Add(10 * time.Minute))})
	rt.add(swarmClaim(x, job, 0, time.Now(), time.Now().Add(10*time.Minute)), forged)
	if rep := a.pass(); len(rep.Ran) != 1 || len(a.runs()) != 1 {
		t.Fatalf("with two witnesses and foreign claims: %+v", rep)
	}
}

// Every record is fetched once, and what strangers sign (apart from jobs) is not fetched at all (CWE-400).
func TestSwarmWorkFetchesOnce(t *testing.T) {
	rt := newFakeRuntime(t)
	x := swarmTestKey("X")
	a := newSwarmProv(t, rt, "A", swarmTestKey("B"))
	at := time.Now().Add(-time.Minute)
	job := swarmJobRec(swarmTestKey("S"), "gsm8k", 2, at, nil)
	res := swarmResult(x, "gsm8k", []int64{1, 1, 1}, 1, at)
	strange := [][]byte{res, swarmWitness(x, job, at), swarmClaim(x, job, 0, at, at.Add(time.Hour)), swarmPart(x, job, 0, "primary", res, nil, at)}
	bad := []byte(strings.Replace(string(swarmJobRec(swarmTestKey("S"), "bbh", 1, at, nil)), `"tier":"quick"`, `"tier":"full"`, 1))
	rt.add(append(strange, job, bad)...)
	a.answer("gsm8k", 1, 1, 0, 0)
	for range 4 {
		if rep := a.pass(); rep.Refused != 1 {
			t.Errorf("refused %d", rep.Refused)
		}
	}
	for _, raw := range strange {
		if n := rt.gets[sharepkg.CIDOf(raw)]; n != 0 {
			t.Errorf("a stranger's %s was fetched %d times", swarmKind(raw), n)
		}
	}
	if rt.gets[sharepkg.CIDOf(bad)] != 1 || rt.gets[sharepkg.CIDOf(job)] != 1 || rt.count("part") != 3 {
		t.Errorf("fetched %v; %d part records", rt.gets, rt.count("part"))
	}
	for cid, n := range rt.gets {
		if n != 1 {
			t.Errorf("%s was fetched %d times", cid, n)
		}
	}
	// A runtime whose record does not hash to its name is not believed, and a dropped record is forgotten.
	other := swarmJobRec(swarmTestKey("S"), "gsm8k", 1, at.Add(time.Second), nil)
	rt.recs = append(rt.recs[:0:0], fakeRecord{sharepkg.CIDOf(other), "job", "", job})
	if rep := a.pass(); rep.Jobs != 0 || rep.Refused != 0 {
		t.Errorf("a record under another name: %+v", rep)
	}
}

// The runtime holds a limited number of records per key: a flood of jobs must leave room for our results (CWE-770).
func TestSwarmWorkWitnessLimits(t *testing.T) {
	rt := newFakeRuntime(t)
	a := newSwarmProv(t, rt, "A")
	at := time.Now().Add(-time.Hour)
	flood := func(n int, off time.Duration) (out [][]byte) {
		for i := range n {
			out = append(out, swarmJob(swarmTestKey("S"), "another model", "gsm8k", 1, at.Add(off+time.Duration(i)*time.Second)))
		}
		return out
	}
	rt.add(flood(swarmNewWitness+20, 0)...)
	ours := swarmJobRec(swarmTestKey("S"), "gsm8k", 1, at, nil)
	rt.add(ours)
	if rep := a.pass(); rep.Witnessed != swarmNewWitness || !slices.Equal(rep.Ran, []string{sharepkg.CIDOf(ours)}) {
		t.Fatalf("witnessed %d, ran %v", rep.Witnessed, rep.Ran)
	}
	if rep := a.pass(); rep.Witnessed != 21 {
		t.Errorf("the next pass witnessed %d", rep.Witnessed)
	}
	// Pretend that many more of our witnesses are out there.
	for i := range swarmMaxWitness {
		cid := "w" + strconv.Itoa(i)
		a.net.Witnesses.Recs[cid] = &sharepkg.BenchWitness{CID: cid, JobCID: cid, Key: a.own()}
		rt.recs = append(rt.recs, fakeRecord{swarmCID(cid), "witness", a.own(), nil})
		a.net.Witnesses.Recs[swarmCID(cid)] = a.net.Witnesses.Recs[cid]
	}
	next := swarmJobRec(swarmTestKey("S"), "gsm8k", 1, at, func(o map[string]any) { o["tier"] = "full" })
	a.answer("gsm8k", 0, 2, 1, 1, 1)
	rt.add(flood(3, 30*time.Minute)...)
	rt.add(next)
	if rep := a.pass(); rep.Witnessed != 1 || !slices.Equal(rep.Ran, []string{sharepkg.CIDOf(next)}) {
		t.Errorf("above the limit: witnessed %d, ran %v", rep.Witnessed, rep.Ran)
	}
}

func TestSwarmWorkWithAnOlderRuntime(t *testing.T) {
	rt := newFakeRuntime(t)
	rt.older = true
	a := newSwarmProv(t, rt, "A")
	one := swarmJob(swarmTestKey("S"), swarmModel, "gsm8k", 1, time.Now().Add(-time.Minute))
	many := swarmJobRec(swarmTestKey("S"), "gsm8k", 2, time.Now().Add(-time.Minute), func(o map[string]any) { o["tier"] = "full" })
	rt.add(one, many)
	rep := a.pass()
	if !slices.Equal(rep.Ran, []string{sharepkg.CIDOf(one)}) || rep.Skipped[sharepkg.CIDOf(many)] != "runtime_without_parts" || rt.count("result") != 1 {
		t.Fatalf("%+v", rep)
	}
	if rep = a.pass(); len(rep.Ran) != 0 || rep.Skipped[sharepkg.CIDOf(one)] != "already_done" || len(a.runs()) != 1 {
		t.Errorf("the next pass: %+v", rep)
	}
}

func TestSwarmWorkHashesTheModelOnce(t *testing.T) {
	rt := newFakeRuntime(t)
	a := newSwarmProv(t, rt, "A")
	id := func(again bool) string {
		t.Helper()
		cid, err := a.modelCID(context.Background(), again)
		if err != nil {
			t.Fatal(err)
		}
		return cid
	}
	st, _ := os.Stat(a.ModelFile)
	if id(false) != swarmCID(swarmModel) {
		t.Fatal("wrong content id")
	}
	other := strings.ToUpper(swarmModel)
	a.put("model.gguf", other, 0o600)
	if err := os.Chtimes(a.ModelFile, st.ModTime(), st.ModTime()); err != nil {
		t.Fatal(err)
	}
	if id(false) != swarmCID(swarmModel) {
		t.Error("a file with the same size and time is read again before every pass")
	}
	if id(true) != swarmCID(other) || id(false) != swarmCID(other) {
		t.Error("the check after a run misses a changed file")
	}
	a.put("model.gguf", other+"!", 0o600)
	if id(false) != swarmCID(other+"!") {
		t.Error("a file with another size is not read")
	}
	_ = os.Remove(a.ModelFile)
	if _, err := a.modelCID(context.Background(), false); err == nil || strings.Contains(err.Error(), a.dir) {
		t.Errorf("a missing file: %v", err)
	}
}

func TestSwarmWorkRefusesBadResultsAndSettings(t *testing.T) {
	rt := newFakeRuntime(t)
	a := newSwarmProv(t, rt, "A")
	job := swarmJobRec(swarmTestKey("S"), "gsm8k", 2, time.Now().Add(-time.Minute), nil)
	cid := sharepkg.CIDOf(job)
	rt.add(job)
	fails := func(name string) {
		t.Helper()
		clear(a.fails)
		if rep := a.pass(); rep.Skipped[cid] != "run_failed" || rt.count("result") != 0 || rt.count("part") != 0 {
			t.Fatalf("%s: %+v", name, rep)
		}
	}
	both := func(raw []byte) {
		for s := range 2 {
			a.put(fmt.Sprintf("answers/gsm8k-%d", s), string(raw), 0o600)
		}
	}
	both(swarmResult(swarmTestKey("Z"), "gsm8k", []int64{1, 0}, 1, time.Now()))
	fails("a result signed by another key")
	both(swarmResult(a.Key, "bbh", []int64{1, 0}, 1, time.Now()))
	fails("a result for another benchmark")
	both(ownResult(t, a.Key, swarmModel, "gsm8k", time.Now()))
	fails("a shard without item scores")
	both([]byte(strings.Replace(string(swarmResult(a.Key, "gsm8k", []int64{1, 0}, 1, time.Now())), `500000`, `500001`, 1)))
	fails("a changed result")
	both(swarmResult(a.Key, "gsm8k", []int64{1, 0}, 1, time.Now()))
	good, _ := os.ReadFile(filepath.Join(a.dir, "run.sh"))
	a.put("run.sh", string(good)+"echo more >> \""+a.ModelFile+"\"\n", 0o700)
	fails("a model that changes during the run")
	a.put("run.sh", string(good), 0o700)
	a.put("model.gguf", swarmModel, 0o600)
	// SECURITY: the same file for both shards would void both statements (CWE-345).
	a.MaxJobs = 2
	clear(a.fails)
	if rep := a.pass(); len(rep.Runs) != 1 || rep.Skipped[cid] != "run_failed" || rt.count("result") != 1 || rt.count("part") != 1 {
		t.Fatalf("one result for two shards: %+v", rep)
	}

	if err := os.WriteFile(a.TokenFile, []byte("another-token-0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Pass(context.Background()); err == nil || !strings.Contains(err.Error(), "refused the token") {
		t.Errorf("wrong token: %v", err)
	}
	bad := map[string]func(w *SwarmWork){
		"remote runtime":     func(w *SwarmWork) { w.Runtime = "http://192.0.2.1:11436" },
		"relative runner":    func(w *SwarmWork) { w.Runner = []string{"run.sh"} },
		"unknown suite":      func(w *SwarmWork) { w.Suites = []string{"no-such-suite"} },
		"pack of no suite":   func(w *SwarmWork) { w.Packs = map[string]string{"bbh": swarmCID("a pack")} },
		"pack without id":    func(w *SwarmWork) { w.Packs = map[string]string{"gsm8k": "bafk"} },
		"no admitted list":   func(w *SwarmWork) { w.Admitted = nil },
		"own key missing":    func(w *SwarmWork) { w.Admitted = []string{pubHex(swarmTestKey("Q"))} },
		"upper-case key":     func(w *SwarmWork) { w.Admitted = []string{strings.ToUpper(pubHex(w.Key))} },
		"no witnesses":       func(w *SwarmWork) { w.Witnesses = 0 },
		"negative strikes":   func(w *SwarmWork) { w.MaxStrikes = -1 },
		"too many strikes":   func(w *SwarmWork) { w.MaxStrikes = 1001 },
		"negative reuse":     func(w *SwarmWork) { w.Reuse = -time.Second },
		"reuse for too long": func(w *SwarmWork) { w.Reuse = 91 * 24 * time.Hour },
		"claim too long":     func(w *SwarmWork) { w.ClaimFor = 2 * time.Hour },
		"run over claim":     func(w *SwarmWork) { w.RunTimeout = 11 * time.Minute },
		"too many jobs":      func(w *SwarmWork) { w.MaxJobs = 17 },
		"no key":             func(w *SwarmWork) { w.Key = nil },
	}
	for name, change := range bad {
		w := *newSwarmProv(t, rt, "A").SwarmWork
		change(&w)
		if err := w.Check(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
