package gateway

// bench_hf_reuse_test.go — tests for bench_hf_reuse.go (NBS-39): a finished run answers everybody who asks for the same
// test, at once and across a restart and replicas, without naming the other job or paying its provider twice; never a run
// by the key that asks, an unchecked one while results are checked, an old one, one whose record is gone or, for a job
// that wants new runs, an earlier one; equal jobs wait for the first one, but only for a limited time; the shards of one
// job keep equal settings; what others have measured is listed beside the results and never counted.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
)

// hfPlay is the developer API with a clock the test moves.
type hfPlay struct {
	*env
	t   *testing.T
	dir string
	now time.Time
	hf  *fakeHF
}

func newHFPlay(t *testing.T, permille int, change ...func(*Config)) *hfPlay {
	p := &hfPlay{t: t, dir: t.TempDir(), now: time.Now()}
	p.env = setup(t, func(c *Config) {
		benchVerifyCfg(p.dir, permille, 3)(c)
		c.Fabric.BenchHF = "on"
		for _, f := range change {
			f(c)
		}
	})
	p.hf = newFakeHF(t)
	p.gw.benchHFState().base = p.hf.srv.URL
	p.clock()
	return p
}

func (p *hfPlay) clock() { p.gw.benchBook().now = func() time.Time { return p.now } }

// ask posts a request for org/good and gsm8k; more adds or replaces fields.
func (p *hfPlay) ask(key string, more Map) Map {
	p.t.Helper()
	body := Map{"repo": "org/good", "suite": "gsm8k"}
	for k, v := range more {
		body[k] = v
	}
	r := p.call("POST", "/v1/bench/hf", key, body)
	if r.status != 200 && r.status != 201 {
		p.t.Fatalf("ask: %d %s", r.status, r.text)
	}
	return r.json
}

func (p *hfPlay) look(key string, v Map) Map {
	p.t.Helper()
	r := p.call("GET", "/v1/bench/hf/"+v["job"].(string), key, nil)
	if r.status != 200 {
		p.t.Fatalf("look: %d %s", r.status, r.text)
	}
	return r.json
}

// run lets key take a shard and submit a run with these item scores; the shard must be one of want's.
func (p *hfPlay) run(key string, want Map, items []int64, change ...func(map[string]any)) []byte {
	p.t.Helper()
	l := benchClaim(p.t, p.env, key)
	if l["job"] != want["job"] {
		p.t.Fatalf("got a shard of %v, want %v", l["job"], want["job"])
	}
	rec := hfRecord(p.t, want["model_cid"].(string), "gsm8k", 1, items, change...)
	if r := p.call("POST", "/v1/bench/leases/submit", key, leaseBody(l, hfUpload(rec))); r.status != 200 {
		p.t.Fatalf("submit: %d %s", r.status, r.text)
	}
	return rec
}

// none checks that there is no work for key.
func (p *hfPlay) none(key, when string) {
	p.t.Helper()
	if r := p.call("POST", "/v1/bench/claim", key, benchCaps); r.status != 204 {
		p.t.Fatalf("%s: got work: %d %s", when, r.status, r.text)
	}
}

func hfResult(v Map, i int) Map { return v["results"].([]any)[i].(map[string]any) }

func TestBenchHFReuse(t *testing.T) {
	p := newHFPlay(t, 0)
	first, second, prov := p.userKey(-1), p.userKey(-1), p.userKey(-1)
	a := p.ask(first, nil)
	rec := p.run(prov, a, honest)
	if v := p.look(first, a); v["status"] != "submitted" || v["reused"] != float64(0) || hfResult(v, 0)["reused"] != false ||
		hfResult(v, 0)["provenance"] != "N1" || v["fresh"] != false {
		t.Fatalf("own run: %v", v)
	}
	book := p.gw.benchBook()
	samples := len(book.durations)
	b := p.ask(second, nil)
	r := hfResult(b, 0)
	if b["status"] != "submitted" || b["job"] == a["job"] || b["reused"] != float64(1) || r["reused"] != true ||
		r["result_sha256"] != sha256Hex(rec) || r["provenance"] != "N1" || r["verified"] != "unverified" ||
		b["score"].(map[string]any)["value_micro"] != float64(600000) {
		t.Fatalf("second request: %v", b)
	}
	// The record is at the second job's own address, for its owner only; the first job is not named.
	if g := p.call("GET", r["record_url"].(string), second, nil); g.status != 200 || g.text != string(rec) {
		t.Fatalf("record: %d", g.status)
	}
	if g := p.call("GET", r["record_url"].(string), first, nil); g.status != 404 {
		t.Fatalf("record for another key: %d", g.status)
	}
	text := p.call("GET", "/v1/bench/hf/"+b["job"].(string), second, nil).text +
		p.call("GET", "/v1/bench/jobs/"+b["job"].(string), second, nil).text
	if strings.Contains(text, a["job"].(string)) || strings.Contains(text, benchReusePrefix) {
		t.Fatalf("names the other job or its provider: %s", text)
	}
	if len(book.durations) != samples {
		t.Fatal("a reused result counts in the estimate of the waiting time")
	}
	p.none(prov, "after both are finished")
	// The queue file holds it all: after a restart nothing changed, and after a compaction neither.
	for _, compact := range []bool{false, true} {
		if compact {
			if r := p.call("POST", "/v1/bench/compact", adminKey, nil); r.status != 200 {
				t.Fatalf("compact: %d %s", r.status, r.text)
			}
		}
		restartBench(p.env)
		p.clock()
		if v := p.look(second, b); v["status"] != "submitted" || v["reused"] != float64(1) || p.gw.benchBook().down() != nil {
			t.Fatalf("after a restart (compacted: %v): %v", compact, v)
		}
	}
	// A reused result is not the source of another one, so its age stays that of the run.
	p.now = p.now.Add(benchHFReuseFor + time.Minute)
	if v := p.ask(p.userKey(-1), nil); v["status"] != "queued" || v["reused"] != float64(0) {
		t.Fatalf("a run of 90 days ago: %v", v)
	}
	// Another tier or benchmark is another test.
	if v := p.ask(p.userKey(-1), Map{"suite": "bbh"}); v["status"] != "queued" {
		t.Fatalf("another benchmark: %v", v)
	}
}

// Who asks for a score doesn't make it, whichever job it was made for.
func TestBenchHFReuseNotByTheProviderThatAsks(t *testing.T) {
	p := newHFPlay(t, 0)
	dev, prov, other := p.userKey(-1), p.userKey(-1), p.userKey(-1)
	a := p.ask(dev, nil)
	p.run(prov, a, liar)
	b := p.ask(prov, nil)
	if b["status"] != "queued" || b["reused"] != float64(0) {
		t.Fatalf("its own run came back: %v", b)
	}
	p.none(prov, "its own job")
	p.run(other, b, honest) // somebody else measures it
	if v := p.look(prov, b); v["status"] != "submitted" || v["reused"] != float64(0) {
		t.Fatalf("after another provider's run: %v", v)
	}
}

func TestBenchHFEqualJobsWaitForOneRun(t *testing.T) {
	p := newHFPlay(t, 0)
	first, second, third, one, two := p.userKey(-1), p.userKey(-1), p.userKey(-1), p.userKey(-1), p.userKey(-1)
	a := p.ask(first, nil)
	b := p.ask(second, nil)
	c := p.ask(third, nil)
	l := benchClaim(t, p.env, one)
	if l["job"] != a["job"] {
		t.Fatalf("first claim: %v", l)
	}
	p.none(two, "while the first job runs")
	benchSubmit(t, p.env, first, "bbh", 1) // other jobs go on
	if x := benchClaim(t, p.env, two); x["suite"] != "bbh" {
		t.Fatalf("the queue is held up: %v", x)
	}
	rec := hfRecord(t, a["model_cid"].(string), "gsm8k", 1, honest)
	if r := p.call("POST", "/v1/bench/leases/submit", one, leaseBody(l, hfUpload(rec))); r.status != 200 {
		t.Fatalf("submit: %d %s", r.status, r.text)
	}
	if v := p.look(second, b); v["status"] != "submitted" || v["reused"] != float64(1) { // the developer looks
		t.Fatalf("second job: %v", v)
	}
	p.none(two, "nothing is left to run") // and a provider's call finishes the job nobody looks at
	if j := p.gw.benchBook().jobs[c["job"].(string)]; j.Shards[0].State != "submitted" || !j.Shards[0].reused() {
		t.Fatalf("third job: %+v", j.Shards[0])
	}

	// The key that asked first can't run its own job, so it gets the next one.
	d := p.ask(first, Map{"tier": "standard", "suite": "ifeval"})
	e := p.ask(second, Map{"tier": "standard", "suite": "ifeval"})
	if x := benchClaim(t, p.env, first); x["job"] != e["job"] {
		t.Fatalf("got %v, not %v (first in line: %v)", x["job"], e["job"], d["job"])
	}
	// Everybody else takes the shards of the first one and then waits.
	three, other := p.userKey(-1), p.userKey(-1)
	for i := range 4 {
		if x := benchClaim(t, p.env, three); x["job"] != d["job"] {
			t.Fatalf("claim %d: %v", i, x)
		}
	}
	p.none(other, "all shards of the first job run")
}

// A provider that never finishes can't keep others from a score by asking for the model first.
func TestBenchHFHeldForALimitedTime(t *testing.T) {
	p := newHFPlay(t, 0)
	first, second, slow, prov := p.userKey(-1), p.userKey(-1), p.userKey(-1), p.userKey(-1)
	a := p.ask(first, nil)
	b := p.ask(second, nil)
	l := benchClaim(t, p.env, slow)
	if l["job"] != a["job"] {
		t.Fatalf("first claim: %v", l)
	}
	for end := p.now.Add(benchHFWaitFor); p.now.Add(p.gw.benchBook().leaseFor / 2).Before(end); {
		p.now = p.now.Add(p.gw.benchBook().leaseFor / 2)
		if r := p.call("POST", "/v1/bench/leases/heartbeat", slow, leaseBody(l, nil)); r.status != 200 {
			t.Fatalf("heartbeat: %d %s", r.status, r.text)
		}
		p.none(prov, "before six hours")
	}
	p.now = p.now.Add(p.gw.benchBook().leaseFor / 2)
	if r := p.call("POST", "/v1/bench/leases/heartbeat", slow, leaseBody(l, nil)); r.status != 200 {
		t.Fatalf("heartbeat: %d %s", r.status, r.text)
	}
	p.run(prov, b, honest)
	if v := p.look(first, a); v["status"] != "running" {
		t.Fatalf("first job: %v", v)
	}
}

func TestBenchHFFresh(t *testing.T) {
	p := newHFPlay(t, 0)
	dev, other, prov := p.userKey(-1), p.userKey(-1), p.userKey(-1)
	a := p.ask(dev, nil)
	p.run(prov, a, honest)
	p.now = p.now.Add(time.Minute)
	f := p.ask(dev, Map{"fresh": true})
	if f["job"] == a["job"] || f["fresh"] != true || f["status"] != "queued" || f["model_cid"] != a["model_cid"] {
		t.Fatalf("fresh: %v", f)
	}
	if again := p.ask(dev, Map{"fresh": true}); again["job"] != f["job"] {
		t.Fatal("a second fresh job on the same day")
	}
	g := p.ask(other, Map{"fresh": true})
	p.now = p.now.Add(time.Minute)
	p.run(prov, f, honest, func(o map[string]any) { o["created_at"] = "2026-12-26T08:00:00Z" })
	// The run started after both had asked, so it is new for both.
	if v := p.look(other, g); v["status"] != "submitted" || v["reused"] != float64(1) || v["fresh"] != true {
		t.Fatalf("the other fresh job: %v", v)
	}
	if v := p.look(dev, f); v["reused"] != float64(0) {
		t.Fatalf("fresh job: %v", v)
	}
	// Without fresh the newest run answers.
	if v := p.ask(p.userKey(-1), nil); hfResult(v, 0)["result_sha256"] != hfResult(p.look(dev, f), 0)["result_sha256"] {
		t.Fatalf("not the newest run: %v", v)
	}
	p.now = p.now.Add(24 * time.Hour)
	if next := p.ask(dev, Map{"fresh": true}); next["job"] == f["job"] || next["status"] != "queued" {
		t.Fatalf("the next day: %v", next)
	}
	if v := p.ask(dev, Map{"fresh": false}); v["job"] != a["job"] {
		t.Fatalf("fresh false: %v", v)
	}
}

// While results are checked, only checked ones are passed on, with their verdict and without a second credit.
func TestBenchHFReuseOfCheckedRuns(t *testing.T) {
	p := newHFPlay(t, 1000)
	first, second, one, two, three := p.userKey(-1), p.userKey(-1), p.userKey(-1), p.userKey(-1), p.userKey(-1)
	a := p.ask(first, nil)
	p.run(one, a, liar)
	b := p.ask(second, nil)
	if b["status"] != "queued" {
		t.Fatalf("an unchecked run was passed on: %v", b)
	}
	good := p.run(two, a, honest) // the check: another result
	if v := p.look(second, b); v["status"] != "queued" {
		t.Fatalf("a disputed run was passed on: %v", v)
	}
	p.run(three, a, honest, func(o map[string]any) { o["created_at"] = "2026-12-22T09:00:00Z" })
	if v := p.look(first, a); v["status"] != "done" || hfResult(v, 0)["verified"] != "corrected" || hfResult(v, 0)["provenance"] != "N2" {
		t.Fatalf("first job: %v", v)
	}
	v := p.look(second, b)
	if r := hfResult(v, 0); v["status"] != "done" || r["result_sha256"] != sha256Hex(good) || r["verified"] != "verified" ||
		r["provenance"] != "N2" || r["reused"] != true {
		t.Fatalf("second job: %v", v)
	}
	for k, want := range map[string]float64{one: 0, two: 1, three: 1} {
		if s := standing(p.env, k); s["verified_shards"] != want {
			t.Errorf("credits: %v, want %v", s, want)
		}
	}
	if s := standing(p.env, one); s["strikes"] != float64(1) {
		t.Fatalf("strikes: %v", s)
	}
	p.none(p.userKey(-1), "no check of a reused result")
}

// Only shards with equal settings make up one score, so a job doesn't mix runs that were measured differently.
func TestBenchHFReuseKeepsSettingsTogether(t *testing.T) {
	p := newHFPlay(t, 0)
	first, second, prov, odd, other := p.userKey(-1), p.userKey(-1), p.userKey(-1), p.userKey(-1), p.userKey(-1)
	a := p.ask(first, Map{"tier": "standard"})
	n := int(a["shards"].(map[string]any)["total"].(float64))
	part := func(i int) []int64 { return honest[:3+i] }
	for i := range n {
		if i == 2 {
			p.run(odd, a, part(i), otherSeed)
		} else {
			p.run(prov, a, part(i))
		}
	}
	b := p.ask(second, Map{"tier": "standard"})
	if b["status"] != "running" || b["reused"] != float64(n-1) {
		t.Fatalf("reused %v of %d, status %v", b["reused"], n, b["status"])
	}
	l := benchClaim(t, p.env, other)
	if l["job"] != b["job"] || l["shard"] != float64(2) {
		t.Fatalf("the shard with other settings: %v", l)
	}
	rec := hfRecord(t, b["model_cid"].(string), "gsm8k", 2, part(2))
	if r := p.call("POST", "/v1/bench/leases/submit", other, leaseBody(l, hfUpload(rec))); r.status != 200 {
		t.Fatalf("submit: %d %s", r.status, r.text)
	}
	if v := p.look(second, b); v["status"] != "submitted" || v["score"] == nil || v["reused"] != float64(n-1) {
		t.Fatalf("second job: %v", v)
	}
	if v := p.look(first, a); v["score"] != nil {
		t.Fatalf("mixed settings gave one score: %v", v["score"])
	}
}

func TestBenchHFReuseLimitsAndLosses(t *testing.T) {
	p := newHFPlay(t, 0)
	prov := p.userKey(-1)
	a := p.ask(p.userKey(-1), nil)
	jobs := []Map{}
	for range 2*benchHFFillClaim + 1 {
		jobs = append(jobs, p.ask(p.userKey(-1), nil))
	}
	rec := p.run(prov, a, honest)
	left := func() (n int) {
		for _, v := range jobs {
			if p.gw.benchBook().jobs[v["job"].(string)].Shards[0].State == "queued" {
				n++
			}
		}
		return n
	}
	// One claim finishes a few jobs; none of the rest is given to a provider.
	for want := len(jobs) - benchHFFillClaim; want > -benchHFFillClaim; want -= benchHFFillClaim {
		p.none(prov, "equal jobs")
		if got := left(); got != max(want, 0) {
			t.Fatalf("%d jobs left, want %d", got, max(want, 0))
		}
	}
	// Without its record a run answers nobody, and the next developer's job is run.
	c := &p.gw.benchHFState().scores
	c.mu.Lock()
	c.m = nil
	c.mu.Unlock()
	if err := os.Remove(filepath.Join(p.gw.Cfg.Fabric.BenchResultsDir, sha256Hex(rec)+".json")); err != nil {
		t.Fatal(err)
	}
	v := p.ask(p.userKey(-1), nil)
	if v["status"] != "queued" {
		t.Fatalf("without a record: %v", v)
	}
	p.run(prov, v, honest)

	// A cancelled job neither gives nor takes.
	dev, other := p.userKey(-1), p.userKey(-1)
	x, y := p.ask(dev, Map{"suite": "bbh"}), p.ask(other, Map{"suite": "bbh"})
	if r := p.call("DELETE", "/v1/bench/jobs/"+x["job"].(string), dev, nil); r.status != 200 {
		t.Fatalf("cancel: %d %s", r.status, r.text)
	}
	if l := benchClaim(t, p.env, prov); l["job"] != y["job"] {
		t.Fatalf("waits for a cancelled job: %v", l)
	}
}

// A queue that can't be written answers 503 and keeps what it had.
func TestBenchHFReuseNotKept(t *testing.T) {
	p := newHFPlay(t, 0)
	first, second, prov := p.userKey(-1), p.userKey(-1), p.userKey(-1)
	a := p.ask(first, nil)
	b := p.ask(second, nil)
	p.run(prov, a, honest)
	if err := p.gw.benchBook().file.Close(); err != nil {
		t.Fatal(err)
	}
	if r := p.call("GET", "/v1/bench/hf/"+b["job"].(string), second, nil); r.status != 503 {
		t.Fatalf("GET: %d %s", r.status, r.text)
	}
	restartBench(p.env)
	p.clock()
	if v := p.look(second, b); v["status"] != "submitted" || v["reused"] != float64(1) {
		t.Fatalf("after a restart: %v", v)
	}
}

// TestBenchHFReuseAcrossReplicas: two gateways with one queue in Redis. A run that one took answers a request at the
// other, with the scores published on Hugging Face.
func TestBenchHFReuseAcrossReplicas(t *testing.T) {
	mr, key := miniredis.RunT(t), filepath.Join(t.TempDir(), "bench-key.hex")
	f := newFakeHF(t)
	f.put(hfScored("org/good"))
	start := func() *hfPlay {
		dir := t.TempDir()
		p := &hfPlay{t: t, dir: dir, now: time.Now(), hf: f}
		p.env = setup(t, func(c *Config) {
			benchVerifyCfg(dir, 0, 3)(c)
			c.Fabric.BenchHF, c.Fabric.BenchKeyFile = "on", key
		})
		if err := p.gw.UseSharedState(sharedClient(t, mr)); err != nil {
			t.Fatal(err)
		}
		p.gw.benchHFState().base = f.srv.URL
		return p
	}
	one, two := start(), start()
	first, second, prov := one.userKey(-1), one.userKey(-1), one.userKey(-1)
	a := one.ask(first, nil)
	if v := two.look(first, a); fmt.Sprint(v["imported"]) != fmt.Sprint(a["imported"]) || len(v["imported"].([]any)) == 0 {
		t.Fatalf("published scores at the other gateway: %v", v["imported"])
	}
	one.run(prov, a, honest)
	b := two.ask(second, nil)
	if b["status"] != "submitted" || b["reused"] != float64(1) || b["score"] == nil {
		t.Fatalf("at the other gateway: %v", b)
	}
	if v := one.look(second, b); v["status"] != "submitted" || v["reused"] != float64(1) {
		t.Fatalf("back at the first: %v", v)
	}
}

// Results that other gateways and peers have are shown beside the job's own ones and never counted.
func TestBenchHFNetwork(t *testing.T) {
	p := newHFPlay(t, 0, func(c *Config) { c.Fabric.BenchFederation = "accept" })
	dev, prov := p.userKey(-1), p.userKey(-1)
	a := p.ask(dev, nil)
	cid := a["model_cid"].(string)
	if list := a["network"].([]any); len(list) != 0 {
		t.Fatalf("without a network: %v", list)
	}
	learn := func(raw []byte, from string) string {
		t.Helper()
		recs, _, _ := verifyBenchFedRecords([]any{string(raw)})
		if len(recs) != 1 {
			t.Fatalf("record refused: %s", raw)
		}
		recs[0].from, recs[0].seen = from, time.Now()
		p.gw.benchFed.mu.Lock()
		p.gw.benchFed.learned[recs[0].digest] = recs[0]
		p.gw.benchFed.mu.Unlock()
		return recs[0].digest
	}
	at := func(s string) func(map[string]any) { return func(o map[string]any) { o["created_at"] = s } }
	old := learn(hfRecord(t, cid, "gsm8k", 3, other, at("2026-12-20T08:00:00Z")), "m-abc")
	recent := learn(hfRecord(t, cid, "gsm8k", 4, liar, at("2026-12-25T08:00:00Z")), "swarm")
	learn(hfRecord(t, cid, "bbh", 3, other), "m-abc")
	learn(hfRecord(t, benchHFCID([]byte("other")), "gsm8k", 3, other), "m-abc")
	own := p.run(prov, a, honest)
	learn(own, "m-abc") // it went round and came back
	v := p.look(dev, a)
	list := v["network"].([]any)
	if len(list) != 2 || v["score"].(map[string]any)["value_micro"] != float64(600000) {
		t.Fatalf("answer: %v", v)
	}
	n, o := list[0].(map[string]any), list[1].(map[string]any)
	if n["result_sha256"] != recent || o["result_sha256"] != old || n["from"] != "swarm" || n["provenance"] != "N1" ||
		n["score"].(map[string]any)["value_micro"] != float64(1000000) || len(n["signer_key"].(string)) != 64 {
		t.Fatalf("list: %v", list)
	}
	if r := p.call("GET", n["record_url"].(string), dev, nil); r.status != 200 || sha256Hex([]byte(r.text)) != recent {
		t.Fatalf("record: %d", r.status)
	}
	for i := range benchHFNetworkMax + 5 {
		learn(hfRecord(t, cid, "gsm8k", byte(5+i), other), "m-abc")
	}
	if v := p.look(dev, a); len(v["network"].([]any)) != benchHFNetworkMax {
		t.Fatalf("%d records", len(v["network"].([]any)))
	}
}
