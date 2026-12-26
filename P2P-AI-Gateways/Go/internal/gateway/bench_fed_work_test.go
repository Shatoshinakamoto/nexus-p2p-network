// Tests of the work of several gateways on one benchmark queue (bench_swarm_jobs.go, bench_swarm_offer.go and
// bench_swarm_parts.go with the records that a federation shares): a real hub and real gateways over TLS, each with
// providers of its own. Everybody has the same time, and it moves only when a test moves it.
//
// SECURITY: they assert that only gateways which the hub trusts put work here (CWE-285), that a job can't get in front of
// the others by a wrong time, that a run is a check only when somebody else made it (CWE-345), that a provider which two
// others contradict gets a strike everywhere, that nobody holds a shard for ever (CWE-400), and the caps (CWE-770).
package gateway

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/hex"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/benchnet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

// fedNet is a hub and the gateways that share its benchmark queue.
type fedNet struct {
	t   *testing.T
	he  *hubEnv
	now time.Time
	gws []*fedGW
}

// fedGW is one of the gateways. offerNet has the helpers for its queue and its providers; its stand-in runtime is not
// used here.
type fedGW struct {
	*offerNet
	mg *memberGW
}

func newFedNet(t *testing.T) *fedNet {
	t.Helper()
	f := &fedNet{t: t, he: queueHub(t, nil), now: time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)}
	f.newHub()
	return f
}

func (f *fedNet) clock() time.Time { return f.now }

// newHub is a start of the hub: its store is empty.
func (f *fedNet) newHub() {
	f.he.gw.benchQ = newBenchFedQueue()
	f.he.gw.benchQ.store = benchnet.NewStore(sharepkg.Policy{}, f.clock)
	f.he.gw.benchQ.calls = NewRateLimiter(1e6, 1e6, MonoClock, hubMaxMembers) // the tests don't wait between two rounds
}

// newRelay is a start of the gateway g, whose queue file is still there.
func (f *fedNet) newRelay(g *fedGW) {
	g.gw.benchSwarm = newBenchSwarmRelay(benchnet.NewStore(sharepkg.Policy{}, f.clock))
}

// gateway adds a gateway that offers its own jobs after a minute and runs those of the others.
func (f *fedNet) gateway(label string, change func(*Config)) *fedGW {
	f.t.Helper()
	mg := queueMember(f.t, f.he, label, func(c *Config) {
		c.Fabric.BenchSwarmJobs, c.Fabric.BenchSwarmOfferMin = "accept", 1
		c.Fabric.BenchSwarmPacks = "gsm8k=" + benchTestPack + ",bbh=" + benchTestPack + ",ifeval=" + benchTestPack
		if change != nil {
			change(c)
		}
	})
	g := &fedGW{&offerNet{env: mg.env, t: f.t, b: mg.gw.benchBook(), now: f.now}, mg}
	f.newRelay(g)
	g.b.now = f.clock
	g.list(benchCID, "model", "")
	f.gws = append(f.gws, g)
	return g
}

// rounds lets gateways do one round of their relay, one after the other: all of them, or the given ones.
func (f *fedNet) rounds(gws ...*fedGW) {
	f.t.Helper()
	if len(gws) == 0 {
		gws = f.gws
	}
	for _, g := range gws {
		if err := g.gw.benchSwarmRound(context.Background(), f.now); err != nil {
			f.t.Fatalf("round of %s: %v", g.mg.label(), err)
		}
	}
}

// tick moves the time on and does nothing else.
func (f *fedNet) tick(d time.Duration) {
	f.now = f.now.Add(d)
	for _, g := range f.gws {
		g.now = f.now
	}
}

// later moves the time on. Then every gateway does a round.
func (f *fedNet) later(d time.Duration) {
	f.t.Helper()
	f.tick(d)
	f.rounds()
}

// post submits a job of a user of this gateway for benchCID, or for another model, and returns it.
func (g *fedGW) post(suite string, shards int, model ...string) *benchJob {
	g.t.Helper()
	r := g.call("POST", "/v1/bench/jobs", g.userKey(-1), Map{"model_cid": append(model, benchCID)[0], "suite": suite, "shards": shards,
		"needs": Map{"disk_mb": 2000, "ram_mb": 4000, "modality": "text"}})
	if r.status != 201 {
		g.t.Fatalf("submit: %d %s", r.status, r.text)
	}
	return g.b.jobs[r.json["id"].(string)]
}

// line is the order in which this gateway works on the jobs of the network.
func (g *fedGW) line() []string {
	g.b.mu.Lock()
	defer g.b.mu.Unlock()
	var out []string
	for _, j := range g.b.order {
		out = append(out, j.networkJob())
	}
	return out
}

// from returns the job that this gateway accepted from x, or nil.
func (g *fedGW) from(x string) *benchJob {
	g.b.mu.Lock()
	defer g.b.mu.Unlock()
	for _, j := range g.b.order {
		if strings.HasPrefix(j.KeyID, benchPeerPrefix) && j.networkJob() == x {
			return j
		}
	}
	return nil
}

// offers lists the job records that this gateway signed, as far as the hub has them.
func (g *fedGW) offers(f *fedNet) []*sharepkg.BenchJob {
	g.t.Helper()
	var out []*sharepkg.BenchJob
	for _, h := range f.he.gw.benchQ.store.Since("", 0, 1<<20, 1<<40, nil).Recs {
		if h.Kind == "job" && h.Signer == hex.EncodeToString(g.b.pub) {
			j, err := sharepkg.VerifyBenchJob(h.Raw, sharepkg.Policy{})
			if err != nil {
				g.t.Fatal(err)
			}
			out = append(out, j)
		}
	}
	return out
}

// states is what this gateway says about the primary shards of j: queued, leased, running, or the verdict on a finished
// one ("done" without one).
func (g *fedGW) states(j *benchJob) string {
	g.b.mu.Lock()
	defer g.b.mu.Unlock()
	var out []string
	for _, s := range j.Shards[:j.Primary] {
		if s.State == "submitted" {
			out = append(out, cmp.Or(s.Verdict, "done"))
		} else {
			out = append(out, s.State)
		}
	}
	return strings.Join(out, " ")
}

// results are the digests of the records that stand for the shards of j ("" for none).
func (g *fedGW) results(j *benchJob) []string {
	g.b.mu.Lock()
	defer g.b.mu.Unlock()
	var out []string
	for i := range j.Primary {
		d := ""
		if s := j.standing(i); s != nil {
			d = s.Result
		}
		out = append(out, d)
	}
	return out
}

// netJob is the signed job in a lease.
func netJob(t *testing.T, l Map) *sharepkg.BenchJob {
	t.Helper()
	s, _ := l["network_job_b64"].(string)
	raw, _ := base64.StdEncoding.DecodeString(s)
	x, err := sharepkg.VerifyBenchJob(raw, sharepkg.Policy{})
	if err != nil {
		t.Fatalf("no signed job in the lease (%v): %v", err, l)
	}
	return x
}

func itemShard(l Map) int64 { return int64(l["item_shard"].(float64)) }

// begin gets a shard and says so to the network at once, as p2pbench does. Nil: there is no work.
func (p *ownProv) begin() Map {
	p.t.Helper()
	status, l := p.claimHere(p.key)
	if status == 204 {
		return nil
	} else if status != 200 {
		p.t.Fatalf("claim: %d %v", status, l)
	}
	p.beat(l, p.running(netJob(p.t, l), itemShard(l)))
	return l
}

// finish hands in the item scores of a leased shard, with the statement which shard it is.
func (p *ownProv) finish(l Map, items []int64) {
	p.t.Helper()
	rec := p.record(l["suite"].(string), items)
	if a := p.submit(l, rec, p.ran(netJob(p.t, l), itemShard(l), rec)); a["part_kept"] != true {
		p.t.Fatalf("submit: %v", a)
	}
}

// lost says whether the lease has ended without the provider.
func (p *ownProv) lost(l Map) bool {
	p.t.Helper()
	switch r := p.call("POST", "/v1/bench/leases/heartbeat", p.key, leaseBody(l, nil)); r.status {
	case 200:
		return false
	case 409:
		return true
	default:
		p.t.Fatalf("heartbeat: %d %s", r.status, r.text)
		return false
	}
}

// truth is what an honest run of a shard gives; other shards have other scores. A lie differs in every item.
func truth(shard int64) []int64 {
	out := make([]int64, 10)
	for i := range out {
		if i%3 != 0 {
			out[i] = 1e6 - shard
		}
	}
	return out
}

func lie(shard int64) []int64 {
	out := truth(shard)
	for i := range out {
		out[i] = 1e6 - shard - out[i]
	}
	return out
}

func (g *fedGW) status() Map {
	g.t.Helper()
	r := g.call("GET", "/v1/bench/swarm", g.userKey(-1), nil)
	if r.status != 200 {
		g.t.Fatalf("status: %d %s", r.status, r.text)
	}
	return r.json
}

func TestBenchFedWorkConfig(t *testing.T) {
	dir := t.TempDir()
	for name, x := range map[string]struct {
		change func(*FabricConfig)
		want   string // "": valid
	}{
		"all of it":                 {nil, ""},
		"only its own jobs":         {func(f *FabricConfig) { f.BenchSwarmJobs = "off" }, ""},
		"only jobs of others":       {func(f *FabricConfig) { f.BenchSwarmOfferMin, f.BenchSwarmPacks = 0, "" }, ""},
		"jobs of these":             {func(f *FabricConfig) { f.BenchSwarmJobKeys = peerPub(1) }, ""},
		"results of these":          {func(f *FabricConfig) { f.BenchSwarmProviders = peerPub(1) }, ""},
		"witnesses":                 {func(f *FabricConfig) { f.BenchSwarmJobs = "witness" }, "must be off or accept"},
		"nobody sees its runs":      {func(f *FabricConfig) { f.BenchSwarm = "import" }, "export or both"},
		"a bad list of gateways":    {func(f *FabricConfig) { f.BenchSwarmJobKeys = "x" }, "GATEWAY_BENCH_SWARM_JOB_KEYS"},
		"a bad list of providers":   {func(f *FabricConfig) { f.BenchSwarmProviders = "x" }, "GATEWAY_BENCH_SWARM_PROVIDERS"},
		"the same without an offer": {func(f *FabricConfig) { f.BenchSwarmProviders, f.BenchSwarmOfferMin = "x", 0 }, "GATEWAY_BENCH_SWARM_PROVIDERS"},
		"no questions":              {func(f *FabricConfig) { f.BenchSwarmPacks = "" }, "GATEWAY_BENCH_SWARM_PACKS"},
		"no listings":               {func(f *FabricConfig) { f.Hub = "off" }, "GATEWAY_HUB=on"},
		"no lasting key":            {func(f *FabricConfig) { f.BenchKeyFile = "" }, "GATEWAY_BENCH_KEY_FILE"},
		"no room for results":       {func(f *FabricConfig) { f.BenchResultsDir = "" }, "GATEWAY_BENCH_RESULTS_DIR"},
	} {
		c := DefaultConfig()
		c.AdminKey, c.EnrollToken, c.SigningKey = adminKey, enroll, signKey
		benchVerifyCfg(dir, 0, 3)(&c)
		c.Fabric.Hub, c.Fabric.HubDir = "on", dir
		c.Fabric.BenchSwarm, c.Fabric.BenchSwarmURL, c.Fabric.BenchSwarmPollSec = "both", "federation", 10
		c.Fabric.BenchSwarmJobs, c.Fabric.BenchSwarmOfferMin = "accept", 1
		c.Fabric.BenchSwarmPacks = "gsm8k=" + benchTestPack
		c.Federation, c.FederationURL, c.FederationHubKeys = "on", "https://hub.example", []string{strings.Repeat("ab", 32)}
		c.FederationTokenFile, c.FederationKeyFile = dir+"/t", dir+"/k"
		if x.change != nil {
			x.change(&c.Fabric)
		}
		if err := c.Validate(); (err == nil) != (x.want == "") || (err != nil && !strings.Contains(err.Error(), x.want)) {
			t.Errorf("%s: %v, want %q", name, err, x.want)
		}
	}
}

// Providers of two gateways run one job together, every shard once, and all three gateways have all of its results.
func TestBenchFedWorkTogether(t *testing.T) {
	f := newFedNet(t)
	a, b, c := f.gateway("gw-a", nil), f.gateway("gw-b", nil), f.gateway("gw-c", nil)
	pa, pb := a.own(5), b.own(6)
	j := a.post("gsm8k", 5)
	posted := f.now
	f.later(59 * time.Second)
	if n := len(a.offers(f)); n != 0 {
		t.Fatalf("%d offers before the time", n)
	}
	f.later(time.Second)
	offers := a.offers(f)
	if len(offers) != 1 || offers[0].Shards != 5 || offers[0].PostedAt != posted.Unix() || offers[0].PackCID != benchTestPack {
		t.Fatalf("offers: %+v", offers)
	}
	x := offers[0].CID
	jb, jc := b.from(x), c.from(x)
	if jb == nil || jc == nil || jb.KeyID != benchPeerPrefix+a.mg.label() || jb.OrderAt != posted.UnixMilli() || a.from(x) != nil {
		t.Fatalf("accepted: %+v, %+v", jb, jc)
	}
	ran := map[int64]string{}
	run := func(p *ownProv) bool {
		l := p.begin()
		if l == nil {
			return false
		}
		if s := itemShard(l); ran[s] != "" {
			t.Fatalf("shard %d a second time, after %s", s, ran[s])
		}
		ran[itemShard(l)] = peerPub(p.seed)
		f.rounds() // from now on the others know that somebody runs it
		if other := map[*ownProv]*ownProv{pa: pb, pb: pa}[p]; len(ran) == 5 {
			if l := other.begin(); l != nil {
				t.Fatalf("work although somebody is at every shard: %v", l)
			}
		}
		f.later(3 * time.Minute)
		p.finish(l, truth(itemShard(l)))
		f.rounds()
		return true
	}
	for run(pa) && run(pb) {
	}
	f.rounds() // the last run is in the hub's copy, and now in all of them
	if len(ran) != 5 {
		t.Fatalf("ran: %v", ran)
	}
	want := a.results(j)
	if slices.Contains(want, "") || a.states(j) != "done done done done done" || j.state() != "submitted" {
		t.Fatalf("a: %s, results %q", a.states(j), want)
	}
	for _, x := range []struct {
		g *fedGW
		j *benchJob
	}{{b, jb}, {c, jc}} {
		if got := x.g.results(x.j); !slices.Equal(got, want) || x.j.state() != "submitted" {
			t.Fatalf("%s: %s, results %q, want %q", x.g.mg.label(), x.j.state(), got, want)
		}
	}
	for i, s := range j.Shards { // the asking gateway knows whose run each one is
		if s.Node != ran[int64(i)] || (s.Node == peerPub(6)) != (s.Provider == benchPeerKey(peerPub(6))) {
			t.Fatalf("shard %d: %+v", i, s)
		}
	}
	if s := a.status(); s["via"] != "federation" || s["offered"] != 1.0 || s["taken"].(float64) < 2 || s["yielded"] != 0.0 {
		t.Fatalf("status: %v", s)
	}
	if s := c.status(); s["jobs_queued"] != 1.0 || s["jobs_waiting"] != 0.0 || s["taken"] != 5.0 {
		t.Fatalf("status: %v", s)
	}
	// Nothing goes on for ever: another round brings nothing new to anybody.
	before := f.he.gw.benchQ.store.Len()
	f.later(time.Minute)
	f.rounds()
	if n := f.he.gw.benchQ.store.Len(); n != before {
		t.Fatalf("%d records, then %d", before, n)
	}
}

// All gateways have one order: that of the time of posting, also for a job that could be queued only later.
func TestBenchFedWorkOrder(t *testing.T) {
	f := newFedNet(t)
	a := f.gateway("gw-a", nil)
	b := f.gateway("gw-b", func(c *Config) { c.Fabric.BenchMaxJobsPerKey = 2 })
	late := sharepkg.CIDOf([]byte("a model that gw-b lists later"))
	a.list(late, "model", "")
	var posted []*benchJob
	for i, suite := range []string{"gsm8k", "gsm8k", "bbh", "bbh", "gsm8k", "ifeval"} {
		switch g := []*fedGW{a, b}[i%2]; {
		case i == 4:
			posted = append(posted, g.post(suite, 1, late))
		default:
			posted = append(posted, g.post(suite, 1))
		}
		f.tick(10 * time.Second)
	}
	f.later(time.Minute)
	f.rounds()
	var want []string
	for _, j := range posted {
		want = append(want, j.networkJob())
	}
	if got := a.line(); slices.Contains(want, "") || !slices.Equal(got, want) {
		t.Fatalf("a: %q\nwant %q", got, want)
	}
	missing := want[4]
	if got := b.line(); !slices.Equal(got, slices.DeleteFunc(slices.Clone(want), func(x string) bool { return x == missing })) {
		t.Fatalf("b: %q\nwant all but the fifth of %q", got, want)
	}
	if s := b.status(); s["jobs_waiting"] != 1.0 || s["jobs_queued"] != 2.0 || s["jobs_skipped"] != 0.0 {
		t.Fatalf("status: %v", s)
	}
	b.list(late, "model", "")
	f.later(time.Minute)
	if b.from(missing) != nil {
		t.Fatal("a third unfinished job of one gateway, although two are allowed")
	}
	if r := b.call("DELETE", "/v1/bench/jobs/"+b.from(want[0]).ID, adminKey, nil); r.status != 200 {
		t.Fatalf("cancel: %d %s", r.status, r.text)
	}
	f.later(time.Minute)
	if got := b.line(); !slices.Equal(got, want) {
		t.Fatalf("b: %q\nwant %q", got, want)
	}
	if s := b.status(); s["jobs_waiting"] != 0.0 || s["jobs_queued"] != 3.0 {
		t.Fatalf("status: %v", s)
	}
}

// SECURITY: a gateway vouches for the clock of its jobs, within limits: no place before now for a job from the future, and
// none at all for one that is older than a month. The name of the submitter is the one that the hub gives.
func TestBenchFedWorkClock(t *testing.T) {
	f := newFedNet(t)
	a, b := f.gateway("gw-a", nil), f.gateway("gw-b", nil)
	f.rounds()
	bring := func(age time.Duration) string {
		j, err := sharepkg.SignRecord(map[string]any{"format": sharepkg.BenchJobFormat, "model_cid": benchCID, "pack_cid": benchTestPack,
			"benchmark": "gsm8k", "tier": "quick", "shards": int64(1), "verify_permille": int64(0), "posted_at": benchnet.Stamp(f.now.Add(-age)),
			"needs": map[string]any{"disk_mb": int64(0), "ram_mb": int64(0), "vram_mb": int64(0), "modality": "text"}}, peerKey(3), f.now.Unix())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.gw.benchSwarm.store.Add(j, benchnet.Origin{}); err != nil {
			return ""
		}
		return sharepkg.CIDOf(j)
	}
	soon, old := bring(-4*time.Minute), bring(29*24*time.Hour)
	if bring(-6*time.Minute) != "" || bring(31*24*time.Hour) != "" {
		t.Fatal("a job from the future, or one that is too old, is kept")
	}
	f.rounds()
	js, jo := b.from(soon), b.from(old)
	if js == nil || jo == nil || js.OrderAt != f.now.UnixMilli() || jo.OrderAt != f.now.Add(-29*24*time.Hour).UnixMilli() {
		t.Fatalf("queued: %+v, %+v", js, jo)
	}
	if want := benchPeerPrefix + a.mg.label(); js.KeyID != want || jo.KeyID != want {
		t.Fatalf("submitters: %q, %q, want %q", js.KeyID, jo.KeyID, want)
	}
}

// A job record that was lost is signed again as it was, so nobody queues the job a second time. Only when it gets too old
// for the providers does another one take its place.
func TestBenchFedWorkOffersAgain(t *testing.T) {
	f := newFedNet(t)
	a, b := f.gateway("gw-a", nil), f.gateway("gw-b", nil)
	posted := f.now
	j := a.post("gsm8k", 2)
	f.later(20 * 24 * time.Hour) // the gateway was off for some time
	x := a.offers(f)
	if len(x) != 1 || x[0].PostedAt != posted.Unix() || j.networkJob() != x[0].CID {
		t.Fatalf("offers: %+v", x)
	}
	for _, g := range f.gws {
		f.newRelay(g)
	}
	f.newHub()
	f.later(7 * 24 * time.Hour)
	if again := a.offers(f); len(again) != 1 || again[0].CID != x[0].CID || !slices.Equal(b.line(), []string{x[0].CID}) {
		t.Fatalf("after everybody started again: %+v, b works on %q", again, b.line())
	}
	f.later(25 * time.Hour)
	if next := a.offers(f); len(next) != 2 || next[1].PostedAt != posted.Add(benchOfferRenew).Unix() || j.networkJob() != next[1].CID {
		t.Fatalf("after 28 days: %+v", next)
	}
}

// While somebody runs a shard, nobody else begins it, unless the claim ends or was signed again too often.
func TestBenchFedWorkClaims(t *testing.T) {
	f := newFedNet(t)
	a, b := f.gateway("gw-a", nil), f.gateway("gw-b", nil)
	pa, pb := a.own(5), b.own(6)
	j := a.post("gsm8k", 1)
	f.later(time.Minute)
	x := j.networkJob()
	l := pa.begin()
	f.later(time.Second)
	if pb.begin() != nil {
		t.Fatal("a shard that somebody runs")
	}
	// The provider at gw-a stops: its lease ends after ten minutes, and gw-a gives the shard to somebody else. For the other
	// gateways the claim holds until its end.
	f.later(11 * time.Minute)
	if !pa.lost(l) || a.states(j) != "queued" || pb.begin() != nil {
		t.Fatalf("after ten minutes without a heartbeat: %s", a.states(j))
	}
	f.later(49 * time.Minute)
	l = pb.begin()
	if l == nil {
		t.Fatal("no work after the end of the claim")
	}
	f.later(time.Second)
	f.rounds() // gw-a comes before gw-b, so it hears of it only now
	if status, l := a.claimHere(a.own(7).key); status != 204 {
		t.Fatalf("at gw-a, while the provider of gw-b runs it: %d %v", status, l)
	}
	pb.finish(l, truth(0))
	f.later(time.Minute)
	f.rounds()
	if a.states(j) != "done" || b.states(b.from(x)) != "done" {
		t.Fatalf("a: %s, b: %s", a.states(j), b.states(b.from(x)))
	}

	// SECURITY: claiming a shard again and again doesn't keep it (CWE-400).
	j = a.post("bbh", 1)
	f.later(time.Minute)
	for n := 1; n <= 3; n++ {
		l = pa.begin()
		if l == nil {
			t.Fatalf("no work at the %d. time", n)
		}
		a.release(pa.key, l)
		f.later(time.Second)
		if l := pb.begin(); (l == nil) != (n < 3) {
			t.Fatalf("after %d claims without a result: %v", n, l)
		}
		f.later(10 * time.Second)
	}
}

// When two gateways begin the same shard at the same moment, the rule for claims says who goes on.
func TestBenchFedWorkGivesWay(t *testing.T) {
	f := newFedNet(t)
	a, b := f.gateway("gw-a", nil), f.gateway("gw-b", nil)
	pa, pb := a.own(5), b.own(6)
	first := func(x string) (p, q *ownProv) { // p is the one that goes on
		if sharepkg.BenchClaimRank(x, 0, "primary", peerPub(5)) < sharepkg.BenchClaimRank(x, 0, "primary", peerPub(6)) {
			return pa, pb
		}
		return pb, pa
	}
	gw := map[*ownProv]*fedGW{pa: a, pb: b}
	j := a.post("gsm8k", 1)
	f.later(time.Minute)
	x := j.networkJob()
	la, lb := pa.begin(), pb.begin()
	if la == nil || lb == nil {
		t.Fatalf("leases: %v, %v", la, lb)
	}
	leases := map[*ownProv]Map{pa: la, pb: lb}
	f.later(time.Second)
	f.rounds()
	on, off := first(x)
	if on.lost(leases[on]) || !off.lost(leases[off]) || off.begin() != nil {
		t.Fatal("the wrong one goes on, or both or none")
	}
	if gw[on].status()["yielded"] != 0.0 || gw[off].status()["yielded"] != 1.0 {
		t.Fatalf("status: %v, %v", gw[on].status(), gw[off].status())
	}
	on.finish(leases[on], truth(0))
	f.later(time.Second)
	f.rounds()
	if a.states(j) != "done" || b.states(b.from(x)) != "done" {
		t.Fatalf("a: %s, b: %s", a.states(j), b.states(b.from(x)))
	}

	// Who has worked for more than ten minutes goes on in any case. Here the hub could not be reached for so long.
	j = a.post("bbh", 1)
	f.later(time.Minute)
	x = j.networkJob()
	on, off = first(x)
	leases[off] = off.begin()
	f.tick(9 * time.Minute)
	off.beat(leases[off], nil)
	f.tick(time.Minute)
	leases[on] = on.begin()
	f.later(time.Second)
	f.rounds()
	if on.lost(leases[on]) || off.lost(leases[off]) {
		t.Fatal("somebody was stopped after ten minutes of work")
	}
	off.finish(leases[off], truth(0))
	on.finish(leases[on], truth(0))
	f.later(time.Second)
	if a.states(j) != "done" || b.states(b.from(x)) != "done" {
		t.Fatalf("a: %s, b: %s", a.states(j), b.states(b.from(x)))
	}

	// A provider without a node key can't say that it is at work, so it gives way to everybody who can.
	j = a.post("ifeval", 1)
	f.later(time.Minute)
	plain := a.userKey(-1)
	if status, _ := a.claimHere(plain); status != 200 {
		t.Fatalf("a job of one shard, for a provider without a node key: %d", status)
	}
	l := pb.begin()
	f.later(time.Second)
	f.rounds()
	if pb.lost(l) || a.states(j) != "queued" || a.status()["yielded"].(float64) < 1 {
		t.Fatalf("a: %s, %v", a.states(j), a.status())
	}
}

// verdicts are the states of the job x at all gateways.
func (f *fedNet) verdicts(j *benchJob, at *fedGW) []string {
	var out []string
	for _, g := range f.gws {
		if g == at {
			out = append(out, g.states(j))
		} else if h := g.from(j.networkJob()); h != nil {
			out = append(out, g.states(h))
		} else {
			out = append(out, "none")
		}
	}
	return out
}

// strikesOf is how often other runs contradicted the ones of this provider, as this gateway sees it.
func strikesOf(g *fedGW, p *ownProv) int {
	g.b.mu.Lock()
	defer g.b.mu.Unlock()
	return g.b.strikes[benchPeerKey(peerPub(p.seed))]
}

// checkedNet has gateways a (which posts the jobs and wants every run checked), b, c and d.
func checkedNet(t *testing.T) (f *fedNet, a, b, c, d *fedGW) {
	f = newFedNet(t)
	a = f.gateway("gw-a", func(c *Config) { c.Fabric.BenchVerifyPermille = 1000 })
	return f, a, f.gateway("gw-b", nil), f.gateway("gw-c", nil), f.gateway("gw-d", nil)
}

// The gateway that has a shard run also has it checked, at the rate that the asking gateway wants. The others compare the
// two runs themselves.
func TestBenchFedWorkChecked(t *testing.T) {
	f, a, b, c, _ := checkedNet(t)
	p1, p2 := b.own(5), b.own(6)
	j := a.post("gsm8k", 1)
	f.later(time.Minute)
	if x := a.offers(f); len(x) != 1 || x[0].VerifyPermille != 1000 || b.gw.Cfg.Fabric.BenchVerifyPermille != 0 {
		t.Fatalf("offers: %+v", x)
	}
	p1.finish(p1.begin(), truth(0))
	if got := b.states(b.from(j.networkJob())); got != "pending" {
		t.Fatalf("after the first run: %s", got)
	}
	if p1.begin() != nil {
		t.Fatal("a provider checks its own run")
	}
	l := p2.begin()
	if l == nil || itemShard(l) != 0 {
		t.Fatalf("the check: %v", l)
	}
	for k := range l { // SECURITY: the lease doesn't say that it is a check (CWE-345)
		if strings.Contains(k, "role") || strings.Contains(k, "verify") || strings.Contains(k, "check") {
			t.Errorf("the lease tells: %s", k)
		}
	}
	p2.finish(l, truth(0))
	f.later(time.Second)
	f.rounds()
	f.rounds()
	if got := f.verdicts(j, a); !slices.Equal(got, []string{"verified", "verified", "verified", "verified"}) {
		t.Fatalf("verdicts: %q", got)
	}
	if s := standing(b.env, p1.key); s["verified_shards"] != 1.0 || standing(b.env, p2.key)["verified_shards"] != 1.0 {
		t.Fatalf("credits at gw-b: %v", s)
	}
	if n := c.b.credits[benchPeerKey(peerPub(5))]; n != 1 || strikesOf(c, p1)+strikesOf(a, p2) != 0 {
		t.Fatalf("credits at gw-c: %d", n)
	}
}

// A gateway with a single provider finds somebody at another one for the check. Nobody sees the answers of the first run
// before there is a second one.
func TestBenchFedWorkCheckedElsewhere(t *testing.T) {
	f, a, b, c, _ := checkedNet(t)
	p1, p2 := b.own(5), c.own(6)
	j := a.post("gsm8k", 1)
	f.later(time.Minute)
	x := j.networkJob()
	l := p1.begin()
	f.later(time.Minute)
	if p2.begin() != nil {
		t.Fatal("two at the same shard")
	}
	p1.finish(l, truth(0))
	f.later(time.Second)
	f.rounds()
	kinds := func(signer string) string {
		var out []string
		for _, h := range f.he.gw.benchQ.store.Since("", 0, 1<<20, 1<<40, nil).Recs {
			if h.Signer == signer {
				out = append(out, h.Kind)
			}
		}
		return strings.Join(out, " ")
	}
	if got := kinds(peerPub(5)); got != "claim part" {
		t.Fatalf("SECURITY: before the check gw-b shows %q", got)
	}
	if got := f.verdicts(j, a); !slices.Equal(got, []string{"queued", "pending", "queued", "queued"}) {
		t.Fatalf("after the first run: %q", got)
	}
	l = p2.begin() // although the claim of the first one still runs
	if l == nil {
		t.Fatal("nobody may check the run")
	}
	p2.finish(l, truth(0))
	f.later(time.Second) // gw-c shows its run, because somebody else has one too
	f.rounds()           // so gw-b shows the first one
	if got := f.verdicts(j, a); !slices.Equal(got, []string{"queued", "verified", "verified", "pending"}) {
		t.Fatalf("verdicts after two rounds: %q", got)
	}
	f.rounds()
	f.rounds()
	if got := f.verdicts(j, a); !slices.Equal(got, []string{"verified", "verified", "verified", "verified"}) {
		t.Fatalf("verdicts: %q", got)
	}
	if got := kinds(peerPub(5)) + ", " + kinds(peerPub(6)); got != "claim part result, claim result part" {
		t.Fatalf("records: %s", got)
	}
	if a.b.credits[benchPeerKey(peerPub(5))] != 1 || b.b.credits[benchPeerKey(peerPub(6))] != 1 || c.b.credits[benchPeerKey(peerPub(5))] != 1 {
		t.Fatalf("credits: %v, %v, %v", a.b.credits, b.b.credits, c.b.credits)
	}

	// Both begin at the same time and don't hear of each other: both runs wait for a check, and each one is the other's.
	j = a.post("bbh", 1)
	f.later(time.Minute)
	l1, l2 := p1.begin(), p2.begin()
	p1.finish(l1, truth(0))
	p2.finish(l2, truth(0))
	f.later(time.Second)
	for range 4 {
		f.rounds()
	}
	if got := f.verdicts(j, a); !slices.Equal(got, []string{"verified", "verified", "verified", "verified"}) {
		t.Fatalf("verdicts on %s: %q", x, got)
	}
}

// When two runs differ, a third one decides, wherever it is made. Every gateway comes to the same end by itself, and the
// provider that the other two contradict gets a strike.
func TestBenchFedWorkDisputed(t *testing.T) {
	f, a, b, c, d := checkedNet(t)
	p1, p2, p3 := b.own(5), c.own(6), d.own(7)
	for n, wrong := range []*ownProv{p1, p2, p3} {
		j := a.post([]string{"gsm8k", "bbh", "ifeval"}[n], 1)
		f.later(time.Minute)
		for _, p := range []*ownProv{p1, p2, p3} {
			l := p.begin()
			if l == nil {
				t.Fatalf("case %d: no work for provider %d", n, p.seed)
			}
			if p == wrong {
				p.finish(l, lie(0))
			} else {
				p.finish(l, truth(0))
			}
			f.later(time.Second)
			for range 4 {
				f.rounds()
			}
			if n == 2 && p == p2 {
				break // the first two agree: there is nothing left to do for the third
			}
		}
		if n == 2 {
			if p3.begin() != nil {
				t.Fatal("a third run although two agree")
			}
			if got := f.verdicts(j, a); !slices.Equal(got, []string{"verified", "verified", "verified", "verified"}) {
				t.Fatalf("verdicts: %q", got)
			}
			break
		}
		// "corrected": another run than the first one at this gateway stands. Which one was the first there is not the same
		// everywhere, the run that stands is an honest one everywhere.
		for i, g := range f.gws {
			h := j
			if i > 0 {
				h = g.from(j.networkJob())
			}
			if s := g.states(h); s != "verified" && s != "corrected" {
				t.Fatalf("case %d: %s says %s", n, g.mg.label(), s)
			}
			r := g.b.readRecord(g.results(h)[0])
			if r == nil || !slices.Equal(r.ItemScoresMicro, truth(0)) {
				t.Fatalf("case %d: at %s a wrong run stands", n, g.mg.label())
			}
		}
		if n := strikesOf(a, wrong); n != 1 {
			t.Fatalf("%d strikes at gw-a", n)
		}
	}
	for _, p := range []*ownProv{p1, p2, p3} {
		if n := strikesOf(a, p); n != map[*ownProv]int{p1: 1, p2: 1}[p] {
			t.Fatalf("%d strikes for provider %d", n, p.seed)
		}
	}
	if standing(b.env, p1.key)["strikes"] != 1.0 || standing(c.env, p2.key)["strikes"] != 1.0 || standing(d.env, p3.key)["strikes"] != 0.0 {
		t.Fatal("strikes at the gateways of the providers")
	}
}
