// Tests of what own providers say about jobs of the peer network (bench_swarm_parts.go), with the gateway and the
// stand-in runtime of bench_swarm_offer_test.go. Peer keys 5 to 7 belong to own providers here.
//
// SECURITY: they assert that only the holder of a lease can speak for its shard, about nothing else, and only with the
// key that made the result (CWE-345, CWE-347); that a shard of several never leaves without its statement; that a bad
// statement costs neither the lease nor the result; and the caps (CWE-770).
package gateway

import (
	"context"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/benchnet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

// ownProv is a provider with an account at this gateway. Its node key is peerKey(seed).
type ownProv struct {
	*offerNet
	key  string
	seed byte
}

// own registers a provider by its signed advert. From then on the relay also exports.
func (n *offerNet) own(seed byte) *ownProv {
	n.t.Helper()
	n.gw.Cfg.Fabric.BenchSwarm = "both"
	p := &ownProv{offerNet: n, key: n.userKey(-1), seed: seed}
	a := BenchAdvert{KeyID: standing(n.env, p.key)["key_id"].(string), NodePub: peerPub(seed), DiskMB: 100000, RAMMB: 32000,
		Modalities: []string{"text"}, Slots: 4, IssuedAt: n.now.Unix(), ExpiresAt: n.now.Add(benchAdvertMaxTTL).Unix()}
	if r := n.call("POST", "/v1/bench/adverts", p.key, signAdvert(peerKey(seed), a)); r.status != 200 {
		n.t.Fatalf("advert: %d %s", r.status, r.text)
	}
	return p
}

func (p *ownProv) statement(o map[string]any, change []func(map[string]any)) string {
	p.t.Helper()
	for _, f := range change {
		f(o)
	}
	raw, err := sharepkg.SignRecord(o, peerKey(p.seed), p.now.Unix())
	if err != nil {
		p.t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

// running is the provider's claim: it runs this shard of x now.
func (p *ownProv) running(x *sharepkg.BenchJob, shard int64, change ...func(map[string]any)) string {
	p.t.Helper()
	return p.statement(map[string]any{"format": sharepkg.BenchClaimFormat, "job_cid": x.CID, "shard": shard, "role": "primary",
		"node_key": peerPub(p.seed), "claimed_at": benchnet.Stamp(p.now), "expires_at": benchnet.Stamp(p.now.Add(time.Hour))}, change)
}

// ran is the provider's part record: rec is its run of this shard of x.
func (p *ownProv) ran(x *sharepkg.BenchJob, shard int64, rec []byte, change ...func(map[string]any)) string {
	p.t.Helper()
	return p.statement(map[string]any{"format": sharepkg.BenchPartFormat, "job_cid": x.CID, "shard": shard, "role": "primary",
		"result_cid": sharepkg.CIDOf(rec), "created_at": benchnet.Stamp(p.now)}, change)
}

// record is a result of this provider, made now.
func (p *ownProv) record(suite string, items []int64) []byte {
	p.t.Helper()
	return hfRecord(p.t, benchCID, suite, p.seed, items, func(o map[string]any) { o["created_at"] = benchnet.Stamp(p.now) })
}

// beat sends a heartbeat; claim is the field claim_b64, nil for none.
func (p *ownProv) beat(l Map, claim any) {
	p.t.Helper()
	extra := Map{}
	if claim != nil {
		extra["claim_b64"] = claim
	}
	if r := p.call("POST", "/v1/bench/leases/heartbeat", p.key, leaseBody(l, extra)); r.status != 200 {
		p.t.Fatalf("heartbeat: %d %s", r.status, r.text)
	}
}

// submit sends rec, with part as the field part_b64 (nil for none), and returns the answer.
func (p *ownProv) submit(l Map, rec []byte, part any) Map {
	p.t.Helper()
	body := hfUpload(rec)
	if part != nil {
		body["part_b64"] = part
	}
	r := p.call("POST", "/v1/bench/leases/submit", p.key, leaseBody(l, body))
	if r.status != 200 {
		p.t.Fatalf("submit: %d %s", r.status, r.text)
	}
	return r.json
}

// sent lists what the gateway gave to the network after its first `from` records, as "kind" and, for records about a
// shard, "kind shard".
func (n *offerNet) sent(from int) []string {
	n.rt.mu.Lock()
	defer n.rt.mu.Unlock()
	out := []string{}
	for _, raw := range n.rt.posted[from:] {
		what := recordKind(raw)
		if p, err := sharepkg.VerifyBenchPart(raw, sharepkg.Policy{}); err == nil {
			what += fmt.Sprintf(" %d", p.Shard)
		} else if c, err := sharepkg.VerifyBenchClaim(raw, sharepkg.Policy{}); err == nil {
			what += fmt.Sprintf(" %d", c.Shard)
		}
		out = append(out, what)
	}
	return out
}

func (n *offerNet) claimsHeld() int {
	n.gw.benchSwarm.mu.Lock()
	defer n.gw.benchSwarm.mu.Unlock()
	return len(n.gw.benchSwarm.claims)
}

// TestBenchOwnProviderAndPeerFinishAJob: an own provider runs one shard and says so, a peer runs the other one. In the
// end the network has everything it needs for the score, and so has this gateway.
func TestBenchOwnProviderAndPeerFinishAJob(t *testing.T) {
	n := newOfferNet(t, 0)
	p := n.own(5)
	if l := n.quickLease(p); l["network_job_b64"] != nil || l["upload_required"] != false {
		t.Fatalf("a job that is not in the network: %v", l)
	}
	j, x := n.offer("gsm8k", 2)
	status, l := n.claimHere(p.key)
	if want := base64.StdEncoding.EncodeToString(n.rt.records[x.CID]); status != 200 || l["network_job_b64"] != want || l["upload_required"] != true {
		t.Fatalf("lease: %d %v", status, l)
	}
	shard := int64(l["item_shard"].(float64))
	from := len(n.sent(0))
	p.beat(l, p.running(x, shard))
	p.beat(l, nil)
	n.later(time.Minute)
	n.later(time.Minute)
	if got := n.sent(from); !slices.Equal(got, []string{fmt.Sprint("claim ", shard)}) || n.claimsHeld() != 0 {
		t.Fatalf("while it runs: %q", got)
	}
	rec := p.record("gsm8k", honest)
	if a := p.submit(l, rec, p.ran(x, shard, rec)); a["part_kept"] != true || a["job_state"] != "running" && a["job_state"] != "queued" {
		t.Fatalf("submit: %v", a)
	}
	from++
	n.later(time.Minute) // the job is not finished, but its record is in the network
	if got := n.sent(from); !slices.Equal(got, []string{fmt.Sprint("part ", shard), "result"}) {
		t.Fatalf("after the run: %q", got)
	}
	// A worker without a gateway reads the same records: one shard is done, by the provider that this gateway knows.
	view := func() sharepkg.BenchState {
		return n.network(x).State(x.CID, []string{peerPub(5), peerPub(1)}, sharepkg.BenchTolerance, n.now.Unix())
	}
	if s := view(); s.Complete || len(s.Runs) != 1 || s.Runs[0].Shard != shard || s.Runs[0].Result.ProducerKey != peerPub(5) {
		t.Fatalf("the network's view: %+v", s)
	}
	n.run(1, x, 1-shard, "primary", "", liar)
	from = len(n.sent(0))
	n.later(time.Minute)
	n.later(time.Minute)
	if s := n.shard(j, int(1-shard)); j.state() != "submitted" || s.Node != peerPub(1) {
		t.Fatalf("job: %s, %+v", j.state(), s)
	}
	if s := view(); !s.Complete {
		t.Fatalf("the network's view: %+v", s)
	}
	// What came from the network is not sent back. Own records go round, for a runtime that lost some.
	if got := n.sent(from); len(got) == 0 || slices.ContainsFunc(got, func(k string) bool { return k != fmt.Sprint("part ", shard) && k != "result" }) ||
		slices.ContainsFunc(n.rt.posted, func(raw []byte) bool {
			r, err := sharepkg.VerifyBenchResult(raw, sharepkg.Policy{})
			return err == nil && r.ProducerKey == peerPub(1)
		}) {
		t.Fatalf("sent afterwards: %q", got)
	}
}

// quickLease gives p a lease of a job that waits for a few seconds only, and gives it back.
func (n *offerNet) quickLease(p *ownProv) Map {
	n.t.Helper()
	sub := n.userKey(-1)
	id := benchSubmit(n.t, n.env, sub, "ifeval", 1)["id"].(string)
	l := benchClaim(n.t, n.env, p.key)
	n.release(p.key, l)
	if r := n.call("DELETE", "/v1/bench/jobs/"+id, sub, nil); r.status != 200 {
		n.t.Fatalf("cancel: %d %s", r.status, r.text)
	}
	return l
}

// network reads all records about job x that the stand-in runtime holds, as any peer can.
func (n *offerNet) network(x *sharepkg.BenchJob) *sharepkg.BenchIndex {
	n.rt.mu.Lock()
	defer n.rt.mu.Unlock()
	var parts []*sharepkg.BenchPart
	results := map[string]*sharepkg.BenchResult{}
	for cid, raw := range n.rt.records {
		if p, err := sharepkg.VerifyBenchPart(raw, sharepkg.Policy{}); err == nil {
			parts = append(parts, p)
		} else if r, err := sharepkg.VerifyBenchResult(raw, sharepkg.Policy{}); err == nil {
			results[cid] = r
		}
	}
	return sharepkg.NewBenchIndex([]*sharepkg.BenchJob{x}, parts, results)
}

// TestBenchClaimsThatCount: a heartbeat with a bad claim is a good heartbeat, but the claim goes nowhere.
func TestBenchClaimsThatCount(t *testing.T) {
	n := newOfferNet(t, 0)
	p := n.own(5)
	_, y := n.offer("bbh", 2) // another job of this gateway in the network
	_, x := n.offer("gsm8k", 2)
	stranger := n.job(8, func(o map[string]any) { o["shards"] = int64(2) })
	bare := &ownProv{offerNet: n, key: n.userKey(-1), seed: 6} // no advert: nobody knows its node key
	var l Map
	for l == nil || l["suite"] != "gsm8k" {
		_, l = n.claimHere(p.key)
	}
	_, l6 := n.claimHere(bare.key)
	shard := int64(l["item_shard"].(float64))
	at := func(from, to time.Duration) func(map[string]any) {
		return func(o map[string]any) {
			o["claimed_at"], o["expires_at"] = benchnet.Stamp(n.now.Add(from)), benchnet.Stamp(n.now.Add(to))
		}
	}
	for name, claim := range map[string]any{
		"good":             p.running(x, shard),
		"the other shard":  p.running(x, 1-shard),
		"signed by others": (&ownProv{offerNet: n, seed: 6}).running(x, shard),
		"a check": p.running(x, shard, func(o map[string]any) {
			o["role"], o["result_cid"], o["ticket"] = "verify", benchCID, sharepkg.BenchDraw(peerKey(5), benchCID)
		}),
		"another job of ours":         p.running(y, shard),
		"somebody else's job":         p.running(stranger, shard),
		"a job that nobody knows":     p.running(&sharepkg.BenchJob{CID: benchTestPack}, shard),
		"over":                        p.running(x, shard, at(-time.Hour, 0)),
		"from the future":             p.running(x, shard, at(10*time.Minute, 20*time.Minute)),
		"a part record":               p.ran(x, shard, p.record("gsm8k", honest)),
		"not base64":                  "%%%",
		"too long":                    strings.Repeat("A", 1<<16),
		"not a text":                  5,
		"altered after the signature": base64.StdEncoding.EncodeToString([]byte(strings.Replace(decode(t, p.running(x, shard)), fmt.Sprintf(`"shard":%d`, shard), fmt.Sprintf(`"shard":%d`, 1-shard), 1))),
	} {
		before := n.claimsHeld()
		p.beat(l, claim)
		if got := n.claimsHeld() - before; (got == 1) != (name == "good") {
			t.Errorf("%s: %d claims kept", name, got)
		}
	}
	before := n.claimsHeld()
	bare.beat(l6, bare.running(map[string]*sharepkg.BenchJob{"gsm8k": x, "bbh": y}[l6["suite"].(string)], int64(l6["item_shard"].(float64))))
	n.gw.Cfg.Fabric.BenchSwarm = "import" // nothing leaves this gateway
	p.beat(l, p.running(x, shard))
	if n.claimsHeld() != before {
		t.Error("a claim was kept that can't be used")
	}
	// The list is capped; the newest ones stay.
	s := n.gw.benchSwarm
	for i := range benchClaimsHeld + 5 {
		s.addClaim(&benchOwnClaim{raw: []byte(fmt.Sprint(i))})
	}
	if n.claimsHeld() != benchClaimsHeld || string(s.claims[len(s.claims)-1].raw) != fmt.Sprint(benchClaimsHeld+4) || string(s.claims[0].raw) != "5" {
		t.Errorf("%d claims, first %s", n.claimsHeld(), s.claims[0].raw)
	}
}

func decode(t *testing.T, s string) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// TestBenchPartsThatCount: a bad statement is left out, and the result counts all the same.
func TestBenchPartsThatCount(t *testing.T) {
	for name, c := range map[string]struct {
		part func(p *ownProv, x, y *sharepkg.BenchJob, shard int64, rec []byte) any
		by   byte // who signed the result; 5 is the provider. Without an advert it may be anybody
		want any  // part_kept
	}{
		"good":            {func(p *ownProv, x, _ *sharepkg.BenchJob, i int64, r []byte) any { return p.ran(x, i, r) }, 5, true},
		"good, no advert": {func(p *ownProv, x, _ *sharepkg.BenchJob, i int64, r []byte) any { return p.ran(x, i, r) }, 5, true},
		"none":            {func(*ownProv, *sharepkg.BenchJob, *sharepkg.BenchJob, int64, []byte) any { return nil }, 5, nil},
		"the other shard": {func(p *ownProv, x, _ *sharepkg.BenchJob, i int64, r []byte) any {
			return p.ran(x, 1-i, r)
		}, 5, false},
		"another job of ours": {func(p *ownProv, _, y *sharepkg.BenchJob, i int64, r []byte) any { return p.ran(y, i, r) }, 5, false},
		"somebody else's job": {func(p *ownProv, _, _ *sharepkg.BenchJob, i int64, r []byte) any {
			return p.ran(p.job(8, func(o map[string]any) { o["shards"] = int64(2) }), i, r)
		}, 5, false},
		"another result": {func(p *ownProv, x, _ *sharepkg.BenchJob, i int64, _ []byte) any {
			return p.ran(x, i, p.record("gsm8k", liar))
		}, 5, false},
		"a result of somebody else": {func(p *ownProv, x, _ *sharepkg.BenchJob, i int64, r []byte) any { return p.ran(x, i, r) }, 6, false},
		"a check": {func(p *ownProv, x, _ *sharepkg.BenchJob, i int64, r []byte) any {
			return p.ran(x, i, r, func(o map[string]any) {
				o["role"], o["checks"], o["ticket"] = "verify", benchCID, sharepkg.BenchDraw(peerKey(5), benchCID)
			})
		}, 5, false},
		"a claim":    {func(p *ownProv, x, _ *sharepkg.BenchJob, i int64, _ []byte) any { return p.running(x, i) }, 5, false},
		"not base64": {func(*ownProv, *sharepkg.BenchJob, *sharepkg.BenchJob, int64, []byte) any { return "%%%" }, 5, false},
		"not a text": {func(*ownProv, *sharepkg.BenchJob, *sharepkg.BenchJob, int64, []byte) any { return Map{} }, 5, false},
	} {
		t.Run(name, func(t *testing.T) {
			n := newOfferNet(t, 0)
			p := n.own(5)
			if c.by != 5 || name == "good, no advert" {
				p.key = n.userKey(-1)
			}
			_, y := n.offer("bbh", 2)
			j, x := n.offer("gsm8k", 2)
			var l Map
			for l == nil || l["suite"] != "gsm8k" {
				_, l = n.claimHere(p.key)
			}
			shard := int64(l["item_shard"].(float64))
			rec := (&ownProv{offerNet: n, seed: c.by}).record("gsm8k", honest)
			a := p.submit(l, rec, c.part(p, x, y, shard, rec))
			if s := n.shard(j, int(shard)); a["part_kept"] != c.want || s.State != "submitted" || s.Result != sha256Hex(rec) {
				t.Fatalf("part_kept %v, want %v; shard %+v", a["part_kept"], c.want, s)
			}
			// One shard of two is told to nobody without its statement.
			from := len(n.sent(0))
			n.later(time.Minute)
			got := n.sent(from)
			if want := c.want == true; slices.Contains(got, "result") != want || slices.Contains(got, fmt.Sprint("part ", shard)) != want {
				t.Fatalf("sent: %q", got)
			}
		})
	}
	// Without the record itself there is nothing to describe.
	n := newOfferNet(t, 0)
	p := n.own(5)
	_, x := n.offer("gsm8k", 1)
	_, l := n.claimHere(p.key)
	rec := p.record("gsm8k", honest)
	r := n.call("POST", "/v1/bench/leases/submit", p.key,
		leaseBody(l, Map{"result_sha256": sha256Hex(rec), "result_bytes": len(rec), "part_b64": p.ran(x, 0, rec)}))
	if r.status != 200 || r.json["part_kept"] != false {
		t.Fatalf("digest only: %d %s", r.status, r.text)
	}
}

func TestBenchStatementFieldsBelongToTheirCall(t *testing.T) {
	n := newOfferNet(t, 0)
	p := n.own(5)
	_, x := n.offer("gsm8k", 1)
	_, l := n.claimHere(p.key)
	rec := p.record("gsm8k", honest)
	for op, field := range map[string]Map{
		"submit":    {"claim_b64": p.running(x, 0)},
		"heartbeat": {"part_b64": p.ran(x, 0, rec)},
		"release":   {"part_b64": p.ran(x, 0, rec)},
	} {
		if op == "submit" {
			for k, v := range hfUpload(rec) {
				field[k] = v
			}
		}
		if r := n.call("POST", "/v1/bench/leases/"+op, p.key, leaseBody(l, field)); r.status != 400 {
			t.Errorf("%s: %d %s", op, r.status, r.text)
		}
	}
	if r := n.call("POST", "/v1/bench/leases/release", p.key, leaseBody(l, Map{"claim_b64": p.running(x, 0)})); r.status != 400 {
		t.Errorf("release with a claim: %d", r.status)
	}
}

// TestBenchSettledShardsLeave: of a checked job a run leaves this gateway only when the queue stands by it. The runs of
// both providers name the same shard, because they ran the same items.
func TestBenchSettledShardsLeave(t *testing.T) {
	n := newOfferNet(t, 1000)
	a, c, d := n.own(5), n.own(6), n.own(7)
	j, x := n.offer("gsm8k", 2)
	leases := map[*ownProv]Map{}
	turn := func(p *ownProv, shard int, items []int64) []byte {
		t.Helper()
		for { // until it holds a lease for these items; the others stay with it
			status, l := n.claimHere(p.key)
			if status != 200 {
				t.Fatalf("claim: %d", status)
			}
			if fmt.Sprint(l["item_shard"]) == fmt.Sprint(shard) {
				leases[p] = l
				break
			}
			defer n.release(p.key, l)
		}
		rec := p.record("gsm8k", items)
		p.beat(leases[p], p.running(x, int64(shard)))
		if ans := p.submit(leases[p], rec, p.ran(x, int64(shard), rec)); ans["part_kept"] != true {
			t.Fatalf("part not kept: %v", ans)
		}
		return rec
	}
	results := func() (out []string) { // the results that left, by producer
		n.rt.mu.Lock()
		defer n.rt.mu.Unlock()
		for _, raw := range n.rt.posted {
			if r, err := sharepkg.VerifyBenchResult(raw, sharepkg.Policy{}); err == nil && !slices.Contains(out, r.ProducerKey) {
				out = append(out, r.ProducerKey)
			}
		}
		return out
	}
	turn(a, 0, liar)
	n.later(time.Minute)
	if got := results(); len(got) != 0 || n.shard(j, 0).Verdict != "pending" {
		t.Fatalf("an unchecked run left: %.8v", got)
	}
	turn(c, 0, honest)
	n.later(time.Minute)
	if got := results(); len(got) != 0 || n.shard(j, 0).Verdict != "disputed" {
		t.Fatalf("a disputed run left: %.8v", got)
	}
	turn(d, 0, honest)
	n.later(time.Minute)
	if s := n.shard(j, 0); s.Verdict != "corrected" || !slices.Equal(results(), []string{peerPub(6)}) {
		t.Fatalf("shard %+v, sent %.8v; want the run that stands instead", s, results())
	}
}

// TestBenchExportWithoutParts: what leaves when there are no statements, or the runtime doesn't take them.
func TestBenchExportWithoutParts(t *testing.T) {
	finish := func(n *offerNet, p *ownProv, suite string, shards int) {
		id := benchSubmit(n.t, n.env, n.userKey(-1), suite, shards)["id"].(string)
		for range shards {
			_, l := n.claimHere(p.key)
			p.submit(l, p.record(suite, append([]int64{int64(l["shard"].(float64)) * 1e6}, honest...)), nil)
		}
		if s := n.b.jobs[id].state(); s != "submitted" {
			n.t.Fatalf("job: %s", s)
		}
	}
	// Jobs that never were in the network: a whole run leaves as before; the two halves of a run don't, because every
	// peer would take them for two different scores of the whole test.
	n := newOfferNet(t, 0)
	p := n.own(5)
	finish(n, p, "gsm8k", 2)
	n.later(0)
	if got := n.sent(0); len(got) != 0 {
		t.Fatalf("sent: %q", got)
	}
	finish(n, p, "bbh", 1)
	n.later(0)
	if got := n.sent(0); !slices.Equal(got, []string{"result"}) {
		t.Fatalf("sent: %q", got)
	}
	// A runtime from before part records refuses them. Then a whole run still leaves, and a shard doesn't.
	n = newOfferNet(t, 0)
	p = n.own(5)
	jobs := map[string]*sharepkg.BenchJob{}
	_, jobs["gsm8k"] = n.offer("gsm8k", 2)
	_, jobs["bbh"] = n.offer("bbh", 1)
	for range 3 {
		_, l := n.claimHere(p.key)
		suite := l["suite"].(string)
		rec := p.record(suite, honest)
		p.submit(l, rec, p.ran(jobs[suite], int64(l["item_shard"].(float64)), rec))
	}
	n.rt.unknown = "part"
	from := len(n.sent(0))
	n.later(time.Minute)
	if got := n.sent(from); !slices.Equal(got, []string{"result"}) {
		t.Fatalf("an older runtime got %q", got)
	}
}

// TestBenchClaimsWaitForTheRuntime: a runtime that is away for a round gets the claims in the next one.
func TestBenchClaimsWaitForTheRuntime(t *testing.T) {
	n := newOfferNet(t, 0)
	p := n.own(5)
	_, x := n.offer("gsm8k", 1)
	_, l := n.claimHere(p.key)
	p.beat(l, p.running(x, 0))
	from := len(n.sent(0))
	for want, off := range map[string]func(on bool){
		"runtime_sharing_off": func(on bool) { n.rt.off = !on },
		"token_refused": func(on bool) {
			if n.rt.token = "test-token-0123456789abcdef"; !on {
				n.rt.token = "another-token-0123456789"
			}
		},
	} {
		off(false)
		if err := n.gw.benchSwarmRound(context.Background(), n.now); err == nil || err.Error() != want || n.claimsHeld() != 1 {
			t.Fatalf("%v, want %s; %d claims", err, want, n.claimsHeld())
		}
		off(true)
	}
	n.later(0)
	if got := n.sent(from); !slices.Equal(got, []string{"claim 0"}) || n.claimsHeld() != 0 {
		t.Fatalf("sent: %q", got)
	}
	// A claim that the runtime doesn't want is not tried again.
	p.beat(l, p.running(x, 0, func(o map[string]any) { o["expires_at"] = benchnet.Stamp(n.now.Add(time.Minute)) }))
	n.rt.unknown = "claim"
	if err := n.gw.benchSwarmExportStep(context.Background(), n.rt.srv.URL+benchSwarmBasePath, n.rt.token, n.now); err != nil || n.claimsHeld() != 0 {
		t.Fatalf("%v, %d claims", err, n.claimsHeld())
	}
}

// TestBenchJobFromTheNetworkHere: a job of another submitter that this gateway accepted. Its own provider names the job
// of that submitter, who can then put the score together.
func TestBenchJobFromTheNetworkHere(t *testing.T) {
	n := newOfferNet(t, 0)
	p := n.own(5)
	x := n.job(8, nil)
	n.now = n.now.Add(time.Minute)
	n.gw.benchSwarm.hold(&benchHeldJob{job: x, raw: n.rt.records[x.CID], key: benchPeerKey(x.Key), at: n.now})
	if err := n.gw.benchSwarmQueue(n.b, n.now); err != nil || len(n.b.order) != 1 {
		t.Fatalf("%v, %d jobs", err, len(n.b.order))
	}
	status, l := n.claimHere(p.key)
	if status != 200 || decode(t, l["network_job_b64"].(string)) != string(n.rt.records[x.CID]) {
		t.Fatalf("lease: %d %v", status, l)
	}
	p.beat(l, p.running(x, 0))
	rec := p.record("gsm8k", honest)
	if a := p.submit(l, rec, p.ran(x, 0, rec)); a["part_kept"] != true {
		t.Fatalf("submit: %v", a)
	}
	n.later(time.Minute)
	if got := n.sent(0); !slices.Equal(got, []string{"claim 0", "part 0", "result"}) {
		t.Fatalf("sent: %q", got)
	}
	if s := n.network(x).State(x.CID, []string{peerPub(5)}, sharepkg.BenchTolerance, n.now.Unix()); !s.Complete {
		t.Fatalf("the submitter's view: %+v", s)
	}
}

// TestBenchAcceptedJobFinishedElsewhere: a gateway that takes jobs from the peer network, and offers none, also learns
// what peers on the operator's list have done of them already. Without a list only its own providers finish them.
func TestBenchAcceptedJobFinishedElsewhere(t *testing.T) {
	for _, listed := range []bool{true, false} {
		n := newOfferNet(t, 0)
		c := &n.gw.Cfg.Fabric
		c.BenchSwarmJobs, c.BenchSwarmJobKeys, c.BenchSwarmOfferMin, c.BenchSwarmPacks = "accept", peerPub(8), 0, ""
		if !listed {
			c.BenchSwarmProviders = ""
		}
		if err := n.gw.Cfg.Validate(); err != nil {
			t.Fatal(err)
		}
		p := n.own(5)
		x := n.job(8, func(o map[string]any) { o["shards"] = int64(3) })
		n.job(9, nil) // of somebody who isn't on the list of submitters
		n.later(time.Minute)
		if len(n.b.order) != 1 || n.b.order[0].networkJob() != x.CID {
			t.Fatalf("%d jobs queued", len(n.b.order))
		}
		j := n.b.order[0]
		n.run(1, x, 0, "primary", "", honest)
		n.run(9, x, 1, "primary", "", honest) // not on the list of providers
		n.claim(2, x, 2, "", time.Hour)
		n.later(time.Minute)
		if s := n.shard(j, 0); (s.State == "submitted" && s.Node == peerPub(1)) != listed || n.shard(j, 1).State != "queued" {
			t.Fatalf("with a list: %v; shard 0: %+v", listed, s)
		}
		ran := map[any]bool{}
		for status, l := n.claimHere(p.key); status == 200; status, l = n.claimHere(p.key) {
			ran[l["item_shard"]] = true
		}
		if want := map[bool]int{true: 1, false: 3}[listed]; len(ran) != want || !ran[1.0] {
			t.Fatalf("with a list: %v; own providers run %v", listed, ran)
		}
		// Nobody waits for ever: after 30 days the gateway ends the job.
		n.later(30 * 24 * time.Hour)
		if !j.Cancelled {
			t.Fatal("an old job goes on")
		}
	}
}
