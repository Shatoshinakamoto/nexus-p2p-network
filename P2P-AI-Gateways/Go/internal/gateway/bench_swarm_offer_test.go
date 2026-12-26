// Tests of the offers to the peer network (bench_swarm_offer.go) against a stand-in for the runtime's record routes.
//
// SECURITY: they assert that only public models are offered (CWE-200), that only providers on the operator's list
// finish a shard, never the submitter or a quarantined one (CWE-285, CWE-345), that a disputed or unchecked run waits,
// that a run others contradicted is replaced and costs a strike, and the caps (CWE-770).
package gateway

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/benchnet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

const benchTestPack = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"

// peerKey is the key that hfRecord signs with for this seed. Fixed test keys, not secrets.
func peerKey(seed byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed([]byte(strings.Repeat(string(rune('A'+seed)), 32)))
}

func peerPub(seed byte) string { return hex.EncodeToString(peerKey(seed).Public().(ed25519.PublicKey)) }

// offerNet is a gateway that offers jobs after ten minutes, and the peer network around it. Peers 1 to 4 are on the
// operator's list, peer 9 is not.
type offerNet struct {
	*env
	t   *testing.T
	rt  *fakeBenchRuntime
	b   *benchBook
	now time.Time
	cfg func(*Config)
}

func newOfferNet(t *testing.T, permille int) *offerNet {
	t.Helper()
	n := &offerNet{t: t, rt: newFakeBenchRuntime(t), now: time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)}
	n.rt.keep = true
	dir := t.TempDir()
	tok := filepath.Join(dir, "runtime-token")
	if err := os.WriteFile(tok, []byte(n.rt.token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	n.cfg = func(c *Config) {
		benchVerifyCfg(dir, permille, 3)(c)
		c.Fabric.Hub, c.Fabric.HubDir = "on", filepath.Join(dir, "hub")
		c.Fabric.BenchSwarm, c.Fabric.BenchSwarmURL, c.Fabric.BenchSwarmTokenFile = "import", n.rt.srv.URL, tok
		c.Fabric.BenchSwarmPollSec, c.Fabric.BenchSwarmOfferMin = 3600, 10
		c.Fabric.BenchSwarmProviders = strings.Join([]string{peerPub(1), peerPub(2), peerPub(3), peerPub(4)}, ",")
		c.Fabric.BenchSwarmPacks = "gsm8k=" + benchTestPack + ",bbh=" + benchTestPack
	}
	n.env = setup(t, n.cfg)
	if err := n.gw.Cfg.Fabric.validateBenchSwarm(); err != nil {
		t.Fatal(err)
	}
	n.b = n.gw.benchBook()
	n.b.now = func() time.Time { return n.now }
	n.list(benchCID, "model", "")
	return n
}

// list puts a listing into the gateway's own hub.
func (n *offerNet) list(cid, kind, origin string) {
	h := n.gw.share
	h.mu.Lock()
	h.listings[cid] = &hubListing{Listing: sharepkg.Listing{CID: cid, Kind: kind, Publisher: peerPub(9), Bytes: 1},
		Uploader: "k_lister", AddedAt: n.now.UnixMilli(), Origin: origin}
	h.mu.Unlock()
}

// later moves the time on and does one round of the relay.
func (n *offerNet) later(d time.Duration) {
	n.t.Helper()
	n.now = n.now.Add(d)
	if err := n.gw.benchSwarmRound(context.Background(), n.now); err != nil {
		n.t.Fatalf("round: %v", err)
	}
}

// offered returns the job records that the gateway handed to the network, oldest first.
func (n *offerNet) offered() []*sharepkg.BenchJob {
	n.t.Helper()
	n.rt.mu.Lock()
	defer n.rt.mu.Unlock()
	var out []*sharepkg.BenchJob
	for _, raw := range n.rt.posted {
		if j, err := sharepkg.VerifyBenchJob(raw, sharepkg.Policy{}); err == nil {
			out = append(out, j)
		}
	}
	return out
}

// offer submits a job and waits until it is offered. It returns the queue's job and the network's.
func (n *offerNet) offer(suite string, shards int) (*benchJob, *sharepkg.BenchJob) {
	n.t.Helper()
	before := len(n.offered())
	id := benchSubmit(n.t, n.env, n.userKey(-1), suite, shards)["id"].(string)
	n.later(10 * time.Minute)
	jobs := n.offered()
	if len(jobs) != before+1 {
		n.t.Fatalf("%d job records, want %d", len(jobs), before+1)
	}
	return n.b.jobs[id], jobs[before]
}

func (n *offerNet) sign(seed byte, o map[string]any) string {
	n.t.Helper()
	raw, err := sharepkg.SignRecord(o, peerKey(seed), n.now.Unix())
	if err != nil {
		n.t.Fatal(err)
	}
	return n.rt.hold(raw)
}

// result publishes a result record of a peer, made now.
func (n *offerNet) result(seed byte, suite string, items []int64, change ...func(map[string]any)) string {
	n.t.Helper()
	made := func(o map[string]any) { o["created_at"] = benchnet.Stamp(n.now) }
	return n.rt.hold(hfRecord(n.t, benchCID, suite, seed, items, append([]func(map[string]any){made}, change...)...))
}

// run publishes a peer's run of a shard: the result and the statement about it. target: the result that it checks.
func (n *offerNet) run(seed byte, j *sharepkg.BenchJob, shard int64, role, target string, items []int64, change ...func(map[string]any)) string {
	n.t.Helper()
	cid := n.result(seed, j.Benchmark, items, change...)
	o := map[string]any{"format": sharepkg.BenchPartFormat, "job_cid": j.CID, "shard": shard, "role": role,
		"result_cid": cid, "created_at": benchnet.Stamp(n.now)}
	if target != "" {
		o["checks"] = target
	}
	if role == "verify" {
		o["ticket"] = sharepkg.BenchDraw(peerKey(seed), target)
	}
	n.sign(seed, o)
	return cid
}

// claim publishes a peer's claim for a shard, or for the check of a result.
func (n *offerNet) claim(seed byte, j *sharepkg.BenchJob, shard int64, target string, last time.Duration) {
	n.t.Helper()
	o := map[string]any{"format": sharepkg.BenchClaimFormat, "job_cid": j.CID, "shard": shard, "role": "primary",
		"node_key": peerPub(seed), "claimed_at": benchnet.Stamp(n.now), "expires_at": benchnet.Stamp(n.now.Add(last))}
	if target != "" {
		o["role"], o["result_cid"], o["ticket"] = "verify", target, sharepkg.BenchDraw(peerKey(seed), target)
	}
	n.sign(seed, o)
}

// shard is a copy of one shard of the queue's job.
func (n *offerNet) shard(j *benchJob, i int) benchShard {
	n.b.mu.Lock()
	defer n.b.mu.Unlock()
	return *j.Shards[i]
}

// claimHere is what an own provider gets when it asks for work: the status and the shard ("" for none).
func (n *offerNet) claimHere(key string) (int, Map) {
	r := n.call("POST", "/v1/bench/claim", key, benchCaps)
	return r.status, r.json
}

func (n *offerNet) release(key string, lease Map) {
	n.t.Helper()
	if r := n.call("POST", "/v1/bench/leases/release", key, leaseBody(lease, nil)); r.status != 200 {
		n.t.Fatalf("release: %d %s", r.status, r.text)
	}
}

// job publishes a job record of somebody else for the same model; change alters its fields.
func (n *offerNet) job(seed byte, change func(o map[string]any)) *sharepkg.BenchJob {
	n.t.Helper()
	o := map[string]any{"format": sharepkg.BenchJobFormat, "model_cid": benchCID, "pack_cid": benchTestPack,
		"benchmark": "gsm8k", "tier": "quick", "shards": int64(1), "verify_permille": int64(0), "posted_at": benchnet.Stamp(n.now),
		"needs": map[string]any{"disk_mb": int64(0), "ram_mb": int64(0), "vram_mb": int64(0), "modality": "text"}}
	if change != nil {
		change(o)
	}
	j, err := sharepkg.VerifyBenchJob(n.rt.records[n.sign(seed, o)], sharepkg.Policy{})
	if err != nil {
		n.t.Fatal(err)
	}
	return j
}

func TestBenchOffer(t *testing.T) {
	n := newOfferNet(t, 0)
	sub, own := n.userKey(-1), n.userKey(-1)
	id := benchSubmit(t, n.env, sub, "gsm8k", 2)["id"].(string)
	j := n.b.jobs[id]
	n.later(9 * time.Minute)
	if len(n.offered()) != 0 || jobView(t, n.env, sub, id)["network_job"] != nil {
		t.Fatal("offered before the time")
	}
	n.later(time.Minute)
	jobs := n.offered()
	if len(jobs) != 1 {
		t.Fatalf("%d job records", len(jobs))
	}
	x := jobs[0]
	if x.Key != hex.EncodeToString(n.b.pub) || x.ModelCID != benchCID || x.PackCID != benchTestPack || x.Benchmark != "gsm8k" ||
		x.Tier != "quick" || x.Shards != 2 || x.DiskMB != 2000 || x.RAMMB != 4000 || x.Modality != "text" || x.VerifyPermille != 0 ||
		x.PostedAt != n.now.Unix() {
		t.Fatalf("job record: %+v", x)
	}
	if v := jobView(t, n.env, sub, id); v["network_job"] != x.CID || v["state"] != "queued" {
		t.Fatalf("view: %v", v)
	}
	// The record is found again, also after a restart.
	n.gw.benchSwarm.offers = benchOffers{}
	n.later(2 * time.Hour)
	if len(n.offered()) != 1 {
		t.Fatal("offered twice")
	}
	// Shard 0 comes from peer 1. Peer 2 has claimed shard 1, so an own provider doesn't start it as well.
	first := n.run(1, x, 0, "primary", "", honest)
	n.claim(2, x, 1, "", time.Hour)
	n.later(time.Minute)
	if s := n.shard(j, 0); s.State != "submitted" || s.Provider != benchPeerKey(peerPub(1)) || s.Node != peerPub(1) ||
		s.Result != sha256Hex(n.rt.records[first]) {
		t.Fatalf("shard 0: %+v", s)
	}
	if status, l := n.claimHere(own); status != 204 {
		t.Fatalf("an own provider got a shard that a peer runs: %v", l)
	}
	n.now = n.now.Add(time.Hour) // the claim has ended without a result
	status, l := n.claimHere(own)
	if status != 200 || fmt.Sprint(l["shard"]) != "1" {
		t.Fatalf("claim: %d %v", status, l)
	}
	n.release(own, l)
	second := n.run(2, x, 1, "primary", "", liar)
	n.later(time.Minute)
	if v := jobView(t, n.env, sub, id); v["state"] != "submitted" {
		t.Fatalf("view: %v", v)
	}
	if r := n.call("GET", "/v1/bench/jobs/"+id+"/shards/1/result", sub, nil); r.status != 200 || r.text != string(n.rt.records[second]) {
		t.Fatalf("result: %d", r.status)
	}
	if code, body := benchSwarmGet(n.env, "/v1/bench/swarm", sub); code != 200 || !strings.Contains(body, `"offer_after_min":10`) ||
		!strings.Contains(body, `"offered":1`) || !strings.Contains(body, `"taken":2`) {
		t.Fatalf("status: %d %s", code, body)
	}
	if len(n.b.durations) != 0 {
		t.Fatalf("runs of peers count in the estimate of the waiting time: %v", n.b.durations)
	}
	// Nothing waits any more: nothing is kept in memory. The signed log leads to the same state.
	n.later(time.Minute)
	if n.gw.benchSwarm.offers.view.Jobs.Recs != nil {
		t.Fatal("the view is still there")
	}
	again := setup(t, n.cfg).gw.benchBook()
	if again.loadErr != nil || again.jobs[id].state() != "submitted" || again.jobs[id].Shards[0].Node != peerPub(1) {
		t.Fatalf("after a restart: %v", again.loadErr)
	}
}

// TestBenchOfferWhoseRunsCount: one job with one shard per case, and one published run.
func TestBenchOfferWhoseRunsCount(t *testing.T) {
	seed2 := func(o map[string]any) { o["config"] = map[string]any{"seed": int64(2)} }
	for name, c := range map[string]struct {
		permille int
		do       func(n *offerNet, j *benchJob, x *sharepkg.BenchJob)
		want     bool
	}{
		"on the list": {0, func(n *offerNet, _ *benchJob, x *sharepkg.BenchJob) { n.run(1, x, 0, "primary", "", honest) }, true},
		"without a statement, ten minutes old": {0, func(n *offerNet, _ *benchJob, _ *sharepkg.BenchJob) {
			n.result(1, "gsm8k", honest)
			n.now = n.now.Add(11 * time.Minute)
		}, true},
		"without a statement, new": {0, func(n *offerNet, _ *benchJob, _ *sharepkg.BenchJob) { n.result(1, "gsm8k", honest) }, false},
		"not on the list":          {0, func(n *offerNet, _ *benchJob, x *sharepkg.BenchJob) { n.run(9, x, 0, "primary", "", honest) }, false},
		"another benchmark": {0, func(n *offerNet, _ *benchJob, x *sharepkg.BenchJob) {
			y := *x
			y.Benchmark = "bbh"
			n.run(1, &y, 0, "primary", "", honest)
		}, false},
		"quarantined here": {0, func(n *offerNet, _ *benchJob, x *sharepkg.BenchJob) {
			n.b.strikes[benchPeerKey(peerPub(1))] = 3
			n.run(1, x, 0, "primary", "", honest)
		}, false},
		"the submitter's own provider": {0, func(n *offerNet, j *benchJob, x *sharepkg.BenchJob) {
			n.b.provs[j.KeyID] = &benchProv{advert: &BenchAdvert{NodePub: peerPub(1)}}
			n.run(1, x, 0, "primary", "", honest)
		}, false},
		"signed the listing": {0, func(n *offerNet, j *benchJob, x *sharepkg.BenchJob) {
			n.gw.share.listings[j.ModelCID].Publisher = peerPub(1)
			n.run(1, x, 0, "primary", "", honest)
		}, false},
		"the provider of whoever listed the model": {0, func(n *offerNet, j *benchJob, x *sharepkg.BenchJob) {
			n.b.provs[n.gw.share.listings[j.ModelCID].Uploader] = &benchProv{advert: &BenchAdvert{NodePub: peerPub(1)}}
			n.run(1, x, 0, "primary", "", honest)
		}, false},
		"altered bytes": {0, func(n *offerNet, _ *benchJob, x *sharepkg.BenchJob) {
			cid := n.run(1, x, 0, "primary", "", honest)
			n.rt.records[cid] = bytes.Replace(n.rt.records[cid], []byte(`"n_items":10`), []byte(`"n_items":11`), 1)
		}, false},
		"checked job, no item scores": {1000, func(n *offerNet, _ *benchJob, x *sharepkg.BenchJob) {
			n.run(1, x, 0, "primary", "", honest, func(o map[string]any) { delete(o, "item_scores_micro") })
			n.later(time.Minute)
			n.now = n.now.Add(time.Hour)
		}, false},
		"other settings than the finished shard": {0, func(n *offerNet, j *benchJob, x *sharepkg.BenchJob) {
			n.run(1, x, 0, "primary", "", honest, seed2)
			j.Shards = append(j.Shards, &benchShard{State: "submitted", test: "x", done: n.now})
			j.Primary = 2
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			n := newOfferNet(t, c.permille)
			j, x := n.offer("gsm8k", 1)
			c.do(n, j, x)
			n.later(time.Minute)
			if got := n.shard(j, 0).State == "submitted"; got != c.want {
				t.Fatalf("taken over: %v, want %v", got, c.want)
			}
			// A run that doesn't count never keeps an own provider from doing the work.
			if status, _ := n.claimHere(n.userKey(-1)); !c.want && name != "other settings than the finished shard" && status != 200 {
				t.Fatalf("an own provider can't run the shard: %d", status)
			}
		})
	}
}

// TestBenchOfferPublisher: a run with the key that signed the listing of a model is no answer.
func TestBenchOfferPublisher(t *testing.T) {
	n := newOfferNet(t, 0)
	l := n.gw.share.listings[benchCID]
	l.Publisher = peerPub(1)
	n.gw.hubBenchAuto(l)
	n.later(10 * time.Minute)
	jobs := n.offered()
	if len(jobs) != 2 { // gsm8k and bbh have a pack
		t.Fatalf("%d job records, want one per benchmark with a pack", len(jobs))
	}
	x := jobs[slices.IndexFunc(jobs, func(j *sharepkg.BenchJob) bool { return j.Benchmark == "bbh" })]
	j := n.b.order[slices.IndexFunc(n.b.order, func(j *benchJob) bool { return j.Suite == "bbh" })]
	n.run(1, x, 0, "primary", "", liar)
	n.later(time.Minute)
	if s := n.shard(j, 0); s.State != "queued" {
		t.Fatalf("the publisher scored its own model: %+v", s)
	}
	n.run(2, x, 0, "primary", "", honest)
	n.later(time.Minute)
	if s := n.shard(j, 0); s.State != "submitted" || s.Node != peerPub(2) {
		t.Fatalf("shard: %+v", s)
	}
}

func TestBenchOfferChecks(t *testing.T) {
	verdict := func(n *offerNet, j *benchJob, want, node string, strikes map[byte]int) {
		n.t.Helper()
		s := n.shard(j, 0)
		if s.Verdict != want || s.Node != node || (s.State == "submitted") != (want != "") {
			n.t.Fatalf("shard: state %s, verdict %q, node %.8s; want %q by %.8s", s.State, s.Verdict, s.Node, want, node)
		}
		for p := byte(1); p <= 4; p++ {
			if got := n.b.strikes[benchPeerKey(peerPub(p))]; got != strikes[p] {
				n.t.Fatalf("peer %d has %d strikes, want %d", p, got, strikes[p])
			}
		}
	}
	t.Run("nobody checks", func(t *testing.T) {
		n := newOfferNet(t, 1000)
		j, x := n.offer("gsm8k", 1)
		if x.VerifyPermille != 1000 {
			t.Fatalf("rate %d", x.VerifyPermille)
		}
		n.run(1, x, 0, "primary", "", honest)
		n.later(0)
		if status, _ := n.claimHere(n.userKey(-1)); status != 204 {
			t.Fatalf("an own provider got the shard while its run waits for a check: %d", status)
		}
		n.later(29 * time.Minute)
		verdict(n, j, "", "", nil)
		n.later(time.Minute)
		verdict(n, j, "unsampled", peerPub(1), nil)
	})
	t.Run("somebody is at it", func(t *testing.T) {
		n := newOfferNet(t, 1000)
		j, x := n.offer("gsm8k", 1)
		run := n.run(1, x, 0, "primary", "", honest)
		n.later(20 * time.Minute)
		n.claim(2, x, 0, run, time.Hour)
		n.later(50 * time.Minute)
		verdict(n, j, "", "", nil)
		n.run(2, x, 0, "verify", run, honest)
		n.later(time.Minute)
		verdict(n, j, "verified", peerPub(1), nil)
	})
	t.Run("two differ, a third decides", func(t *testing.T) {
		n := newOfferNet(t, 1000)
		j, x := n.offer("gsm8k", 1)
		run := n.run(1, x, 0, "primary", "", liar)
		n.run(2, x, 0, "verify", run, honest)
		n.later(time.Hour)
		verdict(n, j, "", "", nil)
		own := n.userKey(-1)
		status, l := n.claimHere(own)
		if status != 200 {
			t.Fatalf("a dispute among peers must not stop own providers: %d", status)
		}
		n.release(own, l)
		n.run(3, x, 0, "tiebreak", run, honest)
		n.later(time.Minute)
		s := n.shard(j, 0)
		if s.Node != peerPub(2) && s.Node != peerPub(3) {
			t.Fatalf("the contradicted run stands: %+v", s)
		}
		verdict(n, j, "verified", s.Node, map[byte]int{1: 1})
	})
	t.Run("the network does not check this job", func(t *testing.T) {
		n := newOfferNet(t, 1000)
		j, x := n.offer("gsm8k", 1)
		x.VerifyPermille = 0
		for _, k := range n.gw.benchSwarm.offers.view.Jobs.Recs {
			k.VerifyPermille = 0
		}
		n.run(1, x, 0, "primary", "", honest)
		n.later(0)
		verdict(n, j, "unsampled", peerPub(1), nil)
	})
}

// TestBenchOfferChecksOwnProvider: a run in the network can be the second run that this queue asked for.
func TestBenchOfferChecksOwnProvider(t *testing.T) {
	n := newOfferNet(t, 1000)
	j, x := n.offer("gsm8k", 2)
	own := n.userKey(-1)
	l := benchClaim(t, n.env, own)
	i := int(l["shard"].(float64))         // depends on this gateway's key
	submitRec(t, n.env, own, l, liar, 200) // signed by peer 0's key, which the record names as its producer
	if s := n.shard(j, i); s.Verdict != "pending" || len(j.Shards) != 3 {
		t.Fatalf("no re-run was drawn: %+v", s)
	}
	n.run(1, x, int64(i), "primary", "", honest)
	n.later(time.Minute)
	if s := n.shard(j, 2); s.State != "submitted" || s.Node != peerPub(1) || n.shard(j, i).Verdict != "disputed" || len(j.Shards) != 4 {
		t.Fatalf("re-run: %+v", s)
	}
	n.later(time.Minute)
	if s := n.shard(j, 3); s.State != "queued" {
		t.Fatalf("the same peer decided its own dispute: %+v", s)
	}
	n.run(2, x, int64(i), "primary", "", honest)
	n.later(time.Minute)
	if s := n.shard(j, i); s.Verdict != "corrected" || s.Use != 2 || n.b.strikes[s.Provider] != 1 {
		t.Fatalf("shard %d: %+v", i, s)
	}
}

func TestBenchOfferOnlyWhatIsPublic(t *testing.T) {
	other := sharepkg.CIDOf([]byte("another model"))
	for name, change := range map[string]func(n *offerNet, j *benchJob){
		"not listed":          func(n *offerNet, _ *benchJob) { delete(n.gw.share.listings, benchCID); n.list(other, "model", "") },
		"not a model":         func(n *offerNet, _ *benchJob) { n.list(benchCID, "dataset", "") },
		"of another member":   func(n *offerNet, _ *benchJob) { n.list(benchCID, "model", "m-0123456789ab") },
		"no pack":             func(_ *offerNet, j *benchJob) { j.Suite = "ifeval" },
		"calibration":         func(_ *offerNet, j *benchJob) { j.Reference = strings.Repeat("a", 64) },
		"hugging face api":    func(_ *offerNet, j *benchJob) { j.RequestID = benchHFReqPrefix + "x" },
		"came from the peers": func(_ *offerNet, j *benchJob) { j.KeyID = benchPeerKey(peerPub(9)) },
		"cancelled":           func(_ *offerNet, j *benchJob) { j.Cancelled = true },
		"mostly done here":    func(_ *offerNet, j *benchJob) { j.Shards[0].State, j.Shards[1].State = "submitted", "submitted" },
		"nothing waits": func(n *offerNet, j *benchJob) {
			for _, s := range j.Shards {
				s.State, s.Expires = "leased", n.now.Add(2*time.Hour)
			}
		},
		"nobody left to answer": func(n *offerNet, _ *benchJob) {
			for p := byte(1); p <= 4; p++ {
				n.b.strikes[benchPeerKey(peerPub(p))] = 3
			}
		},
		"control": func(*offerNet, *benchJob) {}, // it shows that the other cases test something
	} {
		n := newOfferNet(t, 0)
		id := benchSubmit(t, n.env, n.userKey(-1), "gsm8k", 3)["id"].(string)
		change(n, n.b.jobs[id])
		n.later(time.Hour)
		if got := len(n.offered()); (got == 1) != (name == "control") || got > 1 {
			t.Errorf("%s: %d offers", name, got)
		}
	}
}

// TestBenchOfferNobodyLeft: with every listed provider quarantined, a run by a stranger must not count either.
func TestBenchOfferNobodyLeft(t *testing.T) {
	n := newOfferNet(t, 0)
	j, x := n.offer("gsm8k", 1)
	for p := byte(1); p <= 4; p++ {
		n.b.strikes[benchPeerKey(peerPub(p))] = 3
	}
	n.run(1, x, 0, "primary", "", honest)
	n.run(9, x, 0, "primary", "", honest)
	n.claim(1, x, 0, "", time.Hour)
	n.later(time.Minute)
	if s := n.shard(j, 0); s.State != "queued" || !s.peerUntil.IsZero() {
		t.Fatalf("shard: %+v", s)
	}
}

// TestBenchOfferAnswered: the finished job of somebody else for the same test answers ours, so nothing is run twice.
func TestBenchOfferAnswered(t *testing.T) {
	for name, c := range map[string]struct {
		change func(o map[string]any)
		who    byte
		shards int
		age    time.Duration
		want   bool
	}{
		"same test":           {nil, 1, 1, time.Hour, true},
		"larger test":         {func(o map[string]any) { o["tier"] = "standard" }, 1, 1, time.Hour, true},
		"other questions":     {func(o map[string]any) { o["pack_cid"] = benchCID }, 1, 1, time.Hour, false},
		"another benchmark":   {func(o map[string]any) { o["benchmark"] = "bbh" }, 1, 1, time.Hour, false},
		"not finished":        {func(o map[string]any) { o["shards"] = int64(2) }, 1, 2, time.Hour, false},
		"other shards":        {func(o map[string]any) { o["shards"] = int64(1) }, 1, 2, time.Hour, false},
		"provider not listed": {nil, 9, 1, time.Hour, false},
		"its own submitter":   {nil, 8, 1, time.Hour, false},
		"too old":             {nil, 1, 1, 31 * 24 * time.Hour, false},
	} {
		t.Run(name, func(t *testing.T) {
			n := newOfferNet(t, 0)
			x := n.job(8, c.change)
			run := n.run(c.who, x, 0, "primary", "", honest)
			n.now = n.now.Add(c.age)
			id := benchSubmit(t, n.env, n.userKey(-1), "gsm8k", c.shards)["id"].(string)
			n.later(10 * time.Minute)
			j := n.b.jobs[id]
			if s := n.shard(j, 0); (s.State == "submitted") != c.want || (c.want && s.Result != sha256Hex(n.rt.records[run])) {
				t.Fatalf("shard: %+v", s)
			}
			if (len(n.offered()) == 0) != c.want || (j.netJob == x.CID) != c.want {
				t.Fatalf("%d offers, network job %s", len(n.offered()), j.netJob)
			}
		})
	}
}

// TestBenchOfferOneForAll: equal jobs of several submitters share one record. A submitter that is a provider gets no
// answer from its own run.
func TestBenchOfferOneForAll(t *testing.T) {
	n := newOfferNet(t, 0)
	var jobs []*benchJob
	for range 3 {
		jobs = append(jobs, n.b.jobs[benchSubmit(t, n.env, n.userKey(-1), "gsm8k", 1)["id"].(string)])
	}
	n.b.provs[jobs[2].KeyID] = &benchProv{advert: &BenchAdvert{NodePub: peerPub(1)}}
	n.later(10 * time.Minute)
	x := n.offered()
	if len(x) != 1 {
		t.Fatalf("%d offers", len(x))
	}
	n.run(1, x[0], 0, "primary", "", honest)
	n.later(time.Minute)
	for i, want := range []string{"submitted", "submitted", "queued"} {
		if s := n.shard(jobs[i], 0); s.State != want || jobs[i].netJob != x[0].CID {
			t.Errorf("job %d: %+v", i, s)
		}
	}
}

// TestBenchOfferLimits: one submitter can't fill the list, and the records per round and in all are capped.
func TestBenchOfferLimits(t *testing.T) {
	n := newOfferNet(t, 0)
	add := func(key string, count int) {
		for i := range count {
			model := sharepkg.CIDOf([]byte(key + fmt.Sprint(i)))
			n.list(model, "model", "")
			if _, _, ae := n.b.enqueueLocked(key, model, "gsm8k", "quick", "", 1, benchNeeds{Modality: "text"}, n.now); ae != nil {
				t.Fatal(ae.msg)
			}
		}
	}
	add("sk-a", 18)
	add("sk-b", 1)
	n.later(10 * time.Minute)
	if got := len(n.offered()); got != benchOfferPerKey+1 {
		t.Fatalf("%d offers, want 16 of the first submitter and 1 of the second", got)
	}
	add("sk-c", 16)
	add("sk-d", 16)
	add("sk-e", 16)
	n.later(10 * time.Minute)
	if got := len(n.offered()); got != 17+benchOfferSign {
		t.Fatalf("%d offers after the second round", got)
	}
	n.later(time.Minute)
	if got := len(n.offered()); got != 17+48 {
		t.Fatalf("%d offers after the third round", got)
	}
	// This gateway's key has a limited number of records in the network.
	st, own := &n.gw.benchSwarm.offers, hex.EncodeToString(n.b.pub)
	for i := len(n.offered()); i < benchOfferHeld; i++ {
		cid := sharepkg.CIDOf([]byte(fmt.Sprint(i)))
		n.rt.list = append(n.rt.list, Map{"cid": cid, "kind": "job", "bytes": 1, "signer": own})
		st.view.Jobs.Recs[cid] = &sharepkg.BenchJob{CID: cid, Key: own}
	}
	add("sk-f", 1)
	n.later(10 * time.Minute)
	if got := len(n.offered()); got != 17+48 {
		t.Fatalf("%d offers although the limit is reached", got)
	}
	n.rt.list = n.rt.list[:len(n.rt.list)-1]
	n.later(time.Minute)
	if got := len(n.offered()); got != 17+49 {
		t.Fatalf("%d offers after a record was dropped", got)
	}
}

// TestBenchOfferNotKept: a runtime that loses the record doesn't make this gateway sign a new one in every round.
func TestBenchOfferNotKept(t *testing.T) {
	n := newOfferNet(t, 0)
	n.rt.keep = false
	benchSubmit(t, n.env, n.userKey(-1), "gsm8k", 1)
	for _, c := range []struct {
		wait time.Duration
		want int
	}{{10 * time.Minute, 1}, {time.Minute, 1}, {58 * time.Minute, 1}, {time.Minute, 2}} {
		n.later(c.wait)
		if got := len(n.offered()); got != c.want {
			t.Fatalf("%d offers, want %d", got, c.want)
		}
	}
	// Four weeks later the record in the network would soon be too old for providers.
	n = newOfferNet(t, 0)
	j, x := n.offer("gsm8k", 1)
	n.later(27 * 24 * time.Hour)
	if len(n.offered()) != 1 || j.netJob != x.CID {
		t.Fatal("renewed too early")
	}
	n.later(24 * time.Hour)
	if l := n.offered(); len(l) != 2 || j.netJob != l[1].CID {
		t.Fatalf("not renewed: %d", len(l))
	}
}

// TestBenchOfferClaims: whose claims keep a shard from own providers, and for how long.
func TestBenchOfferClaims(t *testing.T) {
	for name, c := range map[string]struct {
		do   func(n *offerNet, x *sharepkg.BenchJob)
		want int
	}{
		"listed":   {func(n *offerNet, x *sharepkg.BenchJob) { n.claim(1, x, 0, "", time.Hour) }, 204},
		"stranger": {func(n *offerNet, x *sharepkg.BenchJob) { n.claim(9, x, 0, "", time.Hour) }, 200},
		"over":     {func(n *offerNet, x *sharepkg.BenchJob) { n.claim(1, x, 0, "", 30*time.Second) }, 200},
		"again and again": {func(n *offerNet, x *sharepkg.BenchJob) {
			for range 40 {
				n.claim(1, x, 0, "", time.Hour)
				n.now = n.now.Add(50 * time.Minute)
			}
		}, 200},
	} {
		t.Run(name, func(t *testing.T) {
			n := newOfferNet(t, 0)
			_, x := n.offer("gsm8k", 1)
			c.do(n, x)
			n.later(time.Minute)
			if got, l := n.claimHere(n.userKey(-1)); got != c.want {
				t.Fatalf("claim: %d %v, want %d", got, l, c.want)
			}
		})
	}
}

// TestBenchOfferRecordGone: a run whose record can't be read any more doesn't stop the others and frees its shard.
func TestBenchOfferRecordGone(t *testing.T) {
	n := newOfferNet(t, 0)
	j, x := n.offer("gsm8k", 2)
	gone := n.run(1, x, 0, "primary", "", honest)
	n.run(2, x, 1, "primary", "", honest)
	n.rt.onGet = func(cid string) {
		if cid == gone && n.rt.gets[cid] == 2 { // read by the view, gone before it is fetched to be kept
			delete(n.rt.records, cid)
		}
	}
	n.later(time.Minute)
	if a, b := n.shard(j, 0), n.shard(j, 1); a.State != "queued" || !a.peerUntil.IsZero() || b.State != "submitted" {
		t.Fatalf("shards: %+v, %+v", a, b)
	}
}

func TestBenchOfferErrors(t *testing.T) {
	round := func(n *offerNet) string {
		n.now = n.now.Add(time.Hour)
		if err := n.gw.benchSwarmRound(context.Background(), n.now); err != nil {
			return err.Error()
		}
		return ""
	}
	for want, change := range map[string]func(n *offerNet){
		"runtime_sharing_off": func(n *offerNet) { n.rt.off = true },
		"token_refused":       func(n *offerNet) { n.rt.token = "another-token-0123456789" },
		"unreachable":         func(n *offerNet) { n.rt.srv.Close() },
		"runtime_too_old":     func(n *offerNet) { n.rt.unknown = "claim" },
		"queue_unavailable":   func(n *offerNet) { n.b.loadErr = os.ErrInvalid },
	} {
		n := newOfferNet(t, 0)
		benchSubmit(t, n.env, n.userKey(-1), "gsm8k", 1)
		change(n)
		if got := round(n); got != want {
			t.Errorf("%q, want %q", got, want)
		}
		if len(n.offered()) != 0 {
			t.Errorf("%s: offered", want)
		}
	}
	// Without part records nobody can say which shard a result is, so only whole tests are offered.
	n := newOfferNet(t, 0)
	n.rt.unknown = "part"
	benchSubmit(t, n.env, n.userKey(-1), "gsm8k", 2)
	id := benchSubmit(t, n.env, n.userKey(-1), "bbh", 1)["id"].(string)
	if got := round(n); got != "" {
		t.Fatal(got)
	}
	if jobs := n.offered(); len(jobs) != 1 || jobs[0].Benchmark != "bbh" {
		t.Fatalf("offers: %+v", jobs)
	}
	n.result(1, "bbh", honest)
	n.later(time.Minute)
	if s := n.shard(n.b.jobs[id], 0); s.State != "submitted" {
		t.Fatalf("shard: %+v", s)
	}
}

// TestBenchOfferTwoReplicas: two gateways with one queue in Redis. One offer, and each run is taken over once.
func TestBenchOfferTwoReplicas(t *testing.T) {
	mr, n := miniredis.RunT(t), newOfferNet(t, 0)
	start := func() *offerNet {
		m, dir := *n, t.TempDir()
		m.env = setup(t, func(c *Config) {
			n.cfg(c)
			c.Fabric.BenchQueueFile, c.Fabric.BenchResultsDir = filepath.Join(dir, "bench-queue.jsonl"), filepath.Join(dir, "results")
		})
		if err := m.gw.UseSharedState(sharedClient(t, mr)); err != nil {
			t.Fatal(err)
		}
		m.b = m.gw.benchBook()
		m.b.now = func() time.Time { return m.now }
		m.list(benchCID, "model", "")
		return &m
	}
	a, b := start(), start()
	sub := a.userKey(-1)
	id := benchSubmit(t, a.env, sub, "gsm8k", 2)["id"].(string)
	a.later(10 * time.Minute)
	b.later(10 * time.Minute)
	jobs := n.offered()
	if len(jobs) != 1 || b.b.jobs[id].netJob != jobs[0].CID {
		t.Fatalf("%d offers", len(jobs))
	}
	cid := a.run(1, jobs[0], 0, "primary", "", honest)
	a.later(time.Minute)
	took := true
	if ae := b.b.locked(func(at time.Time) (ae *apiErr) { // B had chosen the same run before
		took, ae = b.b.takePeerRun(benchTake{j: b.b.jobs[id], cid: cid}, n.rt.records[cid], at)
		return ae
	}); ae != nil || took {
		t.Fatalf("taken over twice: %v %v", took, ae)
	}
	b.run(2, jobs[0], 1, "primary", "", honest)
	b.later(2 * time.Minute)
	for name, e := range map[string]*offerNet{"A": a, "B": b} {
		if v := jobView(t, e.env, sub, id); v["state"] != "submitted" {
			t.Fatalf("%s: %v", name, v)
		}
		for i := range 2 { // each replica serves both records
			if r := e.call("GET", fmt.Sprintf("/v1/bench/jobs/%s/shards/%d/result", id, i), sub, nil); r.status != 200 {
				t.Fatalf("%s: shard %d: %d", name, i, r.status)
			}
		}
	}
}

// TestBenchSwarmOwnJobs: a gateway that offers jobs and also takes jobs of the network leaves its own ones alone, and
// signs one witness per job of somebody else, also after a restart and never more than the cap.
func TestBenchSwarmOwnJobs(t *testing.T) {
	n := newOfferNet(t, 0)
	n.gw.Cfg.Fabric.BenchSwarmJobs = "accept"
	n.gw.Cfg.Fabric.BenchSwarmJobKeys = hex.EncodeToString(n.b.pub) + "," + peerPub(8)
	n.offer("gsm8k", 1)
	witnesses := func() (out []string) {
		for _, raw := range n.rt.posted {
			if w, err := sharepkg.VerifyBenchWitness(raw, sharepkg.Policy{}); err == nil {
				out = append(out, w.JobCID)
			}
		}
		return out
	}
	n.later(time.Minute)
	if len(n.b.order) != 1 || len(witnesses()) != 0 {
		t.Fatalf("%d jobs, %d witnesses for its own record", len(n.b.order), len(witnesses()))
	}
	x := n.job(8, nil)
	n.later(time.Minute)
	r := n.gw.benchSwarm // forget everything, as after a restart
	r.jobAfter, r.jobEpoch, r.seen, r.witnesses = 0, "", map[string]bool{}, benchnet.Kept[sharepkg.BenchWitness]{}
	n.later(time.Minute)
	if w := witnesses(); len(w) != 1 || w[0] != x.CID || len(n.b.order) != 2 {
		t.Fatalf("witnesses %v, %d jobs", w, len(n.b.order))
	}
	// The cap.
	for i := range benchSwarmWitnessMax - 1 {
		cid := sharepkg.CIDOf([]byte(fmt.Sprint(i)))
		n.rt.list = append(n.rt.list, Map{"cid": cid, "kind": "witness", "bytes": 1, "signer": hex.EncodeToString(n.b.pub)})
		n.gw.benchSwarm.witnesses.Recs[cid] = &sharepkg.BenchWitness{CID: cid}
	}
	n.job(8, func(o map[string]any) { o["benchmark"] = "bbh" })
	n.later(time.Minute)
	if len(witnesses()) != 1 || len(n.b.order) != 3 {
		t.Fatalf("%d witnesses, %d jobs", len(witnesses()), len(n.b.order))
	}
}

func TestBenchOfferSettings(t *testing.T) {
	base := func() FabricConfig {
		f := defaultFabric()
		f.Bench, f.Hub, f.BenchKeyFile, f.BenchResultsDir = "on", "on", "/tmp/k", "/tmp/r"
		f.BenchSwarm, f.BenchSwarmURL, f.BenchSwarmTokenFile, f.BenchSwarmPollSec = "import", "http://127.0.0.1:11520", "/tmp/t", 60
		f.BenchSwarmOfferMin, f.BenchSwarmProviders, f.BenchSwarmPacks = 60, peerPub(1), "gsm8k="+benchTestPack
		return f
	}
	if err := base().validateBenchSwarm(); err != nil {
		t.Fatalf("good settings refused: %v", err)
	}
	if s := benchSwarmStartLog(base()); !strings.Contains(s, "wait 60 min") {
		t.Fatalf("start line: %s", s)
	}
	for name, change := range map[string]func(*FabricConfig){
		"negative":         func(f *FabricConfig) { f.BenchSwarmOfferMin = -1 },
		"too long":         func(f *FabricConfig) { f.BenchSwarmOfferMin = 43201 },
		"relay off":        func(f *FabricConfig) { f.BenchSwarm = "off" },
		"no lasting key":   func(f *FabricConfig) { f.BenchKeyFile = "" },
		"no results":       func(f *FabricConfig) { f.BenchResultsDir = "" },
		"no hub":           func(f *FabricConfig) { f.Hub = "off" },
		"no providers":     func(f *FabricConfig) { f.BenchSwarmProviders = " , " },
		"bad provider":     func(f *FabricConfig) { f.BenchSwarmProviders = "abc" },
		"no packs":         func(f *FabricConfig) { f.BenchSwarmPacks = "" },
		"unknown suite":    func(f *FabricConfig) { f.BenchSwarmPacks = "made-up=" + benchTestPack },
		"bad pack":         func(f *FabricConfig) { f.BenchSwarmPacks = "gsm8k=xyz" },
		"pack without id":  func(f *FabricConfig) { f.BenchSwarmPacks = "gsm8k" },
		"two packs for it": func(f *FabricConfig) { f.BenchSwarmPacks = "gsm8k=" + benchTestPack + ",gsm8k=" + benchCID },
	} {
		f := base()
		change(&f)
		if f.validateBenchSwarm() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	t.Setenv("NEXUS_REQUIRE_PQ", "1")
	if base().validateBenchSwarm() == nil {
		t.Error("accepted although this gateway can't sign as the policy demands")
	}
	f := base()
	f.BenchSwarmOfferMin, f.BenchSwarmProviders, f.BenchSwarmPacks = 0, "", ""
	if err := f.validateBenchSwarm(); err != nil {
		t.Errorf("off must need nothing: %v", err)
	}
}
