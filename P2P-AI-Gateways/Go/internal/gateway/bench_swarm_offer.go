// =============================================================================
// File: internal/gateway/bench_swarm_offer.go
// Purpose: NBS-35/36, the offers of the relay in bench_swarm_relay.go. When a job of this gateway's own queue has waited
//
//	GATEWAY_BENCH_SWARM_OFFER_MIN minutes, the gateway signs it as a job record for the benchmark peer network, where
//	providers without a server (`p2pbench swarm-work`) find it. Runs of the providers on the operator's list then finish
//	its shards, as if one of its own providers had handed them in. So a gateway without providers, or with busy ones,
//	still gets its models scored. Its own providers go on with the same jobs; a shard that a peer has claimed is left to
//	that peer while the claim lasts.
//
// Inputs / trust boundaries: records from the runtime are UNTRUSTED (anyone on the peer network wrote them); the
//
//	settings come from the operator; the jobs come from this gateway's users and its hub.
//
// Outputs: job records POSTed to the loopback runtime; finished shards and verdicts in the signed queue log.
// Security controls (CWE-200, CWE-285, CWE-345, CWE-347, CWE-362, CWE-770; NIST AC-3, SI-7, SC-5):
//   - CWE-285 / NIST AC-3: deny by default. Only providers on GATEWAY_BENCH_SWARM_PROVIDERS finish a shard, without those
//     that are quarantined here or were contradicted too often in the network, and never the job's submitter.
//   - CWE-347 / CWE-345: which run counts is decided by the rule that all peers use (sharepkg.BenchIndex.State). The
//     record is fetched by its content id and verified again before it is kept.
//   - CWE-200: a job record is public. So only models that this gateway's own hub lists in public are offered, and only
//     the benchmarks on GATEWAY_BENCH_SWARM_PACKS. The record does not say who posted the job.
//   - CWE-770 / NIST SC-5: caps on open offers, on job records and runs per round, and on the time of a round.
//   - CWE-362: every change goes through benchBook.locked and is left out when somebody else was faster.
//
// Dependencies: benchnet and sharepkg of this repository (the reader and the rules that the providers use); standard
// library otherwise.
// =============================================================================
package gateway

import (
	"cmp"
	"context"
	"encoding/hex"
	"errors"
	"log"
	"slices"
	"strings"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/benchnet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

const (
	benchOfferMaxMin    = 43200               // largest GATEWAY_BENCH_SWARM_OFFER_MIN: 30 days
	benchOfferOpen      = 256                 // waiting jobs looked at per round, oldest first
	benchOfferPerKey    = 16                  // of them per submitter, so nobody fills the list alone
	benchOfferSign      = 32                  // job records signed per round
	benchOfferHeld      = 900                 // job records of this gateway in the network, beyond which it signs none
	benchOfferTake      = 64                  // runs taken over per round
	benchOfferAgain     = time.Hour           // a job that the runtime did not keep is not signed again before that
	benchOfferRenew     = 28 * 24 * time.Hour // providers ignore jobs older than 30 days, so a new record comes before
	benchOfferReuse     = 30 * 24 * time.Hour // a score made this long before our record still answers it, as for providers
	benchOfferCheckWait = 30 * time.Minute    // how long a run waits for somebody who starts to check it
	benchOfferHold      = 5 * time.Minute     // own providers leave a shard alone while the run of a peer is fetched

	// benchPeerPrefix starts the queue's ids of peers. No API key has such an id: those contain no colon.
	benchPeerPrefix = "swarm:"
)

var benchTierOrder = []string{"quick", "standard", "full"}

// benchPeerKey is the id under which the queue knows a peer by its Ed25519 key (64 hex, checked by the caller).
func benchPeerKey(key string) string { return benchPeerPrefix + key[:32] }

func (f FabricConfig) benchSwarmOffers() bool {
	return f.BenchSwarm != "" && f.BenchSwarm != "off" && f.BenchSwarmOfferMin > 0
}

// benchSwarmPacks parses GATEWAY_BENCH_SWARM_PACKS: one benchmark=CID pair per benchmark, separated by commas.
func benchSwarmPacks(raw string) (map[string]string, error) {
	out := map[string]string{}
	for _, p := range strings.Split(raw, ",") {
		if p = strings.TrimSpace(p); p == "" {
			continue
		}
		suite, cid, _ := strings.Cut(p, "=")
		if _, known := sharepkg.BenchKnown(suite); !known || !sharepkg.ValidCID(cid) || out[suite] != "" {
			return nil, errors.New("GATEWAY_BENCH_SWARM_PACKS must name each benchmark once, as benchmark=CID of its item pack, comma-separated")
		}
		out[suite] = cid
	}
	return out, nil
}

// validateBenchSwarmOffer is the start-up check of the offer settings (fail closed, CWE-20, NIST CM-6).
func (f FabricConfig) validateBenchSwarmOffer() error {
	const name = "GATEWAY_BENCH_SWARM_OFFER_MIN"
	switch {
	case f.BenchSwarmOfferMin == 0:
		return nil
	case f.BenchSwarmOfferMin < 0 || f.BenchSwarmOfferMin > benchOfferMaxMin:
		return errors.New(name + " must be 0 (off) to 43200 minutes")
	case f.BenchSwarm == "" || f.BenchSwarm == "off":
		return errors.New(name + " needs GATEWAY_BENCH_SWARM (export, import or both)")
	case f.BenchKeyFile == "":
		return errors.New(name + " needs GATEWAY_BENCH_KEY_FILE (jobs are signed with a lasting key)")
	case f.BenchResultsDir == "":
		return errors.New(name + " needs GATEWAY_BENCH_RESULTS_DIR (the peers' result records are kept there)")
	case f.Hub != "on":
		return errors.New(name + " needs GATEWAY_HUB=on (only models listed here are offered)")
	case sharepkg.PolicyFromEnv().RequirePQ:
		return errors.New(name + " can't be used with NEXUS_REQUIRE_PQ (this gateway signs jobs with Ed25519 alone)")
	}
	keys, err := benchSwarmKeys("GATEWAY_BENCH_SWARM_PROVIDERS", f.BenchSwarmProviders)
	if err != nil {
		return err
	}
	// SECURITY: deny by default; without a list anyone on the peer network could finish this gateway's jobs (CWE-285).
	if len(keys) == 0 {
		return errors.New(name + " needs GATEWAY_BENCH_SWARM_PROVIDERS (whose results count)")
	}
	packs, err := benchSwarmPacks(f.BenchSwarmPacks)
	if err == nil && len(packs) == 0 {
		err = errors.New(name + " needs GATEWAY_BENCH_SWARM_PACKS (which benchmarks may be offered)")
	}
	return err
}

// benchOffers is what the offers keep between rounds. Only the round uses it, so it needs no lock.
type benchOffers struct {
	view  benchnet.View
	tests map[[2]string]bool   // model and benchmark of the waiting jobs: only their results are kept in view
	asked map[string]time.Time // job id -> when a record for it was last signed
	seen  map[string]time.Time // result id -> when it was first seen here without a check
}

// benchOffer is one waiting job of this gateway. The fields of j that are read without the queue's lock never change.
type benchOffer struct {
	j       *benchJob
	pack    string
	trusted []string // providers whose runs count for this job
	ask     bool     // so much of it waits that the network is asked for it

	net   *sharepkg.BenchJob // the network's job whose runs count for j, or nil
	state sharepkg.BenchState
}

func (o *benchOffer) test() [2]string { return [2]string{o.j.ModelCID, o.j.Suite} }

// benchTake is one run of the peer network that finishes a shard here.
type benchTake struct {
	j       *benchJob
	shard   int
	cid     string // of the result record
	verdict string // for a primary shard of a checked job
	strike  string // the provider that two others contradicted, by its id in the queue
}

// benchSwarmOffer is one round of offers. now is the time in the network. It returns a fixed code on failure.
func (g *Gateway) benchSwarmOffer(ctx context.Context, c *benchnet.Client, now time.Time) error {
	s, b := g.benchSwarm, g.benchBook()
	if b.down() != nil {
		return errors.New("queue_unavailable")
	}
	st := &s.offers
	providers, _ := benchSwarmKeys("", g.Cfg.Fabric.BenchSwarmProviders) // checked at start
	offers, err := g.benchWaiting(b, providers, now)
	if err != nil {
		return err
	}
	if len(offers) == 0 {
		*st = benchOffers{} // nothing waits: give the memory back
		return nil
	}
	st.want(offers)
	err = st.view.Update(ctx, benchnet.Reader{Client: c, Policy: sharepkg.PolicyFromEnv(),
		Admits:  func(key string) bool { return slices.Contains(providers, key) },
		Results: func(r *sharepkg.BenchResult) bool { return st.tests[[2]string{r.ModelCID, r.Benchmark}] }}, false)
	if err != nil {
		return benchNetErr(ctx, err)
	}
	x, jobs, held := st.index(hex.EncodeToString(b.pub))
	sound, _ := x.Strikes(providers, b.maxStrikes, sharepkg.BenchTolerance)
	signed := 0
	for _, o := range offers {
		o.trusted = slices.DeleteFunc(o.trusted, func(k string) bool { return !slices.Contains(sound, k) })
		o.choose(jobs[o.test()], x, hex.EncodeToString(b.pub), now)
		if o.net != nil || !o.ask || signed == benchOfferSign || held+signed >= benchOfferHeld ||
			(o.j.Primary > 1 && x.NoParts) || // nobody could tell which shard a result is
			now.Sub(st.asked[o.j.ID]) < benchOfferAgain {
			continue
		}
		st.asked[o.j.ID] = now
		if o.net, err = b.offerJob(ctx, c, o, now); err != nil {
			return benchNetErr(ctx, err)
		}
		st.view.Jobs.Recs[o.net.CID] = o.net
		jobs[o.test()] = append(jobs[o.test()], o.net) // one record is enough for equal jobs of other submitters
		signed++
		s.count(&s.offered)
	}
	var takes []benchTake
	if ae := b.locked(func(at time.Time) *apiErr {
		takes = b.peerRuns(st, offers, x, now, at)
		return nil
	}); ae != nil {
		return errors.New("queue_unavailable")
	}
	for _, t := range takes {
		raw, err := c.Record(ctx, t.cid)
		if err != nil && !errors.Is(err, benchnet.ErrGone) { // without its record a run is no use, see takePeerRun
			return benchNetErr(ctx, err)
		}
		took := false
		if ae := b.locked(func(at time.Time) (ae *apiErr) {
			took, ae = b.takePeerRun(t, raw, at)
			return ae
		}); ae != nil {
			return errors.New("queue_unavailable")
		}
		if took {
			s.count(&s.taken)
		}
	}
	return nil
}

// benchNetErr maps an error of the network client to a fixed code, so nothing a peer wrote gets into the log or the
// status route (CWE-117).
func benchNetErr(ctx context.Context, err error) error {
	switch {
	case ctx.Err() != nil:
		return errors.New("out_of_time") // what was read so far is kept for the next round
	case errors.Is(err, benchnet.ErrUnreachable):
		return errors.New("unreachable")
	case errors.Is(err, benchnet.ErrToken):
		return errors.New("token_refused")
	case errors.Is(err, benchnet.ErrOff):
		return errors.New("runtime_sharing_off")
	case errors.Is(err, benchnet.ErrKind):
		return errors.New("runtime_too_old")
	}
	return errors.New("runtime_error")
}

// benchWaiting lists the jobs of this gateway that have waited long enough and may be offered, oldest first.
//
// Security: only models listed by this gateway's own hub, whose content ids are public already (CWE-200). Calibration
// jobs stay here, because their reference would no longer be a secret test, and so do jobs of the Hugging Face API,
// whose model details only a lease carries, and jobs that came from the network.
func (g *Gateway) benchWaiting(b *benchBook, providers []string, now time.Time) ([]*benchOffer, error) {
	f, h := g.Cfg.Fabric, g.share
	packs, _ := benchSwarmPacks(f.BenchSwarmPacks) // checked at start
	listed := map[string]*hubListing{}
	if h != nil {
		h.mu.Lock()
		for cid, l := range h.listings {
			if l.Kind == "model" && l.Origin == "" { // not what a federation member shared with this gateway
				listed[cid] = l
			}
		}
		h.mu.Unlock()
	}
	before := now.Add(-time.Duration(f.BenchSwarmOfferMin) * time.Minute).UnixMilli()
	var out []*benchOffer
	ae := b.locked(func(at time.Time) *apiErr {
		open, nodes := map[string]int{}, map[string]string{} // by submitter: its jobs in out; by API key: nodeOf
		nodeOf := func(key string) string {                  // the node key in the advert of the holder of key, or ""
			node, known := nodes[key]
			if !known {
				if p := b.sharedProv(key, at); p != nil && p.advert != nil {
					node = p.advert.NodePub
				}
				nodes[key] = node
			}
			return node
		}
		for _, j := range b.order {
			if len(out) == benchOfferOpen || j.OrderAt > before {
				break // the queue is in the order of these times
			}
			l := listed[j.ModelCID]
			if packs[j.Suite] == "" || l == nil || j.Reference != "" || j.isHF() ||
				strings.HasPrefix(j.KeyID, benchPeerPrefix) || !j.live() {
				continue
			}
			first, wait := 0, 0
			for i, s := range j.Shards {
				if s.State == "queued" {
					wait++
					if i < j.Primary {
						first++
					}
				}
			}
			if wait == 0 || open[j.KeyID] == benchOfferPerKey {
				continue
			}
			open[j.KeyID]++
			// When own providers have done most of it already, they also finish it: peers would run all of it.
			// SECURITY: trusted is never nil, which would mean "every key" for the shared rules (CWE-285).
			o := &benchOffer{j: j, pack: packs[j.Suite], ask: first*2 >= j.Primary, trusted: []string{}}
			for _, k := range providers {
				// SECURITY: never a run of the submitter, of whoever listed the model, or with the key that signed the listing
				// (CWE-345). Nor of a provider that is quarantined here.
				if k != l.Publisher && k != nodeOf(j.KeyID) && k != nodeOf(l.Uploader) && b.strikes[benchPeerKey(k)] < b.maxStrikes {
					o.trusted = append(o.trusted, k)
				}
			}
			o.ask = o.ask && len(o.trusted) > 0
			out = append(out, o)
		}
		return nil
	})
	if ae != nil {
		return nil, errors.New("queue_unavailable")
	}
	return out, nil
}

// want says which results are needed from now on, and forgets what belongs to jobs that no longer wait.
func (st *benchOffers) want(offers []*benchOffer) {
	tests, asked, more := map[[2]string]bool{}, map[string]time.Time{}, false
	for _, o := range offers {
		tests[o.test()] = true
		more = more || !st.tests[o.test()]
		if t, has := st.asked[o.j.ID]; has {
			asked[o.j.ID] = t
		}
	}
	st.tests, st.asked = tests, asked
	if more {
		st.view.Results.Again()
	}
	for cid, r := range st.view.Results.Recs {
		if r != nil && !tests[[2]string{r.ModelCID, r.Benchmark}] {
			st.view.Results.Recs[cid] = nil
		}
	}
}

// index links the records of the network that matter for the waiting jobs. It also returns the network's jobs by model
// and benchmark, and how many of all jobs there this gateway signed (own is its key).
func (st *benchOffers) index(own string) (x *sharepkg.BenchIndex, jobs map[[2]string][]*sharepkg.BenchJob, held int) {
	jobs = map[[2]string][]*sharepkg.BenchJob{}
	var all []*sharepkg.BenchJob
	for _, j := range st.view.Jobs.Recs {
		if j.Key == own {
			held++
		}
		if t := [2]string{j.ModelCID, j.Benchmark}; st.tests[t] {
			all, jobs[t] = append(all, j), append(jobs[t], j)
		}
	}
	var parts []*sharepkg.BenchPart
	for _, p := range st.view.Parts.Recs {
		if p != nil {
			parts = append(parts, p)
		}
	}
	results := map[string]*sharepkg.BenchResult{}
	for cid, r := range st.view.Results.Recs {
		if r != nil {
			results[cid] = r
		}
	}
	x = sharepkg.NewBenchIndex(all, parts, results)
	x.NoParts = st.view.NoParts
	return x, jobs, held
}

// choose finds the job in the network whose runs count for o among jobs of the same model and benchmark: this gateway's
// own record, shard by shard, or the finished job of somebody else for the same or a larger test. Providers don't run a
// test again that was scored a short time ago (their --reuse-days), so waiting for our own record would be in vain.
//
// Security: the job must have the same item pack, or its submitter would choose the questions (CWE-345), and the same
// number of shards, because a run counts for one shard.
func (o *benchOffer) choose(jobs []*sharepkg.BenchJob, x *sharepkg.BenchIndex, own string, now time.Time) {
	size := slices.Index(benchTierOrder, o.j.Tier)
	ours := func(j *sharepkg.BenchJob) bool {
		return j.Key == own && j.Tier == o.j.Tier && now.Sub(time.Unix(j.PostedAt, 0)) < benchOfferRenew
	}
	since := now.Unix()
	fit := slices.DeleteFunc(slices.Clone(jobs), func(j *sharepkg.BenchJob) bool {
		return j.PackCID != o.pack || j.Shards != int64(o.j.Primary) || slices.Index(benchTierOrder, j.Tier) < size
	})
	for _, j := range fit {
		if ours(j) {
			since = min(since, j.PostedAt)
		}
	}
	since -= int64(benchOfferReuse / time.Second)
	// The same choice in every round and on every replica: our own record first, then by id.
	slices.SortFunc(fit, func(a, b *sharepkg.BenchJob) int {
		if ours(a) != ours(b) {
			if ours(a) {
				return -1
			}
			return 1
		}
		return cmp.Compare(a.CID, b.CID)
	})
	for _, j := range fit {
		// SECURITY: a job of somebody else without any statement by a provider on the list isn't looked at, so a flood of
		// jobs costs little (CWE-400).
		if !ours(j) && len(x.Parts(j.CID)) == 0 {
			continue
		}
		s := x.State(j.CID, o.trusted, sharepkg.BenchTolerance, now.Unix())
		if !ours(j) && (!s.Complete || s.Latest < since) {
			continue
		}
		if o.net == nil || len(s.Runs) > len(o.state.Runs) {
			o.net, o.state = j, s
		}
	}
}

// offerJob signs the record of job o for the peer network and hands it to the runtime.
//
// Security: everything in it becomes public: the model (already listed in public), the benchmark, the size, what a
// provider needs, and this gateway's benchmark key. The submitter is not named (CWE-200).
func (b *benchBook) offerJob(ctx context.Context, c *benchnet.Client, o *benchOffer, now time.Time) (*sharepkg.BenchJob, error) {
	j, permille := o.j, 0
	if j.Verify {
		permille = b.verifyPermille // peers check each other at the rate at which this gateway checks its own providers
	}
	raw, err := sharepkg.SignRecord(map[string]any{"format": sharepkg.BenchJobFormat, "model_cid": j.ModelCID,
		"pack_cid": o.pack, "benchmark": j.Suite, "tier": j.Tier, "shards": int64(j.Primary),
		"needs": map[string]any{"disk_mb": j.Needs.DiskMB, "ram_mb": j.Needs.RAMMB, "vram_mb": j.Needs.VRAMMB,
			"modality": j.Needs.Modality},
		"verify_permille": int64(permille), "posted_at": benchnet.Stamp(now)}, b.priv, now.Unix())
	if err != nil {
		return nil, err
	}
	rec, err := sharepkg.VerifyBenchJob(raw, sharepkg.Policy{})
	if err != nil {
		return nil, err
	}
	b.mu.Lock()
	_ = b.keepRecord(sha256Hex(raw), raw) // own providers get it with their lease (bench_swarm_parts.go); a failure is logged
	b.mu.Unlock()
	if _, err := c.Send(ctx, raw); err != nil {
		return nil, err
	}
	log.Printf("bench swarm relay: job %s offered to peers as %s", j.ID, rec.CID)
	return rec, nil
}

// peerRuns says which runs of the network finish which waiting shards, at most benchOfferTake, and leaves shards to
// peers that are at work on them. now is the time in the network, at the queue's. Caller holds b.mu.
func (b *benchBook) peerRuns(st *benchOffers, offers []*benchOffer, x *sharepkg.BenchIndex, now, at time.Time) []benchTake {
	claims := map[string][]*sharepkg.BenchClaim{}
	for _, c := range st.view.Claims.Recs {
		if c != nil {
			claims[c.JobCID] = append(claims[c.JobCID], c)
		}
	}
	seen := map[string]time.Time{}
	var out []benchTake
	for _, o := range offers {
		j := o.j
		if b.jobs[j.ID] != j || j.Cancelled {
			continue
		}
		j.netJob = ""
		if o.net == nil {
			continue
		}
		j.netJob = o.net.CID
		// holder is the peer that runs a shard, or checks a result, at the moment.
		// SECURITY: signing claim after claim without a result doesn't keep a shard from others (CWE-400).
		holder := func(role string, shard int, result string, exclude ...string) *sharepkg.BenchClaim {
			w := sharepkg.BenchClaimWinner(claims[o.net.CID], sharepkg.BenchClaimQuery{JobCID: o.net.CID, Shard: int64(shard),
				Role: role, Now: now.Unix(), Exclude: append(exclude, o.net.Key), Admitted: o.trusted, ResultCID: result,
				VerifyPermille: o.net.VerifyPermille})
			if w == nil || sharepkg.BenchClaimStalled(claims[o.net.CID], w) {
				return nil
			}
			return w
		}
		runs := map[int]sharepkg.BenchRun{}
		for _, r := range o.state.Runs {
			runs[int(r.Shard)] = r
		}
		for i, s := range j.Shards {
			if s.State != "queued" {
				continue
			}
			t := benchTake{j: j, shard: i}
			r, has := runs[i]
			switch {
			case s.Role != "":
				t.cid = b.peerCheck(o, s, x, at)
			case !has:
				if w := holder("primary", i, ""); w != nil {
					s.peerUntil = time.Unix(w.ExpiresAt, 0)
				}
			case !b.peerFits(j, s, r.Result, at) || (j.Verify && len(r.Result.ItemScoresMicro) == 0): // of no use here
			case !j.Verify:
				t.cid = r.CID
			case r.Checked.Verdict == "disputed": // own providers may run it; a third peer may also settle it
			case r.Checked.Verdict == "unchecked":
				first, waits := st.seen[r.CID]
				if !waits {
					first = now
				}
				until := first.Add(benchOfferCheckWait)
				if w := holder("verify", i, r.CID, r.Result.ProducerKey); w != nil {
					until = time.Unix(max(until.Unix(), w.ExpiresAt), 0)
				}
				if o.net.VerifyPermille > 0 && now.Before(until) {
					seen[r.CID], s.peerUntil = first, until
					continue
				}
				t.cid, t.verdict = r.CID, "unsampled"
			default: // confirmed, or rejected: then r is already the run that stands instead
				t.cid, t.verdict = r.CID, "verified"
				if l := r.Checked.Strikes; len(l) > 0 {
					t.strike = benchPeerKey(l[0])
				}
			}
			if t.cid == "" {
				continue
			}
			s.peerUntil = at.Add(benchOfferHold)
			if len(out) < benchOfferTake {
				out = append(out, t)
			}
		}
	}
	st.seen = seen
	return out
}

// peerFits says whether run r of a peer can be added to, or compared with, the runs that job j has here (otherTest).
// Caller holds b.mu.
func (b *benchBook) peerFits(j *benchJob, s *benchShard, r *sharepkg.BenchResult, at time.Time) bool {
	return !b.otherTest(j, s, &benchProv{tests: map[string]string{j.Suite: sha256Hex([]byte(r.Settings()))}}, at)
}

// peerCheck finds the run of the network that can serve as re-run s of a shard here: the oldest one of the same items by
// a provider on the list that has not run that shard for this job. "" when there is none. Caller holds b.mu.
//
// Security: a run is a check only when somebody else made it (CWE-345). When it is not known who made one of the runs
// here, there is no answer.
func (b *benchBook) peerCheck(o *benchOffer, s *benchShard, x *sharepkg.BenchIndex, at time.Time) string {
	var ran []string
	for _, p := range x.Parts(o.net.CID) { // oldest first
		r := x.Result(p.ResultCID)
		if int(p.Shard) != s.Of || !slices.Contains(o.trusted, p.Key) || len(r.ItemScoresMicro) == 0 || !b.peerFits(o.j, s, r, at) {
			continue
		}
		if ran == nil { // looked up only when there is a candidate
			for i, e := range o.j.Shards {
				if (i != s.Of && (e.Role == "" || e.Of != s.Of)) || e.State == "queued" {
					continue
				}
				node := e.Node
				if node == "" && e.State == "submitted" {
					if rec := b.readRecord(e.Result); rec != nil {
						node = rec.ProducerKey
					}
				}
				if node == "" {
					return ""
				}
				ran = append(ran, node)
			}
		}
		if !slices.Contains(ran, p.Key) {
			return p.ResultCID
		}
	}
	return ""
}

// takePeerRun finishes the shard of t with the result record raw. It says false when the shard no longer waits or the
// record is not usable; the error means that the queue could not be written. Caller holds b.mu.
//
// Security: raw is checked like an upload of an own provider (benchReadResult). Peers earn no contributor credit here,
// and the queue does not draw a check of its own: the network has drawn already (CWE-345).
func (b *benchBook) takePeerRun(t benchTake, raw []byte, at time.Time) (bool, *apiErr) {
	j := t.j
	if b.jobs[j.ID] != j || j.Cancelled || j.Shards[t.shard].State != "queued" {
		return false, nil
	}
	s, digest := j.Shards[t.shard], sha256Hex(raw)
	s.peerUntil = time.Time{} // an unusable record doesn't keep the shard from others
	rec, why := benchReadResult(raw, j.ModelCID, j.Suite, j.Verify)
	if why != "" {
		return false, nil
	}
	if ae := b.keepRecord(digest, raw); ae != nil {
		return false, ae
	}
	for _, e := range []*benchLogEntry{
		// The token is thrown away: nobody can answer for this lease.
		{Op: "lease", Job: j.ID, Shard: t.shard, Key: benchPeerKey(rec.ProducerKey), Token: sha256Hex([]byte(randHex(32))),
			Node: rec.ProducerKey},
		{Op: "result", Job: j.ID, Shard: t.shard, Result: digest, Bytes: int64(len(raw))},
	} {
		if err := b.append(e); err != nil {
			return false, newErr(503, "the benchmark queue could not record a result", "unavailable")
		}
	}
	b.learnTest(j, s, sha256Hex([]byte(rec.Settings())), at)
	log.Printf("bench: job %s shard %d taken over from peer %s", j.ID, t.shard, rec.ProducerKey[:16])
	switch {
	case s.Role != "":
		b.afterResult(j, t.shard) // it is the check that this queue asked for
	case j.Verify:
		b.setVerdict(j, t.shard, t.verdict, t.shard, t.strike)
	}
	return true, nil
}
