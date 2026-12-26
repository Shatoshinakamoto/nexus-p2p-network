// =============================================================================
// File: internal/gateway/bench_swarm_parts.go
// Purpose: NBS-36, what this gateway's own providers tell the benchmark peer network about jobs that are known there (jobs
//
//	that came from it, bench_swarm_jobs.go, and jobs that were offered to it, bench_swarm_offer.go). A result record
//	names no job. So for such a job the lease carries the signed job record, and the provider signs a claim while it
//	runs its shard and a part record ("this result is shard 2 of job X") for its result. The relay hands both on with
//	the result. Other peers then don't run the shard a second time, and whoever posted the job can put the shards
//	together.
//
// Inputs / trust boundaries: claim_b64 (heartbeat) and part_b64 (submit) are UNTRUSTED provider input.
// Outputs: <digest of the result>.part.json beside the kept result record; records POSTed to the loopback runtime.
// Security controls (CWE-20, CWE-200, CWE-345, CWE-347, CWE-770; NIST AC-3, SI-7, SI-10):
//   - CWE-345 / CWE-347: the gateway can't sign these records for a provider. It hands on only what verifies, was signed
//     with the key that made the result, and names the shard that was leased and a job record that this gateway knows for
//     exactly this test.
//   - CWE-200: a shard goes out alone only for jobs that are in the network already. One shard of several goes out only
//     with its part record; without it, peers would take it for a run of the whole test.
//   - CWE-770: size cap before parsing, one claim per lease and part record per result, at most benchClaimsHeld claims.
//
// Dependencies: standard library and the repository's own sharepkg.
// =============================================================================
package gateway

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

const (
	benchClaimsHeld   = 1024  // claims that wait for the next round of the relay
	benchExportNew    = 64    // new results handed to the runtime per round, the newest first
	benchExportFedNew = 256   // and to the queue of a federation
	benchHandedMax    = 50000 // results remembered as handed over
)

// networkRecord returns the signed record of job j in the peer network, or nil when j is not there or this gateway no
// longer has the record. Caller holds b.mu.
func (b *benchBook) networkRecord(j *benchJob) []byte {
	return b.recordBytes(sharepkg.CIDDigest(j.networkJob()))
}

// answers says whether j is this gateway's side of the network's job cid: the job that j came from, or one that this
// gateway signed for exactly this test. Caller holds b.mu.
func (b *benchBook) answers(j *benchJob, cid string) bool {
	x, err := sharepkg.VerifyBenchJob(b.recordBytes(sharepkg.CIDDigest(cid)), sharepkg.Policy{})
	return err == nil && (cid == j.networkJob() || x.Key == hex.EncodeToString(b.pub)) && x.ModelCID == j.ModelCID &&
		x.Benchmark == j.Suite && x.Tier == j.Tier && x.Shards == int64(j.Primary)
}

// itemShard is the slice of the test that shard i of j runs: a re-run runs that of the shard it checks.
func (j *benchJob) itemShard(i int) int64 {
	if i >= j.Primary {
		i = j.Shards[i].Of
	}
	return int64(i)
}

// benchSmallRecord decodes v, a base64 string with at most sharepkg.MaxBenchQueueRecord bytes, or returns nil.
func benchSmallRecord(v any) []byte {
	s, _ := v.(string)
	if len(s) > base64.StdEncoding.EncodedLen(sharepkg.MaxBenchQueueRecord) {
		return nil // SECURITY: before decoding (CWE-770)
	}
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil
	}
	return raw
}

// benchOwnClaim is a claim of an own provider for the peer network.
type benchOwnClaim struct {
	job   string // content id of the job there
	until int64  // Unix time of its end
	raw   []byte
}

// readClaim returns the claim record in v when it says that the holder of leased shard i of j runs it now, else nil.
// Caller holds b.mu.
//
// Security: only the node key that this lease is bound to can claim, for the leased shard alone (CWE-345).
func (b *benchBook) readClaim(v any, j *benchJob, i int, now time.Time) *benchOwnClaim {
	raw := benchSmallRecord(v)
	c, err := sharepkg.VerifyBenchClaim(raw, sharepkg.PolicyFromEnv())
	if err != nil || c.Key != j.Shards[i].Node || c.NodeKey != c.Key || c.Role != "primary" || c.Shard != j.itemShard(i) ||
		c.ClaimedAt > now.Add(benchSwarmJobSkew).Unix() || c.ExpiresAt <= now.Unix() || !b.answers(j, c.JobCID) {
		return nil
	}
	return &benchOwnClaim{c.JobCID, c.ExpiresAt, raw}
}

// readPart returns the part record in v when it says that result is the run of shard i of j, else nil. Caller holds b.mu.
//
// Security: signed with the key that made the result, for the leased shard alone (CWE-345).
func (b *benchBook) readPart(v any, j *benchJob, i int, result []byte) []byte {
	raw := benchSmallRecord(v)
	p, err := sharepkg.VerifyBenchPart(raw, sharepkg.PolicyFromEnv())
	if err != nil || p.Role != "primary" || p.Shard != j.itemShard(i) || p.ResultCID != sharepkg.CIDOf(result) || !b.answers(j, p.JobCID) {
		return nil
	}
	if r, why := benchReadResult(result, j.ModelCID, j.Suite, false); why != "" || r.ProducerKey != p.Key {
		return nil
	}
	return raw
}

func (b *benchBook) partPath(digest string) string {
	return filepath.Join(b.resultsDir, digest+".part.json")
}

// keepPart keeps the part record of an uploaded result, and says whether it did. A bad one costs the provider nothing:
// its result is as good without. v is part_b64, resultB64 is result_b64, both from the request. Caller holds b.mu.
func (b *benchBook) keepPart(v, resultB64 any, digest string, j *benchJob, i int) bool {
	s, _ := resultB64.(string)
	result, err := base64.StdEncoding.DecodeString(s) // storeResult has checked its size and digest
	if err != nil {
		return false
	}
	raw := b.readPart(v, j, i, result)
	if raw == nil {
		log.Printf("bench: job %s shard %d: the statement for the peer network does not fit and was left out", j.ID, i)
		return false
	}
	if err := writeFileAtomic(b.partPath(digest), raw); err != nil {
		log.Printf("bench: could not store a part record (%v)", err)
		return false
	}
	return true
}

// addClaim keeps a claim for the next round. The oldest one gives way when there are too many.
func (s *benchSwarmRelay) addClaim(c *benchOwnClaim) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.claims) >= benchClaimsHeld {
		s.claims = s.claims[1:]
	}
	s.claims = append(s.claims, c)
}

// benchOwn is one run of this gateway's providers for the peer network.
type benchOwn struct {
	digest string    // of its result record
	shard  bool      // one shard of several: goes out only with its part record
	hold   bool      // for now only the part record goes out: the run waits for a check
	begun  time.Time // when the run began
}

// name tells the part record alone from the whole run.
func (o benchOwn) name() string {
	if o.hold {
		return o.digest + ".part"
	}
	return o.digest
}

// ranHere says whether the own provider with this node key has handed in a run of item shard n. Caller holds b.mu.
func (j *benchJob) ranHere(n int64, node string) bool {
	for i, s := range j.Shards {
		if s.State == "submitted" && s.Node == node && j.itemShard(i) == n && !strings.HasPrefix(s.Provider, benchPeerPrefix) {
			return true
		}
	}
	return false
}

// lastRun is when the last run of item shard n was handed in or taken over here, or the zero time when that is not known
// (any more). Caller holds b.mu.
func (j *benchJob) lastRun(n int64) (last time.Time) {
	for i, s := range j.Shards {
		if s.State == "submitted" && j.itemShard(i) == n && s.done.After(last) {
			last = s.done
		}
	}
	return last
}

// lastCheck returns the run that settled the verdict on primary shard i of j. It agrees with the record that stands. Nil
// when there was none. Caller holds b.mu.
func (j *benchJob) lastCheck(i int) *benchShard {
	if v := j.Shards[i].Verdict; v != "verified" && v != "corrected" {
		return nil
	}
	var last *benchShard
	for _, s := range j.Shards[j.Primary:] {
		if s.Of == i && s.State == "submitted" {
			last = s
		}
	}
	return last
}

// benchForPeers lists what this gateway has for the peer network, sorted by digest: the records it stands by (standing)
// of finished jobs, and of jobs that are known in the network already each shard as soon as it is settled. What came from
// there is left out.
//
// fed is true for the queue of a federation. It gets only runs of jobs that are known there, and with a checked one also
// the run that confirmed it, so that the other gateways can compare the two themselves. Of a run that still waits for a
// check it gets the part record alone, which asks the providers of all gateways for one. The run itself follows when one
// of them says that it has run the same items.
//
// Security: so the answers of two providers are both fixed, by the digests in their part records, before either of them
// can be seen (CWE-345). In a federation a gateway with a single provider would otherwise never get a run checked: each
// one would wait for a run that the others hold back.
func (b *benchBook) benchForPeers(fed bool) []benchOwn {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []benchOwn
	for _, j := range b.order {
		if j.Cancelled || j.Reference != "" || (j.networkJob() == "" && (fed || !j.finished())) {
			continue
		}
		add := func(s *benchShard, hold bool) {
			if s != nil && s.State == "submitted" && !strings.HasPrefix(s.Provider, benchPeerPrefix) {
				out = append(out, benchOwn{s.Result, j.Primary > 1, hold, s.Leased})
			}
		}
		for i := range j.Primary {
			if s := j.standing(i); s != nil {
				add(s, false)
				if fed {
					add(j.lastCheck(i), false)
				}
			} else if fed {
				for n, s := range j.Shards {
					if j.itemShard(n) == int64(i) {
						add(s, !j.Shards[i].rival)
					}
				}
			}
		}
	}
	slices.SortFunc(out, func(a, c benchOwn) int { return cmp.Compare(a.digest, c.digest) })
	return slices.CompactFunc(out, func(a, c benchOwn) bool { return a.digest == c.digest })
}

// benchSwarmExportStep hands claims, then results with their part records, to the runtime. New results go first: somebody
// may be waiting for them, or be about to run the same shard. Those from before go round: each round continues behind the
// last one, so a runtime that lost some gets them again. The queue of a federation loses none.
func (g *Gateway) benchSwarmExportStep(ctx context.Context, base, tok string, now time.Time) error {
	s, b := g.benchSwarm, g.benchBook()
	fed := s.store != nil
	// send says false when the runtime doesn't want this record, now or ever.
	send := func(raw []byte) (bool, error) {
		code, _, err := s.call(ctx, http.MethodPost, base+"/records", tok, raw, 4096)
		switch {
		case err != nil:
			return false, err
		case code == http.StatusUnauthorized || code == http.StatusForbidden:
			return false, errors.New("token_refused")
		case code == http.StatusConflict:
			return false, errors.New("runtime_sharing_off")
		}
		return code == http.StatusOK, nil
	}
	s.mu.Lock()
	claims := slices.Clone(s.claims)
	s.mu.Unlock()
	for _, c := range claims {
		if fed && s.store.Get(c.job) == nil && now.Unix() < c.until {
			continue // the job is not known there yet, see jobForLease
		}
		if _, err := send(c.raw); err != nil {
			return err // it stays for the next round
		}
		s.mu.Lock()
		s.claims = slices.DeleteFunc(s.claims, func(x *benchOwnClaim) bool { return x == c })
		s.mu.Unlock()
	}
	if b.down() != nil || b.resultsDir == "" {
		return nil
	}
	// give hands over one run, and says false when it isn't fit for the network or not wanted there.
	give := func(o benchOwn) (bool, error) {
		raw := b.ownRecord(o.digest)
		if raw == nil {
			return false, nil
		}
		part, err := os.ReadFile(b.partPath(o.digest)) // SECURITY: the name is a digest from the signed log (CWE-22)
		if err != nil || len(part) > sharepkg.MaxBenchQueueRecord {
			if part = nil; o.shard || o.hold {
				return false, nil // nobody could tell what it is a run of
			}
		}
		said := false
		if part != nil && (o.hold || !fed) {
			// The part record goes first, so nobody sees the result without it.
			if said, err = send(part); err != nil {
				return false, err
			}
		}
		if o.hold || (o.shard && !fed && !said) {
			return said, nil
		}
		took, err := send(raw)
		if took {
			s.count(&s.sent)
		}
		if err == nil && part != nil && fed {
			// Here it goes last: a part record without its result means that the run waits for a check.
			_, err = send(part)
		}
		return took, err
	}
	own, most := b.benchForPeers(fed), benchExportNew
	if fed {
		most = benchExportFedNew
	}
	fresh := slices.DeleteFunc(slices.Clone(own), func(o benchOwn) bool { return s.handed[o.name()] })
	slices.SortStableFunc(fresh, func(a, c benchOwn) int { return c.begun.Compare(a.begun) })
	just := map[string]bool{}
	for _, o := range fresh[:min(len(fresh), most)] {
		if _, err := give(o); err != nil {
			return err
		}
		if len(s.handed) >= benchHandedMax {
			clear(s.handed) // SECURITY: bounded memory (CWE-770); a record that is handed over twice does no harm
		}
		s.handed[o.name()], just[o.digest] = true, true
	}
	if fed {
		return nil
	}
	s.mu.Lock()
	last := s.cursor
	s.mu.Unlock()
	start, _ := slices.BinarySearchFunc(own, last+"\x00", func(o benchOwn, after string) int { return cmp.Compare(o.digest, after) })
	for i, sent := 0, 0; i < len(own) && sent < benchSwarmBatch; i++ {
		o := own[(start+i)%len(own)]
		if last = o.digest; just[last] {
			continue
		}
		took, err := give(o)
		if err != nil {
			return err
		}
		if took {
			sent++
		}
	}
	s.mu.Lock()
	s.cursor = last
	s.mu.Unlock()
	return nil
}
