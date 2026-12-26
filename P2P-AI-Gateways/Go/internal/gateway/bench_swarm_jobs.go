// =============================================================================
// File: internal/gateway/bench_swarm_jobs.go
// Purpose: NBS-35, job side of the relay in bench_swarm_relay.go. Benchmark JOBS travel between peers as signed
//
//	records (nexus-engine decentral.rs). With GATEWAY_BENCH_SWARM_JOBS this gateway
//	  witness: says, signed with its benchmark key, when it first saw each job. The peer network orders jobs
//	           by such witness times, never by the submitter's own clock, so every honest witness makes the
//	           queue harder to jump;
//	  accept:  also puts jobs of ALLOWED submitter keys into its own queue, so its providers run them. The
//	           results then go back to the peer network through the export step of the relay.
//
// Inputs / trust boundaries: job records from the runtime are UNTRUSTED (anyone on the peer network wrote them).
// Outputs: witness records POSTed to the loopback runtime; jobs in this gateway's queue.
// Security controls (CWE-285, CWE-345, CWE-347, CWE-400, CWE-770; NIST AC-3, SI-7, SC-5):
//   - CWE-347 / CWE-345: a job is used only when its bytes hash to the listed id and sharepkg.VerifyBenchJob accepts
//     it (signature, canonical form, every field rule).
//   - CWE-285 / NIST AC-3: accept is deny by default: only submitter keys on GATEWAY_BENCH_SWARM_JOB_KEYS can put
//     work on this gateway's providers, the model must be a model listing of this gateway's own hub, and the order
//     time is this gateway's own sighting, never the submitter's posted_at.
//   - CWE-400 / CWE-770: 64 jobs looked at per round; jobs posted more than 30 days ago or more than 5 minutes in
//     the future are ignored; the queue's own caps per key and in total apply; ids looked at are remembered; one
//     witness record per job and at most 4,000 in all.
//   - A stable key is required (GATEWAY_BENCH_KEY_FILE): a witness from a throw-away key says nothing.
//
// Dependencies: standard library and the repository's own sharepkg and benchnet. No new third-party code.
// =============================================================================
package gateway

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/benchnet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

const (
	benchSwarmJobsPerRound = 64
	benchSwarmJobMaxAge    = 30 * 24 * time.Hour
	benchSwarmJobSkew      = 5 * time.Minute
	benchSwarmKeysMax      = 256
	// benchSwarmWitnessMax caps this gateway's witness records in the network: a runtime holds at most 5,000 records of
	// one key, and the jobs that this gateway offers need room too.
	benchSwarmWitnessMax = 4000
	// benchSwarmReqPrefix starts the request id of a job from the network; its content id follows.
	benchSwarmReqPrefix = "sw-"
)

func (f FabricConfig) benchSwarmWitness() bool {
	return f.BenchSwarm != "" && f.BenchSwarm != "off" && (f.BenchSwarmJobs == "witness" || f.BenchSwarmJobs == "accept")
}
func (f FabricConfig) benchSwarmAccept() bool {
	return f.BenchSwarm != "" && f.BenchSwarm != "off" && f.BenchSwarmJobs == "accept"
}

// benchSwarmKeys parses the setting called name: 64-hex Ed25519 keys of peers, separated by commas.
func benchSwarmKeys(name, raw string) ([]string, error) {
	var out []string
	for _, k := range strings.Split(raw, ",") {
		k = strings.ToLower(strings.TrimSpace(k))
		if k == "" {
			continue
		}
		if !fitHex64Re.MatchString(k) {
			return nil, errors.New(name + " must list 64-hex Ed25519 public keys, comma-separated")
		}
		if !slices.Contains(out, k) {
			out = append(out, k)
		}
	}
	if len(out) > benchSwarmKeysMax {
		return nil, errors.New(name + " lists more than 256 keys")
	}
	return out, nil
}

// validateBenchSwarmJobs is the start-up check of the job settings (fail closed, CWE-20, NIST CM-6).
func (f FabricConfig) validateBenchSwarmJobs() error {
	switch f.BenchSwarmJobs {
	case "", "off":
		return nil
	case "witness", "accept":
	default:
		return errors.New("GATEWAY_BENCH_SWARM_JOBS must be off, witness or accept")
	}
	if f.BenchSwarm == "" || f.BenchSwarm == "off" {
		return errors.New("GATEWAY_BENCH_SWARM_JOBS needs GATEWAY_BENCH_SWARM (export, import or both)")
	}
	if f.BenchKeyFile == "" {
		return errors.New("GATEWAY_BENCH_SWARM_JOBS needs GATEWAY_BENCH_KEY_FILE (witnesses are signed with a lasting key)")
	}
	keys, err := benchSwarmKeys("GATEWAY_BENCH_SWARM_JOB_KEYS", f.BenchSwarmJobKeys)
	if err != nil {
		return err
	}
	if f.BenchSwarmJobs == "accept" {
		// SECURITY: deny by default; without a list anyone on the peer network could put work on this gateway (CWE-285).
		if len(keys) == 0 {
			return errors.New("GATEWAY_BENCH_SWARM_JOBS=accept needs GATEWAY_BENCH_SWARM_JOB_KEYS (whose jobs to run)")
		}
		if f.Hub != "on" {
			return errors.New("GATEWAY_BENCH_SWARM_JOBS=accept needs GATEWAY_HUB=on (only models listed here are run)")
		}
	}
	return nil
}

// benchSwarmJobs reads new job records from the runtime, witnesses them and queues the allowed ones.
func (g *Gateway) benchSwarmJobs(ctx context.Context, c *benchnet.Client, base, tok string, now time.Time) error {
	s, f := g.benchSwarm, g.Cfg.Fabric
	b := g.benchBook()
	if b.down() != nil {
		return errors.New("queue_unavailable")
	}
	allowed, _ := benchSwarmKeys("", f.BenchSwarmJobKeys) // checked at start
	pol := sharepkg.PolicyFromEnv()
	looked := 0
	for page := 0; page < benchSwarmPages && looked < benchSwarmJobsPerRound; page++ {
		s.mu.Lock()
		q := url.Values{"kind": {"job"}, "limit": {strconv.Itoa(benchSwarmPageSize)}}
		if s.jobEpoch != "" {
			q.Set("epoch", s.jobEpoch)
			q.Set("after", strconv.FormatUint(s.jobAfter, 10))
		}
		s.mu.Unlock()
		code, raw, err := s.call(ctx, http.MethodGet, base+"/records?"+q.Encode(), tok, nil, benchSwarmListBytes)
		if err != nil {
			return err
		}
		if code != http.StatusOK {
			return errors.New("list_refused")
		}
		var ans struct {
			Epoch   string `json:"epoch"`
			Next    uint64 `json:"next"`
			Records []struct {
				CID   string `json:"cid"`
				Bytes int    `json:"bytes"`
			} `json:"records"`
		}
		if json.Unmarshal(raw, &ans) != nil || len(ans.Epoch) != 16 || len(ans.Records) > benchSwarmPageSize {
			return errors.New("list_invalid")
		}
		for _, r := range ans.Records {
			if !benchCIDRe.MatchString(r.CID) {
				return errors.New("list_invalid")
			}
			s.mu.Lock()
			known := s.seen[r.CID]
			s.mu.Unlock()
			if known {
				continue
			}
			if looked >= benchSwarmJobsPerRound {
				return nil // the cursor stays, the rest is read next round
			}
			if looked == 0 { // the first new job of this round: which ones did we witness before the last start?
				if err := s.readWitnesses(ctx, c, hex.EncodeToString(b.pub)); err != nil {
					return benchNetErr(ctx, err)
				}
			}
			looked++
			if err := g.benchSwarmJob(ctx, base, tok, r.CID, r.Bytes, pol, allowed, b, now); err != nil {
				return err
			}
			s.mu.Lock()
			if len(s.seen) >= benchSwarmSeenMax {
				s.seen = map[string]bool{}
			}
			s.seen[r.CID] = true
			s.mu.Unlock()
		}
		s.mu.Lock()
		s.jobEpoch, s.jobAfter = ans.Epoch, ans.Next
		s.mu.Unlock()
		if len(ans.Records) == 0 {
			return nil
		}
	}
	return nil
}

// readWitnesses brings s.witnesses up to date: the records of this gateway's key own that the runtime holds.
func (s *benchSwarmRelay) readWitnesses(ctx context.Context, c *benchnet.Client, own string) error {
	return s.witnesses.Read(ctx, c, "witness",
		func(l benchnet.Listed) bool { return l.Signer == "" || l.Signer == own },
		func(raw []byte) (*sharepkg.BenchWitness, error) {
			x, err := sharepkg.VerifyBenchWitness(raw, sharepkg.Policy{})
			if err != nil || x.Key != own {
				return nil, err
			}
			return x, nil
		})
}

// mayWitness says whether this gateway should sign a witness for job: it has none yet, and there is room for one.
func (s *benchSwarmRelay) mayWitness(job string) bool {
	n := 0
	for _, x := range s.witnesses.Recs {
		if x == nil {
			continue
		}
		if x.JobCID == job {
			return false
		}
		n++
	}
	return n < benchSwarmWitnessMax
}

// benchSwarmJob handles one listed job id: fetch, verify, witness, and queue it when it is allowed.
//
// SECURITY: see the file header. An error is returned only for a failing runtime; a job this gateway does not want
// is skipped without one.
func (g *Gateway) benchSwarmJob(ctx context.Context, base, tok, cid string, size int, pol sharepkg.Policy,
	allowed []string, b *benchBook, now time.Time) error {
	s := g.benchSwarm
	if size <= 0 || size > sharepkg.MaxBenchQueueRecord {
		s.count(&s.jobsRefused)
		return nil
	}
	code, raw, err := s.call(ctx, http.MethodGet, base+"/record?cid="+url.QueryEscape(cid), tok, nil, sharepkg.MaxBenchQueueRecord)
	if err != nil {
		if err.Error() == "answer_too_long" {
			s.count(&s.jobsRefused)
			return nil
		}
		return err
	}
	if code != http.StatusOK || sharepkg.CIDOf(raw) != cid {
		s.count(&s.jobsRefused)
		return nil
	}
	job, err := sharepkg.VerifyBenchJob(raw, pol)
	if err != nil {
		s.count(&s.jobsRefused)
		return nil
	}
	if job.Key == hex.EncodeToString(b.pub) {
		return nil // offered by this gateway itself (bench_swarm_offer.go): it is in the queue here already
	}
	posted := time.Unix(job.PostedAt, 0)
	if posted.After(now.Add(benchSwarmJobSkew)) || posted.Before(now.Add(-benchSwarmJobMaxAge)) {
		s.count(&s.jobsRefused) // SECURITY: neither old jobs replayed nor jobs from the future (CWE-294, CWE-400)
		return nil
	}
	// SECURITY: deny by default: only the submitters on the operator's list (CWE-285).
	if g.Cfg.Fabric.benchSwarmAccept() && slices.Contains(allowed, job.Key) {
		// Before the witness: when the queue is not available, the next round does all of this again, and it must not sign
		// another record each time (CWE-770).
		if err := g.benchSwarmQueue(job, raw, b, now); err != nil {
			return err
		}
	}
	// SECURITY: one witness per job, and not more than the cap: a flood of jobs must not use up this gateway's room in
	// the network (CWE-770). Other witnesses still put the job in order.
	if !s.mayWitness(job.CID) {
		return nil
	}
	// Witness: this gateway saw the job now. The job's own signer gains nothing from its own witness (the rule
	// ignores it).
	wit, err := sharepkg.SignRecord(map[string]any{"format": sharepkg.BenchWitnessFormat, "job_cid": job.CID,
		"seen_at": now.UTC().Format("2006-01-02T15:04:05Z")}, b.priv, now.Unix())
	if err != nil {
		return errors.New("witness_sign")
	}
	code, _, err = s.call(ctx, http.MethodPost, base+"/records", tok, wit, 4096)
	if err != nil {
		return err
	}
	if code == http.StatusOK {
		s.count(&s.witnessed)
		if x, err := sharepkg.VerifyBenchWitness(wit, sharepkg.Policy{}); err == nil {
			s.witnesses.Recs[x.CID] = x
		}
	}
	return nil
}

// benchSwarmQueue puts a job of an allowed submitter into this gateway's queue; raw is its record. The error means that
// the queue is not available now; a job that can't be run here is skipped without one.
func (g *Gateway) benchSwarmQueue(job *sharepkg.BenchJob, raw []byte, b *benchBook, now time.Time) error {
	s, h := g.benchSwarm, g.share
	if h == nil {
		return nil
	}
	// SECURITY: only a model this gateway's own hub lists as a model, so its providers know where to get it and the
	// operator's listing rules (licence, size) already applied (CWE-285).
	h.mu.Lock()
	l := h.listings[job.ModelCID]
	runs := l != nil && l.Kind == "model" && job.Shards <= benchMaxShards
	h.mu.Unlock()
	created := false
	if runs {
		needs := benchNeeds{DiskMB: job.DiskMB, RAMMB: job.RAMMB, VRAMMB: job.VRAMMB, Modality: job.Modality}
		// The key id names the submitter's key, so the queue's own cap per key holds for each submitter. The request id
		// is the job id, so the same job is never queued twice. The order time is now: this gateway's own sighting.
		ae := b.locked(func(time.Time) (e *apiErr) {
			_, created, e = b.enqueueLocked(benchPeerKey(job.Key), job.ModelCID, job.Benchmark, job.Tier,
				benchSwarmReqPrefix+job.CID, int(job.Shards), needs, now)
			if e == nil && b.resultsDir != "" {
				e = b.keepRecord(sharepkg.CIDDigest(job.CID), raw) // providers get it with their lease (bench_swarm_parts.go)
			}
			return e
		})
		if ae != nil && ae.status >= 500 {
			return errors.New("queue_unavailable")
		}
		runs = ae == nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !runs {
		s.jobsSkipped++
	} else if created {
		s.jobsQueued++
		// SECURITY: ids and a key prefix only; nothing a peer wrote freely is logged (CWE-117).
		log.Printf("bench swarm relay: queued job %s of key %s", job.CID, job.Key[:16])
	}
	return nil
}
