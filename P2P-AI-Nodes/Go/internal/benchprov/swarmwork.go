// =============================================================================
// File: internal/benchprov/swarmwork.go
// Purpose: a provider takes benchmark jobs straight from the peer network, with NO gateway (network benchmark
//
//	scoring NBS-36, plan section 8.7). One pass: read the signed jobs, witnesses, claims and results that this
//	machine's own nexus-runtime collected from community peers; say with our key when we first saw each job
//	(witness); for the first job in queue order that we can run, publish a short claim; wait; and only if the
//	claim rule every peer computes names us the winner, run the operator's runner and publish the signed result.
//	This first part runs jobs for a model whose weights file this provider already holds, and jobs of one shard.
//
// Inputs / trust boundaries: records from the runtime came from OTHER PEERS and are untrusted until verified here;
//
//	the runtime itself is local (loopback only) and gets the management token; the runner is the operator's program.
//
// Outputs: witness, claim and result records posted to the local runtime, which passes them on to peers.
// Security controls:
//   - CWE-345 / CWE-347: every record is verified (signature, canonical form, field rules) and its id recomputed
//     before use; a claim counts only when signed by the key it names; the result must be signed by our key, for the
//     job's model and benchmark, and the weights file is hashed again after the run (CWE-367).
//   - CWE-362: no lock and no server: the winner is the pure function sharepkg.BenchClaimWinner over public records.
//     CWE-345 (Sybil): only keys on the operator's admitted list can win; our own key must be on it.
//   - CWE-636: fail closed: not the winner, a need we can't meet, an unknown benchmark, a job from ourselves, a
//     sharded job or any error means the job is not run.
//   - CWE-400 / CWE-770: page, record, job and time caps; one job per pass by default; GPU jobs are never taken here.
//   - CWE-918: the runtime address is loopback only; no redirects, no proxy. CWE-209: errors carry no URL or token.
//   - CWE-459: the workspace is removed on every path.
//
// Dependencies: sharepkg (record rules), sharestore (file CID); standard library otherwise.
// =============================================================================
package benchprov

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/diskfree"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharestore"
)

const (
	swarmGetPath   = "/v1/nexus/swarm/bench/record"
	swarmPageSize  = 200
	swarmMaxPages  = 25 // 5,000 records of one kind per pass
	swarmJobMaxAge = 30 * 24 * time.Hour
	swarmSkew      = 5 * time.Minute
)

// SwarmWork is the setting of the gatewayless provider. All paths must be absolute.
type SwarmWork struct {
	Runtime    string             // http://127.0.0.1:port of this machine's nexus-runtime
	TokenFile  string             // its management token, owner-only
	ModelFile  string             // the weights file this provider offers to benchmark
	Suites     []string           // benchmarks it is willing to run
	Key        ed25519.PrivateKey // signs witnesses, claims and (through the runner) results
	Admitted   []string           // provider keys that may win a claim; must contain our own key
	Witnesses  int                // witnesses a job needs before it is in the queue (1..64)
	Runner     []string
	PassEnv    []string
	Scratch    string
	FloorMB    int64
	RAMMB      int64         // memory offered; jobs that need more are skipped
	RunTimeout time.Duration // at most ClaimFor
	ClaimFor   time.Duration // life of our claim, 1 minute to 1 hour
	Settle     time.Duration // wait between our claim and the winner check, so other claims can arrive
	MaxJobs    int           // jobs run per pass, 1..16
	Log        func(string, ...any)
	Now        func() time.Time   // injectable for tests
	FreeDisk   func(string) int64 // injectable for tests
}

// SwarmWorkReport says what one pass did.
type SwarmWorkReport struct {
	Jobs      int               `json:"jobs"`      // verified jobs seen
	Witnessed int               `json:"witnessed"` // jobs we newly said we saw
	Ran       []string          `json:"ran"`       // job ids we ran and published a result for
	Lost      []string          `json:"lost"`      // job ids another admitted provider won
	Skipped   map[string]string `json:"skipped"`   // job id -> why we did not consider it
	Refused   int               `json:"refused"`   // records that did not verify
}

// Check validates the settings (fail closed, NIST CM-6).
func (w *SwarmWork) Check() error {
	if !SwarmRuntimeOK(w.Runtime) {
		return errors.New("the runtime address must be http(s)://127.0.0.1:<port>")
	}
	for _, p := range []string{w.TokenFile, w.ModelFile, w.Scratch} {
		if !filepath.IsAbs(p) {
			return errors.New("token file, model file and scratch must be absolute paths")
		}
	}
	if st, err := os.Lstat(w.Scratch); err != nil || !st.IsDir() {
		return errors.New("the scratch folder must exist (not a link)")
	}
	if st, err := os.Stat(w.ModelFile); err != nil || !st.Mode().IsRegular() {
		return errors.New("the model file must be a regular file")
	}
	if len(w.Runner) == 0 || !filepath.IsAbs(w.Runner[0]) {
		return errors.New("runner must be an absolute program path")
	}
	if len(w.Suites) < 1 || len(w.Suites) > 32 {
		return errors.New("name 1 to 32 suites")
	}
	seen := map[string]bool{}
	for _, s := range w.Suites {
		if _, known := sharepkg.BenchKnown(s); !known || !suiteRe.MatchString(s) || seen[s] {
			return fmt.Errorf("unknown or repeated suite %q", s)
		}
		seen[s] = true
	}
	if err := checkPassEnv(w.PassEnv); err != nil {
		return err
	}
	if len(w.Key) != ed25519.PrivateKeySize {
		return errors.New("a benchmark key is needed")
	}
	// SECURITY: without an admitted list anyone could mint keys until one wins every job (CWE-345).
	own, mine := w.own(), false
	if len(w.Admitted) < 1 || len(w.Admitted) > 1024 {
		return errors.New("name 1 to 1024 admitted provider keys")
	}
	for _, k := range w.Admitted {
		if len(k) != 64 || strings.ToLower(k) != k {
			return errors.New("admitted keys are 64 lowercase hex characters")
		}
		if _, err := hex.DecodeString(k); err != nil {
			return errors.New("admitted keys are 64 lowercase hex characters")
		}
		mine = mine || k == own
	}
	if !mine {
		return errors.New("the admitted list must contain this provider's own key")
	}
	if w.Witnesses < 1 || w.Witnesses > 64 {
		return errors.New("witnesses must be 1 to 64")
	}
	if w.ClaimFor < time.Minute || w.ClaimFor > sharepkg.BenchMaxClaimSecs*time.Second {
		return errors.New("the claim must last 1 minute to 1 hour")
	}
	// SECURITY: a run that outlives its claim would overlap the next winner's run (CWE-362).
	if w.RunTimeout < time.Minute || w.RunTimeout+w.Settle > w.ClaimFor {
		return errors.New("run timeout (>= 1 minute) plus settle time must fit inside the claim")
	}
	if w.Settle < 0 || w.FloorMB < 0 || w.RAMMB < 0 || w.MaxJobs < 1 || w.MaxJobs > 16 {
		return errors.New("settle, floor and memory >= 0; 1 to 16 jobs per pass")
	}
	return nil
}

func (w *SwarmWork) own() string { return hex.EncodeToString(w.Key.Public().(ed25519.PublicKey)) }

func (w *SwarmWork) logf(f string, a ...any) {
	if w.Log != nil {
		w.Log(f, a...)
	}
}

func (w *SwarmWork) now() time.Time {
	if w.Now != nil {
		return w.Now()
	}
	return time.Now()
}

// swarmClient talks to the local runtime.
type swarmClient struct {
	c    *http.Client
	base string
	tok  string
}

// get returns the body of a GET (at most max bytes) and the status code.
func (s *swarmClient) get(ctx context.Context, pathAndQuery string, max int64) ([]byte, int, error) {
	ctx, cancel := context.WithTimeout(ctx, swarmCallTime)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.base+pathAndQuery, nil)
	if err != nil {
		return nil, 0, errors.New("cannot build the request")
	}
	req.Header.Set("Authorization", "Bearer "+s.tok)
	res, err := s.c.Do(req)
	if err != nil {
		return nil, 0, errors.New("cannot reach the runtime") // SECURITY: no URL or token in the text (CWE-209)
	}
	defer res.Body.Close()
	// SECURITY: bounded read; one byte more than allowed shows an oversized answer (CWE-400).
	b, err := io.ReadAll(io.LimitReader(res.Body, max+1))
	if err != nil || int64(len(b)) > max {
		return nil, res.StatusCode, errors.New("the runtime's answer is too long")
	}
	return b, res.StatusCode, nil
}

// records returns the bytes of every held record of one kind whose id matches its content.
func (s *swarmClient) records(ctx context.Context, kind string) ([][]byte, error) {
	var out [][]byte
	after, epoch := int64(0), ""
	for page := 0; page < swarmMaxPages; page++ {
		q := fmt.Sprintf("%s?kind=%s&limit=%d&after=%d", swarmPath, kind, swarmPageSize, after)
		if epoch != "" {
			q += "&epoch=" + url.QueryEscape(epoch)
		}
		body, code, err := s.get(ctx, q, 1<<20)
		if err != nil {
			return nil, err
		}
		switch code {
		case http.StatusOK:
		case http.StatusUnauthorized, http.StatusForbidden:
			return nil, errors.New("the runtime refused the token")
		case http.StatusConflict:
			return nil, errors.New("the runtime does not share benchmark records (nexus-runtime swarm set share_bench on)")
		default:
			return nil, errors.New("the runtime could not list records")
		}
		var list struct {
			Epoch   string `json:"epoch"`
			Next    int64  `json:"next"`
			Records []struct {
				CID string `json:"cid"`
			} `json:"records"`
		}
		if json.Unmarshal(body, &list) != nil || len(list.Records) > swarmPageSize {
			return nil, errors.New("the runtime's list is malformed")
		}
		for _, r := range list.Records {
			if !sharepkg.ValidCID(r.CID) {
				continue
			}
			raw, code, err := s.get(ctx, swarmGetPath+"?cid="+url.QueryEscape(r.CID), swarmMaxRecord)
			// SECURITY: the bytes must hash to the id that was listed (CWE-345).
			if err == nil && code == http.StatusOK && sharepkg.CIDOf(raw) == r.CID {
				out = append(out, raw)
			}
		}
		if len(list.Records) < swarmPageSize || list.Next <= after {
			break
		}
		after, epoch = list.Next, list.Epoch
	}
	return out, nil
}

func (s *swarmClient) post(ctx context.Context, raw []byte) error {
	code, err := swarmPost(ctx, s.c, s.base+swarmPath, s.tok, raw)
	if err != nil {
		return err
	}
	if code != http.StatusOK {
		return fmt.Errorf("the runtime refused a record (HTTP %d)", code)
	}
	return nil
}

func swarmStamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }

// swarmOrderTime is the time a job takes its place in the queue: the k-th earliest sighting among witnesses from
// distinct keys other than the submitter, never earlier than the job's own time. ok is false until k exist.
//
// Security: one key (the submitter included) can't move a job ahead; the same rule as Rust `order_time` (CWE-345).
func swarmOrderTime(j *sharepkg.BenchJob, wits []*sharepkg.BenchWitness, k int) (int64, bool) {
	first := map[string]int64{}
	for _, x := range wits {
		if x.JobCID != j.CID || x.Key == j.Key {
			continue
		}
		if t, seen := first[x.Key]; !seen || x.SeenAt < t {
			first[x.Key] = x.SeenAt
		}
	}
	if len(first) < k {
		return 0, false
	}
	ts := make([]int64, 0, len(first))
	for _, t := range first {
		ts = append(ts, t)
	}
	sort.Slice(ts, func(a, b int) bool { return ts[a] < ts[b] })
	if ts[k-1] < j.PostedAt {
		return j.PostedAt, true
	}
	return ts[k-1], true
}

// Pass does one round. An error means the round could not be done at all; per-job outcomes are in the report.
func (w *SwarmWork) Pass(ctx context.Context) (SwarmWorkReport, error) {
	rep := SwarmWorkReport{Skipped: map[string]string{}}
	tok, err := swarmToken(w.TokenFile)
	if err != nil {
		return rep, err
	}
	s := &swarmClient{base: strings.TrimRight(w.Runtime, "/"), tok: tok,
		c: &http.Client{Timeout: swarmCallTime, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	pol, own, now := sharepkg.PolicyFromEnv(), w.own(), w.now()

	rawJobs, err := s.records(ctx, "job")
	if err != nil {
		return rep, err
	}
	var jobs []*sharepkg.BenchJob
	for _, raw := range rawJobs {
		if j, err := sharepkg.VerifyBenchJob(raw, pol); err == nil {
			jobs = append(jobs, j)
		} else {
			rep.Refused++
		}
	}
	rep.Jobs = len(jobs)
	if len(jobs) == 0 {
		return rep, nil
	}
	rawWits, err := s.records(ctx, "witness")
	if err != nil {
		return rep, err
	}
	var wits []*sharepkg.BenchWitness
	saw := map[string]bool{} // jobs we already witnessed
	for _, raw := range rawWits {
		x, err := sharepkg.VerifyBenchWitness(raw, pol)
		if err != nil {
			rep.Refused++
			continue
		}
		wits = append(wits, x)
		saw[x.JobCID] = saw[x.JobCID] || x.Key == own
	}
	// Say when we first saw each job: this is what orders the queue without a server.
	for _, j := range jobs {
		if saw[j.CID] || j.Key == own {
			continue
		}
		raw, err := sharepkg.SignRecord(map[string]any{"format": sharepkg.BenchWitnessFormat, "job_cid": j.CID,
			"seen_at": swarmStamp(now)}, w.Key, now.Unix())
		if err != nil || s.post(ctx, raw) != nil {
			continue
		}
		if x, err := sharepkg.VerifyBenchWitness(raw, pol); err == nil {
			wits = append(wits, x)
			rep.Witnessed++
		}
	}

	f, err := os.Open(w.ModelFile)
	if err != nil {
		return rep, errors.New("cannot read the model file")
	}
	cid, _, err := sharestore.FileCID(ctx, f)
	f.Close()
	if err != nil {
		return rep, errors.New("cannot hash the model file")
	}
	model := cid.String()

	rawResults, err := s.records(ctx, "result")
	if err != nil {
		return rep, err
	}
	type done struct{ at int64 }
	finished := map[string][]done{} // model + "\n" + benchmark -> results by admitted keys
	for _, raw := range rawResults {
		r, err := sharepkg.VerifyBenchResult(raw, pol)
		if err != nil {
			rep.Refused++
			continue
		}
		if t, ok := sharepkg.BenchUnix(r.CreatedAt); ok && containsStr(w.Admitted, r.ProducerKey) {
			k := r.ModelCID + "\n" + r.Benchmark
			finished[k] = append(finished[k], done{t})
		}
	}

	free := w.FreeDisk
	if free == nil {
		free = diskfree.Bytes
	}
	type cand struct {
		j  *sharepkg.BenchJob
		at int64
	}
	var queue []cand
	for _, j := range jobs {
		why := ""
		at, ordered := swarmOrderTime(j, wits, w.Witnesses)
		switch {
		case j.Key == own:
			why = "own_job" // SECURITY: the submitter never runs its own job (CWE-345)
		case j.ModelCID != model:
			why = "other_model"
		case !containsStr(w.Suites, j.Benchmark):
			why = "suite_not_offered"
		case j.Shards != 1:
			why = "sharded"
		case j.PostedAt > now.Add(swarmSkew).Unix() || now.Unix()-j.PostedAt > int64(swarmJobMaxAge/time.Second):
			why = "bad_age"
		case j.VRAMMB > 0 || j.Modality != "text":
			why = "needs_gpu_or_other_modality" // GPU work needs the person's yes; not taken here
		case w.RAMMB > 0 && j.RAMMB > w.RAMMB:
			why = "needs_more_memory"
		case free(w.Scratch)/mib < j.DiskMB+w.FloorMB:
			why = "needs_more_disk"
		case !ordered:
			why = "waiting_for_witnesses"
		}
		for _, d := range finished[j.ModelCID+"\n"+j.Benchmark] {
			if why == "" && d.at >= j.PostedAt-int64(swarmSkew/time.Second) {
				why = "already_done"
			}
		}
		if why != "" {
			rep.Skipped[j.CID] = why
			continue
		}
		queue = append(queue, cand{j, at})
	}
	// Queue order: order time, then id, so every peer walks the same line.
	sort.Slice(queue, func(a, b int) bool {
		if queue[a].at != queue[b].at {
			return queue[a].at < queue[b].at
		}
		return queue[a].j.CID < queue[b].j.CID
	})

	for _, c := range queue {
		if len(rep.Ran) >= w.MaxJobs || ctx.Err() != nil {
			break
		}
		won, err := w.claim(ctx, s, c.j, pol)
		if err != nil {
			rep.Skipped[c.j.CID] = "claim_failed"
			w.logf("swarm-work: claim for %s failed: %v", c.j.CID, err)
			continue
		}
		if !won {
			rep.Lost = append(rep.Lost, c.j.CID)
			continue
		}
		if err := w.run(ctx, s, c.j, model); err != nil {
			rep.Skipped[c.j.CID] = "run_failed"
			w.logf("swarm-work: job %s: %v", c.j.CID, err)
			continue
		}
		rep.Ran = append(rep.Ran, c.j.CID)
	}
	return rep, nil
}

// claim says whether this provider may run the job now. It reads the claims the network holds, signs a claim of
// its own only when that can still change the outcome, waits the settle time and asks the shared rule
// (sharepkg.BenchClaimWinner, the same answer as nexus-bench decentral.rs claim_winner) who won.
//
// No new claim is signed when an admitted provider with a better rank already holds a live claim (we cannot win),
// or when our own live claim still covers a whole run: a provider that passes a job every minute must not fill the
// network with claims (CWE-770).
// SECURITY: claims that do not verify are ignored (CWE-347); only admitted keys count and the job's submitter never
// does (CWE-345); the winner is decided after the settle time, from what the runtime holds then (CWE-362).
func (w *SwarmWork) claim(ctx context.Context, s *swarmClient, j *sharepkg.BenchJob, pol sharepkg.Policy) (bool, error) {
	own := w.own()
	winner := func() (*sharepkg.BenchClaim, bool, error) { // current winner; whether our live claim covers a run
		rawClaims, err := s.records(ctx, "claim")
		if err != nil {
			return nil, false, err
		}
		now := w.now()
		var claims []*sharepkg.BenchClaim
		covered := false
		for _, r := range rawClaims {
			c, err := sharepkg.VerifyBenchClaim(r, pol)
			if err != nil {
				continue
			}
			claims = append(claims, c)
			if c.JobCID == j.CID && c.Shard == 0 && c.Role == "primary" && c.NodeKey == own && c.Key == own && // SECURITY: signed by us, not only naming us

				c.ClaimedAt <= now.Unix() && c.ExpiresAt >= now.Add(w.RunTimeout+w.Settle).Unix() {
				covered = true
			}
		}
		return sharepkg.BenchClaimWinner(claims, sharepkg.BenchClaimQuery{JobCID: j.CID, Role: "primary",
			Now: now.Unix(), Exclude: []string{j.Key}, Admitted: w.Admitted}), covered, nil
	}
	win, covered, err := winner()
	if err != nil {
		return false, err
	}
	if win != nil && win.NodeKey != own &&
		sharepkg.BenchClaimRank(j.CID, 0, "primary", win.NodeKey) < sharepkg.BenchClaimRank(j.CID, 0, "primary", own) {
		return false, nil // a better-ranked provider holds it; our claim could not change that
	}
	if !covered {
		now := w.now()
		raw, err := sharepkg.SignRecord(map[string]any{"format": sharepkg.BenchClaimFormat, "job_cid": j.CID,
			"shard": int64(0), "role": "primary", "node_key": own, "claimed_at": swarmStamp(now),
			"expires_at": swarmStamp(now.Add(w.ClaimFor))}, w.Key, now.Unix())
		if err != nil {
			return false, err
		}
		if err := s.post(ctx, raw); err != nil {
			return false, err
		}
	}
	select { // give other providers' claims time to arrive
	case <-ctx.Done():
		return false, ctx.Err()
	case <-time.After(w.Settle):
	}
	if win, _, err = winner(); err != nil {
		return false, err
	}
	return win != nil && win.NodeKey == own, nil
}

// run executes the runner for the job and publishes the signed result.
func (w *SwarmWork) run(ctx context.Context, s *swarmClient, j *sharepkg.BenchJob, model string) error {
	ws, err := makeWorkspace(w.Scratch)
	if err != nil {
		return err
	}
	defer os.RemoveAll(ws) // SECURITY: on every path (CWE-459)
	id := sha256.Sum256([]byte(j.CID))
	run, stop := context.WithTimeout(ctx, w.RunTimeout)
	defer stop()
	w.logf("swarm-work: running %s for job %s", j.Benchmark, j.CID)
	c := &Config{Runner: w.Runner, PassEnv: w.PassEnv}
	lease := &Lease{Job: "bj_" + hex.EncodeToString(id[:16]), Shards: 1, ModelCID: j.ModelCID, Suite: j.Benchmark, Tier: j.Tier}
	if err := c.runRunner(run, ws, lease); err != nil {
		return fmt.Errorf("runner failed (%v)", err)
	}
	_, _, raw, err := readResult(ws)
	if err != nil {
		return err
	}
	r, err := sharepkg.VerifyBenchResult(raw, sharepkg.Policy{})
	switch {
	case err != nil:
		return fmt.Errorf("the result was refused (%v)", err)
	case r.ProducerKey != w.own():
		return errors.New("the result is signed with another key")
	case r.ModelCID != j.ModelCID || r.Benchmark != j.Benchmark:
		return errors.New("the result is for another model or benchmark")
	}
	// SECURITY: a model swapped during the run must not get the other one's score (CWE-367).
	f, err := os.Open(w.ModelFile)
	if err != nil {
		return errors.New("cannot read the model file")
	}
	again, _, err := sharestore.FileCID(ctx, f)
	f.Close()
	if err != nil || again.String() != model {
		return errors.New("the model file changed during the run")
	}
	return s.post(ctx, raw)
}

func containsStr(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
