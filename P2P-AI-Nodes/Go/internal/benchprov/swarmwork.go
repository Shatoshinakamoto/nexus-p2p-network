// =============================================================================
// File: internal/benchprov/swarmwork.go
// Purpose: a provider takes benchmark jobs straight from the peer network, with NO gateway (network benchmark
//
//	scoring NBS-36, plan section 8.7). One pass: read the signed records that this machine's own nexus-runtime
//	collected from community peers (package benchnet); say with our key when we first saw each job (witness); work
//	out what is open and for us (swarmplan.go): shards nobody ran, results a draw picked for a second run, and
//	runs that contradict each other; publish a short claim; wait; and only if the claim rule every peer computes
//	names us the winner, run the operator's runner and publish the signed result with a signed statement which
//	shard it is, or which result it checks. The model is a weights file this provider already holds; a job may name
//	the file itself or a catalog package around it (swarmpkg.go).
//
// Inputs / trust boundaries: records from the runtime came from OTHER PEERS and are untrusted until verified here;
//
//	the runtime itself is local (loopback only) and gets the management token; the runner is the operator's program.
//
// Outputs: witness, claim, result and part records posted to the local runtime, which passes them on to peers.
// Security controls:
//   - CWE-345 / CWE-347: every record is verified and its id recomputed before use; a claim counts only when signed by
//     the key it names; the result must be signed by our key, for the job's model and benchmark, and the weights file
//     is hashed again after the run (CWE-367). A check that is no run of the same items with the same settings is
//     not published, so it can't harm an honest result.
//   - CWE-362: no lock and no server: the winner is the pure function sharepkg.BenchClaimWinner over public records.
//     CWE-345 (Sybil): only keys on the operator's admitted list can win; our own key must be on it.
//   - CWE-636: fail closed: not the winner, a need we can't meet, an unknown benchmark, a job from ourselves or any
//     error means the job is not run. A provider whose own runs others contradict stops.
//   - CWE-400 / CWE-770: page, record, claim, witness, job and time caps; one job per pass by default; a job that
//     fails here three times in a day is left to others; GPU jobs are never taken here.
//   - CWE-918: the runtime address is loopback only; no redirects, no proxy. CWE-209: errors carry no URL or token.
//   - CWE-459: the workspace is removed on every path.
//
// Dependencies: sharepkg (record rules), sharestore (file CID); standard library otherwise.
// =============================================================================
package benchprov

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/benchnet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/diskfree"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharestore"
)

const (
	swarmExtraClaims = 4 // claims a pass may sign beyond its number of jobs, for runs that others win
	// A runtime holds at most 5,000 records of one key. Witnesses for other people's models may not use up the room
	// that this provider needs for its results (CWE-770).
	swarmMaxWitness = 2000 // our witnesses in the network beyond which only jobs we could run are witnessed
	swarmOwnWitness = 1000 // more of them for jobs we could run
	swarmNewWitness = 500  // new ones per pass
	swarmMaxFails   = 3    // failed runs of one job within a day after which it is left to others
	swarmMaxPending = 16   // finished runs that wait for the runtime before no new ones are started
)

// errNotComparable: our run of a result to check used other items or settings.
var errNotComparable = errors.New("our run is not the same test as the result to check (other items or settings)")

// SwarmWork is the setting of the gatewayless provider, and what it remembers between passes. All paths must be
// absolute. Not for use from several goroutines at once.
type SwarmWork struct {
	Runtime    string             // http://127.0.0.1:port of this machine's nexus-runtime
	TokenFile  string             // its management token, owner-only
	ModelFile  string             // the weights file this provider offers to benchmark
	Suites     []string           // benchmarks it is willing to run
	Packs      map[string]string  // benchmark -> content id of the only test pack it runs jobs for; none: any pack
	Key        ed25519.PrivateKey // signs witnesses, claims, part records and (through the runner) results
	Admitted   []string           // provider keys whose records count and that may win a claim; must contain our own key
	Witnesses  int                // admitted witnesses a job needs before it is in the queue (1..64)
	MaxStrikes int                // admitted keys contradicted this often are left out (0..1000; 0 = never)
	Reuse      time.Duration      // a score of the same test made at most this long before a job was posted answers it
	Runner     []string
	PassEnv    []string
	RunnerOut  bool // also log what the runner prints (Config.RunnerOutput)
	Scratch    string
	FloorMB    int64
	RAMMB      int64         // memory offered; jobs that need more are skipped
	RunTimeout time.Duration // at most ClaimFor
	ClaimFor   time.Duration // life of our claim, 1 minute to 1 hour
	Settle     time.Duration // wait between our claim and the winner check, so other claims can arrive
	MaxJobs    int           // runs per pass, 1..16
	Log        func(string, ...any)
	Now        func() time.Time   // injectable for tests
	FreeDisk   func(string) int64 // injectable for tests

	net     *swarmNet
	noIndex bool                   // packages could not be looked up in the last pass
	learned map[string]string      // test -> settings of our last run (swarmplan.go)
	fails   map[string][]time.Time // job -> failed runs
	pending []*swarmDone
	again   time.Duration // pause before a record is sent again (0: 3 seconds); shorter in tests
	file    struct {      // the model file as it was hashed last
		cid  string
		size int64
		mod  time.Time
	}
}

// SwarmRun is one published run.
type SwarmRun struct {
	Job       string `json:"job"`
	Shard     int64  `json:"shard"`
	Role      string `json:"role"` // primary, verify (a sample check) or tiebreak
	ResultCID string `json:"result_cid"`
}

// SwarmWorkReport says what one pass did.
type SwarmWorkReport struct {
	Jobs      int               `json:"jobs"`             // verified jobs seen
	Witnessed int               `json:"witnessed"`        // jobs we newly said we saw
	Ran       []string          `json:"ran"`              // job ids we published a run for
	Runs      []SwarmRun        `json:"runs"`             // the same runs with their shard and role
	Lost      []string          `json:"lost"`             // job ids whose open runs other admitted providers hold
	Skipped   map[string]string `json:"skipped"`          // job id -> why we did nothing for it
	Struck    []string          `json:"struck,omitempty"` // admitted keys left out because others contradicted them
	Refused   int               `json:"refused"`          // records that did not verify
}

func (r *SwarmWorkReport) add(run SwarmRun) {
	r.Runs = append(r.Runs, run)
	if !containsStr(r.Ran, run.Job) {
		r.Ran = append(r.Ran, run.Job)
	}
}

// swarmDone is a finished run whose records the runtime does not have yet. They are public records, held in memory
// only; the workspace is gone.
type swarmDone struct {
	task  string // swarmTask.id
	run   SwarmRun
	alone bool     // the result says enough without its part record: the first run of a one-shard job
	recs  [][]byte // still to be published: the result, then its part record
	since time.Time
}

// publish hands the records over. done is true when nothing is left to do: they are published, or (with an error) the
// runtime will never take them.
func (d *swarmDone) publish(ctx context.Context, c *benchnet.Client) (done bool, err error) {
	d.recs, err = c.Send(ctx, d.recs...)
	if errors.Is(err, benchnet.ErrRefused) {
		if d.alone && len(d.recs) == 1 {
			return true, nil // the result is out, only the statement was refused
		}
		return true, err
	}
	return err == nil, err
}

// Check validates the settings (fail closed, NIST CM-6).
func (w *SwarmWork) Check() error {
	if !benchnet.LoopbackOK(w.Runtime) {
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
	for s, cid := range w.Packs {
		if !seen[s] || !sharepkg.ValidCID(cid) {
			return fmt.Errorf("the test pack for %q must be a content id, for a suite that is offered", s)
		}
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
	if w.MaxStrikes < 0 || w.MaxStrikes > 1000 {
		return errors.New("max strikes must be 0 to 1000")
	}
	if w.Reuse < 0 || w.Reuse > 90*24*time.Hour { // results live 90 days in the network
		return errors.New("scores can be reused for 0 to 90 days")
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

// failed says whether the job failed here so often within a day that others should do it.
func (w *SwarmWork) failed(job string) bool {
	day, n := w.now().Add(-24*time.Hour), 0
	for _, t := range w.fails[job] {
		if !t.Before(day) {
			n++
		}
	}
	return n >= swarmMaxFails
}

// modelCID returns the content id of the model file. Unless again is set, a file with the same size and time as when
// it was hashed last is not read again: a pass every minute would otherwise read gigabytes each time.
//
// Security: a file changed with its old time is still noticed, because run hashes it again after every run (CWE-367).
func (w *SwarmWork) modelCID(ctx context.Context, again bool) (string, error) {
	f, err := os.Open(w.ModelFile)
	if err != nil {
		return "", errors.New("cannot read the model file")
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return "", errors.New("cannot read the model file")
	}
	if !again && w.file.cid != "" && st.Size() == w.file.size && st.ModTime().Equal(w.file.mod) {
		return w.file.cid, nil
	}
	cid, _, err := sharestore.FileCID(ctx, f)
	if err != nil {
		return "", errors.New("cannot hash the model file")
	}
	w.file.cid, w.file.size, w.file.mod = cid.String(), st.Size(), st.ModTime()
	return w.file.cid, nil
}

// look reads the network and prepares the plan.
func (w *SwarmWork) look(ctx context.Context, net benchnet.Reader) (*swarmPlanner, error) {
	if err := w.net.Update(ctx, net, true); err != nil {
		return nil, err
	}
	found, err := w.net.lookUp(ctx, net, w.Suites, w.now())
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	// Jobs that name the model file itself need no look-up, so this is no reason to stop. One line per change, so a
	// runtime without a catalog doesn't fill the log (CWE-779).
	if err != nil && !w.noIndex {
		w.logf("swarm-work: packages can't be looked up (%v); jobs that name one are left out", err)
	}
	w.noIndex = err != nil
	if found { // results for these packages were of no use before
		w.net.Results.Again()
		if err := w.net.Update(ctx, net, true); err != nil {
			return nil, err
		}
	}
	free := w.FreeDisk
	if free == nil {
		free = diskfree.Bytes
	}
	p := &swarmPlanner{own: w.own(), key: w.Key, suites: w.Suites, packs: w.Packs, admitted: w.Admitted, witnesses: w.Witnesses,
		ramMB: w.RAMMB, diskMB: free(w.Scratch)/mib - w.FloorMB, reuse: w.Reuse, maxStrikes: w.MaxStrikes,
		settle: w.Settle, now: w.now(), net: w.net, learned: w.learned, failed: w.failed}
	p.prepare()
	// SECURITY: a machine whose results at least two others contradict again and again must not go on (CWE-636).
	if containsStr(p.struck, p.own) {
		return p, fmt.Errorf("other admitted providers contradicted at least %d runs of this provider: check the model file, "+
			"the runner and its settings before you go on (or raise the number of strikes)", w.MaxStrikes)
	}
	return p, nil
}

// Pass does one round. An error means the round could not be done at all; per-job outcomes are in the report.
func (w *SwarmWork) Pass(ctx context.Context) (SwarmWorkReport, error) {
	rep := SwarmWorkReport{Ran: []string{}, Runs: []SwarmRun{}, Lost: []string{}, Skipped: map[string]string{}}
	tok, err := swarmToken(w.TokenFile)
	if err != nil {
		return rep, err
	}
	c, err := benchnet.New(w.Runtime, tok)
	if err != nil {
		return rep, err
	}
	defer c.Close()
	if w.learned == nil {
		w.learned, w.fails = map[string]string{}, map[string][]time.Time{}
	}
	tried := w.deliver(ctx, c, &rep)
	if len(w.pending) >= swarmMaxPending {
		return rep, errors.New("the runtime does not take the records of finished runs; no new run is started")
	}
	model, err := w.modelCID(ctx, false)
	if err != nil {
		return rep, err
	}
	if w.net == nil || w.net.model != model {
		w.net = &swarmNet{model: model}
	}
	set := make(map[string]bool, len(w.Admitted))
	for _, k := range w.Admitted {
		set[k] = true
	}
	net := benchnet.Reader{Client: c, Policy: sharepkg.PolicyFromEnv(), Admits: func(k string) bool { return set[k] },
		// Own results of any model show which settings our runner uses.
		Results: func(r *sharepkg.BenchResult) bool {
			return containsStr(w.Suites, r.Benchmark) && (w.net.runs(r.ModelCID) || r.ProducerKey == w.own())
		}}

	why, lost := map[string]string{}, map[string]bool{}
	var plan swarmPlan
	ran, signed := 0, 0
	for first := true; ctx.Err() == nil; first = false {
		p, err := w.look(ctx, net)
		if err != nil && first {
			return rep, err
		}
		if err != nil {
			w.logf("swarm-work: %v", err)
			break
		}
		if first {
			w.witness(ctx, c, p, &rep)
		}
		rep.Struck = p.struck
		plan = p.plan(min(w.MaxJobs-ran, w.MaxJobs+swarmExtraClaims-signed), tried)
		if len(plan.tasks) == 0 {
			break
		}
		won, n := w.contest(ctx, net, p, plan.tasks, why, lost)
		signed += n
		for i := range plan.tasks {
			tried[plan.tasks[i].id()] = true
		}
		for i := range won {
			if ctx.Err() != nil {
				break
			}
			t := &won[i]
			// The runs before this one took time: another provider may hold it now.
			if i > 0 && !w.renew(ctx, net, p, t) {
				lost[t.job.CID] = true
				continue
			}
			if w.work(ctx, c, p, t, why, &rep) {
				ran++
			}
		}
		if ran >= w.MaxJobs || signed >= w.MaxJobs+swarmExtraClaims {
			break
		}
	}
	for _, j := range w.net.Jobs.Recs {
		if j != nil {
			rep.Jobs++
		}
	}
	rep.Refused = w.net.Refused()
	for cid, reason := range plan.skipped {
		rep.Skipped[cid] = reason
	}
	for cid, reason := range why {
		rep.Skipped[cid] = reason
	}
	for _, cid := range plan.lost {
		lost[cid] = true
	}
	for cid := range lost {
		if !containsStr(rep.Ran, cid) {
			rep.Lost = append(rep.Lost, cid)
			delete(rep.Skipped, cid)
		}
	}
	slices.Sort(rep.Lost)
	return rep, nil
}

// deliver hands over the records of finished runs that the runtime did not take in an earlier pass. It returns the
// ids of these runs, which must not be done again.
func (w *SwarmWork) deliver(ctx context.Context, c *benchnet.Client, rep *SwarmWorkReport) map[string]bool {
	tried := map[string]bool{}
	var keep []*swarmDone
	for _, d := range w.pending {
		tried[d.task] = true
		var done bool
		err := errors.New("the runtime takes no records")
		if len(keep) == 0 { // one failure says enough about this pass
			done, err = d.publish(ctx, c)
		}
		switch {
		case done && err == nil:
			rep.add(d.run)
		case done || w.now().Sub(d.since) > 24*time.Hour:
			w.logf("swarm-work: the run for job %s, shard %d is lost: %v", d.run.Job, d.run.Shard, err)
		default:
			keep = append(keep, d)
		}
	}
	w.pending = keep
	return tried
}

// witness says with our key when we first saw each job: this is what orders the queue without a server. Jobs this
// provider could run come first.
//
// Security: never for our own job (CWE-345). The number of our witnesses in the network is capped, so a flood of jobs
// can't use up the room for our results (CWE-770).
func (w *SwarmWork) witness(ctx context.Context, c *benchnet.Client, p *swarmPlanner, rep *SwarmWorkReport) {
	mine, saw := 0, map[string]bool{}
	for _, x := range w.net.Witnesses.Recs {
		if x != nil && x.Key == p.own {
			mine++
			saw[x.JobCID] = true
		}
	}
	type seen struct {
		job  *sharepkg.BenchJob
		ours bool
	}
	var todo []seen
	for _, j := range w.net.Jobs.Recs {
		if j == nil || saw[j.CID] || j.Key == p.own {
			continue
		}
		ours := p.mine(j)
		if ours && !p.state(j).Complete && p.answered(j) {
			continue // it needs no place in the queue
		}
		todo = append(todo, seen{j, ours})
	}
	slices.SortFunc(todo, func(a, b seen) int {
		if a.ours != b.ours {
			if a.ours {
				return -1
			}
			return 1
		}
		return cmp.Compare(a.job.CID, b.job.CID)
	})
	now := p.now
	for _, t := range todo {
		limit := swarmMaxWitness
		if t.ours {
			limit += swarmOwnWitness
		}
		if mine >= limit || rep.Witnessed >= swarmNewWitness {
			return
		}
		raw, err := sharepkg.SignRecord(map[string]any{"format": sharepkg.BenchWitnessFormat, "job_cid": t.job.CID,
			"seen_at": benchnet.Stamp(now)}, w.Key, now.Unix())
		if err != nil {
			continue
		}
		if _, err := c.Send(ctx, raw); err != nil {
			w.logf("swarm-work: witness not published: %v", err)
			return
		}
		if x, err := sharepkg.VerifyBenchWitness(raw, sharepkg.Policy{}); err == nil {
			w.net.Witnesses.Recs[x.CID] = x
			p.wits[x.JobCID] = append(p.wits[x.JobCID], x)
			mine++
			rep.Witnessed++
		}
	}
}

// claim signs and publishes a claim for t.
func (w *SwarmWork) claim(ctx context.Context, c *benchnet.Client, t *swarmTask) error {
	now := w.now()
	o := map[string]any{"format": sharepkg.BenchClaimFormat, "job_cid": t.job.CID, "shard": t.shard, "role": t.role,
		"node_key": w.own(), "claimed_at": benchnet.Stamp(now), "expires_at": benchnet.Stamp(now.Add(w.ClaimFor))}
	if t.target != "" {
		o["result_cid"] = t.target
	}
	if t.ticket != "" {
		o["ticket"] = t.ticket
	}
	raw, err := sharepkg.SignRecord(o, w.Key, now.Unix())
	if err != nil {
		return err
	}
	_, err = c.Send(ctx, raw)
	return err
}

// held returns when our newest live claim for t was made and when it ends (seconds since 1970), or zeros.
func (p *swarmPlanner) held(t *swarmTask, now time.Time) (at, until int64) {
	for _, c := range p.claims[t.job.CID] {
		// SECURITY: signed by us, not only naming us (CWE-345).
		if c.Key == p.own && c.NodeKey == p.own && c.Shard == t.shard && c.Role == t.role && c.ResultCID == t.target &&
			c.ClaimedAt <= now.Unix() && c.ExpiresAt > until && c.ExpiresAt > now.Unix() {
			at, until = c.ClaimedAt, c.ExpiresAt
		}
	}
	return at, until
}

// wins asks the shared rule (sharepkg.BenchClaimWinner, the same answer as nexus-bench decentral.rs claim_winner)
// whether t is ours, from the claims the runtime holds now.
func (w *SwarmWork) wins(ctx context.Context, net benchnet.Reader, p *swarmPlanner) (func(t *swarmTask) bool, error) {
	if err := w.net.UpdateClaims(ctx, net); err != nil {
		return nil, err
	}
	p.setClaims()
	return func(t *swarmTask) bool {
		win := sharepkg.BenchClaimWinner(p.claims[t.job.CID], t.query(p.trusted, w.now()))
		return win != nil && win.NodeKey == p.own
	}, nil
}

// contest claims the tasks, gives other providers' claims time to arrive and returns the tasks that this provider won
// and the number of claims it signed.
//
// No new claim is signed when our own live claim still covers a whole run: a provider that passes a job every minute
// must not fill the network with claims (CWE-770).
//
// Security: claims that do not verify are ignored (CWE-347); only admitted keys count and the job's submitter never
// does (CWE-345); the winner is decided after the settle time, from what the runtime holds then (CWE-362).
func (w *SwarmWork) contest(ctx context.Context, net benchnet.Reader, p *swarmPlanner, tasks []swarmTask,
	why map[string]string, lost map[string]bool) ([]swarmTask, int) {
	signed, wait := 0, false
	var claimed []swarmTask
	for i := range tasks {
		t, now := &tasks[i], w.now()
		at, until := p.held(t, now)
		if until >= now.Add(w.RunTimeout+w.Settle).Unix() {
			wait = wait || now.Unix()-at <= int64(w.Settle/time.Second)
		} else if err := w.claim(ctx, net.Client, t); err != nil {
			why[t.job.CID] = "claim_failed"
			w.logf("swarm-work: claim for %s failed: %v", t.job.CID, err)
			continue
		} else {
			signed, wait = signed+1, true
		}
		claimed = append(claimed, *t)
	}
	if wait && !pause(ctx, w.Settle) {
		return nil, signed
	}
	wins, err := w.wins(ctx, net, p)
	if err != nil {
		w.logf("swarm-work: %v", err)
		return nil, signed
	}
	var won []swarmTask
	for i := range claimed {
		if wins(&claimed[i]) {
			won = append(won, claimed[i])
		} else {
			lost[claimed[i].job.CID] = true
		}
	}
	return won, signed
}

// renew makes sure that t is still ours and that our claim covers another whole run.
func (w *SwarmWork) renew(ctx context.Context, net benchnet.Reader, p *swarmPlanner, t *swarmTask) bool {
	wins, err := w.wins(ctx, net, p)
	if err != nil || !wins(t) {
		return false
	}
	now := w.now()
	if _, until := p.held(t, now); until < now.Add(w.RunTimeout).Unix() {
		return w.claim(ctx, net.Client, t) == nil
	}
	return true
}

// work runs t and publishes its records. It says whether a run was done, published or not.
func (w *SwarmWork) work(ctx context.Context, c *benchnet.Client, p *swarmPlanner, t *swarmTask, why map[string]string,
	rep *SwarmWorkReport) bool {
	d, err := w.run(ctx, p, t)
	switch {
	case err != nil && ctx.Err() != nil:
		return false // the program is being stopped; that is no failure of the job
	case errors.Is(err, errNotComparable):
		why[t.job.CID] = "not_comparable"
	case err != nil:
		why[t.job.CID] = "run_failed"
		w.fails[t.job.CID] = append(w.fails[t.job.CID], w.now())
	}
	if err != nil {
		w.logf("swarm-work: job %s, shard %d: %v", t.job.CID, t.shard, err)
		return false
	}
	// A finished run is not thrown away because the program is being stopped or the runtime starts again.
	out, stop := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer stop()
	done := false
	again := cmp.Or(w.again, 3*time.Second)
	for i := 0; !done && i < 3 && pause(out, time.Duration(i)*again); i++ {
		done, err = d.publish(out, c)
	}
	switch {
	case done && err == nil:
		rep.add(d.run)
		return true
	case done: // the runtime will never take it
		why[t.job.CID] = "run_failed"
		w.fails[t.job.CID] = append(w.fails[t.job.CID], w.now())
	default:
		why[t.job.CID] = "not_published_yet"
		w.pending = append(w.pending, d)
	}
	w.logf("swarm-work: job %s, shard %d: %v", t.job.CID, t.shard, err)
	return true
}

// run executes the runner for t and returns the signed result with the statement which shard it is or what it checks.
//
// The runner is not told that its run is a check.
func (w *SwarmWork) run(ctx context.Context, p *swarmPlanner, t *swarmTask) (*swarmDone, error) {
	place, err := makeWorkspace(w.Scratch)
	if err != nil {
		return nil, err
	}
	defer place.remove() // SECURITY: on every path (CWE-459)
	ws := place.dir
	j := t.job
	id := sha256.Sum256([]byte(j.CID))
	run, stop := context.WithTimeout(ctx, w.RunTimeout)
	defer stop()
	w.logf("swarm-work: running %s for job %s, shard %d of %d (%s)", j.Benchmark, j.CID, t.shard, j.Shards, t.role)
	c := &Config{Runner: w.Runner, PassEnv: w.PassEnv, RunnerOutput: w.RunnerOut, Log: w.Log}
	lease := &Lease{Job: "bj_" + hex.EncodeToString(id[:16]), Shard: int(t.shard), Shards: int(j.Shards),
		ModelCID: j.ModelCID, Suite: j.Benchmark, Tier: j.Tier, packCID: j.PackCID}
	if err := c.runRunner(run, ws, lease); err != nil {
		return nil, fmt.Errorf("runner failed (%v)", err)
	}
	_, _, raw, err := readResult(ws)
	if err != nil {
		return nil, err
	}
	r, err := shardResult(raw, j, w.own())
	if err != nil {
		return nil, err
	}
	w.learned[swarmTest(j)] = r.Settings()
	if t.target != "" {
		// SECURITY: a run of other items or with other settings is no evidence against a result (CWE-345).
		target := p.index.Result(t.target)
		made, ok1 := sharepkg.BenchUnix(r.CreatedAt)
		checked, ok2 := int64(0), false
		if target != nil {
			checked, ok2 = sharepkg.BenchUnix(target.CreatedAt)
		}
		if !ok1 || !ok2 || made+int64(swarmSkew/time.Second) < checked || !sharepkg.BenchSameTest(target, r) {
			return nil, errNotComparable
		}
	}
	// SECURITY: a model swapped during the run must not get the other one's score (CWE-367).
	if again, err := w.modelCID(ctx, true); err != nil || again != p.net.model {
		return nil, errors.New("the model file changed during the run")
	}
	d := &swarmDone{task: t.id(), recs: [][]byte{raw}, since: w.now(), alone: j.Shards == 1 && t.role == "primary",
		run: SwarmRun{Job: j.CID, Shard: t.shard, Role: t.role, ResultCID: sharepkg.CIDOf(raw)}}
	// SECURITY: one result filed for two shards would void both. A runner that hands over an old file does that
	// (CWE-345).
	if w.net.Results.Recs[d.run.ResultCID] != nil {
		return nil, errors.New("the runner handed over a result that is published already")
	}
	w.net.Results.Recs[d.run.ResultCID] = r
	if p.net.NoParts {
		return d, nil // an older runtime; the plan offers only first runs of one-shard jobs then
	}
	o := map[string]any{"format": sharepkg.BenchPartFormat, "job_cid": j.CID, "shard": t.shard, "role": t.role,
		"result_cid": d.run.ResultCID, "created_at": benchnet.Stamp(d.since)}
	if t.target != "" {
		o["checks"] = t.target
	}
	if t.ticket != "" {
		o["ticket"] = t.ticket
	}
	part, err := sharepkg.SignRecord(o, w.Key, d.since.Unix())
	if err != nil {
		return nil, fmt.Errorf("cannot sign the part record (%v)", err)
	}
	d.recs = append(d.recs, part)
	return d, nil
}

// pause waits; false when the context ended first.
func pause(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func containsStr(l []string, s string) bool { return slices.Contains(l, s) }
