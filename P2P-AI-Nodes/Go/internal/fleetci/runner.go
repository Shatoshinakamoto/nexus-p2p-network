package fleetci

// runner.go -- the machine that runs the checks: its queue and its jobs. serve.go is its network half.
//
// Purpose: a job arrives as a teleport pack (internal/teleport) of one commit, is unpacked into a folder of its own, waits in
// the queue, runs, and ends in a signed result. The folder of the checkout is removed in every case. The queue is in memory,
// and every change of a job is written to its job.json, so `p2pnode --ci-op list` on this machine shows it.
//
// Inputs / trust boundaries: jobs come from members of the fleet. Being a member lets a device ask for the checks in the
// owner's file, for a commit it brings along, and nothing else. Outputs: jobs/<id>/ (store.go), audit lines.
//
// Security controls: CWE-863 / CWE-613 (the fleet log is read again when a job arrives, right before it starts, and every few
// seconds while it runs; a removed device's jobs end), CWE-284 (unknown checks are refused, deny by default), CWE-770 (jobs
// at once, queue, queue per device, disk before a job is taken), CWE-294 (a pack is used once), CWE-459 (folders are removed,
// also those of a killed run), CWE-362 (one runner per folder), CWE-117 / CWE-532 (audit lines of fixed words, check names of
// the owner's file and short ids), NIST AC-3, AU-2, AU-3, AU-10, SC-5.
//
// Dependencies: Go standard library; internal/fleet, internal/sandbox, internal/teleport.

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/sandbox"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/teleport"
)

// memberEvery is how often the fleet log is asked about the devices with a waiting or running job.
const memberEvery = 5 * time.Second

// Runner is one machine that offers checks. Fill in the fields of the first block, then call Prepare and Serve.
type Runner struct {
	Key    ed25519.PrivateKey
	Fleet  *fleet.Keeper // this machine's own verified copy of the fleet log
	Config *Config
	Dir    string // folder of this runner; made when needed
	Now    func() time.Time
	Audit  func(line string) // one line per decision

	store *Store
	packs *teleport.Log
	self  string

	mu       sync.Mutex
	jobs     map[string]*running // every job that is not over
	queue    []string            // waiting jobs, oldest first
	arriving map[string]int      // jobs on their way in, by device
	active   int
	stopping bool
	work     sync.WaitGroup
}

// running is a job that is not over yet.
type running struct {
	Job
	cancel context.CancelCauseFunc // set while it runs
}

// Prepare checks that this machine can do what the configuration asks for.
//
// Errors: this device is no member of its fleet, a sandbox that does not work here, a program that is missing.
// Security: a sandbox that was chosen and does not work is an error, never a run without it (CWE-636).
func (r *Runner) Prepare() error {
	r.self = hex.EncodeToString(r.Key.Public().(ed25519.PublicKey))
	if _, _, err := teleport.Members(r.Fleet, r.Now(), r.self, ""); err != nil {
		return err
	}
	var err error
	if r.store, err = OpenStore(filepath.Join(r.Dir, "jobs")); err != nil {
		return err
	}
	r.Dir = filepath.Dir(r.store.dir) // the full path, links resolved: the sandbox takes no other
	if r.packs, err = teleport.NewLog(filepath.Join(r.Dir, "packs.json")); err != nil {
		return err
	}
	for _, n := range r.Config.Names() {
		for _, s := range r.Config.Checks[n].Steps {
			if _, err := r.Config.findProgram(s[0]); err != nil {
				return refuse(teleport.RefusedFailed, "check %s: %s", n, err.(*teleport.Refusal).Detail)
			}
		}
	}
	if err := probeSandbox(r.Config, r.Dir); err != nil {
		return err
	}
	r.jobs, r.arriving = map[string]*running{}, map[string]int{}
	return nil
}

func (r *Runner) audit(peer, what string) {
	if r.Audit != nil {
		r.Audit("ci audit: from=" + short(peer) + " " + what)
	}
}

func (r *Runner) stamp() string { return r.Now().UTC().Format(time.RFC3339) }

// recover ends what an earlier run of this runner left: jobs that were waiting or running, and their folders.
func (r *Runner) recover() {
	for _, id := range r.store.ids() {
		var j Job
		err := r.store.get(id, jobFile, &j)
		if err != nil || !j.valid() || j.Job != id { // it never became a job
			endMarked(id)
			_ = removeTree(r.store.at(id))
			continue
		}
		if !Final(j.State) {
			endMarked(id)
			n, sum := logSum(r.store.at(id, logFile))
			r.finish(&running{Job: j}, outcome{state: StateInterrupted, exit: -1, logBytes: n, logSHA256: sum})
		} else if _, err := os.Lstat(r.store.at(id, runFolder)); err == nil {
			_ = removeTree(r.store.at(id, runFolder))
		}
	}
}

// logSum is the size and the SHA-256 of a log that a killed runner left; of nothing, when there is none.
func logSum(name string) (int64, string) {
	h := sha256.New()
	f, err := fleet.OpenOwnerOnly(name)
	if err != nil {
		return 0, shaHex(nil)
	}
	defer f.Close()
	n, err := io.Copy(h, f)
	if err != nil {
		return 0, shaHex(nil)
	}
	return n, hex.EncodeToString(h.Sum(nil))
}

// reserve holds a place for a job of peer that is about to arrive.
//
// Security: CWE-770; the place is taken before a byte of the pack is read, and one device cannot fill the queue alone.
func (r *Runner) reserve(peer string) error {
	free, err := freeDisk(r.store.dir)
	r.mu.Lock()
	defer r.mu.Unlock()
	mine, all := 0, 0
	for _, j := range r.jobs {
		if all++; j.From == peer {
			mine++
		}
	}
	for p, n := range r.arriving {
		if all += n; p == peer {
			mine += n
		}
	}
	switch {
	case r.stopping:
		return refuse(RefusedStopping, "the runner is being switched off")
	case all >= r.Config.Parallel+r.Config.Queue || mine >= r.Config.QueuePerAsker:
		return refuse(RefusedQueueFull, "no place in the queue")
	case err != nil || free < int64(r.Config.MinFreeMB)<<20:
		return refuse(teleport.RefusedFailed, "less disk is free than the configuration wants")
	}
	r.arriving[peer]++
	return nil
}

func (r *Runner) release(peer string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.arriving[peer]--; r.arriving[peer] <= 0 {
		delete(r.arriving, peer)
	}
}

// enqueue takes a job whose checkout is in place. It also gives back the place that was reserved for it.
func (r *Runner) enqueue(j Job) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopping {
		return refuse(RefusedStopping, "the runner is being switched off")
	}
	j.State, j.Queued = StateQueued, r.stamp()
	if err := r.store.put(j.Job, jobFile, j); err != nil {
		return err
	}
	r.jobs[j.Job] = &running{Job: j}
	r.queue = append(r.queue, j.Job)
	r.pump()
	return nil
}

// pump starts waiting jobs as long as there is room. Only with mu held.
func (r *Runner) pump() {
	for r.active < r.Config.Parallel && len(r.queue) > 0 && !r.stopping {
		j := r.jobs[r.queue[0]]
		r.queue = r.queue[1:]
		ctx, cancel := context.WithCancelCause(context.Background())
		j.cancel = cancel
		r.active++
		r.work.Go(func() { r.run(ctx, j) })
	}
	for i, id := range r.queue {
		if j := r.jobs[id]; j.Ahead != i {
			j.Ahead = i
			_ = r.store.put(id, jobFile, j.Job)
		}
	}
}

// run does one job from its start to its end.
func (r *Runner) run(ctx context.Context, j *running) {
	out := outcome{state: StateRefused, exit: -1, logSHA256: shaHex(nil)}
	// SECURITY: CWE-367 / CWE-863; the device may have been removed while its job was waiting.
	if _, _, err := teleport.Members(r.Fleet, r.Now(), r.self, j.From); err == nil {
		r.mu.Lock()
		j.State, j.Ahead, j.Started = StateRunning, 0, r.stamp()
		_ = r.store.put(j.Job.Job, jobFile, j.Job)
		r.mu.Unlock()
		r.audit(j.From, "started check="+j.Check+" job="+j.Job.Job[:8])
		log, lerr := os.OpenFile(r.store.at(j.Job.Job, logFile), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if lerr != nil {
			out.state = StateNotStarted
		} else {
			e := &execution{id: j.Job.Job, folder: r.store.at(j.Job.Job, runFolder), check: r.Config.Checks[j.Check], config: r.Config,
				minFree: int64(r.Config.MinFreeMB) << 20, log: log}
			out = e.execute(ctx)
			_ = log.Close()
			// The job was ended from outside: say why, not only that.
			var why stopped
			if errors.As(context.Cause(ctx), &why) && out.state == StateCanceled {
				out.state = string(why)
			}
		}
	}
	r.finish(j, out)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.active--
	r.pump()
}

// finish removes the folder of a job, signs its result and writes both down.
func (r *Runner) finish(j *running, out outcome) {
	id := j.Job.Job
	if err := removeTree(r.store.at(id, runFolder)); err != nil {
		r.audit(j.From, "folder_left job="+id[:8]) // the next start of the runner tries again
	}
	ended := r.stamp()
	digest := r.Config.digest(j.Check)
	res := &Result{Schema: resultSchema, Ask: j.Ask, CheckDigest: digest, Sandbox: r.Config.Sandbox, System: runtime.GOOS + "/" + runtime.GOARCH,
		State: out.state, Step: out.step, ExitCode: out.exit, Queued: j.Queued, Started: j.Started, Ended: ended,
		LogBytes: out.logBytes, LogSHA256: out.logSHA256, LogTail: out.tail}
	res.sign(r.Key)
	werr := r.store.put(id, resultFile, res)
	r.mu.Lock()
	j.State, j.Ended, j.Ahead = out.state, ended, 0
	// The result is there before the state says that the job is over: whoever follows the job reads it next.
	if err := r.store.put(id, jobFile, j.Job); werr == nil {
		werr = err
	}
	delete(r.jobs, id)
	r.mu.Unlock()
	r.audit(j.From, "ended check="+j.Check+" state="+out.state+" job="+id[:8])
	if werr != nil {
		r.audit(j.From, "result_not_written job="+id[:8])
	}
	r.store.prune()
}

// end ends a job of a device, or of any device when peer is "". It reports whether there was one.
func (r *Runner) end(id, peer, state string) bool {
	r.mu.Lock()
	j := r.jobs[id]
	if j == nil || (peer != "" && j.From != peer) {
		r.mu.Unlock()
		return false
	}
	if j.cancel != nil {
		j.cancel(stopped(state))
		r.mu.Unlock()
		return true
	}
	r.queue = slices.DeleteFunc(r.queue, func(q string) bool { return q == id })
	j.cancel = func(error) {} // no longer in the queue, and never to be started
	r.mu.Unlock()
	r.finish(j, outcome{state: state, exit: -1, logSHA256: shaHex(nil)})
	r.mu.Lock()
	r.pump() // the ones behind it move up
	r.mu.Unlock()
	return true
}

// tend looks after the jobs until ctx ends: wishes to cancel from this machine, and devices that were removed.
func (r *Runner) tend(ctx context.Context) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	asked := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		r.mu.Lock()
		from := map[string]string{}
		for id, j := range r.jobs {
			from[id] = j.From
		}
		r.mu.Unlock()
		for id := range from {
			if _, err := os.Lstat(r.store.at(id, cancelFile)); err == nil {
				_ = os.Remove(r.store.at(id, cancelFile))
				r.audit(r.self, "cancel job="+id[:8])
				r.end(id, "", StateCanceled)
			}
		}
		if time.Since(asked) < memberEvery {
			continue
		}
		asked = time.Now()
		answer := map[string]bool{}
		for id, peer := range from {
			if _, known := answer[peer]; !known {
				_, _, err := teleport.Members(r.Fleet, r.Now(), r.self, peer)
				answer[peer] = err == nil
			}
			if !answer[peer] {
				r.end(id, "", StateRefused)
			}
		}
	}
}

// stop ends every job and waits for the last one. Their results say "interrupted".
func (r *Runner) stop() {
	r.mu.Lock()
	r.stopping = true
	ids := make([]string, 0, len(r.jobs))
	for id := range r.jobs {
		ids = append(ids, id)
	}
	r.mu.Unlock()
	for _, id := range ids {
		r.end(id, "", StateInterrupted)
	}
	r.work.Wait()
}

// view returns a job of peer as it is now, and its result once it is over.
func (r *Runner) view(id, peer string) (Job, *Result, bool) {
	r.mu.Lock()
	if j := r.jobs[id]; j != nil {
		v := j.Job
		r.mu.Unlock()
		return v, nil, v.From == peer
	}
	r.mu.Unlock()
	var j Job
	if !isHex(id, 32) || r.store.get(id, jobFile, &j) != nil || j.Job != id || j.From != peer || !Final(j.State) {
		return Job{}, nil, false
	}
	res := r.store.result(id)
	return j, res, res != nil
}

// probeSandbox refuses a sandbox that does not work on this machine. dir is the resolved folder the jobs will live in.
//
// Security: CWE-636; used by the CI runner and by a lender of boxes (box.go).
func probeSandbox(c *Config, dir string) error {
	switch c.Sandbox {
	case SandboxNative:
		probe := filepath.Join(dir, "probe")
		if err := os.MkdirAll(probe, 0o700); err != nil {
			return refuse(teleport.RefusedFailed, "the folder of the runner cannot be written")
		}
		defer os.RemoveAll(probe)
		if _, err := sandbox.NativeCheck(c.SandboxHelper, probe, c.Read); err != nil {
			return refuse(teleport.RefusedFailed, "the sandbox does not work on this machine: %s", clean(err.Error()))
		}
	case SandboxWrites:
		if sandbox.LandlockABI() < 1 {
			return refuse(teleport.RefusedFailed, "this system has no Landlock, which \"sandbox\": \"writes\" needs")
		}
	}
	return nil
}
