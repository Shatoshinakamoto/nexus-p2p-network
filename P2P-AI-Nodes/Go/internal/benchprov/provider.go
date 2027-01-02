// Package benchprov is the benchmark provider client (NBS-17; nexus-engine docs/roadmap/NETWORK-BENCHMARK-SCORING-PLAN.md,
// this repo's docs/roadmap/NETWORK-BENCHMARK-SCORING.md). A provider who opts in claims the oldest benchmark shard it
// can run from a gateway's queue (GATEWAY_BENCH, bench_queue.go), runs the operator's benchmark runner in a fresh
// workspace, submits the result digest (and optionally the small signed result record), and deletes the workspace.
//
// Owner rules (2026-12-21): providers keep nothing after a job (the workspace exists only while the job runs and is
// deleted after submit, after a failure, and at the next start after a crash); only peers with enough storage and
// memory take a job (the free disk above a floor and the available RAM are measured before every claim, and the
// shard's stated needs are checked again locally before the runner starts).
//
// Inputs and trust boundaries: the gateway's answers are untrusted (strict decoding, bounded sizes, ids and CIDs
// matched by pattern before they reach a file name, environment variable or argument). The runner is the operator's
// own program, started without a shell (fixed argv, CWE-78), with a minimal environment (CWE-526), its working folder
// set to the workspace, a run timeout and its output capped (CWE-400).
//
// Security controls: API key read from an owner-only file and sent only over https (or http to loopback) (CWE-319,
// CWE-522, CWE-532); workspaces are 0700 folders with random names under the operator's scratch root, removed on every
// path and swept at start (workspace.go; CWE-377, CWE-459); the result file must be a regular file inside the workspace
// (no links, CWE-59); a lost lease (409) stops the runner at once.
//
// Dependencies: Go standard library and golang.org/x/sys (free disk space on each OS).
package benchprov

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/diskfree"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/lendlimits"
)

const (
	maxAnswerBytes = 64 << 10
	maxLeaseBytes  = 4 << 20 // a claim answer: a Hugging Face lease lists up to 10,000 weight files (NBS-41)
	claimPath      = "/v1/bench/claim"
	maxUploadBytes = 1 << 20
	maxRunnerLog   = 1 << 20
	mib            = int64(1) << 20
	submitTries    = 5 // how often a finished result is sent before the shard is given back
)

var (
	jobIDRe    = regexp.MustCompile(`^bj_[0-9a-f]{32}$`)
	cidRe      = regexp.MustCompile(`^(b[a-z2-7]{20,120}|Qm[1-9A-HJ-NP-Za-km-z]{44})$`)
	suiteRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	tokenRe    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	tiers      = map[string]bool{"quick": true, "standard": true, "full": true}
	modalities = map[string]bool{"text": true, "vision": true, "image": true, "video": true, "audio": true,
		"retrieval": true, "omni": true}
)

// Config is one provider's settings. All paths must be absolute.
type Config struct {
	Gateway     string            // https://host[:port] (http only to a loopback address)
	APIKey      string            // read by the caller from an owner-only file; never logged
	ScratchRoot string            // workspaces are created here and deleted after each job
	FloorMB     int64             // free disk kept for the system; never offered to jobs
	RAMMB       int64             // override of available RAM in MiB (0 = measure)
	VRAMMB      int64             // free VRAM offered to jobs in MiB (0 = none)
	Modalities  []string          // what the runner can benchmark
	Runner      []string          // argv of the operator's runner; Runner[0] absolute
	PassEnv     []string          // names of extra environment variables passed to the runner
	RunTimeout  time.Duration     // whole job
	Lend        *lendlimits.Guard // the computer's limits file; nil = none
	Heartbeat   time.Duration     // between heartbeats (below the gateway's lease period)
	Upload      bool              // also send result.json (at most 1 MiB) for the job's owner to download
	KeepDir     string            // opt-in: copy result.json here as <sha256>.json (empty = keep nothing)
	// RunnerOutput also sends what the runner prints to Log (runnerout.go). Off: it can contain test questions.
	RunnerOutput bool
	// LowPriority runs the runner and everything it starts after the computer's other programs (stop_unix.go).
	LowPriority bool
	HTTP        *http.Client
	FreeDisk    func(string) int64 // injectable for tests; nil = the OS reading
	FreeRAM     func() int64       // bytes; nil = unknown unless RAMMB is set
	Log         func(string, ...any)
	// AdvertKey (optional, NBS-16): the provider's result-signing Ed25519 key. When set, a signed capability advert
	// is posted before claiming and the lease must be bound to this key.
	AdvertKey ed25519.PrivateKey
	// NoHF refuses Hugging Face jobs (NBS-41, hf.go): nothing is ever downloaded from huggingface.co.
	NoHF bool

	hf                    *hfClient     // nil = the real huggingface.co; tests swap in a local server
	submitPause           time.Duration // wait after the first failed submit, doubled each time (0 = 5 s)
	keyID                 string        // this provider's API key id, from the gateway (for adverts)
	advertAt              time.Time     // last advert posted
	advertDisk, advertRAM int64         // caps in the last advert
}

// Lease is the gateway's answer to a claim, after validation.
type Lease struct {
	Job      string `json:"job"`
	Shard    int    `json:"shard"`
	Shards   int    `json:"shards"`
	ModelCID string `json:"model_cid"`
	Suite    string `json:"suite"`
	Tier     string `json:"tier"`
	Needs    struct {
		DiskMB   int64  `json:"disk_mb"`
		RAMMB    int64  `json:"ram_mb"`
		VRAMMB   int64  `json:"vram_mb"`
		Modality string `json:"modality"`
	} `json:"needs"`
	Token  string `json:"lease_token"`
	LeaseS int64  `json:"lease_s"`
	Node   string `json:"node_public_key,omitempty"` // NBS-16: the advert key the gateway bound this lease to
	// NBS-18: which slice of the suite to run (a verification re-run runs the items of the shard it checks), and
	// whether the gateway needs the result record itself (verified and calibration jobs).
	ItemShard      *int `json:"item_shard,omitempty"`
	ItemShards     int  `json:"item_shards,omitempty"`
	UploadRequired bool `json:"upload_required,omitempty"`
	// NBS-41: the pinned Hugging Face model behind ModelCID; nil for other jobs (the runner then finds the model).
	HF *HFModel `json:"hf,omitempty"`
	// NBS-36: the signed record of the same job in the benchmark peer network, base64; empty for other jobs (netjob.go).
	NetworkJob string `json:"network_job_b64,omitempty"`

	modelDir string // verified download inside the workspace, set by RunOnce
	packCID  string // the item pack that a job of the peer network names, else empty
}

// items returns the item slice (shard, shards) the runner should run.
func (l *Lease) items() (int, int) {
	if l.ItemShard != nil && l.ItemShards >= 1 {
		return *l.ItemShard, l.ItemShards
	}
	return l.Shard, l.Shards
}

// Outcome says what one RunOnce did.
type Outcome struct {
	Idle      bool   // nothing to claim
	Job       string // job id when a shard was claimed
	Shard     int
	Submitted bool
	Digest    string
	Err       error
}

// Check validates a config (fail closed, NIST CM-6).
func (c *Config) Check() error {
	u, err := url.Parse(c.Gateway)
	if err != nil || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
		return errors.New("gateway must be https://host[:port]")
	}
	if u.Scheme != "https" {
		ip := net.ParseIP(u.Hostname())
		// SECURITY: the API key never crosses a network in clear text (CWE-319).
		if u.Scheme != "http" || (u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback())) {
			return errors.New("gateway must use https (http only to a loopback address)")
		}
	}
	if c.APIKey == "" || strings.ContainsAny(c.APIKey, " \r\n\t") || len(c.APIKey) > 512 {
		return errors.New("API key missing or malformed")
	}
	if !filepath.IsAbs(c.ScratchRoot) || (c.KeepDir != "" && !filepath.IsAbs(c.KeepDir)) {
		return errors.New("scratch and keep folders must be absolute paths")
	}
	if st, err := os.Lstat(c.ScratchRoot); err != nil || !st.IsDir() {
		return errors.New("scratch folder must exist and be a folder (not a link)")
	}
	if len(c.Runner) == 0 || !filepath.IsAbs(c.Runner[0]) {
		return errors.New("runner must be an absolute program path")
	}
	if len(c.Modalities) == 0 {
		return errors.New("at least one modality is needed")
	}
	for _, m := range c.Modalities {
		if !modalities[m] {
			return fmt.Errorf("unknown modality %q", m)
		}
	}
	if err := checkPassEnv(c.PassEnv); err != nil {
		return err
	}
	if err := checkAdvertKey(c.AdvertKey); err != nil {
		return err
	}
	if c.FloorMB < 0 || c.RAMMB < 0 || c.VRAMMB < 0 || c.RunTimeout < time.Minute || c.Heartbeat < time.Second {
		return errors.New("floor, RAM and VRAM must be >= 0; run timeout >= 1 minute; heartbeat >= 1 second")
	}
	return nil
}

// refused is the error for a gateway that says no to `what`, with words where the person can do something about it.
func refused(what string, code int) error {
	hint := map[int]string{
		http.StatusUnauthorized: ": the gateway does not know this API key",
		http.StatusForbidden:    ": this API key may not take part",
		http.StatusNotFound:     ": this gateway has no benchmark queue (GATEWAY_BENCH=on)",
	}[code]
	return fmt.Errorf("%s refused (HTTP %d)%s", what, code, hint)
}

func (c *Config) logf(f string, a ...any) {
	if c.Log != nil {
		c.Log(f, a...)
	}
}

// SignalContext ends on Ctrl+C, SIGTERM and a closed terminal (SIGHUP), so RunOnce stops its download or runner and
// deletes the workspace before the program exits (owner rule: keep nothing; CWE-459).
func SignalContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
}

// caps measures what this host can offer right now (MiB).
func (c *Config) caps() (disk, ram int64) {
	fd := c.FreeDisk
	if fd == nil {
		fd = diskfree.Bytes
	}
	disk = fd(c.ScratchRoot)/mib - max(c.FloorMB, c.Lend.Now().KeepFreeBytes/mib)
	if disk < 0 {
		disk = 0
	}
	ram = c.RAMMB
	if ram == 0 && c.FreeRAM != nil {
		if b := c.FreeRAM(); b > 0 {
			ram = b / mib
		}
	}
	return disk, ram
}

func (c *Config) post(ctx context.Context, path string, body any) (int, []byte, error) {
	return c.do(ctx, http.MethodPost, path, body)
}

// do sends one request with the API key; body nil sends none.
func (c *Config) do(ctx context.Context, method, path string, body any) (int, []byte, error) {
	var rd io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(c.Gateway, "/")+path, rd)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.APIKey)
	req.Header.Set("Content-Type", "application/json")
	hc := c.HTTP
	if hc == nil {
		// SECURITY: no redirects. Go would send the API key along to the same host, also from https to http (CWE-319).
		hc = &http.Client{Timeout: 60 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return 0, nil, errors.New("gateway unreachable") // SECURITY: no URL or key in the message (CWE-532)
	}
	defer resp.Body.Close()
	limit := int64(maxAnswerBytes)
	if path == claimPath {
		limit = maxLeaseBytes
	}
	out, err := io.ReadAll(io.LimitReader(resp.Body, limit)) // SECURITY: bounded answer (CWE-400)
	return resp.StatusCode, out, err
}

// validLease checks every field the provider will use (the gateway is not trusted, CWE-20).
func validLease(l *Lease) bool {
	return jobIDRe.MatchString(l.Job) && l.Shard >= 0 && l.Shards >= 1 && l.Shards <= 256 && l.Shard < l.Shards &&
		cidRe.MatchString(l.ModelCID) && suiteRe.MatchString(l.Suite) && tiers[l.Tier] && tokenRe.MatchString(l.Token) &&
		modalities[l.Needs.Modality] && l.Needs.DiskMB >= 0 && l.Needs.RAMMB >= 0 && l.Needs.VRAMMB >= 0 &&
		(l.ItemShard == nil || (*l.ItemShard >= 0 && l.ItemShards >= 1 && l.ItemShards <= 256 && *l.ItemShard < l.ItemShards))
}

// RunOnce claims at most one shard, runs it and submits. It never leaves a workspace behind.
func (c *Config) RunOnce(ctx context.Context) Outcome {
	if c.Lend.Refuse(lendlimits.Compute) != "" {
		return Outcome{Idle: true} // the owner's limits for the whole computer (DSV-72): ask for nothing now
	}
	disk, ram := c.caps()
	if err := c.advertise(ctx, disk, ram, time.Now()); err != nil {
		return Outcome{Err: err}
	}
	// slots 1: this client runs one shard at a time, so the scheduler never draws it while it is busy (NBS-16).
	code, body, err := c.post(ctx, claimPath, map[string]any{"caps": map[string]any{
		"disk_mb": disk, "ram_mb": ram, "vram_mb": c.VRAMMB, "modalities": c.Modalities, "slots": 1}})
	if err != nil {
		return Outcome{Err: err}
	}
	if code == http.StatusNoContent {
		return Outcome{Idle: true}
	}
	if code != http.StatusOK {
		return Outcome{Err: refused("claim", code)}
	}
	var l Lease
	if json.Unmarshal(body, &l) != nil || !validLease(&l) {
		return Outcome{Err: errors.New("gateway sent a malformed lease")}
	}
	out := Outcome{Job: l.Job, Shard: l.Shard}
	ref := map[string]any{"job": l.Job, "shard": l.Shard, "lease_token": l.Token}
	// Owner rule: only run what fits. Re-check locally; give the shard back at once if it does not.
	hasMod := false
	for _, m := range c.Modalities {
		hasMod = hasMod || m == l.Needs.Modality
	}
	// NBS-16: a lease bound to a node key must be bound to OURS, or the gateway would refuse our signed record.
	wrongNode := c.AdvertKey != nil && l.Node != "" && l.Node != hex.EncodeToString(c.AdvertKey.Public().(ed25519.PublicKey))
	if wrongNode {
		c.release(ref)
		out.Err = errors.New("the lease is bound to another node key; released")
		return out
	}
	if !hasMod || l.Needs.DiskMB > disk || l.Needs.RAMMB > ram || l.Needs.VRAMMB > c.VRAMMB {
		c.release(ref)
		out.Err = errors.New("the shard does not fit this host; released")
		return out
	}
	if l.HF != nil {
		// SECURITY: bind the pinned files to the lease's model CID before any folder or connection is made (NBS-41).
		err := l.HF.check(l.ModelCID)
		if c.NoHF {
			err = errors.New("Hugging Face jobs are off on this provider")
		}
		if err != nil {
			c.refuse(ref) // it will never run here
			out.Err = fmt.Errorf("%v; released", err)
			return out
		}
	}
	place, err := makeWorkspace(c.ScratchRoot)
	if err != nil {
		c.release(ref)
		out.Err = err
		return out
	}
	ws := place.dir
	// SECURITY: the workspace is deleted on every path out of this function (owner rule: keep nothing; CWE-459).
	defer func() {
		if err := place.remove(); err != nil {
			c.logf("bench: could not remove the workspace of job %s; it is removed at the next start", l.Job)
		}
	}()
	c.logf("bench: running job %s shard %d (%s, %s)", l.Job, l.Shard, l.Suite, l.Tier)

	runCtx, stop := context.WithTimeout(ctx, c.RunTimeout)
	defer stop()
	lost, swarm := make(chan struct{}), c.network(&l)
	go c.heartbeats(runCtx, ref, swarm, stop, lost)
	var fetchErr, runErr error
	if l.HF != nil {
		l.modelDir, fetchErr = c.fetchHF(runCtx, ws, &l)
	}
	if fetchErr == nil {
		runErr = c.runRunner(runCtx, ws, &l)
	}
	select {
	case <-lost:
		out.Err = errors.New("lease lost while running (expired, cancelled or taken); nothing submitted")
		return out
	default:
	}
	if fetchErr != nil {
		var never hfNever
		if errors.As(fetchErr, &never) {
			c.refuse(ref) // the model itself is not acceptable; asking this host again changes nothing
		} else {
			c.release(ref) // network trouble or a full disk may pass
		}
		out.Err = fmt.Errorf("model not fetched: %v; shard released", fetchErr)
		return out
	}
	if runErr != nil {
		var ee *exec.ExitError
		if errors.As(runErr, &ee) && ee.ExitCode() == runnerDeclines {
			c.refuse(ref) // the operator's runner says it cannot run this kind of job at all
		} else {
			c.release(ref)
		}
		out.Err = fmt.Errorf("runner failed: %v; shard released", runErr)
		return out
	}
	digest, size, raw, err := readResult(ws)
	if err != nil {
		c.release(ref)
		out.Err = fmt.Errorf("%v; shard released", err)
		return out
	}
	sub := map[string]any{"job": l.Job, "shard": l.Shard, "lease_token": l.Token, "result_sha256": digest,
		"result_bytes": size}
	if (c.Upload || l.UploadRequired) && raw != nil {
		sub["result_b64"] = base64.StdEncoding.EncodeToString(raw)
		if swarm != nil {
			if rec, err := swarm.part(raw, time.Now()); err != nil {
				c.logf("bench: job %s: no statement for the peer network: %v", l.Job, err)
			} else {
				sub["part_b64"] = rec
			}
		}
	}
	if out.Err = c.submit(ctx, sub, ref); out.Err != nil {
		return out
	}
	if c.KeepDir != "" && raw != nil {
		// Opt-in only: the operator chose to keep result records (never the model or the pack).
		_ = os.WriteFile(filepath.Join(c.KeepDir, digest+".json"), raw, 0o600)
	}
	out.Submitted, out.Digest = true, digest
	c.logf("bench: job %s shard %d submitted (%d bytes)", l.Job, l.Shard, size)
	return out
}

// submit sends a finished result and returns nil once the gateway has it. The run may have taken hours, so a network
// failure or a busy gateway (429, 5xx) is tried again while the heartbeats keep the lease. A shard whose result can't
// be handed in is given back at once instead of waiting for the lease to end; when the gateway refused the record
// itself, the same runner would only make it again, so this provider asks not to get the job any more.
func (c *Config) submit(ctx context.Context, sub, ref map[string]any) error {
	wait := c.submitPause
	if wait <= 0 {
		wait = 5 * time.Second
	}
	for try := 1; ; try++ {
		code, _, err := c.post(ctx, "/v1/bench/leases/submit", sub)
		switch {
		case err == nil && code == http.StatusOK:
			return nil
		case err == nil && code == http.StatusConflict:
			// Expired or cancelled; or an earlier try did arrive and only its answer was lost.
			return errors.New("the gateway has closed this lease; the result was late, cancelled or already there")
		case err == nil && code == http.StatusBadRequest && sub["part_b64"] != nil:
			// Perhaps an older gateway behind the same address, which doesn't know the field. The result matters more.
			delete(sub, "part_b64")
			continue
		case err == nil && code < 500 && code != http.StatusTooManyRequests:
			c.refuse(ref)
			return fmt.Errorf("result refused (HTTP %d); shard released", code)
		case try >= submitTries || !pause(ctx, wait):
			c.release(ref)
			return fmt.Errorf("result not delivered after %d tries (last answer: HTTP %d); shard released", try, code)
		}
		wait *= 2
	}
}

// release gives a shard back (at its original place in the queue). It uses its own short deadline so it still goes
// out when the job's context was cancelled (shutdown, timeout).
func (c *Config) release(ref map[string]any) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, _, _ = c.post(ctx, "/v1/bench/leases/release", ref)
}

// runnerDeclines is the runner exit code that means "this host will never run this job" (docs/commands/p2pbench.md).
const runnerDeclines = 3

// refuse gives a shard back and asks the gateway not to offer this job to this provider again, so one job it may not
// run (licence, format, switched off) does not keep it from the rest of the queue. An older gateway does not know the
// field and answers 400; the shard is then released the plain way.
func (c *Config) refuse(ref map[string]any) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	body := map[string]any{"refused": true}
	for k, v := range ref {
		body[k] = v
	}
	if code, _, err := c.post(ctx, "/v1/bench/leases/release", body); err == nil && code == http.StatusBadRequest {
		_, _, _ = c.post(ctx, "/v1/bench/leases/release", ref)
	}
}

// heartbeats keeps the lease alive; a 409 means the lease is gone, so the runner is stopped at once. swarm is the
// shard's side in the peer network or nil. When there is one, the first heartbeat goes out at once: it says that the
// shard is taken.
func (c *Config) heartbeats(ctx context.Context, ref map[string]any, swarm *netRun, stop context.CancelFunc, lost chan struct{}) {
	t := time.NewTicker(c.Heartbeat)
	defer t.Stop()
	for now := swarm != nil; ; now = false {
		if !now {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
		if !c.beat(ctx, ref, swarm) {
			close(lost)
			stop()
			return
		}
	}
}

// runRunner starts the operator's runner without a shell, in the workspace, with a minimal environment.
func (c *Config) runRunner(ctx context.Context, ws string, l *Lease) error {
	cmd := exec.CommandContext(ctx, c.Runner[0], c.Runner[1:]...)
	cmd.Dir = ws
	item, items := l.items()
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + ws, "TMPDIR=" + ws, "TEMP=" + ws, "TMP=" + ws,
		// Where programs keep their own files on Windows. Those must end up in the workspace too (nothing is kept).
		"USERPROFILE=" + ws, "APPDATA=" + ws, "LOCALAPPDATA=" + ws,
		"NEXUS_BENCH_WORKSPACE=" + ws,
		"NEXUS_BENCH_JOB=" + l.Job,
		fmt.Sprintf("NEXUS_BENCH_SHARD=%d", item),
		fmt.Sprintf("NEXUS_BENCH_SHARDS=%d", items),
		"NEXUS_BENCH_MODEL_CID=" + l.ModelCID,
		"NEXUS_BENCH_SUITE=" + l.Suite,
		"NEXUS_BENCH_TIER=" + l.Tier,
	}
	if l.packCID != "" { // checked by sharepkg.ValidCID when the job was verified
		env = append(env, "NEXUS_BENCH_PACK_CID="+l.packCID)
	}
	if l.HF != nil { // values checked by pattern in HFModel.check
		env = append(env, "NEXUS_BENCH_MODEL_DIR="+l.modelDir, "NEXUS_BENCH_HF_REPO="+l.HF.Repo,
			"NEXUS_BENCH_HF_REVISION="+l.HF.Revision)
	}
	for _, n := range c.PassEnv {
		if v, ok := os.LookupEnv(n); ok {
			env = append(env, n+"="+v)
		}
	}
	cmd.Env = env // SECURITY: no inherited secrets such as the provider's API key (CWE-526)
	logf, err := os.OpenFile(filepath.Join(ws, "runner.log"), os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer logf.Close()
	var w io.Writer = &capped{w: logf, left: maxRunnerLog}
	if c.RunnerOutput && c.Log != nil {
		out := &runnerOut{log: c.Log}
		defer out.end() // the last line may have no line break
		w = io.MultiWriter(w, out)
	}
	cmd.Stdout, cmd.Stderr = w, w // one writer for both: exec then never calls it twice at the same time
	cmd.WaitDelay = 5 * time.Second
	// A stopped job, and a job that ended, also end the runner's own children (stop_unix.go, stop_windows.go).
	end, err := startGroup(cmd, c.LowPriority)
	if err == nil {
		defer end()
		err = cmd.Wait()
	}
	if err != nil && !c.RunnerOutput {
		return fmt.Errorf("%w (--runner-output shows what it printed)", err)
	}
	return err
}

// readResult reads <workspace>/result.json: a regular file (no link), hashed in full; its bytes are returned only
// when small enough to upload.
func readResult(ws string) (string, int64, []byte, error) {
	p := filepath.Join(ws, "result.json")
	st, err := os.Lstat(p)
	if err != nil || !st.Mode().IsRegular() || st.Size() < 1 {
		return "", 0, nil, errors.New("the runner wrote no result.json (regular, non-empty file)")
	}
	f, err := os.Open(p)
	if err != nil {
		return "", 0, nil, errors.New("cannot read result.json")
	}
	defer f.Close()
	h := sha256.New()
	var keep bytes.Buffer
	n, err := io.Copy(io.MultiWriter(h, &limitBuf{b: &keep, left: maxUploadBytes}), f)
	if err != nil {
		return "", 0, nil, errors.New("cannot read result.json")
	}
	var raw []byte
	if n <= maxUploadBytes {
		raw = keep.Bytes()
	}
	return hex.EncodeToString(h.Sum(nil)), n, raw, nil
}

type capped struct {
	w    io.Writer
	left int64
}

func (c *capped) Write(p []byte) (int, error) {
	if c.left > 0 {
		k := min(int64(len(p)), c.left)
		_, _ = c.w.Write(p[:k])
		c.left -= k
	}
	return len(p), nil
}

type limitBuf struct {
	b    *bytes.Buffer
	left int64
}

func (l *limitBuf) Write(p []byte) (int, error) {
	if l.left > 0 {
		k := min(int64(len(p)), l.left)
		l.b.Write(p[:k])
		l.left -= k
	}
	return len(p), nil
}
