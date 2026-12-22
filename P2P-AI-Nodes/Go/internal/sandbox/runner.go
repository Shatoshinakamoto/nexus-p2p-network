package sandbox

// runner.go -- runs a validated Job and records its evidence.
//
// Flow for one job (one at a time per runner):
//  1. create a fresh workspace directory (0700) under the work root;
//  2. write the input files (O_EXCL|O_NOFOLLOW; nothing untrusted has run yet, so no race);
//  3. run each step with execve (no shell), a cleared environment, its own process group, a
//     timeout, stdin from /dev/null and stdout/stderr capped at Limits.MaxOutputBytes;
//  4. kill every process the job left behind (the whole PID namespace when the runner is PID 1);
//  5. zip the "collect" paths (regular files only, never following a symlink) and hash the zip;
//  6. delete the workspace.
//
// Security: the code being run is hostile by assumption. The controls here are defence in depth
// on top of the container (docs/features/sandbox-runner.md section 3): CWE-78 (no shell),
// CWE-400/CWE-770 (timeouts, output and artifact caps), CWE-22/CWE-59 (workspace-relative paths,
// no symlink following on collection), CWE-404 (no process survives its job), CWE-532 (no
// runner environment is inherited by job processes).

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Version is the runner version reported in evidence and info.
const Version = "0.4.0"

// DefaultPath is the fixed PATH job steps run with (argv[0] is looked up here).
const DefaultPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

// StepResult is the evidence for one step.
type StepResult struct {
	Index       int      `json:"index"`
	Argv        []string `json:"argv"`
	Cwd         string   `json:"cwd"`
	ExitCode    int      `json:"exit_code"` // -1 when the process did not exit normally
	Signal      string   `json:"signal,omitempty"`
	TimedOut    bool     `json:"timed_out"`
	StartError  string   `json:"start_error,omitempty"` // e.g. "not_found"
	DurationMS  int64    `json:"duration_ms"`
	Stdout      string   `json:"stdout"`
	Stderr      string   `json:"stderr"`
	StdoutBytes int64    `json:"stdout_bytes"` // total produced, including what was cut
	StderrBytes int64    `json:"stderr_bytes"`
	Truncated   bool     `json:"truncated"`
}

// ArtifactFile describes one file inside the archive: its workspace-relative path, its size and
// the SHA-256 of its content. It is the {path, sha256, bytes} file-reference shape that workspace
// sync uses too, so a run's outputs can feed a workspace commit directly. The gateway checks every
// entry against the archive itself (runs.go runArtifact).
type ArtifactFile struct {
	Path   string `json:"path"`
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}

// Artifact is the zip of the collected outputs.
type Artifact struct {
	Name      string         `json:"name"`
	Bytes     int64          `json:"bytes"`
	SHA256    string         `json:"sha256"`
	Files     []ArtifactFile `json:"files"`   // sorted by path, one entry per zip member
	Skipped   int            `json:"skipped"` // symlinks, devices, missing paths, or over the limits
	Truncated bool           `json:"truncated"`
	Zip       []byte         `json:"-"`
}

// Evidence is what a job produced. Status: succeeded | failed | timed_out | cancelled.
type Evidence struct {
	JobID         string       `json:"job_id"`
	RunnerVersion string       `json:"runner_version"`
	Status        string       `json:"status"`
	StartedAt     string       `json:"started_at"`
	DurationMS    int64        `json:"duration_ms"`
	Steps         []StepResult `json:"steps"`
	Artifact      *Artifact    `json:"artifact,omitempty"`
	// Workspace describes the project-copy snapshot the steps ran on (run_job.workspace), as
	// the runner received it; nil for a job without one.
	Workspace *WorkspaceSnapshot `json:"workspace,omitempty"`
}

// Runner runs jobs. The zero value is not usable; use NewRunner.
type Runner struct {
	Limits   Limits
	WorkRoot string
	Path     string
	// KillAll, when true, kills every other process in the PID namespace after each job (Linux), or
	// every other process of the runner's own account (Windows, sys_windows.go). Only safe (and only
	// enabled by cmd/p2psandbox) when the runner is PID 1 of its own container, or runs as a
	// dedicated Windows account.
	KillAll bool
	// JobProcs and JobMemoryMB are the per-step limits of the Windows job helper (confine_windows.go):
	// processes in the step's job object and their committed memory in MB (0 = no memory limit).
	// Unused on Linux, where rlimits inherited from the runner bound each job (sys_linux.go Harden).
	JobProcs, JobMemoryMB int
	// ConfineExe, when set, is the absolute path of the runner binary, and every job command is
	// started through its Landlock helper mode (confine.go, confine_linux.go): writes only inside
	// the job's workspace. Empty means no confinement (tests, or P2P_SANDBOX_CONFINE=off).
	ConfineExe string
	// ConfineABI is the kernel's Landlock ABI when ConfineExe is set (reported in info).
	ConfineABI int
	// CodexHelper, when set (Windows, P2P_SANDBOX_BACKEND=codex-elevated), is the absolute path of
	// p2p-winbox-codex.exe; every step then runs through it as Codex's offline sandbox account
	// (codex.go, codex_windows.go, ADR-036). ConfineExe must be set too (the step helper is the
	// runner binary in its CodexArgv0 mode).
	CodexHelper string
	// CodexHome and CodexProfile are the runner's own %LOCALAPPDATA% and %USERPROFILE% (absolute
	// paths), handed to p2p-winbox-codex.exe for every step. A step's environment points both into
	// the job's workspace, but the helper keeps its one-time setup under %LOCALAPPDATA%\P2P-AI\
	// winbox-codex (else: setup_required), and the Codex library treats %USERPROFILE% as the user's
	// protected profile (else: the workspace itself is treated as the profile and the sandbox account
	// cannot enter it, CreateProcessWithLogonW error 267). Only the helper process sees them.
	CodexHome    string
	CodexProfile string
	// HelperLog is the runner's own log file (P2P_SANDBOX_LOG_FILE), or empty when it logs to stderr. The
	// step helper of the backends above writes there what the helper program says about a step that failed
	// (codex.go logHelperDetail), because that text can name local folders and must not reach the job's
	// result. Empty: the text is dropped and only the stable error code is left.
	HelperLog string
	// ShmDir, when set, is emptied after every job and session (clearShm): the one place outside
	// its workspace a confined job may write (/dev/shm). cmd/p2psandbox sets it when it is PID 1,
	// so every job process is gone by then.
	ShmDir string
	// NativeBox, when set (Linux, P2P_SANDBOX_BACKEND=linux-native), is the absolute path of the
	// p2p-nativebox helper; every step then runs through `p2p-nativebox exec` (native.go, ADR-057)
	// and ConfineExe is the same path. NativeReads are the read roots passed to it.
	NativeBox   string
	NativeReads []string
	// NativeBackend names the helper's backend for the info record: BackendLinuxNative (default, empty)
	// or BackendCodexLinux (p2p-codexbox-linux, ADR-039 M11, codex_linux.go). NativeExtra are options
	// the runner's own configuration puts in front of every helper command line (codex-linux:
	// --accept-unfixed-bwrap when the owner accepted a distribution bubblewrap older than 0.12.0).
	NativeBackend string
	NativeExtra   []string
	// Subreaper, when true (native backend, the runner is not PID 1), makes reap kill every
	// descendant process left after a job: the runner is the child subreaper, so orphans of a job
	// stay below it (sys_linux.go).
	Subreaper bool
	mu        sync.Mutex
	busy      bool
	// The running job, so a gateway-signed cancel_run can stop it (server.go). Guarded by mu.
	curJob    string
	curCancel context.CancelFunc
	cancelled bool
	// early holds job ids whose cancel_run arrived before the job started (the node forwards
	// run_job and cancel_run concurrently, so a cancel can overtake its job). Such a job does not
	// run. Bounded to maxEarlyCancels entries of earlyCancelTTL each (CWE-770). Guarded by mu.
	early map[string]time.Time
	// sess is the open process session (session.go), which holds the runner (busy) until it
	// closes; ended remembers why the last few sessions closed, so a late session_op gets a
	// clear answer. Both guarded by mu.
	sess  *Session
	ended map[string]string
}

// maxEarlyCancels and earlyCancelTTL bound the memory of cancels for jobs that had not started.
// The TTL is longer than a command envelope's 60 s life, so a run_job that overtook nothing can
// no longer arrive once its cancel is forgotten.
const (
	maxEarlyCancels = 64
	earlyCancelTTL  = 2 * time.Minute
)

// ErrBusy means a job is already running; the runner runs one at a time.
var ErrBusy = errors.New("sandbox busy")

// NewRunner returns a runner whose workspaces live under workRoot (created 0700 if missing).
func NewRunner(workRoot string, lim Limits) (*Runner, error) {
	if !filepath.IsAbs(workRoot) {
		return nil, fmt.Errorf("work root must be absolute")
	}
	if err := os.MkdirAll(workRoot, 0o700); err != nil {
		return nil, fmt.Errorf("work root: %w", err)
	}
	return &Runner{Limits: lim, WorkRoot: workRoot, Path: DefaultPath}, nil
}

// capWriter keeps the first max bytes written and counts the rest.
type capWriter struct {
	max   int
	buf   bytes.Buffer
	total int64
}

func (w *capWriter) Write(p []byte) (int, error) {
	w.total += int64(len(p))
	if room := w.max - w.buf.Len(); room > 0 {
		if len(p) > room {
			w.buf.Write(p[:room])
		} else {
			w.buf.Write(p)
		}
	}
	return len(p), nil // never block or fail the child: excess output is counted and dropped
}

// TryAcquire marks the runner busy; false when a job is already running.
func (r *Runner) TryAcquire() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.busy {
		return false
	}
	r.busy = true
	return true
}

// Release ends the busy state set by TryAcquire.
func (r *Runner) Release() {
	r.mu.Lock()
	r.busy = false
	r.mu.Unlock()
}

// Cancel stops the running job if its id is jobID: every step's process group is killed, the
// remaining steps are skipped and the evidence says "cancelled". It reports whether a job was
// stopped. SECURITY: only the server's verified, gateway-signed cancel_run reaches this, and it
// can stop only the job it names (CWE-284).
//
// A cancel for a job that is not running is remembered for earlyCancelTTL, so the job does not
// run if its run_job arrives after the cancel; for a job that already ended this is harmless,
// because the gateway never reuses a job id.
func (r *Runner) Cancel(jobID string) bool {
	r.mu.Lock()
	if s := r.sess; s != nil && jobID != "" && s.id == jobID {
		// A cancel_run for an open session closes it (the gateway ended the run it belongs to).
		r.mu.Unlock()
		s.close("cancelled", true)
		return true
	}
	defer r.mu.Unlock()
	if jobID == "" {
		return false
	}
	if r.curJob != jobID || r.curCancel == nil {
		r.rememberEarlyLocked(jobID, time.Now())
		return false
	}
	r.cancelled = true
	r.curCancel()
	return true
}

// rememberEarlyLocked records an early cancel, dropping expired entries and, when still full, the
// oldest one. Caller holds r.mu.
func (r *Runner) rememberEarlyLocked(jobID string, now time.Time) {
	if r.early == nil {
		r.early = map[string]time.Time{}
	}
	oldest, oldestAt := "", now
	for id, at := range r.early {
		if now.Sub(at) > earlyCancelTTL {
			delete(r.early, id)
		} else if at.Before(oldestAt) || oldest == "" {
			oldest, oldestAt = id, at
		}
	}
	if len(r.early) >= maxEarlyCancels {
		delete(r.early, oldest)
	}
	r.early[jobID] = now
}

// takeEarlyLocked reports (and forgets) whether jobID was cancelled before it started. Caller
// holds r.mu.
func (r *Runner) takeEarlyLocked(jobID string, now time.Time) bool {
	at, ok := r.early[jobID]
	if !ok {
		return false
	}
	delete(r.early, jobID)
	return now.Sub(at) <= earlyCancelTTL
}

func (r *Runner) wasCancelled() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.cancelled
}

// Run executes job. The caller must hold the runner (TryAcquire). ctx cancels the whole job.
func (r *Runner) Run(ctx context.Context, job *Job) (*Evidence, error) {
	start := time.Now()
	ev := &Evidence{JobID: job.JobID, RunnerVersion: Version, Status: "succeeded",
		StartedAt: start.UTC().Format(time.RFC3339), Steps: []StepResult{}, Workspace: job.Snapshot}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(job.WallS)*time.Second)
	defer cancel()
	r.mu.Lock()
	early := r.takeEarlyLocked(job.JobID, start)
	r.curJob, r.curCancel, r.cancelled = job.JobID, cancel, early
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		r.curJob, r.curCancel = "", nil
		r.mu.Unlock()
	}()
	if early {
		// The gateway cancelled this job before it arrived: run nothing.
		ev.Status = "cancelled"
		ev.DurationMS = time.Since(start).Milliseconds()
		return ev, nil
	}

	// SECURITY: a fresh, unpredictable, owner-only workspace per job (CWE-377, CWE-379).
	ws, err := os.MkdirTemp(r.WorkRoot, "job-")
	if err != nil {
		return nil, fmt.Errorf("workspace: %w", err)
	}
	defer func() { _ = os.RemoveAll(ws) }()
	if err := os.Chmod(ws, 0o700); err != nil {
		return nil, fmt.Errorf("workspace: %w", err)
	}
	// SECURITY: on Windows the empty workspace gets the low integrity label first, so it is the only place a
	// low-integrity job can write (sys_windows.go); a no-op elsewhere. Fails closed.
	if err := prepareWorkspace(ws); err != nil {
		return nil, fmt.Errorf("workspace: %w", err)
	}
	if err := os.Mkdir(filepath.Join(ws, ".tmp"), 0o700); err != nil {
		return nil, fmt.Errorf("workspace: %w", err)
	}
	if err := writeFiles(ws, job.Files); err != nil {
		return nil, err
	}
	env := r.environ(ws, job.Env)
	for i, s := range job.Steps {
		res := r.runStep(ctx, ws, env, i, s)
		ev.Steps = append(ev.Steps, res)
		switch {
		case res.TimedOut:
			ev.Status = "timed_out"
		case res.ExitCode != 0 && ev.Status == "succeeded":
			ev.Status = "failed"
		}
		if ctx.Err() != nil {
			ev.Status = "timed_out"
			if r.wasCancelled() {
				ev.Status = "cancelled"
			}
			break
		}
		if res.ExitCode != 0 && job.StopOnFailure {
			break
		}
	}
	// SECURITY: nothing the job started may outlive it (CWE-404): no background process can
	// change the workspace while it is collected, or interfere with the next job.
	r.reap()
	r.clearShm()
	if len(job.Collect) > 0 {
		art, err := collect(ws, job.JobID, job.Collect, r.Limits)
		if err != nil {
			return nil, err
		}
		ev.Artifact = art
	}
	ev.DurationMS = time.Since(start).Milliseconds()
	return ev, nil
}

// environ builds the job's environment from scratch: nothing of the runner's own environment is
// inherited (CWE-526), and the job cannot move HOME, TMPDIR or PATH (spec.go reservedEnv). PATH stays
// the first entry (resolveCommand reads it there). platformEnv adds what the platform needs (on
// Windows SystemRoot, TEMP, USERPROFILE and the like, sys_windows.go), and platformReservedEnv drops
// a job entry that would override one of them; on Windows names are case-insensitive, so "Path" or
// "systemroot" from a job are dropped too.
func (r *Runner) environ(ws string, extra map[string]string) []string {
	env := []string{"PATH=" + r.Path, "HOME=" + ws, "TMPDIR=" + filepath.Join(ws, ".tmp"),
		"LANG=C.UTF-8", "LC_ALL=C.UTF-8", "P2P_SANDBOX=1"}
	env = append(env, platformEnv(ws)...)
	keys := make([]string, 0, len(extra))
	for k := range extra {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		// SECURITY: a job cannot replace the fixed entries above (CWE-454).
		if platformReservedEnv(k) {
			continue
		}
		env = append(env, k+"="+extra[k])
	}
	return env
}

// writeFiles creates the input files. Called before any job process runs, so the directory
// tree cannot change underneath it; O_EXCL|O_NOFOLLOW still refuses anything unexpected (CWE-59).
func writeFiles(ws string, files []File) error {
	for _, f := range files {
		p := filepath.Join(ws, filepath.FromSlash(f.Path))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return fmt.Errorf("%w: cannot create a directory for files[].name", ErrInvalid)
		}
		fh, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL|oNoFollow, 0o600)
		if err != nil {
			return fmt.Errorf("%w: cannot create files[].name", ErrInvalid)
		}
		_, werr := fh.Write(f.Data)
		cerr := fh.Close()
		if werr != nil || cerr != nil {
			return fmt.Errorf("writing input file: %w", errors.Join(werr, cerr))
		}
	}
	return nil
}

func (r *Runner) runStep(ctx context.Context, ws string, env []string, i int, s Step) StepResult {
	res := StepResult{Index: i, Argv: s.Argv, Cwd: s.Cwd, ExitCode: -1}
	start := time.Now()
	defer func() { res.DurationMS = time.Since(start).Milliseconds() }()
	bin, dir, startErr := resolveCommand(ws, env, s)
	if startErr != "" {
		res.StartError = startErr
		return res
	}
	sctx, cancel := context.WithTimeout(ctx, time.Duration(s.TimeoutS)*time.Second)
	defer cancel()
	// SECURITY: through the confinement helper when on, so the step can write only in ws.
	cmd := r.jobCommand(ws, bin, s.Argv, env)
	cmd.Dir = dir
	cmd.Stdin = nil // /dev/null
	out, errw := &capWriter{max: r.Limits.MaxOutputBytes}, &capWriter{max: r.Limits.MaxOutputBytes}
	cmd.Stdout, cmd.Stderr = out, errw
	// A daemonised grandchild that keeps the pipes open must not hold Wait forever (CWE-400).
	cmd.WaitDelay = 2 * time.Second
	setProcAttrs(cmd)
	if err := cmd.Start(); err != nil {
		res.StartError = "cannot_start"
		return res
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var werr error
	select {
	case werr = <-done:
	case <-sctx.Done():
		res.TimedOut = true
		killGroup(cmd)
		werr = <-done
	}
	// A step that ends while children still hold its pipes would block Wait forever; the
	// process group is always killed, so the pipes close.
	killGroup(cmd)
	res.Stdout, res.Stderr = out.buf.String(), errw.buf.String()
	res.StdoutBytes, res.StderrBytes = out.total, errw.total
	res.Truncated = out.total > int64(out.buf.Len()) || errw.total > int64(errw.buf.Len())
	if res.TimedOut {
		return res
	}
	var ee *exec.ExitError
	switch {
	case werr == nil:
		res.ExitCode = 0
	case errors.As(werr, &ee):
		if st, ok := ee.Sys().(syscall.WaitStatus); ok && st.Signaled() {
			res.Signal = st.Signal().String()
		} else {
			res.ExitCode = ee.ExitCode()
		}
	}
	return res
}

// resolveCommand returns the binary and directory for s in workspace ws, or a fixed start error
// ("cwd_not_a_directory", "not_found"). env[0] is the PATH entry (environ builds it first).
//
// SECURITY: the job may have replaced the cwd with a symlink earlier: it is refused rather than
// run somewhere outside the workspace (CWE-59). argv[0] is resolved on the fixed PATH, or used as
// given when it contains a slash (a workspace script such as "./run.sh"); no shell is involved
// (CWE-78).
func resolveCommand(ws string, env []string, s Step) (bin, dir, startErr string) {
	dir = ws
	if s.Cwd != "" {
		dir = filepath.Join(ws, filepath.FromSlash(s.Cwd))
		if fi, err := os.Lstat(dir); err != nil || !fi.IsDir() {
			return "", "", "cwd_not_a_directory"
		}
	}
	bin = s.Argv[0]
	if !hasPathSeparator(bin) {
		found, err := lookPath(bin, strings.TrimPrefix(env[0], "PATH="))
		if err != nil {
			return "", "", "not_found"
		}
		bin = found
	} else if !filepath.IsAbs(bin) {
		bin = filepath.Join(dir, bin)
	}
	return bin, dir, ""
}

// lookPath finds name in the directories of path (exec.LookPath would use the runner's PATH). On Windows it
// also tries name.exe and name.com (lookCandidates, isExecutable in sys_windows.go).
func lookPath(name, path string) (string, error) {
	for _, d := range filepath.SplitList(path) {
		for _, c := range lookCandidates(name) {
			p := filepath.Join(d, c)
			if fi, err := os.Stat(p); err == nil && isExecutable(fi, c) {
				return p, nil
			}
		}
	}
	return "", exec.ErrNotFound
}

// collect zips the requested paths. Runs after every job process is gone (Run calls reap
// first), so the tree is stable. Only regular files are taken; symlinks are never followed,
// including in parent directories (CWE-59, CWE-22). Bounded by MaxArtifact and MaxArtifactN.
func collect(ws, jobID string, paths []string, lim Limits) (*Artifact, error) {
	art := &Artifact{Name: jobID + ".zip", Files: []ArtifactFile{}}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	var total int64
	seen := map[string]bool{}
	add := func(rel string, full string, fi fs.FileInfo) error {
		if seen[rel] {
			return nil
		}
		if !fi.Mode().IsRegular() {
			art.Skipped++
			return nil
		}
		if len(art.Files) >= lim.MaxArtifactN || total+fi.Size() > lim.MaxArtifact {
			art.Skipped++
			art.Truncated = true
			return nil
		}
		// SECURITY: O_NOFOLLOW and a size bound on the open handle (CWE-59, CWE-770).
		fh, err := os.OpenFile(full, os.O_RDONLY|oNoFollow, 0)
		if err != nil {
			art.Skipped++
			return nil
		}
		defer fh.Close()
		hdr := &zip.FileHeader{Name: rel, Method: zip.Deflate}
		hdr.SetMode(0o644)
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			return err
		}
		// The digest is of exactly the bytes written into the zip, so the entry describes the
		// archive's content even if the file changed size since Lstat.
		h := sha256.New()
		n, err := io.Copy(io.MultiWriter(w, h), io.LimitReader(fh, lim.MaxArtifact-total))
		if err != nil {
			return err
		}
		total += n
		seen[rel] = true
		art.Files = append(art.Files, ArtifactFile{Path: rel, Bytes: n, SHA256: hex.EncodeToString(h.Sum(nil))})
		return nil
	}
	for _, c := range paths {
		full, ok := safeJoin(ws, c)
		if !ok {
			art.Skipped++
			continue
		}
		fi, err := os.Lstat(full)
		if err != nil {
			art.Skipped++
			continue
		}
		if !fi.IsDir() {
			name := c
			if name == "" {
				name = filepath.Base(full)
			}
			if err := add(name, full, fi); err != nil {
				return nil, err
			}
			continue
		}
		// WalkDir never follows symlinks: a symlink is reported as an entry and not descended.
		err = filepath.WalkDir(full, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil // unreadable entry: skip, keep going
			}
			if d.IsDir() {
				return nil
			}
			info, err := d.Info()
			if err != nil {
				art.Skipped++
				return nil
			}
			rel, _ := filepath.Rel(ws, p)
			return add(filepath.ToSlash(rel), p, info)
		})
		if err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	if int64(buf.Len()) > lim.MaxArtifact+(1<<20) {
		// The zip framing is small; anything far above the content bound is a bug.
		return nil, fmt.Errorf("artifact too large")
	}
	sum := sha256.Sum256(buf.Bytes())
	art.Zip, art.Bytes, art.SHA256 = buf.Bytes(), int64(buf.Len()), hex.EncodeToString(sum[:])
	sort.Slice(art.Files, func(i, j int) bool { return art.Files[i].Path < art.Files[j].Path })
	return art, nil
}

// safeJoin joins a clean relative path to ws and checks that no existing component of it is a
// symlink or another reparse point (a Windows junction is reported as ModeIrregular since Go 1.23),
// so a job cannot point "collect" outside the workspace (CWE-59).
func safeJoin(ws, rel string) (string, bool) {
	if rel == "" {
		return ws, true
	}
	cur := ws
	for _, part := range strings.Split(rel, "/") {
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if err != nil {
			return cur, true // missing: the caller's Lstat reports it
		}
		// SECURITY: only plain files and directories; a symlink, junction or other special entry is refused.
		if fi.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
			return "", false
		}
	}
	return cur, true
}
