package fleetci

// exec.go -- running one check, on the side of the runner.
//
// Purpose: execute takes the steps of a check in a fresh folder, one after the other. Every step gets a supervisor of its own
// (supervise.go): this program, started again under another name, which owns everything the step starts. The runner watches
// the time, the output and the disk, and ends the supervisor when a limit is reached or the job is canceled.
//
//	<job folder>/src    the checkout        <job folder>/home   HOME        <job folder>/tmp    temporary files
//
// Inputs / trust boundaries: the checkout is untrusted code, and so is every byte it prints and every file it makes. The
// commands come from the runner's own checks file only. Outputs: an outcome and the log.
//
// Security controls: CWE-526 / CWE-200 (an environment built from nothing: no variable of the runner is passed on), CWE-400 /
// CWE-770 (limits on time, output, disk, processes), CWE-404 (the whole tree is ended), CWE-426 (programs from the owner's
// absolute folders), CWE-59 (the folder of the check must lie in the checkout when a step starts, links followed), CWE-532
// (keys and folder names are taken out of the part of the log that leaves the machine), NIST AC-6, SC-5, SI-10.
//
// Limits: disk use is measured, not reserved: between two looks a job can write more than its share. A single file is held to
// the limit by the system on Linux and macOS. docs/features/fleet-ci-runners.md says what "sandbox": "none" does not stop.
//
// Dependencies: Go standard library; internal/sandbox, internal/teleport (Redact).

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/teleport"
)

const (
	srcFolder = "src"
	// jobMark is an environment variable every process of a job inherits. After a job the runner ends what still carries it.
	jobMark   = "NEXUS_CI_JOB"
	stopGrace = 10 * time.Second // for a supervisor to end its tree before it is ended itself
	tailExtra = 16 << 10         // read before the tail, so that a key that begins there is recognized
)

// job execution limits and place; everything comes from the runner's own configuration.
type execution struct {
	id      string
	folder  string // the job's run folder
	check   Check
	config  *Config
	minFree int64
	log     *os.File
	stdin   string // file the steps read, or ""
}

// outcome is how a check ended.
type outcome struct {
	state     string
	step      int
	exit      int
	logBytes  int64
	logSHA256 string
	tail      string
}

// execute runs the check. It returns when nothing the check started is known to be alive any more.
//
// When ctx ends, the state is canceled; the caller knows a better word when it ended ctx for another reason.
func (e *execution) execute(ctx context.Context) (out outcome) { // named: the deferred call below fills in the log
	out = outcome{state: StateNotStarted, exit: -1}
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	stop := func(state string) { cancel(stopped(state)) }
	timer := time.AfterFunc(e.check.timeout(), func() { stop(StateTimeout) })
	defer timer.Stop()
	w := &logWriter{file: e.log, sum: sha256.New(), room: int64(e.check.MaxOutputMB) << 20, over: func() { stop(StateOutput) }}
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		e.watchDisk(ctx, stop)
	}()
	defer func() {
		cancel(nil)
		<-watched
		endMarked(e.id) // SECURITY: CWE-404; second line, for what left the supervisor's tree
		out.logBytes, out.logSHA256, out.tail = w.finish(e.folder)
	}()
	for _, d := range []string{"home", "tmp"} {
		if os.MkdirAll(filepath.Join(e.folder, d), 0o700) != nil {
			return out
		}
	}
	for i, argv := range e.check.Steps {
		out.step, out.exit = i+1, -1
		w.note("== step " + argv[0])
		st, err := e.step(ctx, argv, w)
		var why stopped
		switch {
		case errors.As(context.Cause(ctx), &why):
			out.state = string(why)
		case ctx.Err() != nil:
			out.state = StateCanceled
		case err != nil:
			w.note("== " + err.Error())
			out.state = StateNotStarted
		case st.Procs:
			out.state = StateProcs
		default:
			if out.exit = st.Exit; st.Exit == 0 {
				out.state = StatePassed
				continue
			}
			out.state = StateFailed
		}
		return out
	}
	return out
}

// stopped is the reason a check was ended by the runner.
type stopped string

func (s stopped) Error() string { return string(s) }

// environ is the whole environment of a check.
//
// SECURITY: CWE-526; built from nothing. HOME and the temporary folder are the job's own, so programs find none of the
// person's settings, logins or keys by their usual names.
func (e *execution) environ() []string {
	home, tmp := filepath.Join(e.folder, "home"), filepath.Join(e.folder, "tmp")
	env := []string{"PATH=" + strings.Join(e.config.Path, string(filepath.ListSeparator)), "HOME=" + home, "TMPDIR=" + tmp, "TMP=" + tmp, "TEMP=" + tmp,
		"CI=true", jobMark + "=" + e.id}
	env = append(env, systemEnv(home)...)
	if _, ok := e.check.Env["LANG"]; !ok && runtime.GOOS != "windows" {
		env = append(env, "LANG=C.UTF-8")
	}
	for n, v := range e.check.Env {
		env = append(env, n+"="+v)
	}
	slices.Sort(env)
	return env
}

// findProgram returns the full path of the program of a step.
func (c *Config) findProgram(name string) (string, error) {
	names := programNames(name)
	if filepath.IsAbs(name) {
		for _, n := range names {
			if runnable(n) {
				return n, nil
			}
		}
		return "", refuse(teleport.RefusedFailed, "%s is not a program on this machine", name)
	}
	for _, d := range c.Path {
		for _, n := range names {
			if p := filepath.Join(d, n); runnable(p) {
				return p, nil
			}
		}
	}
	return "", refuse(teleport.RefusedFailed, "%s is in none of the folders of \"path\"", name)
}

// workFolder is the folder a step runs in.
//
// Security: CWE-59; an earlier step may have put a link in the way.
func (e *execution) workFolder() (string, error) {
	top, err := filepath.EvalSymlinks(filepath.Join(e.folder, srcFolder))
	if err != nil {
		return "", errors.New("the checkout is gone")
	}
	dir, err := filepath.EvalSymlinks(filepath.Join(top, filepath.FromSlash(e.check.Dir)))
	if err != nil || (dir != top && !strings.HasPrefix(dir, top+string(filepath.Separator))) {
		return "", errors.New("the folder of the check is not in this commit")
	}
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		return "", errors.New("the folder of the check is not in this commit")
	}
	return dir, nil
}

// step runs one command under a supervisor and returns the supervisor's report.
func (e *execution) step(ctx context.Context, argv []string, w *logWriter) (*report, error) {
	bin, err := e.config.findProgram(argv[0])
	if err != nil {
		return nil, errors.New("a program of this check is not on this machine")
	}
	dir, err := e.workFolder()
	if err != nil {
		return nil, err
	}
	self, err := os.Executable()
	if err != nil {
		return nil, errors.New("the supervisor cannot be started")
	}
	spec, err := json.Marshal(order{Folder: e.folder, Dir: dir, Bin: bin, Argv: argv, Env: e.environ(), Self: self, Sandbox: e.config.Sandbox,
		Helper: e.config.SandboxHelper, Read: e.config.Read, Procs: e.check.MaxProcs, MemoryMB: e.check.MemoryMB, FileMB: e.check.MaxDiskMB,
		Stdin: e.stdin})
	if err != nil {
		return nil, errors.New("the supervisor cannot be started")
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	// SECURITY: this program itself (the path is the operating system's answer, not input), with one fixed word as its
	// only argument and without a shell or a PATH search (CWE-78, CWE-426). The order goes over standard input.
	cmd := &exec.Cmd{Path: self, Args: []string{SupervisorName}}
	cmd.Env = append(systemEnv(filepath.Join(e.folder, "home")), jobMark+"="+e.id)
	cmd.Dir = e.folder
	said := &capped{max: 4 << 10}
	cmd.Stdout, cmd.Stderr = said, w
	cmd.WaitDelay = 5 * time.Second // a process that got away and holds the pipe open does not hold the runner (CWE-400)
	ownGroup(cmd)
	theirs, in, err := os.Pipe()
	if err != nil {
		return nil, errors.New("the supervisor cannot be started")
	}
	cmd.Stdin = theirs
	err = cmd.Start()
	_ = theirs.Close() // only the supervisor reads it, so a write fails at once when it is gone
	if err != nil {
		_ = in.Close()
		return nil, errors.New("the supervisor cannot be started")
	}
	// The supervisor lives as long as this pipe is open: it also ends its tree when the runner is killed.
	_, _ = in.Write(append(spec, '\n'))
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = cmd.Wait()
	}()
	select {
	case <-done:
	case <-ctx.Done():
		_ = in.Close()
		select {
		case <-done:
		case <-time.After(stopGrace):
			endMarked(e.id)
			endGroup(cmd)
			<-done
		}
	}
	_ = in.Close()
	endGroup(cmd)
	r := &report{}
	if json.Unmarshal(said.b.Bytes(), r) != nil || r.Error != "" {
		if r.Error == "" {
			r.Error = "the supervisor was ended by something else than the runner"
		}
		return nil, errors.New(r.Error)
	}
	return r, nil
}

// watchDisk ends the check when its folder holds more than it may, or when the disk gets too full for everybody.
func (e *execution) watchDisk(ctx context.Context, stop func(string)) {
	limit := int64(e.check.MaxDiskMB) << 20
	for wait := time.Second; ; {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		start := time.Now()
		if free, err := freeDisk(e.folder); err == nil && free < e.minFree {
			stop(StateDisk)
			return
		}
		if used := diskUse(ctx, e.folder, limit); used > limit {
			stop(StateDisk)
			return
		}
		// A large folder takes a while to count: at most a tenth of the time goes into looking.
		wait = min(max(time.Second, 9*time.Since(start)), 30*time.Second)
	}
}

// diskUse adds up the files below dir, links not followed, until the sum is over limit.
func diskUse(ctx context.Context, dir string, limit int64) (sum int64) {
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil || sum > limit {
			return fs.SkipAll
		}
		if err != nil || d == nil {
			return nil // it was removed a moment ago, or the job took the right to read it away
		}
		sum += 512 // a file without content costs something too (CWE-400)
		if st, err := d.Info(); err == nil && st.Mode().IsRegular() {
			sum += onDisk(st)
		}
		return nil
	})
	return sum
}

// capped keeps the beginning of what is written to it.
type capped struct {
	b   bytes.Buffer
	max int
}

func (c *capped) Write(p []byte) (int, error) {
	c.b.Write(p[:min(len(p), max(0, c.max-c.b.Len()))])
	return len(p), nil
}

// logWriter takes the output of every step: into the log file, into the SHA-256, and the end of it into memory. After room is
// used up nothing more is kept and over is called once.
type logWriter struct {
	mu    sync.Mutex
	file  *os.File
	sum   hash.Hash
	room  int64
	bytes int64
	end   []byte
	over  func()
	done  bool
}

func (w *logWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	keep := p[:min(int64(len(p)), w.room-w.bytes)]
	if w.done {
		return len(p), nil
	}
	if len(keep) > 0 {
		if _, err := w.file.Write(keep); err != nil { // the disk is full: like any other reason to end the job
			w.over()
			w.done = true
			return len(p), nil
		}
		_, _ = w.sum.Write(keep)
		w.bytes += int64(len(keep))
		if w.end = append(w.end, keep...); len(w.end) > 4*(maxTail+tailExtra) {
			w.end = append([]byte(nil), w.end[len(w.end)-maxTail-tailExtra:]...)
		}
	}
	if len(keep) < len(p) { // SECURITY: endless output ends the job; the writer never blocks it (CWE-400)
		w.done = true
		w.over()
	}
	return len(p), nil
}

// note writes a line of the runner itself.
func (w *logWriter) note(line string) { _, _ = w.Write([]byte(line + "\n")) }

// colour is an ANSI control sequence.
var colour = regexp.MustCompile("\x1b(?:\\[[0-9;:?]*[ -/]*[@-~]|\\][^\x07\x1b]*(?:\x07|\x1b\\\\)?)")

// finish returns the size and the SHA-256 of the log and the part of its end that may leave the machine.
//
// Security: CWE-532 / CWE-200; keys are blacked out in a wider piece than the one that is kept, so that one that is cut in
// two is recognized; the folder names of this machine, which hold the account's name, are replaced.
func (w *logWriter) finish(folder string) (n int64, digest, tail string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.done = true
	end := w.end[max(0, len(w.end)-maxTail-tailExtra):]
	end = teleport.Redact(colour.ReplaceAll(end, nil))
	if folder != "" {
		end = bytes.ReplaceAll(end, []byte(folder), []byte("<job>"))
	}
	if home, err := os.UserHomeDir(); err == nil && len(home) > 3 {
		end = bytes.ReplaceAll(end, []byte(home), []byte("~"))
	}
	text := clean(string(end))
	if len(text) > maxTail {
		text = strings.ToValidUTF8(text[len(text)-maxTail:], "")
		if i := strings.IndexByte(text, '\n'); i >= 0 && i < 4<<10 { // begin at the beginning of a line
			text = text[i+1:]
		}
	}
	return w.bytes, hex.EncodeToString(w.sum.Sum(nil)), text
}
