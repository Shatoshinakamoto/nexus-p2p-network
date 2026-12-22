package sandbox

// session.go -- process sessions: long-running processes that a model starts, reads, writes to
// and stops inside the sandbox (the shell-session toolkit, docs/features/sandbox-sessions.md).
//
// A session is what lets a model start a server and then test it from a second process, or drive
// a REPL or a debugger, which a run_job (steps that each run to the end) cannot do.
//
// Flow:
//  1. a gateway-signed session_open (server.go) creates a fresh workspace, the same way a job does
//     (files, inputs by reference, a snapshot of the node's project copy), and the session holds
//     the runner exclusively: no run_job and no second session runs while it is open;
//  2. gateway-signed session_op commands start a process (argv, no shell), read its merged output
//     from a byte offset, write to its stdin, stop it, or list the processes;
//  3. the session closes on a close op, after idle_s without an op, at its wall_s, or on a
//     cancel_run naming it; every process is killed (the whole PID namespace when the runner is
//     PID 1), the workspace is deleted and the runner is free again.
//
// Inputs / trust boundaries: every command is signed by the gateway and verified by the server,
// so only the gateway decides what runs; argv and data come from a model through the gateway and
// are untrusted. The processes are hostile by assumption, exactly like job steps.
//
// Security controls: the same isolation as a job (container without network, cleared
// environment, own process group, rlimits; CWE-78, CWE-526); bounded everything (at most
// sessionMaxRunning processes at once and sessionMaxStarts per session, a sessionRingBytes ring
// per process, bounded reads, writes and waits, idle and wall timers; CWE-400, CWE-770); no
// process outlives its session (CWE-404); one session at a time and never beside a job, so no
// two runs share a workspace or processes (NIST SC-4, AC-4); fixed error texts (CWE-209).
//
// Dependencies: Go standard library only.

import (
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"
)

// Session limits. Fixed rather than configurable: they bound the runner's own memory and the
// size of one command result, and a gateway reads them from info (Server.Info).
const (
	sessionMaxRunning   = 3         // processes running at the same time
	sessionMaxStarts    = 16        // processes started over a session's life
	sessionRingBytes    = 256 << 10 // kept output per process (stdout and stderr merged)
	sessionReadDefault  = 16 << 10  // bytes a read returns by default
	sessionReadMax      = 64 << 10  // most a read returns
	sessionWriteMax     = 4096      // bytes one write sends to stdin
	sessionWaitMaxMS    = 5000      // longest a read waits for new output
	sessionStopGrace    = 2 * time.Second
	sessionWriteTimeout = 2 * time.Second
	maxEndedSessions    = 16 // how many closed session ids keep their reason
)

// SessionFeature is listed in info features when sessions are on (Limits.MaxSessionS > 0).
const SessionFeature = "sessions_v1"

// errSessionCancelled means a cancel_run for the session arrived before its session_open.
var errSessionCancelled = errors.New("session cancelled")

// OpError is a session_op failure with its HTTP status and wire code. Messages are fixed texts
// that never echo input (CWE-209, CWE-117).
type OpError struct {
	Status int
	Code   string
	Msg    string
}

func (e *OpError) Error() string { return e.Msg }

func opErr(status int, code, msg string) *OpError {
	return &OpError{Status: status, Code: code, Msg: msg}
}

// ring keeps the newest max bytes of a process's merged output and counts everything written, so
// a reader can ask for "everything after byte N" and learn how much was dropped.
type ring struct {
	mu      sync.Mutex
	max     int
	buf     []byte // the newest bytes; may hold up to 2*max before it is compacted
	total   int64  // bytes ever written
	changed chan struct{}
}

func newRing(max int) *ring { return &ring{max: max, changed: make(chan struct{})} }

// Write never blocks or fails the child (CWE-400): old output is dropped, not the new.
func (r *ring) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.total += int64(len(p))
	if len(p) >= r.max {
		r.buf = append(r.buf[:0], p[len(p)-r.max:]...)
	} else {
		r.buf = append(r.buf, p...)
		if len(r.buf) > 2*r.max {
			// Compact to the newest max bytes: amortised constant work per byte, memory <= 2*max.
			r.buf = append(r.buf[:0], r.buf[len(r.buf)-r.max:]...)
		}
	}
	// Wake every reader waiting for output (a broadcast: closed channel, then a fresh one).
	close(r.changed)
	r.changed = make(chan struct{})
	return len(p), nil
}

// read returns up to n bytes from byte offset, the offset it actually started at, the next
// offset, how many requested bytes were dropped before it (overwritten), the total written and a
// channel closed on the next write. An offset past the end reads nothing from the end.
func (r *ring) read(offset int64, n int) (data []byte, from, next, dropped, total int64, changed <-chan struct{}) {
	r.mu.Lock()
	defer r.mu.Unlock()
	keep := r.buf
	if len(keep) > r.max {
		keep = keep[len(keep)-r.max:]
	}
	first := r.total - int64(len(keep))
	if offset > r.total {
		offset = r.total
	}
	if offset < first {
		dropped, offset = first-offset, first
	}
	start := int(offset - first)
	end := min(len(keep), start+n)
	if end < len(keep) {
		end = start + runeCut(keep[start:end])
	}
	data = append([]byte(nil), keep[start:end]...)
	return data, offset, offset + int64(len(data)), dropped, r.total, r.changed
}

func (r *ring) written() int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.total
}

// runeCut returns how much of b to return so that it does not end inside a UTF-8 sequence (the
// rest comes with the next read). It always keeps at least one byte, so a reader moves forward.
func runeCut(b []byte) int {
	for i := len(b) - 1; i >= 0 && i >= len(b)-3; i-- {
		if utf8.RuneStart(b[i]) {
			if i > 0 && !utf8.FullRune(b[i:]) {
				return i
			}
			return len(b)
		}
	}
	return len(b)
}

// proc is one process of a session.
type proc struct {
	id      string
	step    Step
	cmd     *exec.Cmd
	out     *ring
	started time.Time
	timer   *time.Timer
	// done is closed once the process ended, its group was killed and the fields below are set.
	done     chan struct{}
	timedOut atomic.Bool
	stopped  atomic.Bool
	state    string
	exitCode int
	signal   string
	ended    time.Time
	// stdin is the write end of the process's input pipe; nil once closed. Guarded by inMu.
	inMu  sync.Mutex
	stdin *os.File
}

// ProcInfo describes one process in a session_op result.
type ProcInfo struct {
	ProcID      string   `json:"proc_id"`
	Argv        []string `json:"argv"`
	Cwd         string   `json:"cwd"`
	State       string   `json:"state"`     // running | exited | stopped | timed_out
	ExitCode    int      `json:"exit_code"` // -1 while running or when killed by a signal
	Signal      string   `json:"signal,omitempty"`
	StartedAt   string   `json:"started_at"`
	DurationMS  int64    `json:"duration_ms"`
	OutputBytes int64    `json:"output_bytes"` // total produced, including what the ring dropped
	StdinOpen   bool     `json:"stdin_open"`
}

func (p *proc) finished() bool {
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}

func (p *proc) info() ProcInfo {
	in := ProcInfo{ProcID: p.id, Argv: p.step.Argv, Cwd: p.step.Cwd, State: "running", ExitCode: -1,
		StartedAt: p.started.UTC().Format(time.RFC3339), OutputBytes: p.out.written()}
	if p.finished() {
		in.State, in.ExitCode, in.Signal = p.state, p.exitCode, p.signal
		in.DurationMS = p.ended.Sub(p.started).Milliseconds()
	} else {
		in.DurationMS = time.Since(p.started).Milliseconds()
	}
	p.inMu.Lock()
	in.StdinOpen = p.stdin != nil
	p.inMu.Unlock()
	return in
}

// wait reaps the process and records how it ended.
func (p *proc) wait() {
	err := p.cmd.Wait() // returns once the output is copied, or WaitDelay after the process ended
	p.timer.Stop()
	// SECURITY: nothing the process started in its group outlives it (CWE-404).
	killGroup(p.cmd)
	p.inMu.Lock()
	if p.stdin != nil {
		_ = p.stdin.Close()
		p.stdin = nil
	}
	p.inMu.Unlock()
	p.ended = time.Now()
	p.exitCode = -1
	var ee *exec.ExitError
	switch {
	case err == nil:
		p.exitCode = 0
	case errors.As(err, &ee):
		if st, ok := ee.Sys().(syscall.WaitStatus); ok && st.Signaled() {
			p.signal = st.Signal().String()
		} else {
			p.exitCode = ee.ExitCode()
		}
	}
	switch {
	case p.timedOut.Load():
		p.state = "timed_out"
	case p.stopped.Load():
		p.state = "stopped"
	default:
		p.state = "exited"
	}
	close(p.done)
}

// Session is one open process session. Use Runner.OpenSession.
type Session struct {
	id       string
	ws       string
	env      []string
	lim      Limits
	runner   *Runner
	started  time.Time
	deadline time.Time
	idle     time.Duration
	snapshot *WorkspaceSnapshot
	after    func() // the server's integrity check, run after a close
	mu       sync.Mutex
	procs    []*proc
	lastOp   time.Time
	closing  bool
	closed   chan struct{} // closed when the session starts closing
	once     sync.Once
	final    []ProcInfo
}

// OpenSession creates the workspace of a validated session_open and starts its timers. The
// caller must hold the runner (TryAcquire); on success the session keeps it until it closes, on
// error the caller releases it. after runs once the session has closed (may be nil).
func (r *Runner) OpenSession(job *Job, after func()) (*Session, error) {
	now := time.Now()
	r.mu.Lock()
	early := r.takeEarlyLocked(job.JobID, now)
	r.mu.Unlock()
	if early {
		return nil, errSessionCancelled
	}
	// SECURITY: a fresh, unpredictable, owner-only workspace per session (CWE-377, CWE-379).
	ws, err := os.MkdirTemp(r.WorkRoot, "session-")
	if err != nil {
		return nil, fmt.Errorf("workspace: %w", err)
	}
	// Each step sets the one err checked below (an inner "err :=" here once hid the Chmod and Mkdir errors, CWE-252).
	err = os.Chmod(ws, 0o700)
	if err == nil {
		// SECURITY: the low integrity label on Windows, before anything is written (runner.go Run).
		err = prepareWorkspace(ws)
	}
	if err == nil {
		err = os.Mkdir(filepath.Join(ws, ".tmp"), 0o700)
	}
	if err == nil {
		err = writeFiles(ws, job.Files)
	}
	if err != nil {
		_ = os.RemoveAll(ws)
		return nil, err
	}
	s := &Session{id: job.JobID, ws: ws, env: r.environ(ws, job.Env), lim: r.Limits, runner: r, started: now,
		deadline: now.Add(time.Duration(job.WallS) * time.Second), idle: time.Duration(job.IdleS) * time.Second,
		snapshot: job.Snapshot, after: after, lastOp: now, closed: make(chan struct{})}
	r.mu.Lock()
	r.sess = s
	r.mu.Unlock()
	go s.watch()
	log.Printf("sandbox: session %s opened (wall %d s, idle %d s)", s.id, job.WallS, job.IdleS)
	return s, nil
}

// Session returns the open session named id, or nil and the reason the session ended when it is
// one of the last few (closed | idle | wall | cancelled), or nil and "" when it is unknown.
func (r *Runner) Session(id string) (*Session, string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.sess != nil && r.sess.id == id {
		return r.sess, ""
	}
	return nil, r.ended[id]
}

// Info describes the session for session_open and list results.
func (s *Session) Info() map[string]any {
	s.mu.Lock()
	n := len(s.procs)
	idleLeft := time.Until(s.lastOp.Add(s.idle))
	s.mu.Unlock()
	return map[string]any{"session_id": s.id, "started_at": s.started.UTC().Format(time.RFC3339),
		"expires_in_s": max(0, int(time.Until(s.deadline).Seconds())), "idle_s": int(s.idle.Seconds()),
		"idle_left_s": max(0, int(idleLeft.Seconds())), "procs": n, "workspace": s.snapshot,
		"limits": map[string]any{"max_running": sessionMaxRunning, "max_starts": sessionMaxStarts,
			"output_ring_bytes": sessionRingBytes, "max_read_bytes": sessionReadMax,
			"max_write_bytes": sessionWriteMax, "max_wait_ms": sessionWaitMaxMS}}
}

// watch closes the session when it was idle for idle_s or reached its wall clock.
func (s *Session) watch() {
	for {
		s.mu.Lock()
		at, reason := s.lastOp.Add(s.idle), "idle"
		s.mu.Unlock()
		if s.deadline.Before(at) {
			at, reason = s.deadline, "wall"
		}
		d := time.Until(at)
		if d <= 0 {
			s.close(reason, true)
			return
		}
		t := time.NewTimer(d)
		select {
		case <-t.C:
		case <-s.closed:
			t.Stop()
			return
		}
	}
}

// close ends the session once (later calls wait for the first and return its result): every
// process is killed and reaped, the workspace is deleted, the runner is released. With runAfter
// the server's integrity check runs afterwards (a close op runs it itself, after answering).
//
// SECURITY: nothing a session started outlives it (CWE-404) and nothing of its workspace stays
// for the next job (CWE-459).
func (s *Session) close(reason string, runAfter bool) []ProcInfo {
	s.once.Do(func() {
		s.mu.Lock()
		s.closing = true
		procs := append([]*proc(nil), s.procs...)
		s.mu.Unlock()
		close(s.closed)
		for _, p := range procs {
			if !p.finished() {
				p.stopped.Store(true)
				killGroup(p.cmd)
			}
		}
		for _, p := range procs {
			<-p.done // bounded: the group is dead, and WaitDelay bounds the output copy
		}
		s.runner.reap() // with KillAll: anything that left its process group too
		s.runner.clearShm()
		_ = os.RemoveAll(s.ws)
		s.final = make([]ProcInfo, 0, len(procs))
		for _, p := range procs {
			s.final = append(s.final, p.info())
		}
		r := s.runner
		r.mu.Lock()
		if r.sess == s {
			r.sess, r.busy = nil, false
		}
		if r.ended == nil {
			r.ended = map[string]string{}
		}
		if len(r.ended) >= maxEndedSessions {
			for k := range r.ended { // drop any one: the map is only a courtesy for late ops
				delete(r.ended, k)
				break
			}
		}
		r.ended[s.id] = reason
		r.mu.Unlock()
		log.Printf("sandbox: session %s closed (%s, %d processes)", s.id, reason, len(procs))
		if runAfter && s.after != nil {
			s.after()
		}
	})
	return s.final
}

// Close ends the session as the close op does and returns the final state of every process; the
// caller runs the integrity check (the server does, after answering).
func (s *Session) Close() []ProcInfo { return s.close("closed", false) }

// Op runs one session_op other than close: start | read | write | stop | list.
func (s *Session) Op(op string, body map[string]any) (map[string]any, error) {
	s.mu.Lock()
	if s.closing {
		s.mu.Unlock()
		return nil, opErr(404, "not_found", "the session ended")
	}
	s.lastOp = time.Now()
	s.mu.Unlock()
	switch op {
	case "start":
		return s.start(body)
	case "read":
		return s.read(body)
	case "write":
		return s.write(body)
	case "stop":
		return s.stop(body)
	case "list":
		s.mu.Lock()
		procs := append([]*proc(nil), s.procs...)
		s.mu.Unlock()
		infos := make([]ProcInfo, 0, len(procs))
		for _, p := range procs {
			infos = append(infos, p.info())
		}
		return map[string]any{"session": s.Info(), "procs": infos}, nil
	}
	return nil, opErr(400, "invalid_argument", "op must be start, read, write, stop, list or close")
}

// lookup returns the process named by body.proc_id ("p" and 1-2 digits).
func (s *Session) lookup(body map[string]any) (*proc, error) {
	id, _ := body["proc_id"].(string)
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.procs {
		if p.id == id {
			return p, nil
		}
	}
	return nil, opErr(404, "not_found", "no such process in this session")
}

// start runs a new process: argv validated like a job step, no shell, the session's cleared
// environment, its own process group, stdin a pipe, stdout and stderr merged into a ring.
func (s *Session) start(body map[string]any) (map[string]any, error) {
	left := int(time.Until(s.deadline).Seconds())
	if left < 1 {
		return nil, opErr(409, "failed_precondition", "the session is ending")
	}
	st, err := parseStep(body, s.lim, min(s.lim.MaxStepS, left), "start")
	if err != nil {
		return nil, opErr(400, "invalid_argument", err.Error())
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing {
		return nil, opErr(404, "not_found", "the session ended")
	}
	running := 0
	for _, p := range s.procs {
		if !p.finished() {
			running++
		}
	}
	// SECURITY: bounded process count and memory per session (CWE-400, CWE-770).
	if running >= sessionMaxRunning {
		return nil, opErr(429, "resource_exhausted", "too many processes are running in this session")
	}
	if len(s.procs) >= sessionMaxStarts {
		return nil, opErr(429, "resource_exhausted", "this session started its most processes")
	}
	bin, dir, startErr := resolveCommand(s.ws, s.env, st)
	if startErr != "" {
		msg := map[string]string{"not_found": "command not found", "cwd_not_a_directory": "cwd is not a directory"}[startErr]
		return nil, opErr(400, "failed_precondition", msg)
	}
	pr, pw, err := os.Pipe()
	if err != nil {
		return nil, opErr(500, "internal", "process could not start")
	}
	// SECURITY: through the confinement helper when on, so the process can write only in s.ws.
	cmd := s.runner.jobCommand(s.ws, bin, st.Argv, s.env)
	cmd.Dir, cmd.Stdin = dir, pr
	out := newRing(sessionRingBytes)
	cmd.Stdout, cmd.Stderr = out, out
	// A daemonised grandchild that keeps the pipes open must not hold Wait forever (CWE-400).
	cmd.WaitDelay = 2 * time.Second
	setProcAttrs(cmd)
	if err := cmd.Start(); err != nil {
		_ = pr.Close()
		_ = pw.Close()
		return nil, opErr(400, "failed_precondition", "process could not start")
	}
	_ = pr.Close() // the child holds its own copy of the read end
	p := &proc{id: fmt.Sprintf("p%d", len(s.procs)+1), step: st, cmd: cmd, out: out, started: time.Now(),
		done: make(chan struct{}), stdin: pw}
	p.timer = time.AfterFunc(time.Duration(st.TimeoutS)*time.Second, func() {
		p.timedOut.Store(true)
		killGroup(cmd)
	})
	s.procs = append(s.procs, p)
	go p.wait()
	log.Printf("sandbox: session %s started %s", s.id, p.id)
	return map[string]any{"proc": p.info()}, nil
}

// read returns output after body.offset (default 0), at most max_bytes (default 16 KiB, at most
// 64 KiB), waiting up to wait_ms (at most 5000) for new output when there is none yet.
func (s *Session) read(body map[string]any) (map[string]any, error) {
	p, err := s.lookup(body)
	if err != nil {
		return nil, err
	}
	off, err := intIn(body, "offset", 0, 0, 1<<50)
	if err != nil {
		return nil, opErr(400, "invalid_argument", err.Error())
	}
	n, err := intIn(body, "max_bytes", sessionReadDefault, 1, sessionReadMax)
	if err != nil {
		return nil, opErr(400, "invalid_argument", err.Error())
	}
	wait, err := intIn(body, "wait_ms", 0, 0, sessionWaitMaxMS)
	if err != nil {
		return nil, opErr(400, "invalid_argument", err.Error())
	}
	data, from, next, dropped, total, changed := p.out.read(int64(off), n)
	if len(data) == 0 && wait > 0 && !p.finished() {
		t := time.NewTimer(time.Duration(wait) * time.Millisecond)
		select {
		case <-changed:
		case <-p.done:
		case <-s.closed:
		case <-t.C:
		}
		t.Stop()
		data, from, next, dropped, total, _ = p.out.read(int64(off), n)
	}
	info := p.info()
	// eof: the process ended and this read reached the end of everything it wrote.
	eof := info.State != "running" && next >= total
	return map[string]any{"proc": info, "data": string(data), "offset": from, "next_offset": next,
		"dropped_bytes": dropped, "eof": eof}, nil
}

// write sends body.data (a string, at most 4096 bytes) to the process's stdin and closes stdin
// when close_stdin is true. A process that does not read its input gets a 2 s write deadline, so
// a write never holds the runner (CWE-400).
func (s *Session) write(body map[string]any) (map[string]any, error) {
	p, err := s.lookup(body)
	if err != nil {
		return nil, err
	}
	data, isStr := body["data"].(string)
	if (body["data"] != nil && !isStr) || len(data) > sessionWriteMax {
		return nil, opErr(400, "invalid_argument", fmt.Sprintf("data must be a string of at most %d bytes", sessionWriteMax))
	}
	closeIn := false
	if v, ok := body["close_stdin"]; ok && v != nil {
		b, isBool := v.(bool)
		if !isBool {
			return nil, opErr(400, "invalid_argument", "close_stdin must be true or false")
		}
		closeIn = b
	}
	p.inMu.Lock()
	defer p.inMu.Unlock()
	if p.stdin == nil {
		return nil, opErr(409, "failed_precondition", "the process input is closed")
	}
	n, full := 0, false
	if len(data) > 0 {
		_ = p.stdin.SetWriteDeadline(time.Now().Add(sessionWriteTimeout))
		var werr error
		n, werr = p.stdin.Write([]byte(data))
		switch {
		case werr == nil:
		case errors.Is(werr, os.ErrDeadlineExceeded):
			full = true // the process is not reading: the model can read its output and retry
		default:
			// EPIPE: the process closed its input or ended (Go returns it, no SIGPIPE, on fds > 2).
			_ = p.stdin.Close()
			p.stdin = nil
			return nil, opErr(409, "failed_precondition", "the process is not reading its input")
		}
	}
	if closeIn {
		_ = p.stdin.Close()
		p.stdin = nil
	}
	return map[string]any{"written": n, "stdin_full": full, "stdin_open": p.stdin != nil}, nil
}

// stop asks the process group to end (SIGTERM) and kills it after a 2 s grace period.
func (s *Session) stop(body map[string]any) (map[string]any, error) {
	p, err := s.lookup(body)
	if err != nil {
		return nil, err
	}
	if !p.finished() {
		p.stopped.Store(true)
		termGroup(p.cmd)
		t := time.NewTimer(sessionStopGrace)
		select {
		case <-p.done:
		case <-t.C:
			killGroup(p.cmd)
			<-p.done // bounded by WaitDelay once the group is dead
		}
		t.Stop()
	}
	return map[string]any{"proc": p.info()}, nil
}
