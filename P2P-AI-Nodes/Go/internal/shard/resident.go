package shard

// resident.go -- keeps one p2p_stage_head running in --mode serve and sends it each chat request.
//
// Purpose: a per-request head reloads its layers every time; for a 32B model that is about a minute of every
//   answer. In resident mode (head.mode "resident", the default) p2pshard starts the head once, optionally loading
//   its layers before the node registers (head.layers), and then passes each request's plan and chat turns to it
//   over the child's stdin in the serve protocol (P2P-AI-Distributed/CPP runtime/include/p2pgpu/stage_head.hpp):
//     -> "P2PHEAD1 RUN <plan_bytes> <prompt_bytes> <max_new_tokens>\n" + plan + prompt
//     <- "P2PHEAD1 OK <text_bytes> <tokens> <hit_eos> <prompt_tokens>\n" + text
//        "P2PHEAD1 ERR <1|2> <detail_bytes>\n" + detail
//   The head still verifies every plan (pinned gateway key, lifetime, model digest, its own stage and layers) and
//   the tail still enforces single use, so keeping the process alive changes no authorization.
// Inputs / trust boundaries: the plan and turns are attacker-influenced (validated by the server, verified by the
//   head); they travel only through a private pipe to our own child, never as arguments or files. The head's
//   stdout is treated as untrusted: every length is bounded before reading and malformed answers end the process.
// Security controls: fixed argv, no shell (CWE-78, CWE-88); the prompt never on a command line (CWE-214), never in
//   a file or a log (CWE-532); bounded protocol lines, answers and stderr (CWE-400, CWE-770); a run deadline that
//   kills the head, after which the next request starts a fresh one (NIST SC-5); one request at a time (the server
//   owns the slot, the mutex here protects the process state); stderr lines are filtered before logging (CWE-117).
// Dependencies: Go standard library only.

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Protocol bounds. SECURITY: every length the head sends is checked against these before a byte is read.
const (
	maxServeLine   = 128
	maxServeDetail = 4096
)

// ResidentRunner is the Runner for head.mode "resident".
type ResidentRunner struct {
	Cfg *Config
	Log *slog.Logger

	mu     sync.Mutex
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	out    *bufio.Reader
	errBuf *ringBuffer
	exited chan struct{} // closed when the current process has exited
}

// ringBuffer keeps the last max bytes written (the head's stderr, for the last error line in logs).
type ringBuffer struct {
	mu  sync.Mutex
	b   []byte
	max int
}

func (r *ringBuffer) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.b = append(r.b, p...)
	if len(r.b) > r.max {
		r.b = append([]byte(nil), r.b[len(r.b)-r.max:]...)
	}
	return len(p), nil
}

func (r *ringBuffer) bytes() []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]byte(nil), r.b...)
}

// ResidentArgs builds the resident head's argument vector: the shared flags plus --mode serve and, when
// head.layers is set, --layers. SECURITY: every value comes from the validated config (CWE-78, CWE-88).
func ResidentArgs(c *Config) []string {
	a := append(commonArgs(c), "--mode", "serve")
	if c.Head.Layers != "" {
		a = append(a, "--layers", c.Head.Layers)
	}
	return a
}

// Start launches the resident head (if it is not running) and waits for its READY line, which comes after the
// layers are loaded when head.layers is set. ctx bounds the wait; on failure the process is killed.
func (r *ResidentRunner) Start(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.startLocked(ctx)
}

func (r *ResidentRunner) alive() bool {
	if r.cmd == nil {
		return false
	}
	select {
	case <-r.exited:
		return false
	default:
		return true
	}
}

func (r *ResidentRunner) startLocked(ctx context.Context) error {
	if r.alive() {
		return nil
	}
	r.stopLocked()
	// SECURITY: the configured binary, run directly with a fixed argv; no shell (CWE-78). Not CommandContext: the
	// process must outlive the request that started it; stopLocked and the deadlines below end it.
	bin, pre := r.Cfg.HeadCommand() // ADR-038 E5: C++ head or `nexus-runtime stage head`
	cmd := exec.Command(bin, append(pre, ResidentArgs(r.Cfg)...)...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return &RunError{ExitCode: -1, Detail: "cannot create the head's input pipe"}
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return &RunError{ExitCode: -1, Detail: "cannot create the head's output pipe"}
	}
	r.errBuf = &ringBuffer{max: MaxStderrBytes}
	cmd.Stderr = r.errBuf
	cmd.WaitDelay = 5 * time.Second
	prepareChild(cmd)
	if err := cmd.Start(); err != nil {
		return &RunError{ExitCode: -1, Detail: "could not start p2p_stage_head"}
	}
	r.cmd, r.stdin, r.out = cmd, stdin, bufio.NewReaderSize(stdout, 4096)
	r.exited = make(chan struct{})
	exited := r.exited
	go func() { _ = cmd.Wait(); close(exited) }()

	line, err := r.readLine(ctx)
	if err != nil {
		// A head that died can close its output before its error text has been copied. Wait (bounded, CWE-400)
		// for the process to be reaped, which completes the copy, so the reported cause is not empty.
		if ctx.Err() == nil {
			select {
			case <-r.exited:
			case <-time.After(time.Second):
			}
		}
		detail := lastErrorLine(r.errBuf.bytes())
		r.stopLocked()
		if ctx.Err() != nil {
			return &RunError{ExitCode: -1, Detail: "the head did not get ready in time"}
		}
		return &RunError{ExitCode: -1, Detail: detail}
	}
	f := strings.Fields(line)
	if len(f) != 4 || f[0] != "P2PHEAD1" || f[1] != "READY" {
		r.stopLocked()
		return &RunError{ExitCode: -1, Detail: "the head answered an unexpected first line"}
	}
	if r.Log != nil {
		if f[2] == "0" && f[3] == "0" {
			// No head.layers: the head loads its layers with the first request's plan.
			r.Log.Info("resident head started; its layers load with the first request")
		} else {
			r.Log.Info("resident head ready", "layers", f[2]+":"+f[3])
		}
	}
	return nil
}

// readLine reads one protocol line of at most maxServeLine bytes, honouring ctx: on the deadline the head is
// killed so the blocked read returns. SECURITY: a stuck or flooding head cannot hold the node (CWE-400).
func (r *ResidentRunner) readLine(ctx context.Context) (string, error) {
	type res struct {
		s   string
		err error
	}
	ch := make(chan res, 1)
	out := r.out
	go func() {
		b, err := out.ReadSlice('\n')
		if err != nil {
			ch <- res{err: err} // includes bufio.ErrBufferFull: a line longer than 4 KiB
			return
		}
		ch <- res{s: strings.TrimSuffix(string(b), "\n")}
	}()
	select {
	case v := <-ch:
		if v.err == nil && len(v.s) > maxServeLine {
			return "", errors.New("protocol line too long")
		}
		return v.s, v.err
	case <-ctx.Done():
		r.killLocked()
		<-ch
		return "", ctx.Err()
	}
}

// readN reads exactly n bytes, honouring ctx like readLine.
func (r *ResidentRunner) readN(ctx context.Context, n int) ([]byte, error) {
	ch := make(chan error, 1)
	buf := make([]byte, n)
	out := r.out
	go func() { _, err := io.ReadFull(out, buf); ch <- err }()
	select {
	case err := <-ch:
		return buf, err
	case <-ctx.Done():
		r.killLocked()
		<-ch
		return nil, ctx.Err()
	}
}

func (r *ResidentRunner) killLocked() {
	if r.cmd != nil && r.cmd.Process != nil {
		_ = r.cmd.Process.Kill()
	}
}

// stopLocked ends the current head: closing stdin asks it to exit (EOF), then it is killed if still there.
func (r *ResidentRunner) stopLocked() {
	if r.cmd == nil {
		return
	}
	_ = r.stdin.Close()
	select {
	case <-r.exited:
	case <-time.After(2 * time.Second):
		r.killLocked()
		<-r.exited
	}
	r.cmd, r.stdin, r.out = nil, nil, nil
}

// Close stops the resident head (p2pshard shutdown).
func (r *ResidentRunner) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopLocked()
}

// Run implements Runner: one request through the resident head, starting it first when needed.
func (r *ResidentRunner) Run(ctx context.Context, planB64 string, turns []Turn, maxNew int) (*RunResult, error) {
	prompt := ChatPromptFile(turns)
	if len(prompt) > MaxPromptBytes {
		return nil, &RunError{ExitCode: -1, Detail: "prompt too large"}
	}
	if len(planB64) == 0 || len(planB64) > MaxPlanB64Bytes {
		return nil, &RunError{ExitCode: -1, Detail: "plan too large"}
	}
	if maxNew < 1 || maxNew > 4096 {
		return nil, &RunError{ExitCode: -1, Detail: "max_new_tokens out of range"}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.startLocked(ctx); err != nil {
		return nil, err
	}
	// Any failure below leaves the stream in an unknown state: the head is stopped and the next request starts a
	// fresh one (fail closed).
	broken := func(detail string) (*RunResult, error) {
		r.stopLocked() // waits for the exit, so the head's stderr is complete below
		if ctx.Err() != nil {
			detail = "run deadline reached"
		} else if d := lastErrorLine(r.errBuf.bytes()); strings.HasPrefix(d, "error:") {
			detail = d // the head said why it stopped (already sanitized and filtered)
		}
		return nil, &RunError{ExitCode: -1, Detail: detail}
	}
	req := fmt.Sprintf("P2PHEAD1 RUN %d %d %d\n", len(planB64), len(prompt), maxNew)
	// The write is bounded by the pipe and the head reads it at once; a dead head makes it fail.
	if _, err := io.WriteString(r.stdin, req+planB64); err != nil {
		return broken("the head is not running")
	}
	if _, err := r.stdin.Write(prompt); err != nil {
		return broken("the head is not running")
	}
	line, err := r.readLine(ctx)
	if err != nil {
		return broken("the head stopped during the request")
	}
	f := strings.Fields(line)
	if len(f) < 2 || f[0] != "P2PHEAD1" {
		return broken("the head answered an unexpected line")
	}
	switch {
	case f[1] == "OK" && len(f) == 6:
		n, err1 := strconv.Atoi(f[2])
		tokens, err2 := strconv.Atoi(f[3])
		ptok, err3 := strconv.Atoi(f[5])
		if err1 != nil || err2 != nil || err3 != nil || n < 0 || n > MaxOutputBytes || tokens < 0 || ptok < 0 ||
			(f[4] != "0" && f[4] != "1") {
			return broken("the head answered an unexpected line")
		}
		text, err := r.readN(ctx, n)
		if err != nil {
			return broken("the head stopped during the answer")
		}
		return &RunResult{Text: string(text), PromptTokens: ptok, EvalTokens: tokens}, nil
	case f[1] == "ERR" && len(f) == 4:
		code, err1 := strconv.Atoi(f[2])
		n, err2 := strconv.Atoi(f[3])
		if err1 != nil || err2 != nil || (code != 1 && code != 2) || n < 0 || n > maxServeDetail {
			return broken("the head answered an unexpected line")
		}
		d, err := r.readN(ctx, n)
		if err != nil {
			return broken("the head stopped during the answer")
		}
		// SECURITY: the head already reduced this to printable ASCII; filter again before it is logged (CWE-117).
		return nil, &RunError{ExitCode: code, Detail: lastErrorLine(d)}
	}
	return broken("the head answered an unexpected line")
}
