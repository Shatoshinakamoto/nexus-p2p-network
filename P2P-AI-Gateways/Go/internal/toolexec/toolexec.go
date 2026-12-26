// Package toolexec runs a gateway tool in a separate, confined process (requirement R-023, ADR-064;
// docs/features/gateway-tool-executor.md).
//
// Purpose: some gateway tools parse files that a stranger or a model wrote (a compose file, for example). A bug in such
// a parser would run with the gateway's keys and data in reach. This package runs the parser in its own short-lived
// process instead: the gateway starts its own program again with one fixed argument (ChildArg), an empty environment
// and three pipes; the child gives up every right it does not need BEFORE it reads the job, runs one built-in tool and
// answers. A job names a tool and its data; it can never name a program, an argument or a path.
//
// Inputs and trust boundaries: the job's data is untrusted. The child is trusted until it reads the job and untrusted
// afterwards, so its answer is size-capped and must be valid JSON of the expected frame. The pipes are inherited, not
// a socket: no other process can send a job or read an answer, so there is no peer check, signature or replay cache.
//
// Security controls (Linux, confine_linux.go): a seccomp allow-list without open, socket, exec, fork, ptrace or signals
// to other processes (NIST SC-39, AC-6; CWE-250, CWE-693, CWE-918); no_new_privs; no core dumps; caps on memory, CPU
// time, open files and file size (CWE-400, CWE-770); an empty environment, so no gateway secret is in the child
// (CWE-200, CWE-526); a wall-clock limit enforced by the parent (NIST SC-5); a bounded number of children. On a system
// without this confinement the child refuses to work and New fails (fail closed, CWE-636).
//
// Dependencies: Go standard library and golang.org/x/sys (already in go.mod), for the system call numbers.
package toolexec

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"strings"
	"time"
)

// ChildArg is the only argument the child gets; the gateway program checks it first thing in main.
const ChildArg = "gateway-tool-executor"

// Limits. SECURITY: every size, time and count has a bound (CWE-400, CWE-770).
const (
	MaxInput    = 2 << 20 // bytes of one job
	MaxOutput   = 2 << 20 // bytes of one answer
	MaxWall     = 10 * time.Second
	maxCPUSec   = 10
	maxDataMem  = 512 << 20 // hard limit on the child's private memory
	softMem     = 256 << 20 // the Go runtime collects harder above this
	maxChildren = 4
	maxProcs    = 2
	maxStderr   = 4 << 10
)

// Tool is one built-in tool: it turns the job's data into an answer. It runs confined: no files, network or programs.
type Tool func(args json.RawMessage) (any, error)

type job struct {
	Tool string          `json:"tool"`
	Args json.RawMessage `json:"args"`
}

type answer struct {
	OK     bool            `json:"ok"`
	Error  string          `json:"error,omitempty"`
	Result json.RawMessage `json:"result,omitempty"`
}

// Errors of Run. Their texts are fixed, so nothing the child wrote reaches a caller (CWE-209).
var (
	ErrBusy     = errors.New("the tool executor is busy")
	ErrTooLarge = errors.New("the job is larger than the tool executor accepts")
	ErrFailed   = errors.New("the tool executor failed")
	ErrTimeout  = errors.New("the tool ran longer than the tool executor allows")
	ErrTool     = errors.New("the tool refused its input")
)

// Child is the child process: confine, read one job from in, run it, write one answer to out. It returns the exit
// code. SECURITY: nothing is read before confine succeeded; an unknown tool is refused (CWE-862).
func Child(tools map[string]Tool, in io.Reader, out io.Writer) int {
	debug.SetMemoryLimit(softMem)
	// One job needs no more, and each thread of a cgo build takes 8 MiB of the memory allowance for its stack: without
	// this a machine with many cores could use up the allowance on stacks alone.
	runtime.GOMAXPROCS(min(maxProcs, runtime.NumCPU()))
	if err := confine(); err != nil {
		fmt.Fprintln(os.Stderr, "confinement failed:", err)
		return 3
	}
	raw, err := io.ReadAll(io.LimitReader(in, MaxInput+1))
	var j job
	if err != nil || len(raw) > MaxInput || json.Unmarshal(raw, &j) != nil {
		return 4
	}
	a := answer{}
	if t := builtin(tools, j.Tool); t == nil {
		a.Error = "unknown tool"
	} else if res, err := t(j.Args); err != nil {
		a.Error = "refused"
	} else if b, err := json.Marshal(res); err != nil || len(b) > MaxOutput-256 {
		a.Error = "answer too large"
	} else {
		a.OK, a.Result = true, b
	}
	b, err := json.Marshal(a)
	if err != nil {
		return 4
	}
	if _, err := out.Write(b); err != nil {
		return 4
	}
	return 0
}

// builtin finds a tool; ProbeTool is always there.
func builtin(tools map[string]Tool, name string) Tool {
	if name == ProbeTool {
		return func(json.RawMessage) (any, error) { return probe(), nil }
	}
	return tools[name]
}

// ProbeTool reports, from inside, what the confined process can still do.
const ProbeTool = "probe"

// Runner starts children.
type Runner struct {
	argv  []string
	slots chan struct{}
	wall  time.Duration
}

// New returns a runner whose child program is argv (the gateway's own program and ChildArg). It starts one child and
// lets it try to open a file, a socket and a program; New fails unless all three are refused (fail closed, CWE-636).
func New(ctx context.Context, argv ...string) (*Runner, error) {
	if len(argv) == 0 {
		argv = []string{selfPath(), ChildArg}
	}
	r := &Runner{argv: argv, slots: make(chan struct{}, maxChildren), wall: MaxWall}
	raw, err := r.Run(ctx, ProbeTool, nil)
	if err != nil {
		return nil, fmt.Errorf("the confined tool process does not work on this system: %w", err)
	}
	var got map[string]string
	if json.Unmarshal(raw, &got) != nil || len(got) < 3 {
		return nil, errors.New("the confined tool process gave no usable self-test")
	}
	for what, v := range got {
		if v != "denied" {
			return nil, errors.New("the confined tool process can still use: " + what)
		}
	}
	return r, nil
}

// Run executes one tool on args in a fresh child and returns its answer (untrusted JSON). ctx cancels it.
func (r *Runner) Run(ctx context.Context, tool string, args any) (json.RawMessage, error) {
	a, err := json.Marshal(args)
	if err != nil {
		return nil, ErrTool
	}
	in, err := json.Marshal(job{Tool: tool, Args: a})
	if err != nil || len(in) > MaxInput {
		return nil, ErrTooLarge
	}
	ctx, cancel := context.WithTimeout(ctx, r.wall)
	defer cancel()
	select { // SECURITY: a bounded number of children (CWE-770); waiting counts against the time limit
	case r.slots <- struct{}{}:
		defer func() { <-r.slots }()
	case <-ctx.Done():
		return nil, ErrBusy
	}
	// SECURITY: a fixed argument vector, no shell, an empty environment and "/" as the working directory (CWE-78, CWE-526).
	cmd := exec.CommandContext(ctx, r.argv[0], r.argv[1:]...)
	cmd.Env = []string{}
	cmd.Dir = "/"
	cmd.Stdin = bytes.NewReader(in)
	out, errOut := &capped{max: MaxOutput}, &capped{max: maxStderr}
	cmd.Stdout, cmd.Stderr = out, errOut
	cmd.WaitDelay = time.Second
	err = cmd.Run()
	if ctx.Err() != nil {
		return nil, ErrTimeout
	}
	if err != nil || out.over {
		if s := strings.TrimSpace(errOut.b.String()); strings.HasPrefix(s, "confinement failed:") {
			return nil, errors.New(strings.SplitN(s, "\n", 2)[0]) // our own text, written before any job was read
		}
		return nil, ErrFailed
	}
	var ans answer
	if json.Unmarshal(out.b.Bytes(), &ans) != nil {
		return nil, ErrFailed
	}
	if !ans.OK {
		return nil, ErrTool
	}
	return ans.Result, nil
}

// capped keeps at most max bytes and remembers when there were more.
type capped struct {
	b    bytes.Buffer
	max  int
	over bool
}

func (c *capped) Write(p []byte) (int, error) {
	n := len(p)
	if room := c.max - c.b.Len(); n > room {
		c.over = true
		p = p[:room]
	}
	c.b.Write(p)
	return n, nil
}
