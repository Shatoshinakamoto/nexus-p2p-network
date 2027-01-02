package fleetci

// supervise.go -- the small process between the runner and a step.
//
// Purpose: it owns everything the step starts (internal/sandbox JoinTree), starts the step in the sandbox the runner's owner
// chose, and ends the whole tree when the step is over, when the runner says so or when the runner is gone: the runner holds
// its standard input open, and the end of that pipe is the signal. So a killed runner leaves nothing running.
//
//	stdin    one line: the order (JSON), then nothing until it closes
//	stdout   one line: the report (JSON)
//	stderr   the output of the step, both kinds in the order they came
//
// Inputs / trust boundaries: the order comes from the runner, which built it from its checks file. The step is untrusted.
// Outputs: the report; the step never gets its pipes.
//
// Security controls: CWE-404 / NIST SC-4 (nothing outlives the step), CWE-400 / CWE-770 (number of processes, size of one
// file, no core files), CWE-693 (a sandbox that cannot be set up ends the step before it starts), CWE-403 (the pipes to the
// runner are not passed on). Dependencies: Go standard library; internal/sandbox.

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/sandbox"
)

// SupervisorName is argv[0] of a supervisor. main calls HelperMain before it does anything else.
const SupervisorName = "p2pnode-ci-step"

// order says what to start.
type order struct {
	Folder   string   `json:"folder"` // the only folder a sandboxed step may write to
	Dir      string   `json:"dir"`
	Bin      string   `json:"bin"`
	Argv     []string `json:"argv"`
	Env      []string `json:"env"`
	Self     string   `json:"self"`
	Sandbox  string   `json:"sandbox"`
	Helper   string   `json:"helper"`
	Read     []string `json:"read"`
	Procs    int      `json:"procs"`
	MemoryMB int      `json:"memory_mb"`
	FileMB   int      `json:"file_mb"`
	// Stdin is a file of the runner that the step reads as its standard input (SHP-N8); "" is no input. Never a field of
	// a request: the runner writes the file itself, outside the folder the step may write to.
	Stdin string `json:"stdin,omitempty"`
}

// report says how it ended.
type report struct {
	Exit  int    `json:"exit"`  // -1: ended by a signal
	Procs bool   `json:"procs"` // ended here, because there were too many processes
	Error string `json:"error"` // a fixed sentence: the step was not started
}

// HelperMain handles the helper modes of this program: a supervisor, and the sandbox helper it starts. It returns
// handled=false for an ordinary start. Call it first thing in main and in TestMain.
func HelperMain() (code int, handled bool) {
	if len(os.Args) > 0 && filepath.Base(os.Args[0]) == SupervisorName {
		return supervise(os.Stdin, os.Stdout), true
	}
	return sandbox.ConfineMain()
}

func supervise(in io.Reader, out io.Writer) int {
	say := func(r report) int {
		b, _ := json.Marshal(r)
		_, _ = out.Write(append(b, '\n'))
		return 0
	}
	br := bufio.NewReaderSize(in, 1<<20)
	line, err := br.ReadSlice('\n')
	var o order
	if err != nil || json.Unmarshal(line, &o) != nil || len(o.Argv) == 0 {
		return say(report{Error: "the supervisor got no order"})
	}
	if err := errors.Join(sandbox.JoinTree(o.Procs, o.MemoryMB), limitFiles(int64(o.FileMB)<<20)); err != nil {
		return say(report{Error: "the limits of the job cannot be set on this machine"})
	}
	box := &sandbox.Runner{}
	switch o.Sandbox {
	case SandboxNative:
		box.ConfineExe, box.NativeBox, box.NativeReads = o.Helper, o.Helper, o.Read
		box.JobProcs, box.JobMemoryMB = o.Procs, o.MemoryMB
	case SandboxWrites:
		if sandbox.LandlockABI() < 1 {
			return say(report{Error: "Landlock is not available on this machine"})
		}
		box.ConfineExe = o.Self
	case SandboxNone:
	default:
		return say(report{Error: "the supervisor got no order"})
	}
	cmd := sandbox.ConfinedCommand(box, o.Folder, o.Bin, o.Argv, o.Env)
	cmd.Dir, cmd.Stdout, cmd.Stderr = o.Dir, os.Stderr, os.Stderr // files, not pipes: Wait ends with the step itself
	if o.Stdin != "" {
		f, err := os.Open(o.Stdin)
		if err != nil {
			return say(report{Error: "the input of the command cannot be read"})
		}
		defer f.Close()
		cmd.Stdin = f // SECURITY: read only; the step gets the file, never the supervisor's pipe (CWE-403)
	}
	ownGroup(cmd)
	lowPriority()
	if err := cmd.Start(); err != nil {
		return say(report{Error: "a program of this check could not be started"})
	}
	ended := make(chan error, 1)
	go func() { ended <- cmd.Wait() }()
	gone := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, br)
		close(gone)
	}()
	r, look := report{Exit: -1}, time.NewTicker(time.Second)
	defer look.Stop()
wait:
	for {
		select {
		case err := <-ended:
			var ee *exec.ExitError
			if err == nil {
				r.Exit = 0
			} else if errors.As(err, &ee) {
				r.Exit = ee.ExitCode()
			}
			break wait
		case <-gone:
			break wait
		case <-look.C:
			if sandbox.TreeSize() > o.Procs {
				r.Procs = true
				break wait
			}
		}
	}
	endGroup(cmd)
	sandbox.KillTree()
	return say(r)
}
