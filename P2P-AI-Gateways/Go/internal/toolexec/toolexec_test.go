//go:build linux && (amd64 || arm64)

package toolexec

// toolexec_test.go -- the boundary of the confined tool process, with hostile tools: files, network, programs, memory,
// time, output size and unknown tools (CWE-250, CWE-400, CWE-693, CWE-862).

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

var hostile = map[string]Tool{
	"echo": func(a json.RawMessage) (any, error) { return a, nil },
	"env":  func(json.RawMessage) (any, error) { return len(os.Environ()), nil },
	"refuse": func(json.RawMessage) (any, error) {
		return nil, errors.New("secret detail")
	},
	"read": func(json.RawMessage) (any, error) { b, err := os.ReadFile("/etc/passwd"); return string(b), err },
	"write": func(json.RawMessage) (any, error) {
		return "written", os.WriteFile("/tmp/toolexec-escape", []byte("x"), 0o600)
	},
	"dial": func(json.RawMessage) (any, error) {
		c, err := net.DialTimeout("tcp", "127.0.0.1:1", time.Second)
		if c != nil {
			c.Close()
		}
		// Refused by the far end would mean that the call went out.
		if err != nil && strings.Contains(err.Error(), "not permitted") {
			return nil, err
		}
		return "sent", nil
	},
	"run":   func(json.RawMessage) (any, error) { return "ran", exec.Command("/bin/true").Run() },
	"panic": func(json.RawMessage) (any, error) { panic("boom") },
	"spin": func(json.RawMessage) (any, error) {
		for { //nolint
		}
	},
	// threads needs new operating system threads after the confinement; with cgo the C library creates them.
	"threads": func(json.RawMessage) (any, error) {
		var up, done sync.WaitGroup
		release := make(chan struct{})
		for i := 0; i < 6; i++ {
			up.Add(1)
			done.Add(1)
			go func() {
				defer done.Done()
				runtime.LockOSThread()
				up.Done()
				<-release
			}()
		}
		up.Wait()
		close(release)
		done.Wait()
		return 6, nil
	},
	"output": func(json.RawMessage) (any, error) { return strings.Repeat("x", MaxOutput), nil },
	"memory": func(json.RawMessage) (any, error) {
		var keep [][]byte
		for i := 0; i < 64; i++ {
			b := make([]byte, 32<<20)
			for j := range b {
				b[j] = 1
			}
			keep = append(keep, b)
		}
		return len(keep), nil
	},
}

func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == ChildArg {
		os.Exit(Child(hostile, os.Stdin, os.Stdout))
	}
	os.Exit(m.Run())
}

func TestConfinedProcess(t *testing.T) {
	t.Setenv("GATEWAY_ADMIN_KEY", "must-not-be-seen")
	r, err := New(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	run := func(tool string, args any) (string, error) {
		raw, err := r.Run(context.Background(), tool, args)
		return string(raw), err
	}
	if got, err := run("echo", map[string]string{"a": "b"}); err != nil || got != `{"a":"b"}` {
		t.Fatalf("echo: %q %v", got, err)
	}
	if got, err := run("env", nil); err != nil || got != "0" {
		t.Fatalf("the child sees the gateway's environment: %q %v", got, err)
	}
	// Regression: a build with cgo could not start a thread in the child, so a call failed now and then.
	if got, err := run("threads", nil); err != nil || got != "6" {
		t.Errorf("threads: %q %v", got, err)
	}
	for tool, want := range map[string]error{"read": ErrTool, "write": ErrTool, "dial": ErrTool, "run": ErrTool, "refuse": ErrTool,
		"no-such-tool": ErrTool, "output": ErrTool, "panic": ErrFailed, "memory": ErrFailed} {
		if got, err := run(tool, nil); !errors.Is(err, want) {
			t.Errorf("%s: %q, %v; want %v", tool, got, err, want)
		}
	}
	if _, err := run("echo", strings.Repeat("x", MaxInput)); !errors.Is(err, ErrTooLarge) {
		t.Errorf("large job: %v", err)
	}
}

func TestConfinedProcessLimits(t *testing.T) {
	r, err := New(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	r.wall = 300 * time.Millisecond
	// maxChildren endless tools fill the slots; one more waits and gives up. All of them end by the time limit.
	var wg sync.WaitGroup
	start := time.Now()
	for i := 0; i < maxChildren+1; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := r.Run(context.Background(), "spin", nil); !errors.Is(err, ErrTimeout) && !errors.Is(err, ErrBusy) {
				t.Errorf("spin: %v", err)
			}
		}()
	}
	wg.Wait()
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("the time limit took %v", d)
	}
}

// A program that is not a confined child (here: one that exits at once) is refused.
func TestNewFailsClosed(t *testing.T) {
	for _, argv := range [][]string{{"/bin/true"}, {"/bin/echo", `{"ok":true,"result":{"files":"allowed","network":"denied","programs":"denied"}}`}, {"/nonexistent"}} {
		if _, err := New(context.Background(), argv...); err == nil {
			t.Errorf("%v was accepted", argv)
		}
	}
}

func BenchmarkRun(b *testing.B) {
	r, err := New(context.Background())
	if err != nil {
		b.Fatal(err)
	}
	for i := 0; i < b.N; i++ {
		if _, err := r.Run(context.Background(), "echo", 1); err != nil {
			b.Fatal(err)
		}
	}
}
