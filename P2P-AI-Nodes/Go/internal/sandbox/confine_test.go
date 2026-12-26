//go:build linux

package sandbox

// confine_test.go -- tests of Landlock job confinement (confine.go, confine_linux.go).
//
// Security coverage: a confined job can write, create, rename and remove inside its workspace and
// write /dev/null, but cannot create, change, remove, rename into or link to anything outside it
// (here, a directory that stands for the runner's socket directory and the work root), in a job
// step and in a session process; the same job unconfined can (so the test sees the control, not
// a missing file); the helper fails closed on bad arguments; the start-up self check passes.

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestMain dispatches the confinement helper modes: the test binary is the helper in these tests,
// exactly as the p2psandbox binary is in production.
func TestMain(m *testing.M) {
	if code, ok := ConfineMain(); ok {
		os.Exit(code)
	}
	os.Exit(m.Run())
}

// confineRunner turns confinement on for r, or skips the test when the kernel has no Landlock.
func confineRunner(t *testing.T, r *Runner) {
	t.Helper()
	abi := LandlockABI()
	if abi < 1 {
		t.Skip("no Landlock on this kernel")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err := ConfineCheck(exe, r.WorkRoot); err != nil {
		t.Fatalf("self check: %v", err)
	}
	// The Landlock helper replaces the native backend if P2P_SANDBOX_TEST_NATIVEBOX set it (newRunner).
	r.ConfineExe, r.ConfineABI, r.NativeBox, r.NativeReads, r.Subreaper = exe, abi, "", nil, false
}

// escapeSteps try to change outside, a directory the runner's UID can write, in five ways, and
// do allowed work inside the workspace first.
func escapeSteps(outside string) []any {
	return steps(
		[]string{"sh", "-c", "mkdir -p d && echo ok > d/a && mv d/a d/b && rm d/b && echo x > /dev/null && echo in"},
		[]string{"sh", "-c", "echo pwn > " + outside + "/new"},
		[]string{"sh", "-c", "echo pwn >> " + outside + "/sock"},
		[]string{"rm", "-f", outside + "/sock"},
		[]string{"sh", "-c", "echo x > mine && mv mine " + outside + "/moved"},
		[]string{"ln", "-s", "/etc/passwd", outside + "/link"},
	)
}

func TestConfinedJobWritesOnlyItsWorkspace(t *testing.T) {
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "sock"), []byte("orig"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(confined bool) *Evidence {
		r := newRunner(t)
		if confined {
			confineRunner(t, r)
		} else {
			r.ConfineExe = ""
		}
		job := mustJob(t, map[string]any{"job_id": "run-confine", "stop_on_failure": false,
			"steps": escapeSteps(outside)}, r.Limits)
		ev, err := r.Run(context.Background(), job)
		if err != nil {
			t.Fatal(err)
		}
		return ev
	}
	ev := run(true)
	if ev.Steps[0].ExitCode != 0 || ev.Steps[0].Stdout != "in\n" {
		t.Fatalf("work inside the workspace failed: %+v", ev.Steps[0])
	}
	for _, s := range ev.Steps[1:] {
		if s.ExitCode == 0 {
			t.Errorf("confined step %d escaped: %v", s.Index, s.Argv)
		}
	}
	ents, _ := os.ReadDir(outside)
	if b, _ := os.ReadFile(filepath.Join(outside, "sock")); len(ents) != 1 || string(b) != "orig" {
		t.Fatalf("outside changed: %v %q", ents, b)
	}
	if r := newRunner(t); r.ConfineExe == "" {
		// The control: the same steps unconfined do reach outside.
		ev = run(false)
		for _, s := range ev.Steps {
			if s.ExitCode != 0 {
				t.Fatalf("unconfined step %d failed, so the test proves nothing: %+v", s.Index, s)
			}
		}
		if _, err := os.Stat(filepath.Join(outside, "moved")); err != nil {
			t.Fatal("unconfined move did not happen")
		}
	}
}

func TestConfinedJobCannotTouchTheWorkRoot(t *testing.T) {
	r := newRunner(t)
	confineRunner(t, r)
	// The work root holds the workspaces of later jobs; a job must not leave files there.
	job := mustJob(t, map[string]any{"job_id": "run-root", "stop_on_failure": false,
		"steps": steps([]string{"sh", "-c", "echo x > ../left-behind"}, []string{"mkdir", "../job-next"})}, r.Limits)
	ev, err := r.Run(context.Background(), job)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range ev.Steps {
		if s.ExitCode == 0 {
			t.Errorf("step %d wrote in the work root", s.Index)
		}
	}
	if ents, _ := os.ReadDir(r.WorkRoot); len(ents) != 0 {
		t.Fatalf("work root: %v", ents)
	}
}

func TestConfinedSessionProcess(t *testing.T) {
	r := newRunner(t)
	confineRunner(t, r)
	outside := t.TempDir()
	job, err := ParseSession(map[string]any{"session_id": "ses-confine", "env": map[string]any{"MY_SETTING": "a b"}}, r.Limits)
	if err != nil {
		t.Fatal(err)
	}
	if !r.TryAcquire() {
		t.Fatal("busy")
	}
	s, err := r.OpenSession(job, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, c := range []struct {
		argv []any
		ok   bool
	}{
		{[]any{"sh", "-c", "echo in > f && cat f"}, true},
		{[]any{"sh", "-c", "echo pwn > " + outside + "/x"}, false},
		// The session's own variable arrives under its own name, not under the prefix it travels with (jobenv.go).
		{[]any{"sh", "-c", `[ "$MY_SETTING" = "a b" ] && [ -z "$P2PJOB_MY_SETTING" ]`}, true},
	} {
		res, oerr := s.start(map[string]any{"argv": c.argv})
		if oerr != nil {
			t.Fatal(oerr)
		}
		id := res["proc"].(ProcInfo).ProcID
		deadline := time.Now().Add(5 * time.Second)
		var info ProcInfo
		for time.Now().Before(deadline) {
			p, lerr := s.lookup(map[string]any{"proc_id": id})
			if lerr != nil {
				t.Fatal(lerr)
			}
			if info = p.info(); info.State != "running" {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if (info.ExitCode == 0) != c.ok {
			t.Fatalf("%v: %+v", c.argv, info)
		}
	}
	if _, err := os.Stat(filepath.Join(outside, "x")); err == nil {
		t.Fatal("a session process wrote outside its workspace")
	}
}

// TestConfinedCommandGetsTheRunnersEnvironment: the helper is started with the job's variables under a prefix
// (jobenv.go). The command must see exactly the environment it gets without a helper (a session: TestConfinedSessionProcess).
//
// Security: names that a Go program takes settings from are among them. They are the command's, never the helper's
// (CWE-15); a job's name that looks like a carried one stays as the job wrote it (CWE-454).
func TestConfinedCommandGetsTheRunnersEnvironment(t *testing.T) {
	env := map[string]any{"MY_SETTING": "a=b c", "EMPTY": "", "P2PJOB_NESTED": "n", "LANG": "C", "GODEBUG": "x=1",
		"GOGC": "1", "GOMAXPROCS": "2"}
	// The folders are named after the job, so they differ from run to run.
	argv := []string{"sh", "-c", "env | grep -v -e ^HOME= -e ^TMPDIR= -e ^PWD= | sort"}
	seen := map[string]string{}
	for _, mode := range []string{"direct", "confined"} {
		r := newRunner(t)
		if mode == "confined" {
			confineRunner(t, r)
		}
		ev, err := r.Run(context.Background(), mustJob(t, map[string]any{"job_id": "run-env", "env": env, "steps": steps(argv)}, r.Limits))
		if err != nil {
			t.Fatal(err)
		}
		if ev.Steps[0].ExitCode != 0 {
			t.Fatalf("%s: %+v", mode, ev.Steps[0])
		}
		seen[mode] = ev.Steps[0].Stdout
	}
	if seen["direct"] != seen["confined"] {
		t.Fatalf("direct:\n%s\nconfined:\n%s", seen["direct"], seen["confined"])
	}
	for _, line := range []string{"MY_SETTING=a=b c", "EMPTY=", "P2PJOB_NESTED=n", "LANG=C", "GOMAXPROCS=2", "P2P_SANDBOX=1"} {
		if !strings.Contains("\n"+seen["confined"], "\n"+line+"\n") {
			t.Errorf("%q is missing in:\n%s", line, seen["confined"])
		}
	}
}

func TestConfineHelperFailsClosed(t *testing.T) {
	for _, args := range [][]string{nil, {"/w"}, {"rel", "/bin/true", "true"}, {"/w", "true", "true"}} {
		if code := ConfineExec(args); code != 126 {
			t.Errorf("%q: exit %d", args, code)
		}
	}
	r := newRunner(t)
	if got := r.Confinement(); got != "none" && os.Getenv("P2P_SANDBOX_TEST_CONFINE") != "1" && os.Getenv("P2P_SANDBOX_TEST_NATIVEBOX") == "" {
		t.Fatalf("default confinement %q", got)
	}
	confineRunner(t, r)
	info := (&Server{Runner: r}).Info()
	if info["confinement"] != "landlock" || info["landlock_abi"].(int) < 1 {
		t.Fatalf("info: %v", info)
	}
	if !strings.HasPrefix(r.ConfineExe, "/") {
		t.Fatal("helper path not absolute")
	}
}

func TestShmIsEmptiedAfterEachJob(t *testing.T) {
	r := newRunner(t)
	confineRunner(t, r)
	// A stand-in for /dev/shm: the helper allows writes beneath /dev/shm only, so the job writes
	// through it when it exists; the cleanup itself is what this test checks, on its own directory.
	shm := t.TempDir()
	r.ShmDir = shm
	if err := os.WriteFile(filepath.Join(shm, "left"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(shm, "dir"), 0o700); err != nil {
		t.Fatal(err)
	}
	// A symlink to a file outside: the link goes, the target stays (CWE-59).
	target := filepath.Join(t.TempDir(), "keep")
	if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(shm, "link")); err != nil {
		t.Fatal(err)
	}
	job := mustJob(t, map[string]any{"job_id": "run-shm", "steps": steps([]string{"true"})}, r.Limits)
	if _, err := r.Run(context.Background(), job); err != nil {
		t.Fatal(err)
	}
	if ents, _ := os.ReadDir(shm); len(ents) != 0 {
		t.Fatalf("shm not emptied: %v", ents)
	}
	if b, err := os.ReadFile(target); err != nil || string(b) != "keep" {
		t.Fatal("the cleanup followed a symlink")
	}
	// Off when unset.
	r.ShmDir = ""
	_ = os.WriteFile(filepath.Join(shm, "stay"), []byte("x"), 0o600)
	if _, err := r.Run(context.Background(), mustJob(t, map[string]any{"job_id": "run-shm2", "steps": steps([]string{"true"})}, r.Limits)); err != nil {
		t.Fatal(err)
	}
	if ents, _ := os.ReadDir(shm); len(ents) != 1 {
		t.Fatalf("cleanup ran with ShmDir unset: %v", ents)
	}
}
