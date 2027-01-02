//go:build windows

package sandbox

// sys_windows_test.go -- tests of the Windows sandbox layer (sys_windows.go, confine_windows.go). They run only on
// Windows (the PC batch or the VM); the cloud only compiles them (GOOS=windows go test -c).
//
// Security coverage:
//   - the job helper's structures match the C layout the kernel checks (a wrong size would fail closed, not open);
//   - a confined step runs at low integrity, writes inside its workspace but not outside it or in the work root,
//     and cannot open the runner or the helper for memory access, handle duplication or thread creation, nor end
//     a runner protected as Harden protects it (CWE-284, NIST AC-6); the same step unconfined can write outside;
//   - the start-up clean-up removes workspaces an earlier run left (CWE-668);
//   - a grandchild a step leaves behind dies with the step (KILL_ON_JOB_CLOSE, CWE-404), while unconfined it lives;
//   - the process and memory limits hold (CWE-400, CWE-770);
//   - the helper fails closed on bad arguments; the start-up self check passes;
//   - PATH lookup finds .exe files only; a junction is never followed by safeJoin or collect (CWE-59);
//   - a job cannot replace a fixed environment entry by changing its case (CWE-454);
//   - the firewall check accepts only all three profiles on with outbound blocked and no outbound allow rule but the
//     DHCP client's (NIST SC-7, CWE-636);
//   - the gateway's probe of a Windows runner (P2P-AI-Gateways/Go/internal/gateway/probe.go probeWindowsOS) works in
//     a confined job: Windows PowerShell at low integrity prints the platform and the OS architecture, the two lines
//     the gateway reads (Windows VM release, part 3b);
//   - the gateway's Windows builds of the os-linux tools (os_windows_tools.go: os_info, disk_usage, processes,
//     toolchains, packages_list) run in a confined job and print what the tools promise; packages_list's filter
//     travels in the environment, not in the script (CWE-78; part 3d); so do the os-windows tools' (services_status,
//     event_log_tail: the event log is readable from a confined job and the lines carry a UTC time);
//   - a step, confined or not, sees exactly the runner's environment and none of the account's own (CWE-526, CWE-427).
//
// The KillAll test ends every process of the account running it, so it runs only when P2P_SANDBOX_TEST_KILLALL=1,
// on a dedicated account (the VM's runner account), never on a desktop.
//
// Dependencies: Go standard library only.

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// probeArg is os.Args[1] of the probe mode: the test binary, started as a job step, does one thing and reports it.
const probeArg = "p2psandbox-test-probe"

// TestMain dispatches the helper modes (the test binary is the job helper, as p2psandbox.exe is in production), the
// stand-in for p2p-winbox-codex.exe (codex_windows_test.go) and the probe mode.
func TestMain(m *testing.M) {
	if code, ok := ConfineMain(); ok {
		os.Exit(code)
	}
	if strings.EqualFold(filepath.Base(os.Args[0]), standInName) {
		os.Exit(standInMain())
	}
	if len(os.Args) > 2 && os.Args[1] == probeArg {
		os.Exit(probe(os.Args[2:]))
	}
	os.Exit(m.Run())
}

// processRights are the access rights a job must not get on the runner or the helper (winnt.h): each would let it
// read or change the process, take its handles (the job object's) or run code in it.
var processRights = []struct {
	name  string
	right uint32
}{
	{"create_thread", 0x0002}, {"vm_operation", 0x0008}, {"vm_read", 0x0010}, {"vm_write", 0x0020},
	{"dup_handle", 0x0040}, {"create_process", 0x0080}, {"set_information", 0x0200}, {"suspend_resume", 0x0800},
}

// probe is the job side of the tests. Each action prints one or more "key=value" lines and exits 0 unless noted.
func probe(a []string) int {
	switch a[0] {
	case "write": // write a[1]
		if err := os.WriteFile(a[1], []byte("x"), 0o600); err != nil {
			fmt.Println("write=denied")
		} else {
			fmt.Println("write=ok")
		}
	case "read": // read a[1] (windows-mxc tests, native_windows_test.go)
		if b, err := os.ReadFile(a[1]); err != nil {
			fmt.Println("read=denied")
		} else {
			fmt.Println("read=" + strings.TrimSpace(string(b)))
		}
	case "exit3": // exit with code 3 (exit codes pass through the backend)
		return 3
	case "dial": // TCP connect to a[1] within 3 s
		if c, err := net.DialTimeout("tcp4", a[1], 3*time.Second); err != nil {
			fmt.Println("dial=denied")
		} else {
			c.Close()
			fmt.Println("dial=ok")
		}
	case "integrity":
		sid, err := integritySID()
		if err != nil {
			fmt.Println("integrity=error")
			return 1
		}
		fmt.Println("integrity=" + sid)
	case "open", "openparent": // open a[1] (a pid), or this process's parent (the helper)
		var pid uint32
		if a[0] == "open" {
			n, err := strconv.ParseUint(a[1], 10, 32)
			if err != nil {
				return 2
			}
			pid = uint32(n)
		} else {
			p, err := parentPID(uint32(os.Getpid()))
			if err != nil {
				fmt.Println("parent=error")
				return 1
			}
			pid = p
		}
		openProbe(pid)
	case "orphan": // start a child that writes a[1] after 3 s, and exit at once
		exe, _ := os.Executable()
		c := exec.Command(exe, probeArg, "late", a[1])
		if err := c.Start(); err != nil {
			fmt.Println("orphan=error")
			return 1
		}
		fmt.Println("orphan=started")
	case "late":
		time.Sleep(3 * time.Second)
		_ = os.WriteFile(a[1], []byte("late"), 0o600)
	case "spawn": // try to start a[1] sleeping children
		n, _ := strconv.Atoi(a[1])
		exe, _ := os.Executable()
		// A successful Start is not proof the child is running: when a child would exceed the job's
		// active-process limit, Windows may let CreateProcess return and then end the child at once.
		// Count only children still alive after a short settle time, so the limit check measures
		// what the job object actually allowed to run.
		exited := make(chan struct{}, n)
		started := 0
		for i := 0; i < n; i++ {
			c := exec.Command(exe, probeArg, "sleep")
			if c.Start() == nil {
				started++
				go func() { _ = c.Wait(); exited <- struct{}{} }()
			}
		}
		time.Sleep(time.Second)
		fmt.Printf("started=%d\n", started-len(exited))
	case "sleep":
		time.Sleep(30 * time.Second)
	case "protected": // protect this process as the runner protects itself, then wait for stdin to close
		if err := protectProcess(); err != nil {
			fmt.Println("protected=error")
			return 1
		}
		fmt.Println("protected=ready")
		_, _ = io.Copy(io.Discard, os.Stdin)
	case "alloc": // commit a[1] MB
		n, _ := strconv.Atoi(a[1])
		b := make([]byte, n<<20)
		for i := 0; i < len(b); i += 4096 {
			b[i] = 1
		}
		fmt.Println("alloc=ok")
	default:
		return 2
	}
	return 0
}

// openProbe prints, for each right, whether this process can open pid with it.
func openProbe(pid uint32) {
	for _, r := range processRights {
		if h, err := syscall.OpenProcess(r.right, false, pid); err == nil {
			_ = syscall.CloseHandle(h)
			fmt.Println(r.name + "=ok")
		} else {
			fmt.Println(r.name + "=denied")
		}
	}
	for _, r := range []struct {
		name  string
		right uint32
	}{{"query_limited", processQueryLimitedInformation}, {"terminate", processTerminate}} {
		if h, err := syscall.OpenProcess(r.right, false, pid); err == nil {
			_ = syscall.CloseHandle(h)
			fmt.Println(r.name + "=ok")
		} else {
			fmt.Println(r.name + "=denied")
		}
	}
}

// integritySID returns the integrity level SID of this process's token, such as S-1-16-4096 (low).
func integritySID() (string, error) {
	tok, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return "", err
	}
	defer tok.Close()
	var n uint32
	_ = syscall.GetTokenInformation(tok, tokenIntegrityLevelClass, nil, 0, &n)
	if n == 0 || n > 4096 {
		return "", fmt.Errorf("token information size %d", n)
	}
	buf := make([]byte, n)
	if err := syscall.GetTokenInformation(tok, tokenIntegrityLevelClass, &buf[0], n, &n); err != nil {
		return "", err
	}
	return (*tokenMandatoryLabel)(unsafe.Pointer(&buf[0])).Label.Sid.String()
}

// parentPID finds the parent of pid in a process snapshot.
func parentPID(pid uint32) (uint32, error) {
	snap, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return 0, err
	}
	defer syscall.CloseHandle(snap)
	var pe syscall.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	for err = syscall.Process32First(snap, &pe); err == nil; err = syscall.Process32Next(snap, &pe) {
		if pe.ProcessID == pid {
			return pe.ParentProcessID, nil
		}
	}
	return 0, fmt.Errorf("process %d not found", pid)
}

// winRunner returns a runner on a fresh work root with the Windows PATH, confined through the test binary when
// confined is true (after the start-up self check, as cmd/p2psandbox does).
func winRunner(t *testing.T, confined bool) *Runner {
	t.Helper()
	r, err := NewRunner(t.TempDir(), DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	r.Path, r.JobProcs, r.JobMemoryMB = DefaultWindowsPath, 16, 1024
	if confined {
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		if err := ConfineCheck(exe, r.WorkRoot); err != nil {
			t.Fatalf("self check: %v", err)
		}
		r.ConfineExe = exe
	}
	return r
}

// probeSteps turns probe actions into job steps that run the test binary.
func probeSteps(t *testing.T, actions ...[]string) []any {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	out := []any{}
	for _, a := range actions {
		argv := []any{exe, probeArg}
		for _, s := range a {
			argv = append(argv, s)
		}
		out = append(out, map[string]any{"argv": argv, "timeout_s": float64(60)})
	}
	return out
}

// runProbe runs the actions as one job and returns its step results.
func runProbe(t *testing.T, r *Runner, actions ...[]string) []StepResult {
	t.Helper()
	job, err := ParseJob(map[string]any{"job_id": "run-win-probe", "stop_on_failure": false,
		"steps": probeSteps(t, actions...)}, r.Limits)
	if err != nil {
		t.Fatal(err)
	}
	ev, err := r.Run(context.Background(), job)
	if err != nil {
		t.Fatal(err)
	}
	if len(ev.Steps) != len(actions) {
		t.Fatalf("got %d step results for %d steps", len(ev.Steps), len(actions))
	}
	return ev.Steps
}

// has reports whether a step printed the line want.
func has(s StepResult, want string) bool {
	for _, l := range strings.Split(strings.ReplaceAll(s.Stdout, "\r\n", "\n"), "\n") {
		if l == want {
			return true
		}
	}
	return false
}

func TestJobStructSizes(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		t.Skip("the job structures are checked on 64-bit Windows only (amd64, arm64)")
	}
	if got := unsafe.Sizeof(jobBasicLimit{}); got != 64 {
		t.Fatalf("JOBOBJECT_BASIC_LIMIT_INFORMATION is 64 bytes, got %d", got)
	}
	if got := unsafe.Sizeof(jobExtendedLimit{}); got != 144 {
		t.Fatalf("JOBOBJECT_EXTENDED_LIMIT_INFORMATION is 144 bytes, got %d", got)
	}
	if got := unsafe.Sizeof(tokenMandatoryLabel{}); got != 16 {
		t.Fatalf("TOKEN_MANDATORY_LABEL is 16 bytes, got %d", got)
	}
}

func TestConfineCheckPasses(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err := ConfineCheck(exe, t.TempDir()); err != nil {
		t.Fatal(err)
	}
}

func TestHelperFailsClosedOnBadArguments(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want int
	}{
		{nil, 126},
		{[]string{"4", "0", "", "x"}, 126},
		{[]string{"0", "0", `C:\Windows\System32\cmd.exe`, "cmd"}, 126},
		{[]string{"4", "-1", `C:\Windows\System32\cmd.exe`, "cmd"}, 126},
		{[]string{"x", "0", `C:\Windows\System32\cmd.exe`, "cmd"}, 126},
	} {
		// Each case runs in a fresh helper process: ConfineExec joins a job object, which must not happen to the
		// test process itself.
		exe, _ := os.Executable()
		cmd := exec.Command(exe)
		cmd.Args = append([]string{ConfineArgv0}, tc.args...)
		err := cmd.Run()
		code := 0
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		}
		if code != tc.want {
			t.Errorf("args %q: exit %d, want %d", tc.args, code, tc.want)
		}
	}
	// A missing command: the job is set up, the start fails, 127.
	exe, _ := os.Executable()
	cmd := exec.Command(exe)
	cmd.Args = []string{ConfineArgv0, "4", "0", `C:\no\such\program.exe`, "x"}
	if err := cmd.Run(); err == nil {
		t.Fatal("a missing command ran")
	} else if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 127 {
		t.Fatalf("missing command: %v, want exit 127", err)
	}
}

func TestConfinedStepRunsAtLowIntegrityAndWritesOnlyItsWorkspace(t *testing.T) {
	outside := t.TempDir()
	r := winRunner(t, true)
	res := runProbe(t, r,
		[]string{"integrity"},
		[]string{"write", "inside.txt"},
		[]string{"write", filepath.Join(outside, "new.txt")},
		[]string{"write", filepath.Join(r.WorkRoot, "planted.txt")},
	)
	if !has(res[0], "integrity=S-1-16-4096") {
		t.Fatalf("confined step is not at low integrity: %q %q", res[0].Stdout, res[0].Stderr)
	}
	if !has(res[1], "write=ok") {
		t.Fatalf("confined step cannot write its workspace: %q %q", res[1].Stdout, res[1].Stderr)
	}
	if !has(res[2], "write=denied") || !has(res[3], "write=denied") {
		t.Fatalf("confined step wrote outside its workspace: %q / %q", res[2].Stdout, res[3].Stdout)
	}
	for _, p := range []string{filepath.Join(outside, "new.txt"), filepath.Join(r.WorkRoot, "planted.txt")} {
		if _, err := os.Lstat(p); err == nil {
			t.Fatalf("%s exists", p)
		}
	}
	// The control: unconfined, the same step writes outside.
	u := winRunner(t, false)
	res = runProbe(t, u, []string{"write", filepath.Join(outside, "new.txt")})
	if !has(res[0], "write=ok") {
		t.Fatalf("unconfined control could not write outside: %q %q", res[0].Stdout, res[0].Stderr)
	}
}

func TestConfinedStepCannotOpenTheRunnerOrTheHelper(t *testing.T) {
	r := winRunner(t, true)
	self := strconv.Itoa(os.Getpid())
	res := runProbe(t, r, []string{"open", self}, []string{"openparent"})
	for i, who := range []string{"runner", "helper"} {
		if !has(res[i], "query_limited=ok") {
			t.Fatalf("%s: the probe did not run as expected: %q %q", who, res[i].Stdout, res[i].Stderr)
		}
		for _, pr := range processRights {
			if !has(res[i], pr.name+"=denied") {
				t.Errorf("a job can open the %s with %s: %q", who, pr.name, res[i].Stdout)
			}
		}
		// The integrity policy does not cover PROCESS_TERMINATE (the PC run of 2026-11-12 found terminate true for
		// both). The runner therefore takes it out of its own DACL (TestJobCannotEndAProtectedRunner); a job that
		// ends its own helper only ends its own step.
		t.Logf("%s (unprotected): terminate %v", who, has(res[i], "terminate=ok"))
	}
}

// TestJobCannotEndAProtectedRunner: a job at low integrity may end an unprotected medium process (the test above
// records it), so the runner takes PROCESS_TERMINATE out of its own DACL (protectProcess, called by Harden). A
// child of the test, protected the same way, stands for the runner here.
func TestJobCannotEndAProtectedRunner(t *testing.T) {
	// The protection relies on the runner's account not being an elevated administrator: an elevated token's
	// Administrators group, kept in the job's low-integrity copy, matches the DACL's Administrators entry. The runner
	// refuses to run elevated (CheckNotElevated), so an elevated test proves nothing here (PC run rd33).
	if err := CheckNotElevated(); err != nil {
		t.Skip("run as a standard, non-elevated account: " + err.Error())
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	c := exec.Command(exe, probeArg, "protected")
	in, err := c.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := c.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	// Closing stdin ends the child: the test's own account cannot end it either once it is protected.
	defer func() { _ = in.Close(); _ = c.Wait() }()
	line, _ := bufio.NewReader(out).ReadString('\n')
	if strings.TrimSpace(line) != "protected=ready" {
		t.Fatalf("the protected child did not start: %q", line)
	}
	res := runProbe(t, winRunner(t, true), []string{"open", strconv.Itoa(c.Process.Pid)})
	if !has(res[0], "query_limited=ok") {
		t.Fatalf("the probe did not run as expected: %q %q", res[0].Stdout, res[0].Stderr)
	}
	if !has(res[0], "terminate=denied") {
		t.Fatalf("a job can end a protected runner: %q", res[0].Stdout)
	}
	for _, pr := range processRights {
		if !has(res[0], pr.name+"=denied") {
			t.Errorf("a job can open a protected runner with %s", pr.name)
		}
	}
}

func TestCleanStartRemovesLeftoverWorkspaces(t *testing.T) {
	r := winRunner(t, false)
	for _, d := range []string{"job-1", "session-2", "check-3", "keep"} {
		if err := os.MkdirAll(filepath.Join(r.WorkRoot, d, "sub"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(r.WorkRoot, d, "sub", "f.txt"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	r.CleanStart()
	for _, d := range []string{"job-1", "session-2", "check-3"} {
		if _, err := os.Lstat(filepath.Join(r.WorkRoot, d)); err == nil {
			t.Errorf("%s was left", d)
		}
	}
	if _, err := os.Lstat(filepath.Join(r.WorkRoot, "keep", "sub", "f.txt")); err != nil {
		t.Error("CleanStart removed a folder that is not a workspace")
	}
}

// TestLabelRefusedSaysWhatToDo: found on the PC (2026-12-26), where drive A: gives normal accounts "Modify" only. The
// label is refused, and the error has to say which right is missing, without a path (CWE-209).
func TestLabelRefusedSaysWhatToDo(t *testing.T) {
	other := labelError(syscall.ERROR_PATH_NOT_FOUND)
	if errors.Is(other, errLabelNoRights) || !errors.Is(other, syscall.ERROR_PATH_NOT_FOUND) {
		t.Errorf("another failure: %v", other)
	}
	denied := labelError(syscall.ERROR_ACCESS_DENIED)
	if !errors.Is(denied, errLabelNoRights) || !errors.Is(denied, syscall.ERROR_ACCESS_DENIED) {
		t.Errorf("a refused label: %v", denied)
	}

	// The real thing: a folder on which this account has "Modify" and nothing else.
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "modify-only")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	icacls := filepath.Join(systemRoot(), "System32", "icacls.exe") // SECURITY: absolute path, no PATH search (CWE-426)
	if out, err := exec.Command(icacls, dir, "/inheritance:r", "/grant:r", "*"+u.Uid+":(OI)(CI)M").CombinedOutput(); err != nil {
		t.Skipf("icacls cannot set the folder's rights here: %v %s", err, out)
	}
	err = labelWorkspace(dir)
	if err == nil {
		t.Skip("this account may label a folder without full control")
	}
	if !errors.Is(err, errLabelNoRights) || strings.Contains(err.Error(), "modify-only") {
		t.Errorf("a folder with Modify only: %v", err)
	}
}

func TestHelperEndsWhatTheStepLeftBehind(t *testing.T) {
	// The late child writes into a folder with the low label, so a low-integrity process may write there.
	drop := t.TempDir()
	if err := labelWorkspace(drop); err != nil {
		t.Fatal(err)
	}
	for _, confined := range []bool{true, false} {
		mark := filepath.Join(drop, fmt.Sprintf("late-%v.txt", confined))
		res := runProbe(t, winRunner(t, confined), []string{"orphan", mark})
		if !has(res[0], "orphan=started") {
			t.Fatalf("confined=%v: %q %q", confined, res[0].Stdout, res[0].Stderr)
		}
		time.Sleep(6 * time.Second)
		_, err := os.Lstat(mark)
		if confined && err == nil {
			t.Fatal("a process the confined step left behind outlived it")
		}
		if !confined && err != nil {
			t.Fatal("unconfined control: the left-behind process did not run, so the test proves nothing")
		}
	}
}

func TestJobLimitsHold(t *testing.T) {
	r := winRunner(t, true)
	r.JobProcs, r.JobMemoryMB = 4, 256
	res := runProbe(t, r, []string{"spawn", "20"}, []string{"alloc", "16"}, []string{"alloc", "1024"})
	var started int
	for _, l := range strings.Split(strings.ReplaceAll(res[0].Stdout, "\r\n", "\n"), "\n") {
		if strings.HasPrefix(l, "started=") {
			started, _ = strconv.Atoi(strings.TrimPrefix(l, "started="))
		}
	}
	if started >= 20 || started > r.JobProcs {
		t.Fatalf("process limit %d: the step started %d children (%q)", r.JobProcs, started, res[0].Stdout)
	}
	if res[1].ExitCode != 0 || !has(res[1], "alloc=ok") {
		t.Fatalf("a small allocation failed: exit %d %q", res[1].ExitCode, res[1].Stderr)
	}
	if res[2].ExitCode == 0 || has(res[2], "alloc=ok") {
		t.Fatalf("a 1 GiB allocation passed a 256 MiB job memory limit")
	}
}

func TestLookPathOnWindows(t *testing.T) {
	for _, name := range []string{"cmd", "cmd.exe", "CMD"} {
		p, err := lookPath(name, DefaultWindowsPath)
		if err != nil || !strings.EqualFold(filepath.Base(p), "cmd.exe") {
			t.Fatalf("lookPath(%q) = %q, %v", name, p, err)
		}
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "tool.bat"), []byte("@echo x\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if p, err := lookPath("tool", dir); err == nil {
		t.Fatalf("a batch file was found as a program: %s", p)
	}
	if p, err := lookPath("tool.bat", dir); err == nil {
		t.Fatalf("a batch file was accepted as a program: %s", p)
	}
	if _, err := lookPath("no-such-program", DefaultWindowsPath); err == nil {
		t.Fatal("a missing program was found")
	}
	if !hasPathSeparator(`bin\tool`) || !hasPathSeparator("bin/tool") || hasPathSeparator("tool") {
		t.Fatal("hasPathSeparator")
	}
}

func TestJunctionsAreNeverFollowed(t *testing.T) {
	ws, target := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(target, "secret.txt"), []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	// mklink /J needs no privilege (a symbolic link would need SeCreateSymbolicLinkPrivilege or developer mode).
	out, err := exec.Command(filepath.Join(os.Getenv("SystemRoot"), `System32\cmd.exe`), "/c", "mklink", "/J",
		filepath.Join(ws, "j"), target).CombinedOutput()
	if err != nil {
		t.Fatalf("mklink /J: %v %s", err, out)
	}
	if _, ok := safeJoin(ws, "j/secret.txt"); ok {
		t.Fatal("safeJoin followed a junction")
	}
	art, err := collect(ws, "run-junction", []string{"j", "j/secret.txt"}, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	if len(art.Files) != 0 || art.Skipped == 0 {
		t.Fatalf("collect took a file through a junction: %+v", art.Files)
	}
}

func TestFixedEnvironmentIgnoresCase(t *testing.T) {
	for _, k := range []string{"Path", "path", "SystemRoot", "SYSTEMROOT", "Temp", "ComSpec", "UserProfile", "AppData"} {
		if !platformReservedEnv(k) {
			t.Errorf("%s is not reserved", k)
		}
	}
	if platformReservedEnv("MY_SETTING") {
		t.Error("MY_SETTING is reserved")
	}
	r := winRunner(t, false)
	env := r.environ(`C:\w\job-1`, map[string]string{"Path": `C:\evil`, "ComSpec": `C:\evil\cmd.exe`, "MY_SETTING": "1"})
	if !strings.HasPrefix(env[0], "PATH=") || env[0] != "PATH="+DefaultWindowsPath {
		t.Fatalf("PATH is not first or was changed: %q", env[0])
	}
	seen := false
	for _, e := range env {
		if strings.Contains(e, `C:\evil`) {
			t.Fatalf("a job replaced a fixed entry: %q", e)
		}
		seen = seen || e == "MY_SETTING=1"
	}
	if !seen {
		t.Fatal("a job's own entry is missing")
	}
}

// TestSystemRootFallsBack: only the usual form of %SystemRoot% decides where Windows' own programs are started from.
func TestSystemRootFallsBack(t *testing.T) {
	for set, want := range map[string]string{`D:\Windows`: `D:\Windows`, "": `C:\Windows`, `\\host\share`: `C:\Windows`,
		`Windows`: `C:\Windows`, "C:\\Windows\nx": `C:\Windows`, `C:\Win;C:\x`: `C:\Windows`} {
		t.Setenv("SystemRoot", set)
		if got := systemRoot(); got != want {
			t.Errorf("SystemRoot=%q: %q, want %q", set, got, want)
		}
	}
}

func TestCheckFirewall(t *testing.T) {
	const profiles = "Domain True Block\r\nPrivate True Block\r\nPublic True Block\r\n"
	for name, out := range map[string]string{
		"no outbound rule": profiles + "End\r\n",
		"only DHCP":        profiles + "OutboundAllow CoreNet-DHCP-Out\r\nEnd\r\n",
	} {
		if err := checkFirewall([]byte(out)); err != nil {
			t.Errorf("%s: refused: %v", name, err)
		}
	}
	for name, out := range map[string]string{
		"outbound allowed":   "Domain True Block\nPrivate True Allow\nPublic True Block\nEnd\n",
		"profile off":        "Domain True Block\nPrivate True Block\nPublic False Block\nEnd\n",
		"profile missing":    "Domain True Block\nPrivate True Block\nEnd\n",
		"profile twice":      "Domain True Block\nDomain True Block\nPrivate True Block\nPublic True Block\nEnd\n",
		"not configured":     "Domain True NotConfigured\nPrivate True Block\nPublic True Block\nEnd\n",
		"unexpected line":    profiles + "WARNING: x\nEnd\n",
		"a program let out":  profiles + "OutboundAllow MicrosoftEdge-mDNS-Out\nEnd\n",
		"a user rule":        profiles + "OutboundAllow {0a1b2c3d-0000-4000-8000-000000000000}\nOutboundAllow CoreNet-DHCP-Out\nEnd\n",
		"DHCPv6 not listed":  profiles + "OutboundAllow CoreNet-DHCPV6-Out\nEnd\n",
		"no end line":        profiles,
		"line after the end": profiles + "End\nOutboundAllow x\n",
		"overlong rule name": profiles + "OutboundAllow " + strings.Repeat("x", 300) + "\nEnd\n",
		"empty":              "",
		"too long":           profiles + strings.Repeat("OutboundAllow CoreNet-DHCP-Out\n", 10000) + "End\n",
	} {
		if err := checkFirewall([]byte(out)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestKillAllReapsAndClearsLowStores ends EVERY process of the account running it. Only on a dedicated account.
func TestKillAllReapsAndClearsLowStores(t *testing.T) {
	if os.Getenv("P2P_SANDBOX_TEST_KILLALL") != "1" {
		t.Skip("set P2P_SANDBOX_TEST_KILLALL=1 on a dedicated account only (this ends every process of the account, " +
			"so run the compiled test binary itself, not through go test, whose go.exe it would end too)")
	}
	tok, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		t.Fatal(err)
	}
	home, err := tok.GetUserProfileDirectory()
	tok.Close()
	if err != nil {
		t.Fatal(err)
	}
	low := filepath.Join(home, `AppData\LocalLow`)
	if err := os.MkdirAll(low, 0o700); err != nil {
		t.Fatal(err)
	}
	plant := filepath.Join(low, "planted-by-job.txt")
	r := winRunner(t, true)
	r.KillAll = true
	// The confined step plants a file in LocalLow (low-labelled, so a low job may) and leaves a sleeper behind
	// outside the job: KillAll must end it and clear the file.
	res := runProbe(t, r, []string{"write", plant})
	if !has(res[0], "write=ok") {
		t.Skipf("LocalLow is not writable at low integrity here: %q", res[0].Stdout)
	}
	if _, err := os.Lstat(plant); err == nil {
		t.Fatal("KillAll left a file a job planted in LocalLow")
	}
	exe, _ := os.Executable()
	sleeper := exec.Command(exe, probeArg, "sleep")
	if err := sleeper.Start(); err != nil {
		t.Fatal(err)
	}
	r.reap()
	done := make(chan error, 1)
	go func() { done <- sleeper.Wait() }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		_ = sleeper.Process.Kill()
		t.Fatal("KillAll left a process of the account running")
	}
}

// gatewayProbeOS is the gateway's OS step for a Windows runner, copied verbatim from
// P2P-AI-Gateways/Go/internal/gateway/probe.go probeWindowsOS (the two modules share no code; a cloud check compares
// the two lists).
var gatewayProbeOS = []string{"powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-Command",
	"[Environment]::OSVersion.Platform;[Runtime.InteropServices.RuntimeInformation]::OSArchitecture"}

// TestGatewayProbeOSCommand runs the gateway's OS probe as a confined job step (low integrity, job object, the
// default job PATH and the built-from-scratch environment) and checks that it prints exactly what the gateway reads:
// "Win32NT", then the .NET name of this machine's architecture. A runner where this fails would never be confirmed
// as Windows, so no Windows run would reach it (the gateway fails closed).
func TestGatewayProbeOSCommand(t *testing.T) {
	want := map[string]string{"amd64": "X64", "arm64": "Arm64", "386": "X86"}[runtime.GOARCH]
	if want == "" {
		t.Skipf("no .NET architecture name for %s", runtime.GOARCH)
	}
	r := winRunner(t, true)
	argv := []any{}
	for _, a := range gatewayProbeOS {
		argv = append(argv, a)
	}
	job, err := ParseJob(map[string]any{"job_id": "probe-win-os", "stop_on_failure": false,
		// 60 s like the other PowerShell steps here: a cold powershell.exe start on a busy hosted Windows runner
		// passed 15 s on 2026-12-18 (timed out with no output). The probe's correctness check is unchanged.
		"steps": []any{map[string]any{"argv": argv, "timeout_s": float64(60)}}}, r.Limits)
	if err != nil {
		t.Fatal(err)
	}
	ev, err := r.Run(context.Background(), job)
	if err != nil {
		t.Fatal(err)
	}
	if len(ev.Steps) != 1 {
		t.Fatalf("got %d step results", len(ev.Steps))
	}
	st := ev.Steps[0]
	var lines []string
	for _, l := range strings.Split(st.Stdout, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			lines = append(lines, l)
		}
	}
	if st.ExitCode != 0 || st.TimedOut || len(lines) != 2 || lines[0] != "Win32NT" || !strings.EqualFold(lines[1], want) {
		t.Fatalf("probe step: exit %d, timed out %v, start error %q, stdout %q, stderr %q (want Win32NT and %s)",
			st.ExitCode, st.TimedOut, st.StartError, st.Stdout, st.Stderr, want)
	}
}

// The gateway's Windows builds of the os-linux tools (os_info, disk_usage, processes, toolchains, packages_list) and
// the os-windows tools (services_status, event_log_tail), copied verbatim from P2P-AI-Gateways/Go/internal/gateway/os_windows_tools.go (the two modules share no code; a cloud
// check compares the copies with the originals).
const (
	windowsOSInfoScript = `$k = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'; ` +
		`'ProductName: ' + $k.ProductName; 'EditionID: ' + $k.EditionID; 'DisplayVersion: ' + $k.DisplayVersion; ` +
		`'Build: ' + $k.CurrentBuild + '.' + $k.UBR; ` +
		`if ([int]$k.CurrentBuild -ge 22000) { 'Note: build 22000 or later is Windows 11, whatever ProductName says' }; ` +
		`'Version: ' + [Environment]::OSVersion.VersionString; ` +
		`'Architecture: ' + [Runtime.InteropServices.RuntimeInformation]::OSArchitecture`
	windowsDiskUsageScript = `[System.IO.DriveInfo]::GetDrives() | Where-Object { $_.IsReady } | ForEach-Object { ` +
		`'{0} {1} {2} MB free of {3} MB' -f $_.Name, $_.DriveFormat, ` +
		`[math]::Floor($_.AvailableFreeSpace / 1MB), [math]::Floor($_.TotalSize / 1MB) }`
	windowsProcessesScript = `Get-Process | Sort-Object Id | Select-Object -First 200 | ` +
		`ForEach-Object { '{0} {1}' -f $_.Id, $_.ProcessName }`
	windowsToolchainsScript = `foreach ($c in @('python', 'py', 'go', 'node', 'npm', 'gcc', 'cargo', 'rustc', 'git', 'cmake', 'dotnet', 'java')) { ` +
		`$cmd = Get-Command -Name $c -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1; ` +
		`if ($cmd) { $a = if ($c -eq 'go') { 'version' } else { '--version' }; ` +
		`$v = & $cmd.Source $a 2>&1 | Select-Object -First 1; $c + ': ' + [string]$v } ` +
		`else { $c + ': not installed' } }`
	windowsProgramsScript = `$f = $env:P2P_TOOL_FILTER; ` +
		`$keys = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'); ` +
		`Get-ItemProperty -Path $keys -ErrorAction SilentlyContinue | ` +
		`Where-Object { $_.DisplayName -and (-not $f -or $_.DisplayName.IndexOf($f, [StringComparison]::OrdinalIgnoreCase) -ge 0) } | ` +
		`Sort-Object DisplayName -Unique | Select-Object -First 300 | ForEach-Object { $_.DisplayName + ' ' + $_.DisplayVersion }`
	// services_status: the filter matches the service name or its display name as plain text. A property the job
	// may not read (low integrity) is shown as unknown instead of ending the script.
	windowsServicesScript = `$f = $env:P2P_TOOL_FILTER; ` +
		`Get-Service -ErrorAction SilentlyContinue | ` +
		`Where-Object { -not $f -or $_.Name.IndexOf($f, [StringComparison]::OrdinalIgnoreCase) -ge 0 -or ` +
		`([string]$_.DisplayName).IndexOf($f, [StringComparison]::OrdinalIgnoreCase) -ge 0 } | ` +
		`Sort-Object Name | Select-Object -First 300 | ForEach-Object { ` +
		`$t = try { [string]$_.StartType } catch { 'unknown' }; '{0} {1} {2} {3}' -f $_.Name, $_.Status, $t, $_.DisplayName }`
	// event_log_tail: the log and count come from the environment; the gateway allowed only the logs and counts above.
	// The script checks them once more and prints an error line instead of a stack trace when the log cannot be read.
	windowsEventLogScript = `$l = $env:P2P_TOOL_LOG; $n = 0; ` +
		`if (@('System', 'Application') -notcontains $l -or -not [int]::TryParse($env:P2P_TOOL_COUNT, [ref]$n) -or $n -lt 1 -or $n -gt 50) { 'error: bad log or count'; exit 2 }; ` +
		`try { Get-WinEvent -LogName $l -MaxEvents $n -ErrorAction Stop | ForEach-Object { ` +
		`$m = [string]$_.Message; if ($m) { $m = ($m -split '\r?\n')[0] }; if ($m.Length -gt 200) { $m = $m.Substring(0, 200) }; ` +
		`'{0} {1} {2} {3} {4}' -f $_.TimeCreated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture), $_.LevelDisplayName, $_.ProviderName, $_.Id, $m } } ` +
		`catch { 'error: ' + $_.Exception.GetType().Name }`
)

// TestGatewayOSToolScripts runs each Windows script the gateway sends for the os-linux tools as a confined job step (low
// integrity, job object, the default job PATH and the built-from-scratch environment) with the gateway's exact
// PowerShell options, and checks that it ends with exit 0 and prints what the tool promises. packages_list runs once
// without and once with a filter in P2P_TOOL_FILTER (the filter is data, never part of the script). Each case is a
// subtest, so the log shows a pass or fail per tool.
func TestGatewayOSToolScripts(t *testing.T) {
	arch := map[string]string{"amd64": "X64", "arm64": "Arm64", "386": "X86"}[runtime.GOARCH]
	r := winRunner(t, true)
	cases := []struct {
		name, script string
		env          map[string]any
		want         []string // each must appear in stdout
	}{
		{"os_info", windowsOSInfoScript, nil, []string{"ProductName: ", "Build: ", "Version: Microsoft Windows", "Architecture: " + arch}},
		{"disk_usage", windowsDiskUsageScript, nil, []string{"MB free of"}},
		{"processes", windowsProcessesScript, nil, []string{"powershell"}},
		{"toolchains", windowsToolchainsScript, nil, []string{"python: ", "go: ", "git: ", "java: "}},
		{"packages_list", windowsProgramsScript, nil, nil},
		{"packages_list_filtered", windowsProgramsScript, map[string]any{"P2P_TOOL_FILTER": "zz-no-such-program-zz"}, nil},
		// os-windows: the event log service is always running; a filter that matches nothing prints nothing.
		{"services_status", windowsServicesScript, nil, []string{"EventLog Running "}},
		{"services_status_filtered", windowsServicesScript, map[string]any{"P2P_TOOL_FILTER": "zz-no-such-service-zz"}, nil},
		{"event_log_tail_system", windowsEventLogScript, map[string]any{"P2P_TOOL_LOG": "System", "P2P_TOOL_COUNT": "5"}, nil},
		{"event_log_tail_application", windowsEventLogScript, map[string]any{"P2P_TOOL_LOG": "Application", "P2P_TOOL_COUNT": "3"}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if strings.Contains(c.script, `"`) {
				t.Fatal("the script must hold no double quote")
			}
			st := runPowerShell(t, r, "tool-win-"+strings.ReplaceAll(c.name, "_", "-"), c.script, c.env)
			for _, w := range c.want {
				if !strings.Contains(st.Stdout, w) {
					t.Fatalf("stdout %q lacks %q (stderr %q)", st.Stdout, w, st.Stderr)
				}
			}
			if strings.HasSuffix(c.name, "_filtered") && strings.TrimSpace(st.Stdout) != "" {
				t.Fatalf("a filter that matches nothing printed %q", st.Stdout)
			}
			if strings.HasPrefix(c.name, "event_log_tail") {
				// At most the asked-for count of events, each "<UTC time> <level> <source> <id> <message>", and no
				// "error:" line (the log could not be read at low integrity, or the script refused its settings).
				lines := strings.Split(strings.TrimSpace(st.Stdout), "\n")
				if strings.Contains(st.Stdout, "error:") || st.Stdout == "" || len(lines) > 5 {
					t.Fatalf("event log output %q (stderr %q)", st.Stdout, st.Stderr)
				}
				for _, l := range lines {
					if len(l) < 21 || !strings.HasPrefix(l, "20") || l[10] != 'T' || l[19] != 'Z' {
						t.Fatalf("event line %q does not start with a UTC time", l)
					}
				}
			}
			t.Logf("%d bytes of output, stderr %d bytes", len(st.Stdout), len(st.Stderr))
		})
	}
}

// runPowerShell runs script as the only step of a job on r with the gateway's fixed PowerShell options and env as the
// job's environment, and fails the test unless the step ends with exit 0 in time.
func runPowerShell(t *testing.T, r *Runner, jobID, script string, env map[string]any) StepResult {
	t.Helper()
	argv := []any{"powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script}
	body := map[string]any{"job_id": jobID, "stop_on_failure": false,
		"steps": []any{map[string]any{"argv": argv, "timeout_s": float64(120)}}}
	if env != nil {
		body["env"] = env
	}
	job, err := ParseJob(body, r.Limits)
	if err != nil {
		t.Fatal(err)
	}
	ev, err := r.Run(context.Background(), job)
	if err != nil {
		t.Fatal(err)
	}
	if len(ev.Steps) != 1 {
		t.Fatalf("got %d step results", len(ev.Steps))
	}
	st := ev.Steps[0]
	if st.ExitCode != 0 || st.TimedOut {
		t.Fatalf("exit %d, timed out %v, start error %q, stdout %q, stderr %q", st.ExitCode, st.TimedOut,
			st.StartError, st.Stdout, st.Stderr)
	}
	return st
}

// TestJobEnvironmentIsTheRunners checks that a step sees exactly the environment the runner built (runner.go
// environ), confined and not: the fixed PATH, P2P_SANDBOX, the profile folder in the workspace, the job's own entry,
// and none of the account's own variables (USERNAME is set in every account's default environment and never by the
// runner).
//
// SECURITY: before the 2026-11-12 fix the job helper left the command's environment to os/exec, which with a token
// builds it from the account's defaults (CreateEnvironmentBlock): a confined job lost the fixed PATH and its env and
// saw the account's variables (CWE-526, CWE-427). Found by the PC run of TestGatewayOSToolScripts (rd39).
func TestJobEnvironmentIsTheRunners(t *testing.T) {
	script := `'PATH=' + $env:PATH; 'P2P_SANDBOX=' + $env:P2P_SANDBOX; 'MY_SETTING=' + $env:MY_SETTING; ` +
		`'USERPROFILE=' + $env:USERPROFILE; 'USERNAME=' + $env:USERNAME`
	for _, confined := range []bool{true, false} {
		t.Run(fmt.Sprintf("confined=%v", confined), func(t *testing.T) {
			r := winRunner(t, confined)
			st := runPowerShell(t, r, "env-win", script, map[string]any{"MY_SETTING": "from-the-job"})
			got := map[string]string{}
			for _, l := range strings.Split(st.Stdout, "\n") {
				if k, v, ok := strings.Cut(strings.TrimRight(l, "\r"), "="); ok {
					got[k] = v
				}
			}
			if got["PATH"] != DefaultWindowsPath {
				t.Errorf("PATH %q, want the runner's %q", got["PATH"], DefaultWindowsPath)
			}
			if got["P2P_SANDBOX"] != "1" || got["MY_SETTING"] != "from-the-job" {
				t.Errorf("P2P_SANDBOX %q, MY_SETTING %q: the runner's environment did not reach the step", got["P2P_SANDBOX"],
					got["MY_SETTING"])
			}
			if !strings.HasPrefix(strings.ToLower(got["USERPROFILE"]), strings.ToLower(r.WorkRoot)) {
				t.Errorf("USERPROFILE %q is not in the work root %q", got["USERPROFILE"], r.WorkRoot)
			}
			if v, has := got["USERNAME"]; !has || v != "" {
				t.Errorf("USERNAME %q (present %v): the account's own environment reached the step", v, has)
			}
		})
	}
}
