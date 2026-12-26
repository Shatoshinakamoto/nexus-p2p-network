//go:build windows

package sandbox

// codex_windows_test.go -- Windows-only checks of the codex step helper's plumbing (codex_windows.go):
// the helper process gets the runner's LOCALAPPDATA (its setup home) and USERPROFILE and the step's argv reaches the
// program once. Found in the PC end-to-end run of 2026-11-30 (probe jobs answered setup_required, then
// CreateProcessWithLogonW 267 while USERPROFILE pointed at the workspace).
//
// Security coverage (2026-12-22): a whole step through a stand-in for p2p-winbox-codex.exe (this test binary under
// that name) shows what a helper really gets: nothing of the job in its environment, a working folder and a temporary
// folder that no job can write (CWE-15, CWE-379, CWE-427, CWE-454), and the job's variables only inside the request,
// without the names the sandbox library could read. What the helper says about a failure is in the runner's log and
// not in the step's output (CWE-209), and the step's command is not in that log (CWE-532). The stand-in starts no sandbox and needs no set-up, so these tests never show a
// UAC prompt.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// standInName is the file name under which the test binary plays the helper (HelperBackend goes by the name).
const standInName = "p2p-winbox-codex.exe"

// standInDetail stands for a library error that names a local folder.
const standInDetail = `stand-in detail: C:\Users\someone\private`

// standInReport is what the stand-in saw; it comes back as the command's output.
type standInReport struct {
	Env     map[string]string `json:"env"`
	Cwd     string            `json:"cwd"`
	Request codexRequest      `json:"request"`
}

// standInMain answers one request as p2p-winbox-codex.exe would, but starts nothing (TestMain calls it). A program
// argument "fail" gives the answer of a failed sandbox.
func standInMain() int {
	var rep standInReport
	if json.NewDecoder(io.LimitReader(os.Stdin, 1<<20)).Decode(&rep.Request) != nil {
		fmt.Println(`{"version":1,"ok":false,"error":"bad_request"}`)
		return 2
	}
	// The command line follows, as in the library's message for a program that cannot be started.
	fmt.Fprintf(os.Stderr, "%s | cmd=%q %q\n", standInDetail, rep.Request.Program, rep.Request.Args)
	if a := rep.Request.Args; len(a) > 0 && a[0] == "fail" {
		fmt.Println(`{"version":1,"ok":false,"error":"sandbox_failed","message":"the sandbox could not run the command"}`)
		return 1
	}
	rep.Env = map[string]string{}
	for _, kv := range os.Environ() {
		if k, v, _ := strings.Cut(kv, "="); k != "" {
			rep.Env[strings.ToUpper(k)] = v
		}
	}
	rep.Cwd, _ = os.Getwd()
	out, _ := json.Marshal(rep)
	exit := 0
	_ = json.NewEncoder(os.Stdout).Encode(codexResponse{OK: true, ExitCode: &exit, StdoutB64: base64.StdEncoding.EncodeToString(out)})
	return 0
}

// standInRunner is a runner whose steps go through the stand-in, and the path of its log file.
func standInRunner(t *testing.T) (*Runner, string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	helper, logFile := filepath.Join(dir, standInName), filepath.Join(dir, "runner.log")
	if err := os.WriteFile(helper, raw, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(logFile, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	r := winRunner(t, false)
	r.ConfineExe, r.CodexHelper, r.HelperLog = exe, helper, logFile
	r.CodexHome, r.CodexProfile = `C:\Users\u\AppData\Local`, `C:\Users\u`
	return r, logFile
}

// runStandInStep runs cmd.exe with args as one step of a job with env, in a new workspace of r. It starts at the step
// (runStep) and not at the job, because the label that a job's workspace gets first is of no use to this backend and
// is the one thing here that Wine does not have: these tests can run there too.
func runStandInStep(t *testing.T, r *Runner, env map[string]string, args ...string) StepResult {
	t.Helper()
	ws, err := os.MkdirTemp(r.WorkRoot, "job-")
	if err != nil {
		t.Fatal(err)
	}
	return r.runStep(context.Background(), ws, r.environ(ws, env), 0, Step{Argv: append([]string{"cmd.exe"}, args...), TimeoutS: 60})
}

func TestStepGivesTheHelperNothingOfTheJob(t *testing.T) {
	r, logFile := standInRunner(t)
	env := map[string]string{"MY_SETTING": "1", "CODEX_ANYTHING": "1", "SBX_ANYTHING": "1", "HTTP_PROXY": "x", "P2PJOB_NESTED": "n"}
	for k, v := range runtimeNames {
		env[k] = v
	}
	st := runStandInStep(t, r, env, "/c", "echo")
	if st.ExitCode != 0 {
		t.Fatalf("step: %+v", st)
	}
	var rep standInReport
	if err := json.Unmarshal([]byte(st.Stdout), &rep); err != nil {
		t.Fatalf("report: %v in %q", err, st.Stdout)
	}
	// The helper process: only allow-listed names, and none of its folders is in the work root.
	allowed := map[string]bool{"PATH": true, "SYSTEMROOT": true, "WINDIR": true, "COMSPEC": true, "PATHEXT": true,
		"TEMP": true, "TMP": true, "LOCALAPPDATA": true, "USERPROFILE": true}
	_, wine := os.LookupEnv("WINEDATADIR")
	for k, v := range rep.Env {
		// Wine puts names of its own into every process; Windows starts a process with exactly what it is given.
		if !allowed[k] && !(wine && (strings.HasPrefix(k, "WINE") || k == "SYSTEMDRIVE")) {
			t.Errorf("the helper's environment has %s", k)
		}
		if strings.Contains(strings.ToLower(v), strings.ToLower(r.WorkRoot)) {
			t.Errorf("the helper's %s points into the work root", k)
		}
	}
	if rep.Env["LOCALAPPDATA"] != r.CodexHome || rep.Env["USERPROFILE"] != r.CodexProfile {
		t.Errorf("the helper's folders: %q, %q", rep.Env["LOCALAPPDATA"], rep.Env["USERPROFILE"])
	}
	if !strings.EqualFold(rep.Cwd, filepath.Dir(r.CodexHelper)) {
		t.Errorf("the helper runs in %q", rep.Cwd)
	}
	// The request: the job's own variables under their own names, without the ones the library could read.
	for k := range env {
		_, sent := rep.Request.Env[k]
		if want := !sandboxSetting(k); sent != want {
			t.Errorf("%s in the request: %v, want %v", k, sent, want)
		}
	}
	if !strings.HasPrefix(strings.ToLower(rep.Request.Cwd), strings.ToLower(r.WorkRoot)) {
		t.Errorf("the command's folder %q is not in the work root", rep.Request.Cwd)
	}
	if strings.Contains(st.Stderr, "stand-in detail") {
		t.Errorf("the helper's words are in the step's output: %q", st.Stderr)
	}
	if raw, _ := os.ReadFile(logFile); !strings.Contains(string(raw), "stand-in detail") {
		t.Errorf("the helper's words are not in the runner's log: %q", raw)
	}
}

func TestFailedHelperLeavesOnlyItsCodeInTheStep(t *testing.T) {
	r, logFile := standInRunner(t)
	st := runStandInStep(t, r, nil, "fail", "--key=job-secret")
	if st.ExitCode != 126 || !strings.Contains(st.Stderr, "sandbox_failed") {
		t.Fatalf("step: %+v", st)
	}
	if strings.Contains(st.Stderr+st.Stdout, "someone") {
		t.Fatalf("a local folder is in the step's output: %q", st.Stderr)
	}
	raw, err := os.ReadFile(logFile)
	if err != nil || strings.Count(string(raw), "\n") != 1 || !strings.Contains(string(raw), `private`) {
		t.Fatalf("runner's log: %q, %v", raw, err)
	}
	if strings.Contains(string(raw), "job-secret") || strings.Contains(string(raw), "cmd.exe") {
		t.Fatalf("the step's command is in the runner's log: %q", raw)
	}
	// Without a log file the text is dropped; the step still says the same.
	r.HelperLog = ""
	if st = runStandInStep(t, r, nil, "fail"); st.ExitCode != 126 || strings.Contains(st.Stderr, "someone") {
		t.Fatalf("step without a log file: %+v", st)
	}
}

func TestConfineArgvCarriesHomeAndArgvOnce(t *testing.T) {
	r := &Runner{CodexHelper: `C:\h\p2p-winbox-codex.exe`, CodexHome: `C:\Users\u\AppData\Local`, CodexProfile: `C:\Users\u`,
		HelperLog: `C:\p2p\log\runner.log`}
	r.Limits.MaxOutputBytes, r.Limits.MaxStepS = 4096, 60
	a := r.confineArgv(`C:\ws`, `C:\Windows\System32\cmd.exe`, []string{"cmd.exe", "/c", "echo"})
	// a[0] is the helper mode name; CodexExec gets a[1:].
	args := a[1:]
	if args[3] != r.CodexHome || args[4] != r.CodexProfile || args[5] != r.HelperLog || args[6] != `C:\ws` ||
		args[7] != `C:\Windows\System32\cmd.exe` {
		t.Fatalf("args = %q", args)
	}
	req, err := buildCodexRequest(BackendCodexElevated, `C:\ws`, `C:\ws`, args[7], args[8:], nil, 60, 4096)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(req), `"args":["/c","echo"]`) {
		t.Fatalf("request args: %s", req)
	}
}
