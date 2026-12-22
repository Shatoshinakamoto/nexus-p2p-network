package sandbox

// jobenv_test.go -- tests of the rules that keep a job's variables apart from the settings of the programs that start
// its commands (jobenv.go), and of where a helper program's own words go (codex.go logHelperDetail). They run on every
// platform; the whole path of a step is tested in confine_test.go (Linux) and codex_windows_test.go (Windows).
//
// Security coverage: a helper mode is started with no name that a job chose (CWE-15, CWE-454); the command still gets
// exactly what the runner built; nothing outside the two known groups gets through; the backends' helper programs get
// an allow-list and no folder of the workspace; the names the sandbox library could read are left out whatever their
// case (CWE-178), by the same list as in winbox-codex/src/contract.rs; a helper's message cannot forge a log line and
// never creates a file (CWE-117, CWE-209).

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// runtimeNames are variables that Go programs take settings from at start, before any code of ours runs.
var runtimeNames = map[string]string{"GODEBUG": "x", "GOGC": "1", "GOMEMLIMIT": "1", "GOTRACEBACK": "all", "GOMAXPROCS": "2"}

func TestHelperModesNeverSeeAJobsNames(t *testing.T) {
	r, err := NewRunner(t.TempDir(), DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	extra := map[string]string{"MY_SETTING": "a=b", "EMPTY": "", "P2PJOB_NESTED": "n", "__COMPAT_LAYER": "x"}
	for k, v := range runtimeNames {
		extra[k] = v
	}
	env := r.environ(r.WorkRoot, extra)
	// Without a helper the command runs directly and gets env as it is.
	if got := r.jobCommand(r.WorkRoot, "/bin/true", []string{"true"}, env).Env; !reflect.DeepEqual(got, env) {
		t.Fatalf("unconfined command: %q", got)
	}
	r.ConfineExe = "/runner"
	packed := r.jobCommand(r.WorkRoot, "/bin/true", []string{"true"}, env).Env
	if len(packed) != len(env) || !strings.HasPrefix(packed[0], "PATH=") {
		t.Fatalf("packed environment: %q", packed)
	}
	for _, kv := range packed {
		k, _, _ := strings.Cut(kv, "=")
		// SECURITY: the runner's own names, or under the prefix; no third kind.
		if !runnerEnvNames[strings.ToUpper(k)] && !strings.HasPrefix(k, jobEnvPrefix) {
			t.Errorf("the helper mode would see %q", k)
		}
		if _, isRuntime := runtimeNames[k]; isRuntime {
			t.Errorf("the helper mode would take %s from the job", k)
		}
	}
	// The command gets back exactly what the runner built: same entries, same order, prefix removed once.
	if got := unpackJobEnv(packed); !reflect.DeepEqual(got, env) {
		t.Fatalf("unpacked %q\nwant     %q", got, env)
	}
}

func TestUnpackDropsWhatTheRunnerNeverSends(t *testing.T) {
	got := unpackJobEnv([]string{
		"PATH=/bin", "SystemRoot=C:\\Windows",
		"STRANGE=1",       // neither the runner's nor under the prefix
		"=C:=C:\\work",    // Windows' per-drive folder
		"NOEQUALS",        // not a variable
		"P2PJOB_PATH=/x",  // one of the runner's names under the prefix
		"P2PJOB_temp=/x",  // the same in another case
		"P2PJOB_=1",       // no name
		"p2pjob_LOWER=1",  // the prefix is exact
		"P2PJOB_MINE=v=1", // a job's own
	})
	want := []string{"PATH=/bin", "SystemRoot=C:\\Windows", "MINE=v=1"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

// TestRunnerNamesAreTheOnesTheRunnerSets: a fixed entry that is missing in runnerEnvNames would travel as a job's.
func TestRunnerNamesAreTheOnesTheRunnerSets(t *testing.T) {
	r, err := NewRunner(t.TempDir(), DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	for _, kv := range r.environ(r.WorkRoot, nil) {
		if k, _, _ := strings.Cut(kv, "="); !runnerEnvNames[strings.ToUpper(k)] {
			t.Errorf("%s is set by the runner but not in runnerEnvNames", k)
		}
	}
	for k := range runnerEnvNames {
		if !windowsReservedEnv[k] {
			t.Errorf("a Windows job could set %s", k)
		}
	}
	for _, k := range []string{"PWD", "SHELL", "USER"} {
		if !windowsReservedEnv[k] || runnerEnvNames[k] {
			t.Errorf("%s: reserved %v, the runner's %v", k, windowsReservedEnv[k], runnerEnvNames[k])
		}
	}
}

func TestHelperEnvIsAnAllowList(t *testing.T) {
	const ws, home, profile = `C:\p2p\work\j1`, `C:\Users\u\AppData\Local`, `C:\Users\u`
	in := []string{`PATH=C:\Windows`, `SystemRoot=C:\Windows`, `windir=C:\Windows`, `ComSpec=C:\Windows\System32\cmd.exe`,
		`PATHEXT=.EXE`, `HOME=` + ws, `TMPDIR=` + ws, `Temp=` + ws, `TMP=` + ws, `APPDATA=` + ws, `localappdata=` + ws,
		`UserProfile=` + ws, `LANG=C.UTF-8`, `P2P_SANDBOX=1`, `P2PJOB_MY_SETTING=1`, `MY_SETTING=1`, `CODEX_ANYTHING=1`}
	got := map[string]string{}
	for _, kv := range helperEnv(in, home, profile) {
		k, v, _ := strings.Cut(kv, "=")
		if _, twice := got[strings.ToUpper(k)]; twice {
			t.Errorf("%s is there twice", k)
		}
		got[strings.ToUpper(k)] = v
		// SECURITY: a job can write in its workspace; the unconfined helper must not be pointed at it.
		if strings.HasPrefix(v, ws) {
			t.Errorf("%s points into the workspace", k)
		}
	}
	want := map[string]string{"PATH": `C:\Windows`, "SYSTEMROOT": `C:\Windows`, "WINDIR": `C:\Windows`,
		"COMSPEC": `C:\Windows\System32\cmd.exe`, "PATHEXT": ".EXE", "TEMP": home + `\Temp`, "TMP": home + `\Temp`,
		"LOCALAPPDATA": home, "USERPROFILE": profile}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q\nwant %q", got, want)
	}
}

func TestNativeEnvLeavesOutLibcTuning(t *testing.T) {
	r := &Runner{ConfineExe: "/b/p2p-nativebox", NativeBox: "/b/p2p-nativebox"}
	got := r.jobCommand("/w", "/bin/true", []string{"true"}, []string{"PATH=/bin", "GLIBC_TUNABLES=x", "MY_GLIBC_=1", "A=1"}).Env
	if want := []string{"PATH=/bin", "MY_GLIBC_=1", "A=1"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

// TestSandboxSettingFollowsTheSharedList: contract.rs is tested with the same file, so the two rules cannot drift.
func TestSandboxSettingFollowsTheSharedList(t *testing.T) {
	raw, err := os.ReadFile("../../../winbox-codex/testdata/env-names.json")
	if err != nil {
		t.Fatal(err)
	}
	var list struct {
		LeftOut  []string `json:"left_out"`
		PassedOn []string `json:"passed_on"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		t.Fatal(err)
	}
	if len(list.LeftOut) < 10 || len(list.PassedOn) < 10 {
		t.Fatalf("the shared list is too short: %d and %d names", len(list.LeftOut), len(list.PassedOn))
	}
	env := []string{}
	for _, k := range append(append([]string{}, list.LeftOut...), list.PassedOn...) {
		env = append(env, k+"=v")
	}
	// The same names through the function that builds a real request.
	body, err := buildCodexRequest(BackendCodexElevated, `C:\w`, `C:\w`, `C:\x.exe`, []string{"x"}, env, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	var req codexRequest
	if err := json.Unmarshal(body, &req); err != nil {
		t.Fatal(err)
	}
	for _, k := range list.LeftOut {
		if _, sent := req.Env[k]; sent || !sandboxSetting(k) {
			t.Errorf("%s: in the request %v, a setting %v", k, sent, sandboxSetting(k))
		}
	}
	for _, k := range list.PassedOn {
		if req.Env[k] != "v" || sandboxSetting(k) {
			t.Errorf("%s: value in the request %q, a setting %v", k, req.Env[k], sandboxSetting(k))
		}
	}
}

func TestHelperDetailGoesToTheLogFileOnly(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "runner.log")
	// No file at that path: nothing is created (the runner makes the file when it starts).
	logHelperDetail(path, `C:\b\p2p-winbox-codex.exe`, "", nil, []byte("x"))
	if _, err := os.Stat(path); err == nil {
		t.Fatal("a log file was created")
	}
	if err := os.WriteFile(path, []byte("first\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	logHelperDetail("", "h.exe", "", nil, []byte("no file configured"))
	logHelperDetail(path, "h.exe", "", nil, []byte(" \r\n"))
	logHelperDetail(path, `C:\b\p2p-winbox-codex.exe`, `C:\b\tool.exe`, []string{"tool"}, []byte("sandbox_failed: a\r\n2026/01/01 00:00:00 forged line\n"))
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	if len(lines) != 2 || lines[0] != "first" {
		t.Fatalf("log: %q", lines)
	}
	if !strings.HasSuffix(lines[1], `sandbox: p2p-winbox-codex.exe: "sandbox_failed: a\r\n2026/01/01 00:00:00 forged line"`) {
		t.Fatalf("log line: %q", lines[1])
	}
}

// TestHelperDetailLeavesOutTheCommand: the libraries behind the helpers quote the command line in some messages; the log
// keeps the reason and none of the command.
func TestHelperDetailLeavesOutTheCommand(t *testing.T) {
	bin, argv := `C:\Program Files\Tool\tool.exe`, []string{"tool", "-v", "--key=job-secret", `a "quoted" one`}
	for name, c := range map[string]struct{ detail, want string }{
		"nothing of the command": {"start failed: 5 (Access is denied.)", "start failed: 5 (Access is denied.)"},
		"command line":           {`start failed: 2 | cmd="C:\Program Files\Tool\tool.exe" -v --key=job-secret "a \"quoted\" one" | flags=1`, `start failed: 2 | cmd="C:\Program Files\Tool\`},
		"escaped once more":      {`Error { cmd: "\"C:\\Program Files\\Tool\\tool.exe\" -v --key=job-secret" }`, `Error { cmd: "\"C:\\Program Files\\Tool\\`},
		"an argument alone":      {"no such option: --key=job-secret in tool.exe", "no such option: "},
		"a short argument stays": {"start failed: -v", "start failed: -v"},
	} {
		if got := string(withoutCommand([]byte(c.detail), bin, argv)); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	// The line in the log says that something was cut.
	path := filepath.Join(t.TempDir(), "runner.log")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	logHelperDetail(path, `C:\b\p2p-winbox-codex.exe`, bin, argv, []byte("failed: tool.exe --key=job-secret"))
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if line := string(raw); strings.Contains(line, "job-secret") || !strings.HasSuffix(line, `"failed: " (cut before the step's command)`+"\n") {
		t.Fatalf("log line: %q", line)
	}
}
