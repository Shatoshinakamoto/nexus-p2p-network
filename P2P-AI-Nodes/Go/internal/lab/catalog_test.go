package lab

// catalog_test.go -- tests for the tool catalogue, the target profiler, the selector and the tool runners
// (catalog.go, profile.go, select.go, external.go). Security cases: hostile or careless catalogue entries must be
// refused (network use, missing approvals, shell-like argv, unknown placeholders, unknown fields, oversize input);
// approval-gated and dynamic tools must never be selected; parser output paths must stay inside the target;
// secret findings must be marked for redaction.

import (
	"crypto/sha512"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestEmbeddedCatalogValid(t *testing.T) {
	c, err := LoadCatalog()
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Tools) < 20 {
		t.Fatalf("catalogue unexpectedly small: %d", len(c.Tools))
	}
	runnable := 0
	for _, e := range c.Tools {
		if e.Status == "runnable" {
			runnable++
		}
		// Every argv of the embedded catalogue: no shell, no network flags like --config auto.
		for _, a := range e.Argv {
			if a == "auto" || strings.Contains(a, "http://") || strings.Contains(a, "https://") {
				t.Fatalf("%s: argv %q looks like a network fetch", e.ID, a)
			}
		}
	}
	if runnable < 6 {
		t.Fatalf("runnable=%d", runnable)
	}
}

// buildFakes builds internal/lab/testhelpers as one binary per fake name into bin. The helper is a
// compiled program rather than a shell script because exec does not honour shebangs on Windows, and the
// catalogue's Bin values stay bare names while Go's exec appends .exe itself.
//
// SECURITY: test-only. The helper writes only the report path the lab hands it and reads no secret.
func buildFakes(t *testing.T, bin string, names ...string) error {
	t.Helper()
	src, err := filepath.Abs("testhelpers")
	if err != nil {
		return err
	}
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	for _, name := range names {
		out := filepath.Join(bin, name+ext)
		cmd := exec.Command("go", "build", "-buildvcs=false", "-o", out, src)
		if out2, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("build %s: %v: %s", name, err, out2)
		}
	}
	return nil
}

// goodEntry returns a valid runnable entry to mutate in the negative tests.
func goodEntry() CatalogEntry {
	return CatalogEntry{ID: "tool-x", Name: "Tool X", Bin: "toolx", Kind: "sast", Phase: "static", Shape: "search",
		Universality: "language", Languages: []string{"Go"}, Detects: []string{"CWE-78"}, Cost: "low",
		Targets: "workspace", Approval: "none", Licence: "MIT", Source: "debian:toolx", Argv: []string{"{target}"},
		Output: "stdout", Parser: "sarif", Status: "runnable"}
}

func catalogWith(e CatalogEntry) []byte {
	builtin := CatalogEntry{ID: "p2plab-rules", Name: "b", Kind: "sast", Phase: "static", Shape: "search",
		Universality: "universal", Detects: []string{"CWE-78"}, Cost: "low", Targets: "workspace", Approval: "none",
		Licence: "Apache-2.0", Source: "builtin", Output: "stdout", Parser: "builtin", Status: "builtin"}
	b, _ := json.Marshal(Catalog{Schema: CatalogSchema, Tools: []CatalogEntry{builtin, e}})
	return b
}

func TestCatalogRefusesUnsafeEntries(t *testing.T) {
	if _, err := ParseCatalog(catalogWith(goodEntry())); err != nil {
		t.Fatalf("good entry refused: %v", err)
	}
	cases := map[string]func(*CatalogEntry){
		"needs network":        func(e *CatalogEntry) { e.NeedsNetwork = true },
		"dynamic on workspace": func(e *CatalogEntry) { e.Phase = "dynamic"; e.Approval = "per-run" },
		"static on loopback":   func(e *CatalogEntry) { e.Targets = "loopback" },
		"dynamic without approval": func(e *CatalogEntry) {
			e.Phase, e.Targets, e.Universality, e.Protocols = "dynamic", "loopback", "protocol", []string{"http"}
		},
		"destructive no approval":    func(e *CatalogEntry) { e.Destructive = true },
		"password audit no approval": func(e *CatalogEntry) { e.Kind = "password-audit" },
		"bin with path":              func(e *CatalogEntry) { e.Bin = "/usr/bin/toolx" },
		"bin with shell":             func(e *CatalogEntry) { e.Bin = "sh -c" },
		"unknown placeholder":        func(e *CatalogEntry) { e.Argv = []string{"{home}"} },
		"files not whole arg":        func(e *CatalogEntry) { e.Argv = []string{"--x={files:Go}"} },
		"files unknown language":     func(e *CatalogEntry) { e.Argv = []string{"{files:Klingon}"} },
		"newline in argv":            func(e *CatalogEntry) { e.Argv = []string{"a\nb"} },
		"unbalanced brace":           func(e *CatalogEntry) { e.Argv = []string{"{target"} },
		"file output no report":      func(e *CatalogEntry) { e.Output = "file" },
		"unknown kind":               func(e *CatalogEntry) { e.Kind = "exploit" },
		"unknown language":           func(e *CatalogEntry) { e.Languages = []string{"golang"} },
		"bad detects":                func(e *CatalogEntry) { e.Detects = []string{"CVE-2024-1"} },
		"no detects":                 func(e *CatalogEntry) { e.Detects = nil },
		"runnable without parser":    func(e *CatalogEntry) { e.Parser = "none" },
		"bad id":                     func(e *CatalogEntry) { e.ID = "../x" },
		"language list empty":        func(e *CatalogEntry) { e.Languages = nil },
		"unknown data set":           func(e *CatalogEntry) { e.Data = []string{"internet"} },
		"unknown env profile":        func(e *CatalogEntry) { e.Env = "LD_PRELOAD=/x.so" },
		"requires a path":            func(e *CatalogEntry) { e.Requires = []string{"/usr/local/go/bin/go"} },
		"requires with shell":        func(e *CatalogEntry) { e.Requires = []string{"go; sh"} },
		"too many requires":          func(e *CatalogEntry) { e.Requires = []string{"a1", "b1", "c1", "d1", "e1"} },
		"go-offline without go":      func(e *CatalogEntry) { e.Env = "go-offline" },
	}
	for name, mut := range cases {
		e := goodEntry()
		mut(&e)
		if _, err := ParseCatalog(catalogWith(e)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestCatalogRefusesBadDocuments(t *testing.T) {
	good := catalogWith(goodEntry())
	var m map[string]any
	_ = json.Unmarshal(good, &m)
	m["extra"] = 1
	unknown, _ := json.Marshal(m)
	for name, b := range map[string][]byte{
		"empty":         nil,
		"oversize":      make([]byte, maxCatalogBytes+1),
		"unknown field": unknown,
		"trailing data": append(append([]byte{}, good...), []byte(" {}")...),
		"wrong schema":  []byte(strings.Replace(string(good), CatalogSchema, "p2p-lab-tools/v9", 1)),
		"duplicate id":  []byte(strings.Replace(string(good), `"tool-x"`, `"p2plab-rules"`, 1)),
	} {
		if _, err := ParseCatalog(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// writeProfileTree builds a small multi-language target.
func writeProfileTree(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	put := func(rel, content string, mode os.FileMode) {
		p := filepath.Join(d, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
	}
	put("main.go", "package main\n", 0o644)
	put("go.mod", "module x\n", 0o644)
	put("app/run.py", "print(1)\n", 0o644)
	put("requirements.txt", "flask==3.0.0\n", 0o644)
	put("scripts/deploy.sh", "#!/bin/sh\necho hi\n", 0o755)
	put("Dockerfile", "FROM scratch\n", 0o644)
	put("k8s/app.yaml", "apiVersion: v1\nkind: Pod\n", 0o644)
	put("node_modules/dep/index.js", "x\n", 0o644) // third-party: not counted
	put("node_modules/dep/package.json", "{}\n", 0o644)
	put("build/app", "\x7fELF\x02\x01\x01rest", 0o755) // a built binary
	put("README.md", "# x\n", 0o644)
	return d
}

func TestProfileTarget(t *testing.T) {
	d := writeProfileTree(t)
	p := ProfileTarget(d)
	if p.Languages["Go"] != 1 || p.Languages["Python"] != 1 || p.Languages["Shell"] != 1 || p.Languages["Dockerfile"] != 1 {
		t.Fatalf("languages=%v", p.Languages)
	}
	if p.Languages["JavaScript"] != 0 {
		t.Fatal("node_modules counted as the person's code")
	}
	if strings.Join(p.Ecosystems, ",") != "Go,PyPI" {
		t.Fatalf("ecosystems=%v (npm from node_modules must not count)", p.Ecosystems)
	}
	if strings.Join(p.IaC, ",") != "dockerfile,kubernetes" {
		t.Fatalf("iac=%v", p.IaC)
	}
	if len(p.Binaries) != 1 || !strings.HasSuffix(p.Binaries[0], filepath.Join("build", "app")) {
		t.Fatalf("binaries=%v", p.Binaries)
	}
	// SECURITY: a symlink out of the tree is not followed.
	outside := t.TempDir()
	_ = os.WriteFile(filepath.Join(outside, "evil.py"), []byte("x"), 0o644)
	if err := os.Symlink(filepath.Join(outside, "evil.py"), filepath.Join(d, "link.py")); err == nil {
		if ProfileTarget(d).Languages["Python"] != 1 {
			t.Fatal("followed a symlink")
		}
	}
}

func fakeLookPath(present ...string) func(string) (string, error) {
	return func(n string) (string, error) {
		for _, p := range present {
			if p == n {
				return "/usr/bin/" + n, nil
			}
		}
		return "", errors.New("not found")
	}
}

func TestSelectToolsExplainsEveryChoice(t *testing.T) {
	cat, err := LoadCatalog()
	if err != nil {
		t.Fatal(err)
	}
	prof := ProfileTarget(writeProfileTree(t))
	opt := SelectOptions{MaxCost: "high", LookPath: fakeLookPath("gosec", "go", "bandit", "shellcheck", "checksec", "gitleaks",
		"semgrep", "nmap", "sqlmap", "hydra"), DataPath: func(string) string { return "" }}
	plan := SelectTools(cat, prof, opt)
	if len(plan.Items) != len(cat.Tools) {
		t.Fatalf("plan has %d items for %d tools", len(plan.Items), len(cat.Tools))
	}
	got := map[string]PlanItem{}
	for _, it := range plan.Items {
		if it.Reason == "" {
			t.Fatalf("%s has no reason", it.ID)
		}
		got[it.ID] = it
	}
	for _, id := range []string{"p2plab-rules", "gosec", "bandit", "shellcheck", "checksec", "gitleaks"} {
		if !got[id].Run {
			t.Errorf("%s should run: %s", id, got[id].Reason)
		}
	}
	want := map[string]string{
		"flawfinder": "no C/C++ files",
		"semgrep":    "offline data set semgrep-rules",
		"trivy-fs":   "not installed",
		"nmap":       "planned",
		"sqlmap":     "planned",
		"cppcheck":   "planned",
	}
	for id, part := range want {
		if got[id].Run || !strings.Contains(got[id].Reason, part) {
			t.Errorf("%s: run=%v reason=%q, want skipped with %q", id, got[id].Run, got[id].Reason, part)
		}
	}
	// Running tools come first, secrets before SAST.
	if !plan.Items[0].Run || plan.Items[0].Kind != "secrets" {
		t.Fatalf("first item %+v", plan.Items[0])
	}
}

func TestDecideGatesDynamicAndBinaryPhases(t *testing.T) {
	prof := ProfileTarget(writeProfileTree(t))
	all := func(n string) (string, error) { return "/usr/bin/" + n, nil }
	opt := SelectOptions{MaxCost: "high", LookPath: all, DataPath: func(string) string { return "/opt/x" }}
	dyn := goodEntry()
	dyn.Phase, dyn.Targets, dyn.Universality, dyn.Protocols, dyn.Approval = "dynamic", "loopback", "protocol", []string{"http"}, "per-run"
	if run, why := decide(dyn, prof, opt); run || !strings.Contains(why, "dynamic phase") {
		t.Fatalf("dynamic tool without a running app: run=%v why=%q", run, why)
	}
	opt.Dynamic = true
	if run, why := decide(dyn, prof, opt); run || !strings.Contains(why, "approval") {
		t.Fatalf("dynamic tool without approval: run=%v why=%q", run, why)
	}
	// A tool whose helper command is missing is skipped with a reason, never run to report nothing.
	needsGo := goodEntry()
	needsGo.Requires, needsGo.Env = []string{"go"}, "go-offline"
	noGo := opt
	noGo.LookPath = func(n string) (string, error) {
		if n == "go" {
			return "", exec.ErrNotFound
		}
		return "/usr/bin/" + n, nil
	}
	if run, why := decide(needsGo, prof, noGo); run || !strings.Contains(why, "needs the go command") {
		t.Fatalf("tool without its helper: run=%v why=%q", run, why)
	}
	if run, why := decide(needsGo, prof, opt); !run {
		t.Fatalf("tool with its helper not selected: %q", why)
	}
	bin := goodEntry()
	bin.Phase, bin.Universality, bin.Languages = "binary", "binary", nil
	if run, _ := decide(bin, Profile{Languages: map[string]int{}}, opt); run {
		t.Fatal("binary tool ran with no binaries")
	}
}

func TestSelectNeverRunsApprovalOrDynamicTools(t *testing.T) {
	cat, _ := LoadCatalog()
	prof := ProfileTarget(writeProfileTree(t))
	all := func(n string) (string, error) { return "/usr/bin/" + n, nil }
	// Even with every binary and data set present and the dynamic phase available, per-run tools stay off.
	plan := SelectTools(cat, prof, SelectOptions{Dynamic: true, MaxCost: "high", LookPath: all,
		DataPath: func(string) string { return "/opt/x" }})
	byID := map[string]CatalogEntry{}
	for _, e := range cat.Tools {
		byID[e.ID] = e
	}
	for _, it := range plan.Items {
		if it.Run && byID[it.ID].Approval == "per-run" {
			t.Fatalf("%s ran without a per-run approval", it.ID)
		}
	}
	// Budget gate.
	plan = SelectTools(cat, prof, SelectOptions{MaxCost: "low", LookPath: all, DataPath: func(string) string { return "/opt/x" }})
	for _, it := range plan.Items {
		if it.ID == "gosec" && (it.Run || !strings.Contains(it.Reason, "budget")) {
			t.Fatalf("gosec (medium) ran on a low budget: %+v", it)
		}
	}
}

func TestEnvDataPathRejectsRelativeAndMissing(t *testing.T) {
	d := t.TempDir()
	t.Setenv("P2P_LAB_SEMGREP_RULES", d)
	if envDataPath("semgrep-rules") != d {
		t.Fatal("absolute existing dir not used")
	}
	t.Setenv("P2P_LAB_SEMGREP_RULES", "rules/../../etc")
	if envDataPath("semgrep-rules") == "rules/../../etc" {
		t.Fatal("relative path accepted")
	}
	t.Setenv("P2P_LAB_TRIVY_CACHE", d) // no db/trivy.db inside
	if envDataPath("trivy-db") != "" {
		t.Fatal("trivy cache without a database accepted")
	}
	if envDataPath("internet") != "" {
		t.Fatal("unknown data set mapped")
	}
}

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "outputs", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParsersOnRealToolOutput(t *testing.T) {
	// Outputs captured from the real tools (semgrep 1.189.0 with deploy/lab/semgrep-rules, flawfinder 2.0.19,
	// gitleaks 8.16.0, shellcheck 0.9.0, checksec 2.6.0, bandit 1.9.4) on 2026-12-12.
	cases := []struct {
		parser, file string
		min          int
		wantCWE      string
	}{
		{"sarif", "semgrep.sarif", 10, "CWE-78"},
		{"sarif", "flawfinder.sarif", 1, "CWE-119"},
		{"sarif", "gitleaks.sarif", 1, ""},
		{"shellcheck", "shellcheck.json", 1, ""},
		{"bandit", "bandit.json", 3, "CWE-78"},
	}
	for _, c := range cases {
		fs := parseOutput(c.parser, readFixture(t, c.file))
		if len(fs) < c.min {
			t.Fatalf("%s: %d findings", c.file, len(fs))
		}
		hasCWE := c.wantCWE == ""
		for _, f := range fs {
			if f.RuleID == "" || f.File == "" || f.Line == 0 {
				t.Fatalf("%s: incomplete finding %+v", c.file, f)
			}
			hasCWE = hasCWE || f.CWE == c.wantCWE
		}
		if !hasCWE {
			t.Fatalf("%s: no %s", c.file, c.wantCWE)
		}
	}
	// checksec: /bin/true is fully hardened on the capture host, so no finding; a weak binary gives warnings.
	if fs := parseChecksec(readFixture(t, "checksec.json")); len(fs) != 0 {
		t.Fatalf("hardened binary flagged: %+v", fs)
	}
	weak := []byte(`{"app":{"relro":"partial","canary":"no","nx":"yes","pie":"no","fortify_source":"no"}}`)
	if fs := parseChecksec(weak); len(fs) != 4 {
		t.Fatalf("weak binary findings=%d", len(fs))
	}
	// Garbage never panics.
	for _, p := range []string{"sarif", "bandit", "gosec", "trivy", "shellcheck", "checksec"} {
		_ = parseOutput(p, []byte(`{"runs":[{"results":[{"locations":[]}]}],"Issues":[{}],"comments":[{}]}`))
		_ = parseOutput(p, []byte("not json"))
	}
}

func TestRelToTargetNeverLeaksOutsidePaths(t *testing.T) {
	for in, want := range map[string]string{
		"/w/t/src/a.go":    "src/a.go",
		"./a.c":            "a.c",
		"file:///w/t/b.py": "b.py",
		"/etc/passwd":      "passwd",
		"/w/t/../other/x":  "x",
	} {
		if got := relToTarget("/w/t", in); got != want {
			t.Errorf("%s -> %s, want %s", in, got, want)
		}
	}
}

func TestCappedWriter(t *testing.T) {
	w := &cappedWriter{max: 5}
	if _, _ = w.Write([]byte("012")); w.cut {
		t.Fatal("cut too early")
	}
	n, err := w.Write([]byte("3456789"))
	if err != nil || n != 7 || w.buf.String() != "01234" || !w.cut {
		t.Fatalf("n=%d err=%v buf=%q cut=%v", n, err, w.buf.String(), w.cut)
	}
}

// TestRealToolsOffline runs the runnable tools that are installed on this machine against a fixture, the way the
// lab does, and checks that each produces findings. Tools that are not installed are skipped (the PC and the
// toolbox image have them). P2P_LAB_TEST_SEMGREP may point at a semgrep binary outside PATH.
func TestRealToolsOffline(t *testing.T) {
	cat, err := LoadCatalog()
	if err != nil {
		t.Fatal(err)
	}
	d := t.TempDir()
	write := func(rel, s string, mode os.FileMode) {
		_ = os.MkdirAll(filepath.Dir(filepath.Join(d, rel)), 0o755)
		if err := os.WriteFile(filepath.Join(d, rel), []byte(s), mode); err != nil {
			t.Fatal(err)
		}
	}
	src, _ := os.ReadFile(filepath.Join("testdata", "semgrep", "bad.py"))
	write("bad.py", string(src), 0o644)
	src, _ = os.ReadFile(filepath.Join("testdata", "semgrep", "bad.go"))
	write("bad.go", string(src), 0o644)
	write("go.mod", "module example.com/fixture\n\ngo 1.22\n", 0o644)
	write("run.sh", "#!/bin/sh\nrm -rf $1/*\n", 0o755)
	// In a folder of its own: Go refuses to build a Go package with a C file beside it unless the package uses cgo, and
	// gosec 2.31 and later reports that as code it could not load.
	write("c/a.c", "#include <string.h>\nint f(char*s){char b[8];strcpy(b,s);return 0;}\n", 0o644)
	// A fake GitHub token, derived at run time so this source file holds no secret-shaped literal. It must look
	// random: gitleaks 8.30 ignores low-entropy values such as a repeated pattern.
	write("cfg.py", "token = \""+fakeToken()+"\"\n", 0o644)
	prof := ProfileTarget(d)
	rules, _ := filepath.Abs(filepath.Join("..", "..", "..", "..", "deploy", "lab", "semgrep-rules"))
	data := func(n string) string {
		if n == "semgrep-rules" {
			return rules
		}
		return ""
	}
	ran := 0
	for _, e := range cat.Tools {
		if e.Status != "runnable" || e.Phase != "static" {
			continue
		}
		if e.ID == "semgrep" {
			if p := os.Getenv("P2P_LAB_TEST_SEMGREP"); p != "" {
				t.Setenv("PATH", filepath.Dir(p)+string(os.PathListSeparator)+os.Getenv("PATH"))
			}
		}
		if _, err := exec.LookPath(e.Bin); err != nil {
			t.Logf("%s: not installed, skipped", e.ID)
			continue
		}
		if run, why := decide(e, prof, SelectOptions{MaxCost: "high", LookPath: exec.LookPath, DataPath: data}); !run {
			t.Logf("%s: not selected: %s", e.ID, why)
			continue
		}
		fs, probs := runTool(e, runCtx{target: d, profile: prof, data: data, tmp: t.TempDir()})
		if len(probs) > 0 {
			t.Fatalf("%s: %v", e.ID, probs)
		}
		if len(fs) == 0 {
			t.Fatalf("%s produced no findings on the fixture", e.ID)
		}
		for _, f := range fs {
			if strings.HasPrefix(f.File, "/") || strings.HasPrefix(f.File, "..") {
				t.Fatalf("%s: path outside the target in report: %q", e.ID, f.File)
			}
			if e.Kind == "secrets" && (!f.Secret || strings.Contains(f.Evidence, "ghp_")) {
				t.Fatalf("%s: secret not marked or not redacted: %+v", e.ID, f)
			}
		}
		t.Logf("%s: %d findings", e.ID, len(fs))
		ran++
	}
	t.Logf("real tools run: %d", ran)
}

// TestToolEnvIsMinimal: a tool gets a fresh environment -- PATH from the driver, everything else private -- and
// never the driver's own variables (the model broker socket); go-offline adds only fixed offline settings.
func TestToolEnvIsMinimal(t *testing.T) {
	t.Setenv("P2P_LAB_INFER_SOCKET", "/run/secret.sock")
	t.Setenv("GOFLAGS", "-mod=mod")
	dir := t.TempDir()
	e := goodEntry()
	env, err := toolEnv(e, dir)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(env, "\n")
	for _, bad := range []string{"P2P_LAB_INFER_SOCKET", "GOFLAGS", "GOPROXY"} {
		if strings.Contains(joined, bad) {
			t.Fatalf("%s leaked into a tool's environment:\n%s", bad, joined)
		}
	}
	if !strings.Contains(joined, "HOME="+dir+"\n") || !strings.Contains(joined, "TMPDIR="+filepath.Join(dir, "tmp")) {
		t.Fatalf("HOME/TMPDIR not private:\n%s", joined)
	}
	e.Requires, e.Env = []string{"go"}, "go-offline"
	env, err = toolEnv(e, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	joined = strings.Join(env, "\n")
	for _, want := range []string{"GOPROXY=off", "GOSUMDB=off", "GOTOOLCHAIN=local"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("go-offline lacks %s", want)
		}
	}
	if strings.Contains(joined, "GOFLAGS") {
		t.Fatal("go-offline must leave GOFLAGS unset so go.mod stays read-only")
	}
}

// TestRunOnceReportsBrokenTools: a tool that prints nothing, prints garbage, or cannot start is reported as a
// problem in plain words, never read as "no findings" (the silent gosec failure this catches).
func TestRunOnceReportsBrokenTools(t *testing.T) {
	// The fake tools are the compiled helper built per name (buildFakes), not POSIX shell scripts, so the
	// test runs on Windows too: exec does not honour a shebang there.
	bin := t.TempDir()
	if err := buildFakes(t, bin, "silent-tool", "garbage-tool", "ok-tool", "env-tool"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("P2P_LAB_INFER_SOCKET", "/run/secret.sock")
	target := t.TempDir()
	rc := runCtx{target: target, profile: Profile{Languages: map[string]int{}}, data: func(string) string { return "" },
		tmp: t.TempDir()}
	run := func(b string) ([]Finding, []string) {
		e := goodEntry()
		e.Bin = b
		return runTool(e, rc)
	}
	if fs, probs := run("silent-tool"); len(fs) != 0 || len(probs) != 1 || !strings.Contains(probs[0], "no readable output") {
		t.Fatalf("silent tool: %v %v", fs, probs)
	}
	if _, probs := run("garbage-tool"); len(probs) != 1 || !strings.Contains(probs[0], "exit status 2") {
		t.Fatalf("garbage tool: %v", probs)
	}
	if _, probs := run("no-such-tool-xyz"); len(probs) != 1 || !strings.Contains(probs[0], "could not start") {
		t.Fatalf("missing tool: %v", probs)
	}
	fs, probs := run("ok-tool")
	if len(probs) != 0 || len(fs) != 1 || fs[0].File != "a.go" || fs[0].Source != "tool-x" {
		t.Fatalf("ok tool: %v %v", fs, probs)
	}
	// The env tool's output is valid JSON with no findings; check through a raw run what it saw.
	cmd := exec.Command("env-tool")
	env, _ := toolEnv(goodEntry(), t.TempDir())
	cmd.Env = env
	out, err := cmd.Output()
	if err != nil || strings.Contains(string(out), "secret.sock") {
		t.Fatalf("tool saw the driver's broker socket: %s %v", out, err)
	}
	// Every tool's private directory is gone afterwards.
	left, _ := os.ReadDir(rc.tmp)
	if len(left) != 0 {
		t.Fatalf("private tool directories left behind: %d", len(left))
	}
}

// TestOutputHealth: each tool's own report of an incomplete run becomes a plain-words problem with counts only.
func TestOutputHealth(t *testing.T) {
	cases := []struct {
		parser, doc, want string
	}{
		{"gosec", `{"Golang errors":{".":[{"error":"go command required"}]},"Issues":[],"Stats":{"files":0}}`, "nothing was checked"},
		{"gosec", `{"Golang errors":{"a":[{}],"b":[{}]},"Issues":[],"Stats":{"files":4}}`, "2 package(s)"},
		{"gosec", `{"Golang errors":{},"Issues":[],"Stats":{"files":4}}`, ""},
		{"bandit", `{"errors":[{"filename":"x.py","reason":"syntax error"}],"results":[]}`, "1 file(s)"},
		{"bandit", `{"errors":[],"results":[]}`, ""},
		{"sarif", `{"runs":[{"invocations":[{"executionSuccessful":false}]}]}`, "did not succeed"},
		{"sarif", `{"runs":[{"invocations":[{"executionSuccessful":true,"toolExecutionNotifications":[{"level":"error"},{"level":"note"}]}]}]}`, "1 error(s)"},
		{"sarif", `{"runs":[{"invocations":[{"executionSuccessful":true}]}]}`, ""},
	}
	for _, c := range cases {
		got := outputHealth(c.parser, []byte(c.doc))
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s %s -> %q, want %q", c.parser, c.doc, got, c.want)
		}
		if strings.Contains(got, "go command required") || strings.Contains(got, "x.py") {
			t.Errorf("tool error text echoed: %q", got)
		}
	}
}

// TestScratchDirOutsideTarget: when TMPDIR is inside the target (as the lab runner sets it), tool files go to the
// output directory instead, so no tool scans another tool's files.
func TestScratchDirOutsideTarget(t *testing.T) {
	target := t.TempDir()
	out := t.TempDir()
	// os.TempDir() ignores TMPDIR on Windows (it uses TEMP/TMP), so both variables are set to the same
	// value: the scratch directory must then be chosen from the environment explicitly, and the test
	// exercises the same branch on every OS the suite runs on.
	if runtime.GOOS == "windows" {
		t.Setenv("TEMP", filepath.Join(target, ".tmp"))
		t.Setenv("TMP", filepath.Join(target, ".tmp"))
	}
	t.Setenv("TMPDIR", filepath.Join(target, ".tmp"))
	if err := os.Mkdir(filepath.Join(target, ".tmp"), 0o700); err != nil {
		t.Fatal(err)
	}
	dir, err := scratchDir(target, out)
	if err != nil {
		t.Fatal(err)
	}
	if inside(target, dir) {
		t.Fatalf("scratch %s is inside the target %s", dir, target)
	}
	st, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("scratch missing: %v", err)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0o700 {
		t.Fatalf("scratch not private: %v", st.Mode())
	}
	// Windows has no POSIX mode bits: os.MkdirTemp ignores the mode there and the per-user %TEMP%
	// ACL, not the mode, is what isolates the scratch directory. The outside-the-target check above
	// is the property that matters on every OS.
	other := t.TempDir()
	if runtime.GOOS == "windows" {
		t.Setenv("TEMP", other)
		t.Setenv("TMP", other)
	}
	t.Setenv("TMPDIR", other)
	if dir, _ := scratchDir(target, out); !inside(other, dir) {
		t.Fatalf("TMPDIR outside the target should be used: %s", dir)
	}
}

// fakeToken returns a deterministic, high-entropy, GitHub-token-shaped fake value (never a real credential).
func fakeToken() string {
	const a = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	h := sha512.Sum512([]byte("p2p-lab fake token"))
	b := []byte("ghp_")
	for _, c := range h[:36] {
		b = append(b, a[int(c)%len(a)])
	}
	return string(b)
}

// TestRedactFindings: credential findings lose their values, token-shaped values are cut everywhere, machine
// paths are cut, and the pass is idempotent. The token below is assembled at run time (no secret-shaped literal).
func TestRedactFindings(t *testing.T) {
	tok := fakeToken()
	aws := "AKIA" + strings.Repeat("Q", 16)
	fs := []Finding{
		{RuleID: "B105", CWE: "CWE-259", Message: "Possible hardcoded password: 'hunter2secret'", Evidence: "pw = 'hunter2secret'", Source: "bandit"},
		{RuleID: "github-pat", Message: "github-pat has detected secret for file /work/ws/cfg.py.", Source: "gitleaks", Secret: true},
		{RuleID: "x", CWE: "CWE-78", Message: "call uses " + tok + " and " + aws, Evidence: "run(\"" + tok + "\")", Source: "semgrep"},
		{RuleID: "y", CWE: "CWE-22", Message: "path /scratch/gosec-1/x and /work/ws", Source: "gosec"},
		{RuleID: "z", CWE: "CWE-89", Message: "SQL built with \"SELECT * FROM t\"", Evidence: "q = \"SELECT\" + id", Source: "semgrep"},
	}
	redactFindings(fs, "/work/ws", "/scratch")
	redactFindings(fs, "/work/ws", "/scratch") // idempotent
	all := mustJSON(t, fs)
	for _, leak := range []string{"hunter2secret", tok, aws, "/work/ws", "/scratch"} {
		if strings.Contains(string(all), leak) {
			t.Fatalf("leaked %q: %s", leak, all)
		}
	}
	if !fs[0].Secret || fs[0].Evidence != "" || !strings.Contains(fs[0].Message, "'(redacted)'") {
		t.Fatalf("credential finding not redacted: %+v", fs[0])
	}
	if fs[1].Message != "github-pat has detected secret for file cfg.py." {
		t.Fatalf("path not cut: %q", fs[1].Message)
	}
	// A non-credential finding keeps its quoted code: it is the evidence the owner needs.
	if !strings.Contains(fs[4].Message, "SELECT * FROM t") || fs[4].Evidence == "" {
		t.Fatalf("ordinary finding over-redacted: %+v", fs[4])
	}
}
