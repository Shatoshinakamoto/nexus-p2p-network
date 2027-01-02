package lab

// coverage_test.go -- the report is honest about what was not looked at: a missing target is an error, skipped files
// are named, a very long line hides nothing, and the network sentence says what was seen (CWE-754, NIST AU-3).

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestMissingTargetIsAnError(t *testing.T) {
	ws, out := t.TempDir(), t.TempDir()
	t.Chdir(ws)
	t.Setenv("P2P_LAB_OUT", out)
	t.Setenv("P2P_LAB_TARGET", "no-such-folder")
	for _, mode := range []string{"scan", "plan"} {
		if err := Run(mode); err == nil || !strings.Contains(err.Error(), "does not exist") || strings.Contains(err.Error(), ws) {
			t.Fatalf("%s with a missing target: %v", mode, err)
		}
	}
	if _, err := os.Stat(filepath.Join(out, "report.md")); err == nil {
		t.Fatal("a report was written for a target that does not exist")
	}
	if runtime.GOOS != "windows" { // links need a privilege there
		if err := os.Symlink(t.TempDir(), filepath.Join(ws, "link")); err != nil {
			t.Fatal(err)
		}
		t.Setenv("P2P_LAB_TARGET", "link")
		if err := Run("scan"); err == nil {
			t.Fatal("a linked target gave a report")
		}
	}
}

func TestSkippedFilesAreReported(t *testing.T) {
	d := t.TempDir()
	write := func(name, s string) {
		if err := os.WriteFile(filepath.Join(d, name), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("big.py", "eval(x)\n"+strings.Repeat("#", maxFileBytes))
	// A line over 1 MiB used to end the scan of its file; what follows it must be found.
	write("long.js", "var a='"+strings.Repeat("a", 3<<19)+"';\neval(b)\n")
	write("picture.png", strings.Repeat("x", maxFileBytes+1)) // not source: no entry
	rep := &Report{Engine: "native", Target: "."}
	scanTree(auditCatalog(t), d, 100, rep)
	if rep.Files != 1 || len(rep.Findings) == 0 || rep.Findings[0].File != "long.js" || rep.Findings[0].Line != 2 {
		t.Fatalf("files %d findings %d", rep.Files, len(rep.Findings))
	}
	if rep.SkippedCount != 1 || rep.Skipped[0].Reason != "larger than 2 MiB" {
		t.Fatalf("skipped: %+v", rep.Skipped)
	}
	// SECURITY: a file name is untrusted text (CWE-79). The name is put in here because Windows cannot create such a file.
	rep.skip("big|<b>.py", "larger than 2 MiB")
	out := t.TempDir()
	if err := writeReport(out, rep); err != nil {
		t.Fatal(err)
	}
	for f, want := range map[string]string{"report.md": "## Not scanned", "findings.json": "skipped_files", "findings.sarif": "toolExecutionNotifications"} {
		b, _ := os.ReadFile(filepath.Join(out, f))
		if !strings.Contains(string(b), want) {
			t.Fatalf("%s lacks %q", f, want)
		}
		if f == "report.md" && strings.Contains(string(b), "<b>") {
			t.Fatal("file name not escaped")
		}
		if f != "report.md" && !json.Valid(b) {
			t.Fatalf("%s is not JSON", f)
		}
	}
	// The limit of findings: the rest is named, and the list is bounded.
	rep = &Report{}
	scanTree(auditCatalog(t), d, 0, rep)
	if rep.SkippedCount != 1 || !strings.Contains(rep.Skipped[0].Reason, "limit of findings") {
		t.Fatalf("limit: %+v", rep.Skipped)
	}
	for i := 0; i < maxSkippedListed+5; i++ {
		rep.skip("x", "y")
	}
	if len(rep.Skipped) != maxSkippedListed || !strings.Contains(markdown(rep), "and 6 more") {
		t.Fatalf("list not bounded: %d", len(rep.Skipped))
	}
}

func TestReportSaysWhetherThereWasANetwork(t *testing.T) {
	defer func() { listInterfaces = net.Interfaces }()
	lo := net.Interface{Name: "lo", Flags: net.FlagUp | net.FlagLoopback}
	for _, c := range []struct {
		ifs  []net.Interface
		err  error
		want string
		text string
	}{
		{[]net.Interface{lo, {Name: "tunl0"}}, nil, NetworkNone, "ran with no network access"},
		{[]net.Interface{lo, {Name: "eth0", Flags: net.FlagUp}}, nil, NetworkPresent, "**not** isolated"},
		{nil, errors.New("denied"), NetworkUnknown, "could not be checked"},
	} {
		listInterfaces = func() ([]net.Interface, error) { return c.ifs, c.err }
		rep, out := &Report{Engine: "native"}, t.TempDir()
		if err := writeReport(out, rep); err != nil {
			t.Fatal(err)
		}
		md, _ := os.ReadFile(filepath.Join(out, "report.md"))
		if rep.Network != c.want || !strings.Contains(string(md), c.text) || (c.want != NetworkNone && strings.Contains(string(md), "ran with no network")) {
			t.Fatalf("%s: %s", rep.Network, md)
		}
	}
}

// A folder that the scan passes over by its name is in the report, and empty lists are lists.
func TestPassedOverFoldersAreReported(t *testing.T) {
	d := t.TempDir()
	for _, name := range []string{"shop/build", "shop/build/deeper/node_modules", ".git"} {
		if err := os.MkdirAll(filepath.Join(d, filepath.FromSlash(name)), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(d, "shop", "build", "app.py"), []byte("eval(x)\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rep := &Report{Engine: "native", Target: "."}
	scanTree(auditCatalog(t), d, 100, rep)
	if rep.SkippedCount != 2 || rep.Skipped[0].File != ".git/" || rep.Skipped[1].File != "shop/build/" {
		t.Fatalf("skipped: %+v", rep.Skipped)
	}
	out := t.TempDir()
	if err := writeReport(out, rep); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(out, "findings.json"))
	for _, want := range []string{`"tools": []`, `"findings": []`, `"shop/build/"`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("findings.json lacks %s:\n%s", want, b)
		}
	}
}
