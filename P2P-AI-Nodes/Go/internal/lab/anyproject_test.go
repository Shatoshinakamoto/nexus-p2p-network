package lab

// Purpose: AUDIT-SEC-12: the lab gives projects outside the classic web languages a first result, says what else fits,
// keeps keys out of the report (CWE-532) and never follows a link out of the target (CWE-59).

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/auditplan"
)

func TestLabToolsOfTheAuditPlanRunHere(t *testing.T) {
	c, err := LoadCatalog()
	if err != nil {
		t.Fatal(err)
	}
	status := map[string]string{}
	for _, e := range c.Tools {
		status[e.ID] = e.Status
	}
	for step, tool := range auditplan.LabTools {
		if s := status[tool]; s != "runnable" && s != "builtin" {
			t.Errorf("%s names lab tool %s, which is %q", step, tool, s)
		}
	}
}

func TestAnyProjectGetsAResult(t *testing.T) {
	ws, outside := t.TempDir(), filepath.Join(t.TempDir(), "outside.sol")
	write := func(p, s string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	key := "AKIA" + strings.Repeat("Q", 16)
	write(outside, "require(tx.origin == owner);\n")
	write(filepath.Join(ws, "contracts/bank.sol"), "require(tx.origin == owner);\n// tx.origin in a comment\n")
	write(filepath.Join(ws, "driver/x.c"), "MODULE_LICENSE(\"GPL\");\npr_info(\"%px\", p);\n")
	write(filepath.Join(ws, "main.tf"), "cidr_blocks = [\"0.0.0.0/0\"]\nk = \""+key+"\"\n")
	write(filepath.Join(ws, "app.py"), "subprocess.run(c, shell=True)\n")
	if err := os.Symlink(outside, filepath.Join(ws, "link.sol")); err != nil {
		t.Skip("links are not available here")
	}
	out := t.TempDir()
	t.Chdir(ws)
	t.Setenv("P2P_LAB_OUT", out)
	t.Setenv("P2P_LAB_INFER_SOCKET", "")
	if err := Run("scan"); err != nil {
		t.Fatal(err)
	}
	var rep Report
	raw, err := os.ReadFile(filepath.Join(out, "findings.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &rep); err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	shell := 0
	for _, f := range rep.Findings {
		if f.Source != "p2plab" {
			continue
		}
		got[f.RuleID]++
		if f.File == "link.sol" {
			t.Error("a link was followed")
		}
		if f.File == "app.py" && f.CWE == "CWE-78" {
			shell++
		}
	}
	for _, id := range []string{"sol-txorigin", "kernel-px", "tf-open"} {
		if got[id] != 1 {
			t.Errorf("%s: %d findings", id, got[id])
		}
	}
	if shell != 1 {
		t.Errorf("one shell call gave %d findings", shell)
	}
	md, err := os.ReadFile(filepath.Join(out, "report.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"What a reviewer still has to answer", "Slither", "nexus-audit"} {
		if !strings.Contains(string(md), want) {
			t.Errorf("the report does not say %q", want)
		}
	}
	for _, b := range [][]byte{raw, md} {
		if strings.Contains(string(b), key) {
			t.Error("a key reached the report")
		}
	}
}

// TestReadHeadStaysInTheProject: a link or a ".." path that leads out of the project gives nothing (CWE-22, CWE-59).
func TestReadHeadStaysInTheProject(t *testing.T) {
	outside, project := t.TempDir(), t.TempDir()
	secret := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secret, []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "in.txt"), []byte("inside"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := string(readHead(project, "in.txt", 3)); got != "ins" {
		t.Fatalf("a file of the project: %q", got)
	}
	if got := readHead(project, filepath.Join("..", filepath.Base(outside), "secret.txt"), 64); got != nil {
		t.Fatalf("a path out of the project was read: %q", got)
	}
	if err := os.Symlink(secret, filepath.Join(project, "link.txt")); err != nil {
		t.Skip("no symbolic links here") // Windows without the right to make them
	}
	if got := readHead(project, "link.txt", 64); got != nil {
		t.Fatalf("a link out of the project was followed: %q", got)
	}
}
