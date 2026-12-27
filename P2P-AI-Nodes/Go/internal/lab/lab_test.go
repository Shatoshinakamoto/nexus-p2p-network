package lab

import (
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/auditplan"
)

func writeTree(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	must := func(rel, content string) {
		p := filepath.Join(d, rel)
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	must("app.py", "import os\npassword = \"hunter2secret\"\nos.system('echo ' + user)\neval(data)\n")
	must("db.go", "q := \"SELECT * FROM t WHERE x=\" + id\nexec.Command(\"sh\", \"-c\", cmd)\n")
	must("key.pem", "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n")
	must("node_modules/dep/x.js", "eval(nope)\n") // a folder that is named in the report but not read
	return d
}

// auditCatalog is the shared audit catalogue, as Run loads it.
func auditCatalog(t *testing.T) *auditplan.Catalog {
	t.Helper()
	c, err := auditplan.Load()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestScanTree(t *testing.T) {
	d := writeTree(t)
	rep := &Report{}
	scanTree(auditCatalog(t), d, 1000, rep)
	fnd := rep.Findings
	if rep.Files < 3 || rep.SkippedCount != 1 || rep.Skipped[0].File != "node_modules/" {
		t.Fatalf("files=%d skipped=%v", rep.Files, rep.Skipped)
	}
	ids := map[string]bool{}
	for _, f := range fnd {
		ids[f.RuleID] = true
		if strings.Contains(f.File, "node_modules") {
			t.Fatal("scanned node_modules")
		}
	}
	for _, want := range []string{"py-eval-exec", "secret-generic", "sql-concat", "go-exec-sh", "secret-private-key"} {
		if !ids[want] {
			t.Fatalf("missing rule %s in %v", want, ids)
		}
	}
}

func TestReportRedactsAndEscapes(t *testing.T) {
	rep := &Report{Engine: "native", Target: ".", Files: 1, Findings: []Finding{
		{RuleID: "secret-generic", Severity: "error", CWE: "CWE-798", Message: "secret", File: "a.py", Line: 2, Evidence: "password = \"hunter2secret\"", Source: "p2plab", Secret: true},
		{RuleID: "x", Severity: "warning", Message: "pipe|and<script>", File: "b|c.py", Line: 1, Evidence: "x", Source: "p2plab"},
	}}
	md := markdown(rep)
	if strings.Contains(md, "hunter2secret") {
		t.Fatal("secret leaked into report")
	}
	if !strings.Contains(md, "redacted secret") {
		t.Fatal("secret not redacted")
	}
	if strings.Contains(md, "<script>") || !strings.Contains(md, "&lt;script&gt;") {
		t.Fatal("markup not escaped")
	}
	if strings.Contains(md, "b|c.py") { // the raw pipe would break the table
		t.Fatal("table pipe not escaped")
	}
	// SARIF is valid JSON with the results.
	var doc map[string]any
	if err := json.Unmarshal(mustJSON(t, sarif(rep)), &doc); err != nil || doc["version"] != "2.1.0" {
		t.Fatalf("sarif: %v", err)
	}
}

// TestIncompleteReportNeverReadsClean checks the fail-closed rendering (CWE-754): an incomplete run
// with zero findings must warn the reader and must set SARIF executionSuccessful=false, so it cannot
// be mistaken for a clean pass. A complete run with zero findings must NOT warn.
func TestIncompleteReportNeverReadsClean(t *testing.T) {
	inc := &Report{Engine: "artex (dynamic)", Target: "http://127.0.0.1:8080", Tools: []string{"artex"}, Incomplete: true}
	md := markdown(inc)
	if !strings.Contains(md, "did NOT complete") || !strings.Contains(md, "not assessed") {
		t.Fatalf("incomplete report must warn the reader:\n%s", md)
	}
	if strings.Contains(md, "No findings from the configured checks.") {
		t.Fatal("incomplete report must not use the clean 'no findings' wording")
	}
	var doc map[string]any
	if err := json.Unmarshal(mustJSON(t, sarif(inc)), &doc); err != nil {
		t.Fatalf("sarif: %v", err)
	}
	run0 := doc["runs"].([]any)[0].(map[string]any)
	inv := run0["invocations"].([]any)[0].(map[string]any)
	if inv["executionSuccessful"] != false {
		t.Fatalf("incomplete run must set executionSuccessful=false: %v", inv)
	}

	ok := &Report{Engine: "native", Target: ".", Tools: []string{}}
	if md := markdown(ok); !strings.Contains(md, "No findings from the configured checks.") {
		t.Fatalf("complete clean run should read as clean:\n%s", md)
	}
	var doc2 map[string]any
	_ = json.Unmarshal(mustJSON(t, sarif(ok)), &doc2)
	inv2 := doc2["runs"].([]any)[0].(map[string]any)["invocations"].([]any)[0].(map[string]any)
	if inv2["executionSuccessful"] != true {
		t.Fatalf("complete run must set executionSuccessful=true: %v", inv2)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRunWritesReport(t *testing.T) {
	d := writeTree(t)
	out := t.TempDir()
	t.Setenv("P2P_LAB_OUT", out)
	t.Setenv("P2P_LAB_INFER_SOCKET", "")
	// t.Chdir restores the working directory when the test ends, so later tests keep their relative testdata paths
	// and Windows can delete the temp tree afterwards (a process may not remove its own current directory there).
	t.Chdir(d)
	if err := Run("scan"); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"findings.json", "findings.sarif", "report.md"} {
		b, err := os.ReadFile(filepath.Join(out, f))
		if err != nil {
			t.Fatalf("missing %s", f)
		}
		// SECURITY: no secret value and no machine path in any report file (CWE-532, CWE-200). The raw
		// findings.json used to keep the matching line of a secret finding.
		if strings.Contains(string(b), "hunter2secret") {
			t.Fatalf("%s holds the secret value", f)
		}
		if strings.Contains(string(b), d) {
			t.Fatalf("%s holds the absolute target path", f)
		}
	}
}

func TestModelTriageSummaryHasNoSource(t *testing.T) {
	// The broker double records what it was sent; the summary must not contain target source.
	dir := t.TempDir()
	sock := filepath.Join(dir, "s.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var got string
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Messages []struct{ Content string } `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		for _, m := range body.Messages {
			got += m.Content
		}
		_, _ = w.Write([]byte(`{"content":"Look at the eval finding first."}`))
	})}
	go srv.Serve(ln)
	defer srv.Close()

	rep := &Report{Target: "src", Files: 2, Findings: []Finding{
		{RuleID: "py-eval-exec", Severity: "error", CWE: "CWE-95", Evidence: "eval(SECRETSOURCE)", Source: "p2plab"},
	}}
	note, err := modelTriage(sock, rep)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(note, "eval finding") {
		t.Fatalf("note=%q", note)
	}
	if strings.Contains(got, "SECRETSOURCE") {
		t.Fatal("raw evidence sent to the model")
	}
	if !strings.Contains(got, "py-eval-exec") {
		t.Fatal("summary missing rule id")
	}
}

// TestArtexReportOmitsFilesScanned checks the PC e2e correction: an agent-driven engine (ARTEX) does
// not tree-scan, so the report must NOT print a misleading "Files scanned: 0" line, while the native
// engine still does. Also pins Report.ScansFileTree.
func TestArtexReportOmitsFilesScanned(t *testing.T) {
	artex := &Report{Engine: "artex (static)", Target: "myapp", Files: 0}
	if artex.ScansFileTree() {
		t.Fatal("ARTEX engine must not be treated as a file-tree scanner")
	}
	md := markdown(artex)
	if strings.Contains(md, "Files scanned") {
		t.Fatalf("ARTEX report must omit the Files-scanned line, got:\n%s", md)
	}
	nat := &Report{Engine: "native", Target: "src", Files: 0}
	if !nat.ScansFileTree() {
		t.Fatal("native engine must be treated as a file-tree scanner")
	}
	if !strings.Contains(markdown(nat), "Files scanned: 0") {
		t.Fatal("native report must keep the Files-scanned line even at 0")
	}
}
