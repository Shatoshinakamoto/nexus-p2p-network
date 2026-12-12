package lab

import (
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
	must("node_modules/dep/x.js", "eval(nope)\n") // skipped dir
	return d
}

func TestScanTree(t *testing.T) {
	d := writeTree(t)
	files, fnd := scanTree(d, 1000)
	if files < 3 {
		t.Fatalf("files=%d", files)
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
