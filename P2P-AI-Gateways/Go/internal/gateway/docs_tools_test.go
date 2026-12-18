package gateway

// docs_tools_test.go -- the lookup_docs tool (docs_tools.go).
// SECURITY tests: the language is an allow-list and the name a fixed pattern per language (no flag, no path out, no
// pattern or shell syntax); the fixed programs never import or run project code; the program output is parsed with
// bounds and only known values; the tool is a read tool of the sandbox kind that needs no approval.

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuildLookupDocs(t *testing.T) {
	st, e := buildLookupDocs(Map{"language": "python", "name": "json.loads", "offset": float64(6000)})
	if e != nil {
		t.Fatal(e.msg)
	}
	if len(st.argv) != 7 || st.argv[0] != "python3" || st.argv[1] != "-I" || st.argv[2] != "-c" || st.argv[3] != docsProgram("python") ||
		st.argv[4] != "python" || st.argv[5] != "json.loads" || st.argv[6] != "6000" || st.cwd != "" {
		t.Fatalf("step: %q", st.argv)
	}
	if st, e = buildLookupDocs(Map{"language": "go", "name": "./internal/store.Open", "cwd": "svc"}); e != nil || st.argv[5] != "./internal/store.Open" || st.cwd != "svc" {
		t.Fatalf("go step: %v %v", st, e)
	}
	for _, ok := range []string{"encoding/json", "json.Marshal", "net/http.Client.Do", "golang.org/x/net/html", "fmt"} {
		if _, e := buildLookupDocs(Map{"language": "go", "name": ok}); e != nil {
			t.Errorf("go %q refused: %s", ok, e.msg)
		}
	}
	// SECURITY: names that could be read as a flag, leave the workspace, or carry shell or pattern syntax (CWE-88,
	// CWE-22, CWE-78), unknown languages and bad offsets are refused before anything is sent.
	for _, bad := range []Map{
		{"language": "python", "name": "os.system('id')"}, {"language": "python", "name": "a b"}, {"language": "python", "name": "../x"},
		{"language": "python", "name": "-m"}, {"language": "python", "name": "a..b"}, {"language": "python", "name": ""},
		{"language": "python", "name": strings.Repeat("a.", 9) + "a"}, {"language": "python", "name": 5},
		{"language": "go", "name": "-u"}, {"language": "go", "name": "--all"}, {"language": "go", "name": "/etc/passwd"},
		{"language": "go", "name": "../../x"}, {"language": "go", "name": "a//b"}, {"language": "go", "name": "x;id"},
		{"language": "go", "name": "x y"}, {"language": "go", "name": strings.Repeat("a", 201)},
		{"language": "rust", "name": "std"}, {"language": "", "name": "x"}, {"name": "x"},
		{"language": "python", "name": "x", "offset": float64(-1)}, {"language": "python", "name": "x", "offset": 1.5},
		{"language": "python", "name": "x", "offset": float64(docsMaxOffset + 1)}, {"language": "python", "name": "x", "offset": "3"},
		{"language": "python", "name": "x", "cwd": "../up"},
	} {
		if _, e := buildLookupDocs(bad); e == nil {
			t.Errorf("accepted %v", bad)
		}
	}
	tool := workspaceTools["lookup_docs"]
	if tool.Kind != toolKindSandbox || !tool.ExecFixed || toolNeedsApproval(tool) || toolAccessClass(tool) != "read" || tool.Toolkit != "offline-docs" || tool.Write {
		t.Fatalf("lookup_docs must be a fixed read tool of the sandbox kind: %+v", tool)
	}
}

func TestDocsProgramsFitTheRunner(t *testing.T) {
	if len(docsParts) != len(docsLanguages) {
		t.Fatalf("%d programs for %d languages", len(docsParts), len(docsLanguages))
	}
	py := realPython3(t)
	for _, lang := range docsLanguages {
		prog := docsProgram(lang)
		if prog == "" || len(prog) > runMaxArgBytes || strings.ContainsRune(prog, 0) {
			t.Fatalf("%s: program of %d bytes (limit %d)", lang, len(prog), runMaxArgBytes)
		}
		st, e := buildLookupDocs(Map{"language": lang, "name": "abc", "cwd": "a/" + strings.Repeat("p", 100)})
		if e != nil || !sandboxStepFits(st) {
			t.Fatalf("%s: the built step does not fit a runner: %v", lang, e)
		}
		if out, err := exec.Command(py, "-I", "-c", "import sys; compile(sys.argv[1], 'docs', 'exec')", prog).CombinedOutput(); err != nil {
			t.Errorf("%s: the program does not compile: %v %s", lang, err, out)
		}
		t.Logf("%s: %d bytes", lang, len(prog))
	}
	for _, bad := range []string{"", "rust", "python ", "../go"} {
		if docsProgram(bad) != "" {
			t.Errorf("%q selected a program", bad)
		}
	}
}

func TestParseLookupDocs(t *testing.T) {
	if parseLookupDocs("") != nil || parseLookupDocs("Traceback ...\n") != nil || parseLookupDocs("LOOKUP {broken\n") != nil {
		t.Fatal("output without a complete LOOKUP line must give no result")
	}
	d := parseLookupDocs("noise\nLOOKUP " + `{"language":"python","name":"json.loads","found":true,"kind":"function","signature":"loads(s, *, cls=None)",` +
		`"source":"stdlib","text":"Help on function loads","total_chars":22,"offset":0,"truncated":false,"extra":"dropped"}` + "\r\n")
	if d["found"] != true || d["kind"] != "function" || d["source"] != "stdlib" || d["text"] != "Help on function loads" ||
		d["signature"] != "loads(s, *, cls=None)" || d["total_chars"] != 22 || d["truncated"] != false || d["extra"] != nil || d["language"] != "python" {
		t.Fatalf("parsed: %v", d)
	}
	// SECURITY: unknown values are dropped, sizes are bounded, numbers must be whole (CWE-20, CWE-400).
	d = parseLookupDocs("LOOKUP " + `{"language":"perl","name":"x","found":true,"kind":"evil","source":"web","error":"pwned",` +
		`"signature":"` + strings.Repeat("s", 900) + `","text":"` + strings.Repeat("t", 30000) + `","total_chars":-5,"offset":1.5}`)
	if d["language"] != nil || d["kind"] != nil || d["source"] != nil || d["error"] != nil || len(d["signature"].(string)) > 500 ||
		len(d["text"].(string)) > docsMaxChars*4 || d["truncated"] != true || d["total_chars"] != nil || d["offset"] != nil {
		t.Fatalf("hostile output: %v", d)
	}
	if d = parseLookupDocs(`LOOKUP {"found":false,"error":"project_module","text":"ignored"}`); d["found"] != false || d["error"] != "project_module" || d["text"] != nil {
		t.Fatalf("not found: %v", d)
	}
}

// The programs, run with the real python3 (and go when installed) in a small project.
func TestDocsProgramsWithRealTools(t *testing.T) {
	py := realPython3(t)
	root := t.TempDir()
	marker := filepath.Join(root, "RAN")
	write := func(rel, text string) {
		p := filepath.Join(root, filepath.FromSlash(rel))
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// SECURITY: project modules that would leave a marker if they were imported, including one that shadows a
	// standard library name (json.py) and a package.
	write("json.py", "open("+pyQuote(marker)+", 'w').write('json')\n")
	write("mylib/__init__.py", "open("+pyQuote(marker)+", 'w').write('mylib')\n")
	write("helper.py", "open("+pyQuote(marker)+", 'w').write('helper')\n")
	write("gomod/go.mod", "module example.invalid/m\n\ngo 1.21\n")
	write("gomod/store/store.go", "// Package store keeps things.\npackage store\n\n// Open opens the store at path.\nfunc Open(path string) error { return nil }\n")
	run := func(args Map) Map {
		t.Helper()
		st, e := buildLookupDocs(args)
		if e != nil {
			t.Fatalf("build %v: %v", args, e.msg)
		}
		cmd := exec.Command(py, st.argv[1:]...)
		cmd.Dir = filepath.Join(root, filepath.FromSlash(st.cwd))
		cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("program %v: %v\n%s", args, err, out)
		}
		d := parseLookupDocs(string(out))
		if d == nil {
			t.Fatalf("no LOOKUP line for %v: %s", args, out)
		}
		return d
	}
	// The standard library, even with a json.py in the project: the real module, the project file is never run.
	d := run(Map{"language": "python", "name": "json.loads"})
	if d["found"] != true || d["kind"] != "function" || d["source"] != "stdlib" || !strings.HasPrefix(d["signature"].(string), "loads(") ||
		!strings.Contains(d["text"].(string), "Deserialize") {
		t.Fatalf("json.loads: %v", d)
	}
	for args, kind := range map[string]string{"collections.OrderedDict.move_to_end": "function", "collections": "module", "str.split": "function",
		"len": "function", "os.path": "module", "pathlib.Path": "class"} {
		if d := run(Map{"language": "python", "name": args}); d["found"] != true || d["kind"] != kind {
			t.Errorf("%s: %v", args, d)
		}
	}
	// Paging: a long module page in parts.
	first := run(Map{"language": "python", "name": "collections"})
	second := run(Map{"language": "python", "name": "collections", "offset": float64(docsMaxChars)})
	if first["truncated"] != true || len([]rune(first["text"].(string))) != docsMaxChars || second["offset"] != docsMaxChars || first["text"] == second["text"] {
		t.Fatalf("paging: %v / %v", first["truncated"], second["offset"])
	}
	for _, name := range []string{"json.no_such_function", "no_such_module_xyz"} {
		if d := run(Map{"language": "python", "name": name}); d["found"] != false || d["error"] != "not_found" {
			t.Errorf("%s: %v", name, d)
		}
	}
	// SECURITY: project modules are refused or not found, and never imported (CWE-94).
	for _, name := range []string{"mylib", "helper", "mylib.x"} {
		if d := run(Map{"language": "python", "name": name}); d["found"] != false {
			t.Errorf("%s was documented: %v", name, d)
		}
	}
	if b, err := os.ReadFile(marker); err == nil {
		t.Fatalf("project code ran: %s", b)
	}

	if _, err := exec.LookPath("go"); err != nil {
		t.Log("go is not installed: the Go program was only compiled")
		return
	}
	d = run(Map{"language": "go", "name": "encoding/json.Marshal"})
	if d["found"] != true || d["kind"] != "function" || d["source"] != "go" || !strings.Contains(d["text"].(string), "func Marshal(v any)") {
		t.Fatalf("encoding/json.Marshal: %v", d)
	}
	if d = run(Map{"language": "go", "name": "./store.Open", "cwd": "gomod"}); d["found"] != true || !strings.Contains(d["text"].(string), "Open opens the store") {
		t.Fatalf("project package: %v", d)
	}
	if d = run(Map{"language": "go", "name": "encoding/json.NoSuchThing"}); d["found"] != false || d["error"] != "not_found" {
		t.Fatalf("missing Go symbol: %v", d)
	}
}

// TestLookupDocsRoute drives lookup_docs through the tool route against a fake sandbox runner: like every sandbox tool
// it needs the editor role (a viewer is refused), it needs no approval (read class), the runner gets the fixed
// program with the name as its own argument, the LOOKUP line becomes `docs` in the result, and refused arguments
// never reach the runner.
func TestLookupDocsRoute(t *testing.T) {
	ae, _, sn, owner, viewer, pid := sandboxToolsSetup(t, "all", workspaceRecord())
	// SECURITY: sandbox tools run in the runner: editor role, as for run_tests and diagnostics (NIST AC-3).
	if r := ae.call("POST", toolPath(pid, "lookup_docs"), viewer, Map{"arguments": Map{"language": "python", "name": "json"}}); r.status != 403 || sn.count() != 0 {
		t.Fatalf("viewer: %d %s", r.status, r.text)
	}
	sn.set(func(body Map) Map {
		return honestToolAnswer(body, "LOOKUP "+`{"language":"python","name":"json.loads","found":true,"kind":"function","source":"stdlib",`+
			`"signature":"loads(s)","text":"Deserialize s","total_chars":13,"offset":0,"truncated":false}`+"\n", sn.manifest)
	})
	r := mustStatus(t, ae.call("POST", toolPath(pid, "lookup_docs"), owner, Map{"arguments": Map{"language": "python", "name": "json.loads"}}), 200, "lookup")
	argv := toolArgv(sn.last())
	if len(argv) != 7 || argv[0] != "python3" || argv[1] != "-I" || argv[3] != docsProgram("python") || argv[4] != "python" || argv[5] != "json.loads" || argv[6] != "0" {
		t.Fatalf("job argv: %q", argv)
	}
	st := r.json["structured"].(map[string]any)
	d, _ := st["docs"].(map[string]any)
	if r.json["untrusted"] != true || r.json["is_error"] != false || d["found"] != true || d["text"] != "Deserialize s" || d["signature"] != "loads(s)" {
		t.Fatalf("answer: %s", r.text)
	}
	// SECURITY: refused arguments never reach the runner (CWE-20, CWE-88).
	n := sn.count()
	for name, args := range map[string]Map{"flag": {"language": "go", "name": "-u"}, "language": {"language": "sh", "name": "ls"},
		"unknown argument": {"language": "python", "name": "x", "argv": []any{"sh"}}, "cwd": {"language": "go", "name": "fmt", "cwd": "../x"}} {
		if r := ae.call("POST", toolPath(pid, "lookup_docs"), owner, Map{"arguments": args}); r.status != 400 {
			t.Fatalf("%s: %d %s", name, r.status, r.text)
		}
	}
	if sn.count() != n {
		t.Fatal("a refused call reached the sandbox")
	}
}
