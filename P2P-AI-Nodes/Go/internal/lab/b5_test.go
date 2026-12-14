package lab

// b5_test.go -- tests for B5 part 2 of the tool-integrations plan (2026-12-12): HAR recordings in the lab (the
// built-in passive web checks and the recorded-capture replica as the dynamic target), the per-run approval list,
// and the WhatWeb, REA and Hadolint runners.
//
// Security cases: passive findings must never carry query values, cookie values, request credentials or body text
// (CWE-200, CWE-532); a third-party origin recorded in the HAR must not reach the report; a dynamic tool runs only
// with a per-run approval and only against the loopback replica (NIST SC-7, AC-6); a catalogue entry may not point
// a static tool at {url} or invent a built-in; hostile tool output (odd rule ids, oversize lists) stays bounded and
// never becomes a rule id (CWE-20, CWE-770). Fixtures in testdata/b5 are real tool output (paths and ports
// rewritten) and a crafted HAR with fake values only.

import (
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// fakeValues are the made-up secrets in testdata/b5/app.har; none may reach any finding.
var fakeValues = []string{"abcdef", "SECRETVALUE", "hunter2", "xyz", "token=abc", "=abc"}

func assertNoFakeValues(t *testing.T, what string, s string) {
	t.Helper()
	for _, v := range fakeValues {
		if strings.Contains(s, v) {
			t.Fatalf("%s leaks the recorded value %q: %s", what, v, s)
		}
	}
	if strings.Contains(s, "other.example.org") || strings.Contains(s, "third party") {
		t.Fatalf("%s reports a third-party origin: %s", what, s)
	}
}

func TestPassiveWebChecksOnHAR(t *testing.T) {
	c, err := loadCapture(filepath.Join("testdata", "b5", "app.har"))
	if err != nil {
		t.Fatal(err)
	}
	fs := PassiveWebChecks(c, "app.har")
	got := map[string]Finding{}
	for _, f := range fs {
		got[f.RuleID] = f
		if f.Source != "p2plab-web" || f.File != "app.har" || f.CWE == "" {
			t.Fatalf("bad finding shape: %+v", f)
		}
		b, _ := json.Marshal(f)
		assertNoFakeValues(t, f.RuleID, string(b))
	}
	want := map[string]string{
		"web-no-csp":                     "GET /",
		"web-csp-unsafe-inline":          "GET /login",
		"web-no-clickjacking-protection": "GET /",
		"web-no-referrer-policy":         "GET /",
		"web-no-hsts":                    "GET /",
		"web-mixed-content":              "http://cdn.example.net",
		"web-no-nosniff":                 "GET /",
		"web-version-disclosure":         "Server on GET /",
		"web-cookie-no-secure":           "cookie sid",
		"web-cookie-no-httponly":         "cookie sid",
		"web-cookie-samesite":            "cookie sid",
		"web-cors-wildcard-credentials":  "GET /api/items",
		"web-verbose-error":              "Python traceback",
		"web-credential-in-url":          "parameter token at GET /login",
		"web-sensitive-file":             "GET /.env",
	}
	for rule, ev := range want {
		f, ok := got[rule]
		if !ok {
			t.Fatalf("missing %s; got %v", rule, keys(got))
		}
		if !strings.Contains(f.Evidence, ev) {
			t.Fatalf("%s evidence %q lacks %q", rule, f.Evidence, ev)
		}
	}
	if got["web-cors-wildcard-credentials"].Severity != "error" {
		t.Fatal("CORS * with credentials must be an error")
	}
	// The well-configured /login response must not be blamed for what it does right.
	for _, rule := range []string{"web-no-csp", "web-no-hsts", "web-no-clickjacking-protection", "web-no-referrer-policy"} {
		if strings.Contains(got[rule].Evidence, "/login") {
			t.Fatalf("%s blamed /login, which sets the header: %q", rule, got[rule].Evidence)
		}
	}
	// The auth cookie on /login has Secure, HttpOnly and SameSite=Lax.
	for _, rule := range []string{"web-cookie-no-secure", "web-cookie-no-httponly", "web-cookie-samesite"} {
		if strings.Contains(got[rule].Evidence, "cookie auth") {
			t.Fatalf("%s blamed the well-flagged auth cookie", rule)
		}
	}
}

func TestPassiveWebChecksBoundsExamples(t *testing.T) {
	// 50 pages without CSP become one finding with five examples and a count.
	var entries []string
	for i := 0; i < 50; i++ {
		entries = append(entries, `{"request":{"method":"GET","url":"http://a.test/p`+strings.Repeat("x", i%7)+string(rune('a'+i%26))+`","headers":[]},"response":{"status":200,"headers":[{"name":"Content-Type","value":"text/html"}],"content":{"text":"<html></html>"}}}`)
	}
	har := `{"log":{"version":"1.2","entries":[` + strings.Join(entries, ",") + `]}}`
	p := filepath.Join(t.TempDir(), "many.har")
	if err := os.WriteFile(p, []byte(har), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := loadCapture(p)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, f := range PassiveWebChecks(c, "many.har") {
		if f.RuleID == "web-no-csp" {
			n++
			if strings.Count(f.Evidence, "GET /") != maxPassiveExamples || !strings.Contains(f.Evidence, "more") {
				t.Fatalf("examples not bounded: %q", f.Evidence)
			}
		}
	}
	if n != 1 {
		t.Fatalf("web-no-csp findings = %d, want one grouped finding", n)
	}
}

func TestCookieAttrs(t *testing.T) {
	name, a := cookieAttrs("sid=REDACTED; Path=/; Secure; HttpOnly; SameSite = Strict")
	if name != "sid" || !a["secure"] || !a["httponly"] || !a["samesite=strict"] {
		t.Fatalf("parsed %q %v", name, a)
	}
	if n, _ := cookieAttrs("=novalue"); n != "" {
		t.Fatal("cookie without a name accepted")
	}
	if n, _ := cookieAttrs(strings.Repeat("n", 65) + "=v"); n != "" {
		t.Fatal("oversize cookie name accepted")
	}
}

func TestParseWhatWebKeepsNamesAndVersionsOnly(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "b5", "whatweb.json"))
	if err != nil {
		t.Fatal(err)
	}
	fs := parseWhatWeb(b)
	ev := map[string]bool{}
	var fp string
	for _, f := range fs {
		ev[f.Evidence] = true
		if f.RuleID == "whatweb-fingerprint" {
			fp = f.Evidence
		}
		if f.Severity != "note" || f.CWE != "CWE-200" {
			t.Fatalf("bad finding: %+v", f)
		}
	}
	if !ev["nginx 1.18.0"] || !ev["PHP 7.4.3"] {
		t.Fatalf("versions missing: %v", ev)
	}
	// Plugins that echo page text, cookie names or the address are dropped.
	for _, no := range []string{"Shop", "sid", "127.0.0.1", "RESERVED", "x-p2p-replica", "Title", "Cookies"} {
		if strings.Contains(fp, no) {
			t.Fatalf("fingerprint keeps %q: %q", no, fp)
		}
	}
	if !strings.Contains(fp, "nginx") || !strings.Contains(fp, "PHP") {
		t.Fatalf("fingerprint lacks the software: %q", fp)
	}
	if parseWhatWeb([]byte("not json")) != nil {
		t.Fatal("garbage parsed")
	}
	// Oversize version strings and plugin names are ignored.
	long := `[{"plugins":{"` + strings.Repeat("P", 65) + `":{"version":["1"]},"X":{"version":["` + strings.Repeat("9", 65) + `"]}}}]`
	for _, f := range parseWhatWeb([]byte(long)) {
		if f.RuleID == "whatweb-version" {
			t.Fatalf("oversize value kept: %+v", f)
		}
	}
}

func TestParseREAExposure(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "b5", "rea-exposure.json"))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Finding{}
	for _, f := range parseREAExposure(b) {
		got[f.RuleID] = f
		if !reCatID.MatchString(f.RuleID) {
			t.Fatalf("rule id %q is not a plain name", f.RuleID)
		}
	}
	sm, ok := got["rea-javascript-source-map-sources"]
	if !ok || sm.Severity != "error" || sm.CWE != "CWE-540" || sm.Message == "" {
		t.Fatalf("source-map finding: %+v (all: %v)", sm, keys(got))
	}
	// Checks REA could not finish are notes, so a quiet run is never read as "all clear".
	for _, id := range []string{"rea-rust-dependency-metadata-not-assessed", "rea-native-hardening-not-assessed", "rea-android-manifest-not-assessed"} {
		if f, ok := got[id]; !ok || f.Severity != "note" {
			t.Fatalf("missing %s: %v", id, keys(got))
		}
	}
	// not_observed checks add nothing.
	if _, ok := got["rea-javascript-source-maps"]; ok {
		t.Fatal("not_observed check reported")
	}
	// Hostile ids never become rule ids; the credential check is marked secret for redaction.
	hostile := `{"normalized_result":{"checks":[{"id":"../../etc","status":"exposed","severity":"high"},
	  {"id":"A B","status":"exposed"},{"id":"text.credential_markers","status":"exposed","severity":"high",
	  "observation":{"samples":["k1","k2","k3","k4","k5","k6"]}}]}}`
	fs := parseREAExposure([]byte(hostile))
	if len(fs) != 3 || fs[0].RuleID != "rea-unnamed-check" || fs[1].RuleID != "rea-unnamed-check" {
		t.Fatalf("hostile ids must be reported under a fixed rule id, never dropped or used: %+v", fs)
	}
	cred := fs[2]
	if cred.RuleID != "rea-text-credential-markers" || !cred.Secret || cred.CWE != "CWE-798" {
		t.Fatalf("credential check: %+v", cred)
	}
	if strings.Contains(cred.Evidence, "k6") {
		t.Fatal("samples not bounded to five")
	}
}

func TestParseHadolint(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "b5", "hadolint.json"))
	if err != nil {
		t.Fatal(err)
	}
	fs := parseHadolint(b)
	if len(fs) == 0 {
		t.Fatal("no findings")
	}
	seen := map[string]Finding{}
	for _, f := range fs {
		seen[f.RuleID] = f
		if f.File != "Dockerfile" || f.Line < 1 {
			t.Fatalf("bad location: %+v", f)
		}
	}
	if f := seen["hadolint-DL3007"]; f.Severity != "warning" || f.CWE != "CWE-1357" {
		t.Fatalf("DL3007: %+v", f)
	}
	if f := seen["hadolint-DL3015"]; f.Severity != "note" {
		t.Fatalf("info level must be a note: %+v", f)
	}
}

func TestApprovedFromEnv(t *testing.T) {
	if approvedFromEnv("") != nil {
		t.Fatal("empty list approved something")
	}
	m := approvedFromEnv("whatweb, nmap ,BAD,../x,a b")
	if len(m) != 2 || !m["whatweb"] || !m["nmap"] {
		t.Fatalf("approved %v", m)
	}
	var many []string
	for i := 0; i < 40; i++ {
		many = append(many, "tool-"+string(rune('a'+i%26))+string(rune('a'+i/26)))
	}
	if n := len(approvedFromEnv(strings.Join(many, ","))); n != 16 {
		t.Fatalf("read %d approvals, want at most 16", n)
	}
}

// harTree is a target holding one HAR recording (and nothing else to scan).
func harTree(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	b, err := os.ReadFile(filepath.Join("testdata", "b5", "app.har"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, "app.har"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestSelectWithCaptureReplicaAndApprovals(t *testing.T) {
	cat, err := LoadCatalog()
	if err != nil {
		t.Fatal(err)
	}
	prof := ProfileTarget(harTree(t))
	if len(prof.Captures) != 1 {
		t.Fatalf("captures %v", prof.Captures)
	}
	all := func(n string) (string, error) { return "/usr/bin/" + n, nil }
	opt := SelectOptions{MaxCost: "high", LookPath: all, DataPath: func(string) string { return "/opt/x" }}
	item := func(p Plan, id string) PlanItem {
		for _, it := range p.Items {
			if it.ID == id {
				return it
			}
		}
		t.Fatalf("no plan item %s", id)
		return PlanItem{}
	}
	// No replica running: the passive checks run, WhatWeb waits for a target.
	p := SelectTools(cat, prof, opt)
	if it := item(p, "p2plab-web"); !it.Run || !strings.Contains(it.Reason, "HAR") {
		t.Fatalf("p2plab-web: %+v", it)
	}
	if it := item(p, "whatweb"); it.Run || !strings.Contains(it.Reason, "HAR recording") {
		t.Fatalf("whatweb without a target: %+v", it)
	}
	if p.Captures != 1 || p.DynamicTarget != "" {
		t.Fatalf("plan captures/target: %d %q", p.Captures, p.DynamicTarget)
	}
	// Replica running but no approval: still off, with the reason.
	opt.Dynamic, opt.DynamicTarget = true, "the replica"
	if it := item(SelectTools(cat, prof, opt), "whatweb"); it.Run || !strings.Contains(it.Reason, "per-run approval") {
		t.Fatalf("whatweb without approval: %+v", it)
	}
	// Approved for this run: it runs, and the plan says against what and on whose approval.
	opt.Approved = map[string]bool{"whatweb": true}
	p = SelectTools(cat, prof, opt)
	it := item(p, "whatweb")
	if !it.Run || !strings.Contains(it.Reason, "runs against the replica") || !strings.Contains(it.Reason, "approved for this run") {
		t.Fatalf("approved whatweb: %+v", it)
	}
	// An approval names one tool; it does not open the others.
	for _, x := range p.Items {
		if x.Run && x.Approval == "per-run" && x.ID != "whatweb" {
			t.Fatalf("%s ran on whatweb's approval", x.ID)
		}
	}
	// Planned dynamic tools never run, approved or not.
	opt.Approved["nmap"] = true
	if it := item(SelectTools(cat, prof, opt), "nmap"); it.Run {
		t.Fatalf("planned nmap ran: %+v", it)
	}
	// No capture: the passive checks are skipped with a reason.
	if it := item(SelectTools(cat, Profile{Languages: map[string]int{}}, opt), "p2plab-web"); it.Run {
		t.Fatalf("p2plab-web ran without a capture: %+v", it)
	}
}

func TestCatalogB5Rules(t *testing.T) {
	// A static tool may not use {url}.
	e := goodEntry()
	e.Argv = []string{"{url}"}
	if _, err := ParseCatalog(catalogWith(e)); err == nil || !strings.Contains(err.Error(), "{url}") {
		t.Fatalf("static tool with {url} accepted: %v", err)
	}
	// A dynamic, approved, loopback tool may.
	e.Phase, e.Targets, e.Universality, e.Protocols, e.Approval, e.Languages = "dynamic", "loopback", "protocol", []string{"http"}, "per-run", nil
	if _, err := ParseCatalog(catalogWith(e)); err != nil {
		t.Fatalf("dynamic tool with {url} refused: %v", err)
	}
	// A built-in the engine does not implement is refused.
	fake := goodEntry()
	fake.ID, fake.Bin, fake.Status, fake.Source, fake.Parser, fake.Argv = "p2plab-magic", "", "builtin", "builtin", "builtin", nil
	if _, err := ParseCatalog(catalogWith(fake)); err == nil {
		t.Fatal("unknown built-in accepted")
	}
	// The catalogue without p2plab-rules is refused.
	var doc Catalog
	if err := json.Unmarshal(catalogWith(goodEntry()), &doc); err != nil {
		t.Fatal(err)
	}
	doc.Tools = doc.Tools[1:]
	b, _ := json.Marshal(doc)
	if _, err := ParseCatalog(b); err == nil {
		t.Fatal("catalogue without the built-in line rules accepted")
	}
}

func TestExpandArgvURL(t *testing.T) {
	rc := runCtx{target: "/t", data: func(string) string { return "" }}
	if _, err := expandArgv([]string{"{url}"}, rc, "", ""); err == nil {
		t.Fatal("{url} expanded with no running target")
	}
	rc.url = "http://127.0.0.1:4000/"
	got, err := expandArgv([]string{"--log-json={report}", "{url}"}, rc, "", "/r")
	if err != nil || got[0] != "--log-json=/r" || got[1] != "http://127.0.0.1:4000/" {
		t.Fatalf("expanded %v %v", got, err)
	}
}

func TestReplicaServesCaptureOnLoopback(t *testing.T) {
	r, err := startReplica(filepath.Join("testdata", "b5", "app.har"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(r.url, "http://127.0.0.1:") {
		t.Fatalf("replica not on loopback: %s", r.url)
	}
	host := strings.TrimSuffix(strings.TrimPrefix(r.url, "http://"), "/")
	conn, err := net.DialTimeout("tcp", host, 2*time.Second)
	if err != nil {
		t.Fatalf("replica not listening: %v", err)
	}
	conn.Close()
	r.stop()
	if c, err := net.DialTimeout("tcp", host, 500*time.Millisecond); err == nil {
		c.Close()
		t.Fatal("replica still listening after stop")
	}
	if _, err := startReplica(filepath.Join(t.TempDir(), "missing.har")); err == nil {
		t.Fatal("missing capture started a replica")
	}
}

// TestRunScanWithHARAndApprovedWhatWeb is the end-to-end path inside one lab run: a HAR input, the replica on
// loopback, the passive checks, and an approved dynamic tool (a fake WhatWeb that fetches the replica and writes
// WhatWeb's JSON shape) -- then the report, with no recorded value in it and the replica stopped.
func TestRunScanWithHARAndApprovedWhatWeb(t *testing.T) {
	target := harTree(t)
	out := t.TempDir()
	bin := t.TempDir()
	// The fake is the compiled helper built as the catalogue's name ("whatweb"), not a POSIX shell
	// script: Windows exec does not run shebangs. It records its argv, fetches the URL (its last
	// argument) through the replica, and reports the Server header it saw as a WhatWeb plugin version,
	// so the finding proves the replica answered from the recording. The record path travels in the
	// tool's own argv (ARGS=) because the lab builds a minimal tool environment that cannot carry a
	// variable (NIST AC-6, CWE-526). It is built as "whatweb" so the catalogue's bin name resolves.
	argsFile := filepath.Join(t.TempDir(), "args")
	if err := buildFakes(t, bin, "silent-tool", "garbage-tool", "ok-tool", "env-tool", "whatweb"); err != nil {
		t.Fatal(err)
	}
	// The runner injects this into the tool's argv (P2P_LAB_TOOL_ARGS, see external.go): the fake
	// takes the record path from it and never sees it in the report.
	t.Setenv("P2P_LAB_TOOL_ARGS", "ARGS="+argsFile)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("P2P_LAB_TARGET", "")
	t.Setenv("P2P_LAB_OUT", out)
	t.Setenv("P2P_LAB_ENGINE", "native")
	t.Setenv("P2P_LAB_INFER_SOCKET", "")
	t.Setenv("P2P_LAB_APPROVED_TOOLS", "whatweb")
	t.Setenv("P2P_LAB_MAX_COST", "low")
	t.Chdir(target)
	if err := Run("scan"); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(out, "findings.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rep Report
	if err := json.Unmarshal(raw, &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.ToolErrors) != 0 {
		t.Fatalf("tool errors: %v", rep.ToolErrors)
	}
	tools := strings.Join(rep.Tools, ",")
	if !strings.Contains(tools, "p2plab-web") || !strings.Contains(tools, "whatweb") {
		t.Fatalf("tools run: %v", rep.Tools)
	}
	var sawVersion, sawPassive bool
	for _, f := range rep.Findings {
		if f.Source == "whatweb" && f.Evidence == "nginx 1.18.0" {
			sawVersion = true
		}
		if f.Source == "p2plab-web" {
			sawPassive = true
		}
	}
	if !sawVersion || !sawPassive {
		t.Fatalf("findings lack the replica's answer or the passive checks: %+v", rep.Findings)
	}
	if rep.Plan == nil || !strings.Contains(rep.Plan.DynamicTarget, "127.0.0.1") {
		t.Fatalf("plan does not name the loopback target: %+v", rep.Plan)
	}
	// Nothing recorded as a value reaches any report file.
	for _, name := range []string{"findings.json", "findings.sarif", "report.md"} {
		b, err := os.ReadFile(filepath.Join(out, name))
		if err != nil {
			t.Fatal(err)
		}
		assertNoFakeValues(t, name, string(b))
		if strings.Contains(string(b), target) {
			t.Fatalf("%s holds the machine path of the target", name)
		}
	}
	// The tool was pointed at the loopback replica, and the replica is gone after the run.
	args, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatalf("the fake whatweb did not record its argv: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(args)), "\n")
	url := lines[len(lines)-1]
	if !strings.HasPrefix(url, "http://127.0.0.1:") {
		t.Fatalf("WhatWeb was pointed at %q", url)
	}
	host := strings.TrimSuffix(strings.TrimPrefix(url, "http://"), "/")
	if c, err := net.DialTimeout("tcp", host, 500*time.Millisecond); err == nil {
		c.Close()
		t.Fatal("replica still listening after the scan")
	}
}

// TestRealB5ToolsOffline runs the real WhatWeb, Hadolint and REA when they are on PATH (the toolbox image, or a
// developer machine), against the replica and small fixtures. Each is skipped when missing.
func TestRealB5ToolsOffline(t *testing.T) {
	cat, err := LoadCatalog()
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]CatalogEntry{}
	for _, e := range cat.Tools {
		byID[e.ID] = e
	}
	check := func(id string, fs []Finding, probs []string) {
		t.Helper()
		if len(probs) > 0 {
			t.Fatalf("%s: %v", id, probs)
		}
		if len(fs) == 0 {
			t.Fatalf("%s produced no findings on the fixture", id)
		}
		for _, f := range fs {
			if strings.HasPrefix(f.File, "/") || strings.HasPrefix(f.File, "..") {
				t.Fatalf("%s: path outside the target: %q", id, f.File)
			}
		}
		var ids []string
		for _, f := range fs {
			ids = append(ids, f.RuleID+" ("+f.Severity+")")
		}
		t.Logf("%s: %d findings: %s", id, len(fs), strings.Join(ids, ", "))
	}
	// WhatWeb is a Ruby program: a whatweb on PATH whose Ruby lacks its gems (a version manager's Ruby first on
	// PATH) cannot start; that is the machine, not the lab, so it is skipped with the reason.
	if _, err := exec.LookPath("whatweb"); err != nil {
		t.Log("whatweb: not installed, skipped")
	} else if err := exec.Command("whatweb", "--version").Run(); err != nil {
		t.Logf("whatweb: installed but does not start here (%v), skipped", err)
	} else {
		d := harTree(t)
		r, err := startReplica(filepath.Join(d, "app.har"))
		if err != nil {
			t.Fatal(err)
		}
		fs, probs := runTool(byID["whatweb"], runCtx{target: d, profile: ProfileTarget(d), data: func(string) string { return "" },
			tmp: t.TempDir(), url: r.url})
		r.stop()
		check("whatweb", fs, probs)
		for _, f := range fs {
			assertNoFakeValues(t, "whatweb", f.Evidence+f.Message)
		}
	}
	if _, err := exec.LookPath("hadolint"); err == nil {
		d := t.TempDir()
		if err := os.WriteFile(filepath.Join(d, "Dockerfile"), []byte("FROM debian:latest\nRUN apt-get update && apt-get install -y curl\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		prof := ProfileTarget(d)
		if run, why := decide(byID["hadolint"], prof, SelectOptions{MaxCost: "high", LookPath: exec.LookPath, DataPath: func(string) string { return "" }}); !run {
			t.Fatalf("hadolint not selected: %s", why)
		}
		fs, probs := runTool(byID["hadolint"], runCtx{target: d, profile: prof, data: func(string) string { return "" }, tmp: t.TempDir()})
		check("hadolint", fs, probs)
	} else {
		t.Log("hadolint: not installed, skipped")
	}
	if _, err := exec.LookPath("rea"); err == nil {
		d := t.TempDir()
		// A built binary (so the binary phase applies) next to a published source map that carries its sources.
		self, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(self)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "app"), b, 0o700); err != nil {
			t.Fatal(err)
		}
		_ = os.MkdirAll(filepath.Join(d, "dist-web"), 0o755)
		_ = os.WriteFile(filepath.Join(d, "dist-web", "app.js"), []byte("console.log(1)\n//# sourceMappingURL=app.js.map\n"), 0o600)
		_ = os.WriteFile(filepath.Join(d, "dist-web", "app.js.map"), []byte(`{"version":3,"sources":["src/app.ts"],"sourcesContent":["const x: number = 1;\nconsole.log(x)\n"],"mappings":"AAAA"}`), 0o600)
		prof := ProfileTarget(d)
		if run, why := decide(byID["rea"], prof, SelectOptions{MaxCost: "high", LookPath: exec.LookPath, DataPath: func(string) string { return "" }}); !run {
			t.Fatalf("rea not selected: %s", why)
		}
		fs, probs := runTool(byID["rea"], runCtx{target: d, profile: prof, data: func(string) string { return "" }, tmp: t.TempDir()})
		check("rea", fs, probs)
	} else {
		t.Log("rea: not installed, skipped")
	}
}

func keys(m map[string]Finding) []string {
	var k []string
	for x := range m {
		k = append(k, x)
	}
	return k
}

// TestSelectOperatorRequiredApproval covers P2P_LAB_REQUIRE_APPROVAL (GATEWAY_OFFLINE_LAB_REQUIRE_APPROVAL,
// 2026-12-12): by default rea runs like checksec; when the gateway operator lists it, rea needs the owner's per-run
// approval, and the plan says why. The setting only adds gates: it never lets a catalogue per-run tool run.
func TestSelectOperatorRequiredApproval(t *testing.T) {
	cat, err := LoadCatalog()
	if err != nil {
		t.Fatal(err)
	}
	prof := ProfileTarget(t.TempDir())
	prof.Binaries = []string{"app"}
	all := func(n string) (string, error) { return "/usr/bin/" + n, nil }
	opt := SelectOptions{MaxCost: "high", LookPath: all, DataPath: func(string) string { return "/opt/x" }}
	item := func(p Plan, id string) PlanItem {
		for _, it := range p.Items {
			if it.ID == id {
				return it
			}
		}
		t.Fatalf("no plan item %s", id)
		return PlanItem{}
	}
	// Default (the owner's choice): rea runs without an approval.
	if it := item(SelectTools(cat, prof, opt), "rea"); !it.Run || it.Approval != "none" {
		t.Fatalf("default rea: %+v", it)
	}
	// Operator requires it: off until approved, with the reason and the raised approval in the plan.
	opt.RequireApproval = map[string]bool{"rea": true}
	it := item(SelectTools(cat, prof, opt), "rea")
	if it.Run || it.Approval != "per-run" || !strings.Contains(it.Reason, "GATEWAY_OFFLINE_LAB_REQUIRE_APPROVAL") {
		t.Fatalf("required rea without approval: %+v", it)
	}
	// Other tools are not touched by rea's gate.
	if it := item(SelectTools(cat, prof, opt), "checksec"); !it.Run {
		t.Fatalf("checksec gated by rea's setting: %+v", it)
	}
	// Approved for this run: it runs, on the owner's approval.
	opt.Approved = map[string]bool{"rea": true}
	if it := item(SelectTools(cat, prof, opt), "rea"); !it.Run || !strings.Contains(it.Reason, "approved for this run") {
		t.Fatalf("approved rea: %+v", it)
	}
	// SECURITY: listing a catalogue per-run tool never lifts its gate (it is already per-run).
	opt.Approved = nil
	opt.RequireApproval = map[string]bool{"whatweb": true}
	opt.Dynamic, opt.DynamicTarget = true, "the replica"
	if it := item(SelectTools(cat, prof, opt), "whatweb"); it.Run || it.Approval != "per-run" {
		t.Fatalf("whatweb ran without approval: %+v", it)
	}
}

func TestRequireApprovalFromEnv(t *testing.T) {
	t.Setenv("P2P_LAB_REQUIRE_APPROVAL", "rea,Bad Id,../x")
	t.Setenv("P2P_LAB_APPROVED_TOOLS", "")
	o := DefaultSelectOptions()
	if !reflect.DeepEqual(o.RequireApproval, map[string]bool{"rea": true}) || o.Approved != nil {
		t.Fatalf("env: %+v %+v", o.RequireApproval, o.Approved)
	}
}
