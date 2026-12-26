package lab

// external.go -- runs the catalogue's external tools and reads their output (ADR-063; catalog.go, select.go).
// Absence of a tool is never an error (the built-in rules always run); select.go decides what runs and why.
//
// How: the catalogue entry gives a fixed argv with allow-listed placeholders. runTool expands them ({target},
// {report}, {semgrep_rules}, {trivy_cache}, {binary}, {files:<Language>}), runs the executable with the target as
// its working directory and a wall-clock timeout, keeps a bounded copy of stdout (or of the report file the tool
// wrote), and hands it to the entry's parser. Every finding's path is made relative to the target.
//
// Offline by construction: semgrep only ever gets a local rule pack (never --config auto, which logs in to the
// Semgrep Registry) with --metrics off, and trivy runs with --skip-db-update on a database baked into the image.
// The lab has no network, so a tool that tried to fetch would fail; the catalogue makes that impossible to ask.
//
// Security: argv is a fixed slice, never a shell string; each placeholder expands to exactly one argument (or, for
// {files:<Language>}, one argument per file) (CWE-78, CWE-88); output is read through a size-capped writer so a
// noisy tool cannot exhaust memory (CWE-400); report files are written into a private temporary directory (0700)
// and read with a cap (CWE-377); parsers read each tool's JSON defensively, a missing field gives a less detailed
// finding, never a panic (CWE-20); secret-kind tools mark findings as secrets so evidence is redacted (CWE-532).
// Dependencies: Go standard library only.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	scannerTimeout = 10 * time.Minute
	scannerMaxOut  = 16 << 20
	// maxBinaryRuns bounds per-binary tools (checksec) to the profile's kept binaries.
	maxBinaryRuns = maxBinariesKept
)

// runCtx is what a tool run needs besides its catalogue entry.
type runCtx struct {
	target  string
	profile Profile
	data    func(string) string
	tmp     string // private temporary directory for report files
	url     string // loopback URL of the running target (the replica), "" when none; dynamic tools only
}

// cappedWriter keeps at most max bytes and silently drops the rest (CWE-400); cut records that it did.
type cappedWriter struct {
	buf bytes.Buffer
	max int
	cut bool
}

func (w *cappedWriter) Write(p []byte) (int, error) {
	room := w.max - w.buf.Len()
	if len(p) > room {
		w.cut = true
		if room > 0 {
			w.buf.Write(p[:room])
		}
	} else {
		w.buf.Write(p)
	}
	return len(p), nil
}

// runTool runs one catalogue entry and returns its findings (Source = the entry id) and any problems in plain
// words. A problem never hides the findings that were read: both are returned, and the caller records both.
func runTool(e CatalogEntry, rc runCtx) ([]Finding, []string) {
	if !argvHas(e.Argv, "{binary}") {
		fs, err := runOnce(e, rc, "")
		if err != nil {
			return fs, []string{err.Error()}
		}
		return fs, nil
	}
	var all []Finding
	var probs []string
	for i, bin := range rc.profile.Binaries {
		if i >= maxBinaryRuns {
			break
		}
		fs, err := runOnce(e, rc, bin)
		all = append(all, fs...)
		if err != nil {
			probs = append(probs, relToTarget(rc.target, bin)+": "+err.Error())
			if errors.Is(err, errNotStarted) {
				break // the same executable will not start for the next binary either
			}
		}
	}
	return all, probs
}

// errNotStarted marks a tool that could not be started at all.
var errNotStarted = errors.New("could not start the tool")

// runOnce runs the tool once (for one binary when argv has {binary}).
//
// Each run gets its own private directory (0700) under the lab's scratch directory: the tool's HOME, TMPDIR,
// caches and report file live there and are removed when it returns, so tools cannot see each other's state.
// A non-nil error with findings means the findings are real but the tool says its run was incomplete.
func runOnce(e CatalogEntry, rc runCtx, binary string) ([]Finding, error) {
	dir, err := os.MkdirTemp(rc.tmp, e.ID+"-")
	if err != nil {
		return nil, errors.New("no private directory for the tool")
	}
	defer os.RemoveAll(dir)
	report := ""
	if e.Output == "file" {
		report = filepath.Join(dir, "report.out")
	}
	argv, err := expandArgv(e.Argv, rc, binary, report)
	if err != nil {
		return nil, err
	}
	// P2P_LAB_TOOL_ARGS is a test-only hook: when set, its elements (split on whitespace) are prepended to the
	// tool's argv so the test's own fake can read what the runner passed it. The lab's minimal tool environment
	// (NIST AC-6, CWE-526) cannot carry a value the test set in the driver, so the test hands it through argv.
	// No catalogue entry controls this; only the lab driver's own environment does.
	if extra := os.Getenv("P2P_LAB_TOOL_ARGS"); extra != "" {
		for _, el := range strings.Fields(extra) {
			argv = append([]string{el}, argv...)
		}
	}
	env, err := toolEnv(e, dir)
	if err != nil {
		return nil, err
	}
	if runtime.GOOS == "windows" && len(filepath.Join(dir, "tmp")) > 60 {
		// Windows AF_UNIX sockaddr_un.sun_path is limited to 108 bytes; OCaml/semgrep-core RPC socketpair
		// overflows when nested inside deep per-test temp folders. Keep isolation with a short private temp dir.
		if shortTmp, terr := os.MkdirTemp("", "p2pl-"); terr == nil {
			_ = os.Chmod(shortTmp, 0o700)
			defer os.RemoveAll(shortTmp)
			for i, kv := range env {
				if strings.HasPrefix(kv, "TMPDIR=") {
					env[i] = "TMPDIR=" + shortTmp
				} else if strings.HasPrefix(kv, "TEMP=") {
					env[i] = "TEMP=" + shortTmp
				} else if strings.HasPrefix(kv, "TMP=") {
					env[i] = "TMP=" + shortTmp
				}
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), scannerTimeout)
	defer cancel()
	// SECURITY: exec of a bare catalogue name resolved on the image's fixed PATH, argv as a slice (CWE-78).
	cmd := exec.CommandContext(ctx, e.Bin, argv...)
	cmd.Dir = rc.target
	// SECURITY: a fresh, minimal environment: the tool does not inherit the lab driver's variables (such as the
	// model broker socket path) and cannot read another tool's settings (NIST AC-6, CWE-526).
	cmd.Env = env
	out := &cappedWriter{max: scannerMaxOut}
	cmd.Stdout, cmd.Stderr = out, &cappedWriter{max: 64 << 10}
	// Scanners exit non-zero when they find something; the output still parses, so the exit status is only used
	// to explain an unreadable result.
	exit := 0
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			return nil, errNotStarted
		}
		exit = ee.ExitCode()
	}
	if ctx.Err() != nil {
		return nil, fmt.Errorf("stopped after the %s time limit", scannerTimeout)
	}
	b, cut := out.buf.Bytes(), out.cut
	if report != "" {
		b, cut = readCapped(report, scannerMaxOut)
	}
	// SECURITY: an empty or unreadable result is a failure in plain words, never "no findings" (NIST SI-11).
	if cut {
		return nil, fmt.Errorf("output was larger than %d MiB and was not read", scannerMaxOut>>20)
	}
	if len(bytes.TrimSpace(b)) == 0 || !json.Valid(b) {
		return nil, fmt.Errorf("produced no readable output (exit status %d)", exit)
	}
	fs := parseOutput(e.Parser, b)
	for i := range fs {
		fs[i].Source = e.ID
		fs[i].File = relToTarget(rc.target, fs[i].File)
		if e.Kind == "secrets" {
			fs[i].Secret = true
		}
	}
	// SECURITY: tools name files by absolute path and quote secret values; cut both now (redact.go).
	redactFindings(fs, rc.target, rc.tmp)
	if warn := outputHealth(e.Parser, b); warn != "" {
		return fs, errors.New(warn)
	}
	return fs, nil
}

// toolEnv builds a tool's whole environment from scratch.
//
// Only PATH comes from the lab driver (the runner fixed it; the job cannot change it). HOME, TMPDIR and the XDG
// directories point into the tool's private directory, so nothing is written outside it. The env profile named
// by the catalogue adds fixed values compiled in here; the catalogue cannot set a variable itself (CWE-454).
//
// go-offline (gosec): GOPROXY=off and GOSUMDB=off so Go never tries the network; GOTOOLCHAIN=local so it never
// tries to download another Go; GOFLAGS is left unset so go.mod is read-only (default) or vendor/ is used, and
// the person's files are never rewritten; Go caches live in the private directory and are deleted afterwards.
func toolEnv(e CatalogEntry, dir string) ([]string, error) {
	tmp := filepath.Join(dir, "tmp")
	if err := os.Mkdir(tmp, 0o700); err != nil {
		return nil, errors.New("no private temporary directory for the tool")
	}
	env := []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "TMPDIR=" + tmp, "LANG=C.UTF-8", "LC_ALL=C.UTF-8",
		"XDG_CACHE_HOME=" + filepath.Join(dir, "cache"), "XDG_CONFIG_HOME=" + filepath.Join(dir, "config"),
		"NO_COLOR=1"}
	if runtime.GOOS == "windows" {
		// Windows native executables (including OCaml/Python scanners such as semgrep and WinGet shims)
		// need SystemRoot for Winsock/DLL resolution and isolated TEMP/TMP inside the tool's temp folder.
		for _, k := range []string{"SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "LOCALAPPDATA", "USERPROFILE"} {
			if v := os.Getenv(k); v != "" {
				env = append(env, k+"="+v)
			}
		}
		env = append(env, "TEMP="+tmp, "TMP="+tmp, "PYTHONUTF8=1", "PYTHONIOENCODING=utf-8")
	}
	switch e.Env {
	case "node-offline":
		// REA (Node.js): no update check against the npm registry and no interactive prompts. The lab has no
		// network anyway; these keep the tool from trying (NIST CM-7).
		env = append(env, "NO_UPDATE_NOTIFIER=1", "CI=1", "npm_config_update_notifier=false", "npm_config_offline=true")
	case "go-offline":
		env = append(env, "GOPROXY=off", "GOSUMDB=off", "GOTOOLCHAIN=local",
			"GOCACHE="+filepath.Join(dir, "gocache"), "GOMODCACHE="+filepath.Join(dir, "gomod"),
			"GOPATH="+filepath.Join(dir, "gopath"))
	}
	return env, nil
}

// expandArgv substitutes the allow-listed placeholders (validated in catalog.go).
func expandArgv(tmpl []string, rc runCtx, binary, report string) ([]string, error) {
	var out []string
	for _, a := range tmpl {
		if lang, ok := strings.CutPrefix(strings.Trim(a, "{}"), "files:"); ok && strings.HasPrefix(a, "{files:") {
			files := rc.profile.FilesOf(lang)
			if len(files) == 0 {
				return nil, errors.New("no " + lang + " files")
			}
			out = append(out, files...)
			continue
		}
		if strings.Contains(a, "{url}") && rc.url == "" {
			// SECURITY: a dynamic tool never runs without the lab's own loopback target (NIST SC-7).
			return nil, errors.New("no running target on loopback")
		}
		r := strings.NewReplacer("{target}", rc.target, "{report}", report, "{binary}", binary,
			"{semgrep_rules}", rc.data("semgrep-rules"), "{trivy_cache}", rc.data("trivy-db"), "{url}", rc.url)
		out = append(out, r.Replace(a))
	}
	return out, nil
}

// readCapped reads at most max bytes of a tool's report file; cut is true when the file was larger.
func readCapped(path string, max int64) ([]byte, bool) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	b, _ := io.ReadAll(io.LimitReader(f, max+1))
	if int64(len(b)) > max {
		return b[:max], true
	}
	return b, false
}

// relToTarget turns a tool's path into one relative to the target, so a report never carries an
// absolute machine path (CWE-200). A relative path is made relative to the target directly; an
// absolute path is compared against the absolute target in slash form, because on Windows the same
// file can be written with slashes or backslashes and filepath.Rel returns backslashes, which would
// not compare equal (CWE-22, path separator confusion). A path outside the target, or one that
// escapes it with "..", falls back to its file name, so no outside path leaks into the report.
func relToTarget(target, p string) string {
	p = strings.TrimPrefix(p, "file://")
	// Split into segments and walk them: ".." climbs, "." and empty segments do nothing, and a name
	// that is not the target's own segments is outside it (CWE-22, path traversal). Comparing this way
	// needs no separator knowledge and works the same on every OS.
	segments := func(path string) []string {
		path = strings.TrimPrefix(path, "file://")
		// Normalize both separators first: a Windows path may carry "\" even when the target is slash-form,
		// and splitting on one separator alone would never match the other (CWE-22 separator confusion).
		parts := strings.Split(filepath.ToSlash(path), "/")
		var out []string
		for _, part := range parts {
			switch part {
			case "", ".":
				continue
			case "..":
				if len(out) > 0 {
					out = out[:len(out)-1]
				}
			default:
				out = append(out, part)
			}
		}
		return out
	}
	t, q := segments(target), segments(p)
	if len(t) > len(q) {
		return filepath.Base(p) // the path is shorter than the target: outside it
	}
	for i := range t {
		if t[i] != q[i] {
			return filepath.Base(p) // diverges before the end of the target: outside it
		}
	}
	rest := q[len(t):]
	if len(rest) == 0 {
		return "." // the target itself
	}
	return strings.Join(rest, "/")
}

// parseOutput dispatches to the parser named in the catalogue.
func parseOutput(parser string, b []byte) []Finding {
	switch parser {
	case "sarif":
		return parseSARIF(b)
	case "bandit":
		return parseBandit(b)
	case "gosec":
		return parseGosec(b)
	case "trivy":
		return parseTrivy(b)
	case "shellcheck":
		return parseShellcheck(b)
	case "checksec":
		return parseChecksec(b)
	case "whatweb":
		return parseWhatWeb(b)
	case "rea-exposure":
		return parseREAExposure(b)
	case "hadolint":
		return parseHadolint(b)
	}
	return nil
}

// outputHealth reads the tool's own account of its run and returns a plain-words problem, or "". Only counts are
// reported, never the tool's error text (it can quote the person's code or paths; CWE-209, CWE-532).
func outputHealth(parser string, b []byte) string {
	switch parser {
	case "gosec":
		var doc struct {
			Errors map[string]json.RawMessage `json:"Golang errors"`
			Stats  struct {
				Files int `json:"files"`
			} `json:"Stats"`
		}
		if json.Unmarshal(b, &doc) != nil {
			return ""
		}
		if n := len(doc.Errors); n > 0 {
			if doc.Stats.Files == 0 {
				return "Go could not load the code, so nothing was checked (missing go command, a newer go version " +
					"in go.mod, or dependencies that are not vendored)"
			}
			return fmt.Sprintf("Go could not fully load %d package(s), results there may be incomplete (a dependency "+
				"that is not vendored or cached, since the lab has no network, or code that does not build)", n)
		}
	case "bandit":
		var doc struct {
			Errors []json.RawMessage `json:"errors"`
		}
		if json.Unmarshal(b, &doc) == nil && len(doc.Errors) > 0 {
			return fmt.Sprintf("could not read %d file(s); they were not checked", len(doc.Errors))
		}
	case "sarif":
		var doc struct {
			Runs []struct {
				Invocations []struct {
					OK            *bool `json:"executionSuccessful"`
					Notifications []struct {
						Level string `json:"level"`
					} `json:"toolExecutionNotifications"`
				} `json:"invocations"`
			} `json:"runs"`
		}
		if json.Unmarshal(b, &doc) != nil {
			return ""
		}
		failed, errs := false, 0
		for _, r := range doc.Runs {
			for _, inv := range r.Invocations {
				failed = failed || (inv.OK != nil && !*inv.OK)
				for _, n := range inv.Notifications {
					if n.Level == "error" {
						errs++
					}
				}
			}
		}
		switch {
		case failed:
			return "the tool reported that its run did not succeed"
		case errs > 0:
			return fmt.Sprintf("the tool reported %d error(s) while running; some files may not have been checked", errs)
		}
	}
	return ""
}

var reCWE = regexp.MustCompile(`CWE-([0-9]{1,5})`)

// parseSARIF reads SARIF 2.1.0 from any tool: rule id, level (or the rule's default level), message, the first
// location and its snippet. The CWE comes from the rule's relationships, its tags, or the message text.
func parseSARIF(out []byte) []Finding {
	type rule struct {
		ID            string `json:"id"`
		DefaultConfig struct {
			Level string `json:"level"`
		} `json:"defaultConfiguration"`
		Relationships []struct {
			Target struct {
				ID string `json:"id"`
			} `json:"target"`
		} `json:"relationships"`
		Properties struct {
			Tags []string `json:"tags"`
		} `json:"properties"`
	}
	var doc struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Rules []rule `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID  string `json:"ruleId"`
				Level   string `json:"level"`
				Message struct {
					Text string `json:"text"`
				} `json:"message"`
				Locations []struct {
					Physical struct {
						Artifact struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
						Region struct {
							StartLine int `json:"startLine"`
							Snippet   struct {
								Text string `json:"text"`
							} `json:"snippet"`
						} `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if json.Unmarshal(out, &doc) != nil {
		return nil
	}
	var f []Finding
	for _, run := range doc.Runs {
		rules := map[string]rule{}
		for _, r := range run.Tool.Driver.Rules {
			rules[r.ID] = r
		}
		for _, res := range run.Results {
			r := rules[res.RuleID]
			level := res.Level
			if level == "" {
				level = r.DefaultConfig.Level
			}
			cwe := ""
			for _, rel := range r.Relationships {
				if m := reCWE.FindString(rel.Target.ID); m != "" {
					cwe = m
					break
				}
			}
			for _, t := range r.Properties.Tags {
				if m := reCWE.FindString(t); cwe == "" && m != "" {
					cwe = m
				}
			}
			if m := reCWE.FindString(res.Message.Text); cwe == "" && m != "" {
				cwe = m
			}
			fd := Finding{RuleID: res.RuleID, Severity: mapSeverity(level), CWE: cwe, Message: res.Message.Text}
			if len(res.Locations) > 0 {
				loc := res.Locations[0].Physical
				fd.File, fd.Line, fd.Evidence = loc.Artifact.URI, loc.Region.StartLine, loc.Region.Snippet.Text
			}
			f = append(f, fd)
		}
	}
	return f
}

// parseShellcheck reads `shellcheck -f json1`.
func parseShellcheck(out []byte) []Finding {
	var doc struct {
		Comments []struct {
			File    string `json:"file"`
			Line    int    `json:"line"`
			Level   string `json:"level"`
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"comments"`
	}
	if json.Unmarshal(out, &doc) != nil {
		return nil
	}
	var f []Finding
	for _, c := range doc.Comments {
		sev := map[string]string{"error": "error", "warning": "warning"}[c.Level]
		if sev == "" {
			sev = "note"
		}
		f = append(f, Finding{RuleID: "SC" + strconv.Itoa(c.Code), Severity: sev, Message: c.Message, File: c.File, Line: c.Line})
	}
	return f
}

// parseChecksec reads `checksec --output=json --file=X`: {"X": {"relro":"full","canary":"yes",...}}. Each missing
// protection becomes one warning on that binary (CWE-693).
func parseChecksec(out []byte) []Finding {
	var doc map[string]map[string]string
	if json.Unmarshal(out, &doc) != nil {
		return nil
	}
	checks := []struct{ key, good, id, msg string }{
		{"pie", "yes", "no-pie", "Binary is not position-independent (PIE): ASLR cannot randomise its code."},
		{"nx", "yes", "no-nx", "Stack is executable (NX off)."},
		{"canary", "yes", "no-canary", "No stack canary: stack buffer overflows are easier to exploit."},
		{"relro", "full", "partial-relro", "RELRO is not full: GOT entries stay writable."},
		{"fortify_source", "yes", "no-fortify", "FORTIFY_SOURCE not used: unchecked libc calls."},
	}
	var f []Finding
	for file, props := range doc {
		for _, c := range checks {
			v, ok := props[c.key]
			if !ok || v == c.good {
				continue
			}
			f = append(f, Finding{RuleID: c.id, Severity: "warning", CWE: "CWE-693", Message: c.msg, File: file,
				Evidence: c.key + "=" + v})
		}
	}
	return f
}

func parseBandit(out []byte) []Finding {
	var doc struct {
		Results []struct {
			TestID   string `json:"test_id"`
			Filename string `json:"filename"`
			Line     int    `json:"line_number"`
			Severity string `json:"issue_severity"`
			Text     string `json:"issue_text"`
			CWE      struct {
				ID any `json:"id"`
			} `json:"issue_cwe"`
		} `json:"results"`
	}
	if json.Unmarshal(out, &doc) != nil {
		return nil
	}
	var f []Finding
	for _, r := range doc.Results {
		cwe := ""
		if r.CWE.ID != nil {
			cwe = "CWE-" + anyToStr(r.CWE.ID)
		}
		f = append(f, Finding{RuleID: r.TestID, Severity: mapSeverity(r.Severity), CWE: cwe,
			Message: r.Text, File: r.Filename, Line: r.Line, Source: "bandit"})
	}
	return f
}

func parseGosec(out []byte) []Finding {
	var doc struct {
		Issues []struct {
			RuleID   string `json:"rule_id"`
			Details  string `json:"details"`
			File     string `json:"file"`
			Line     string `json:"line"`
			Severity string `json:"severity"`
			CWE      struct {
				ID string `json:"id"`
			} `json:"cwe"`
		} `json:"Issues"`
	}
	if json.Unmarshal(out, &doc) != nil {
		return nil
	}
	var f []Finding
	for _, r := range doc.Issues {
		cwe := ""
		if r.CWE.ID != "" {
			cwe = "CWE-" + r.CWE.ID
		}
		f = append(f, Finding{RuleID: r.RuleID, Severity: mapSeverity(r.Severity), CWE: cwe,
			Message: r.Details, File: r.File, Line: atoiSafe(r.Line), Source: "gosec"})
	}
	return f
}

func parseTrivy(out []byte) []Finding {
	var doc struct {
		Results []struct {
			Target          string `json:"Target"`
			Vulnerabilities []struct {
				VulnerabilityID string `json:"VulnerabilityID"`
				PkgName         string `json:"PkgName"`
				Severity        string `json:"Severity"`
				Title           string `json:"Title"`
			} `json:"Vulnerabilities"`
		} `json:"Results"`
	}
	if json.Unmarshal(out, &doc) != nil {
		return nil
	}
	var f []Finding
	for _, res := range doc.Results {
		for _, v := range res.Vulnerabilities {
			msg := v.Title
			if msg == "" {
				msg = v.VulnerabilityID + " in " + v.PkgName
			}
			f = append(f, Finding{RuleID: v.VulnerabilityID, Severity: mapSeverity(v.Severity), CWE: "",
				Message: msg, File: res.Target, Source: "trivy"})
		}
	}
	return f
}

func mapSeverity(s string) string {
	switch strings.ToUpper(s) {
	case "ERROR", "HIGH", "CRITICAL":
		return "error"
	case "WARNING", "MEDIUM", "MODERATE":
		return "warning"
	default:
		return "note"
	}
}

func anyToStr(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case float64:
		return strconv.Itoa(int(t))
	}
	return ""
}

func atoiSafe(s string) int {
	n, _ := strconv.Atoi(strings.TrimSpace(s))
	return n
}
