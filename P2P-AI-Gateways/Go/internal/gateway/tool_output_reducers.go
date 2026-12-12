package gateway

// tool_output_reducers.go -- opt-in typed reducers for what exec tools hand back to the model in agent runs (B3).
//
// What it does: run_tests, run_command, run_python and git_status return the program's whole stdout and stderr
// (up to 1 MiB each) as the tool result. Most of that is noise for the model: verbose "=== RUN / --- PASS" lines,
// pytest progress dots and PASSED lines, hundreds of untracked files under build/ or .venv/, repeated warnings and
// progress lines. With GATEWAY_TOOL_OUTPUT_REDUCERS set, the gateway shortens those streams before the result is
// wrapped for the model (agentToolContent):
//
//   - go_test     drops the output of tests that passed (their === RUN line, logs and --- PASS line), bare PASS
//     and "[no test files]" lines; keeps failing tests whole, build errors, panics and the ok/FAIL lines.
//   - pytest      drops the session header, progress lines, PASSED/SKIPPED lines, the PASSES section and long
//     warnings bodies; keeps FAILURES/ERRORS whole, the short summary and the final count line.
//   - git_status  folds 5 or more untracked files below one folder that holds no tracked change into one line.
//   - build_log   (other test runners; make, cargo, npm, gcc and other build programs) keeps the first and last lines, every error/failure line with
//     context, every compiler diagnostic, whole Python tracebacks and TAP "not ok" blocks, and the first few lines
//     of each kind of warning; the rest becomes an "[... N lines omitted ...]" marker.
//   - dedup       collapses runs of identical lines, and (in logs only) runs of lines that differ only in numbers
//     (progress), to the first (and last) line plus a marker. Failure lines are never folded into a "similar" run.
//     The output of any other program (cat, grep, python script.py, run_python) gets ONLY the folding of exactly
//     repeated lines: it is data the model asked to read.
//
// The structured parts of a result (exit_code, the tests object read from the FULL output by test_results.go, the
// workspace record) are unchanged; output_reduced says which reducers ran and how many lines were kept.
//
// SECURITY controls:
//   - Fail-safe (integrity of the evidence, CWE-693): after reducing a stream, every line of the original that looks
//     like an error or failure (isFailureLine) must still be in the result, unless the typed reducer proved it is
//     the output of a test that PASSED; otherwise the original stream is sent unchanged. A reducer can only drop
//     lines, never add tool text, so it cannot invent a pass or a failure.
//   - The input is untrusted sandbox output (OWASP LLM01): it is only split, matched and copied; nothing is run,
//     evaluated or followed. The result stays marked untrusted:true by agentToolContent. Marker lines and the note
//     are fixed gateway text with numbers only.
//   - Bounded work (CWE-400, CWE-1333): only streams of 30 to 50 000 lines are touched; every regular expression is
//     RE2 (linear time); per-block scans are capped (buildBlockMax).
//   - Off by default (NIST CM-7): GATEWAY_TOOL_OUTPUT_REDUCERS=off; an unknown reducer name fails the start
//     (validToolReducerConfig). It changes only what the model reads, never what runs or what is approved.
//
// Dependencies: standard library only.

import (
	"errors"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Reducer names (GATEWAY_TOOL_OUTPUT_REDUCERS entries).
const (
	reducerGoTest    = "go_test"
	reducerPytest    = "pytest"
	reducerGitStatus = "git_status"
	reducerBuildLog  = "build_log"
	reducerDedup     = "dedup"
)

// toolReducerNames is the allow-list for GATEWAY_TOOL_OUTPUT_REDUCERS ("all" and "off" are accepted alone).
var toolReducerNames = []string{reducerGoTest, reducerPytest, reducerGitStatus, reducerBuildLog, reducerDedup}

const (
	reduceMinLines   = 30    // a shorter stream is left as it is: little to gain, and the model reads the real text
	reduceMaxLines   = 50000 // a longer stream is left to the existing size check (CWE-400)
	reduceLongLine   = 512   // a non-failure line longer than this is clipped in the middle
	reduceLongHead   = 200
	reduceLongTail   = 60
	buildHeadLines   = 5  // build_log: first lines kept (the command's banner)
	buildTailLines   = 15 // build_log: last lines kept (summaries, exit messages)
	buildCtxBefore   = 2  // build_log: lines kept before a failure line ("In function ...")
	buildCtxAfter    = 6  // build_log: lines kept after a failure line (caret lines, notes, expected/actual)
	buildBlockMax    = 80 // build_log: lines of one traceback or TAP diagnostic block kept whole
	buildWarnPerKind = 3  // build_log: warnings of one kind (numbers ignored) kept before the rest are omitted
	gitCollapseMin   = 5  // git_status: untracked files below one folder folded into one line from this many
	dedupSimilarMin  = 4  // dedup: a run of this many lines that differ only in numbers is folded
	pyWarnBodyMax    = 12 // pytest: lines of the warnings summary kept
)

// reduceNote is the fixed text the model reads next to a reduced output (gateway text, never tool text).
const reduceNote = "the gateway removed passing-test, progress and repeated lines; every error and failure line is kept"

var (
	// A line that reports an error or a failure. Deliberately broad: a line kept for nothing costs a few tokens, a
	// failure line dropped costs the run.
	failureWordRe = regexp.MustCompile(`(?i)\b(?:error|errors|fail|failed|failing|failure|failures|fatal|panic|panicked|` +
		`exception|traceback|assertion|assertionerror|segmentation fault|undefined|undeclared|unresolved|cannot|denied|` +
		`timed out|timeout|abort|aborted|killed)\b`)
	failureMarkRe = regexp.MustCompile(`^\s*(?:E\s{2,}\S|not ok\b|--- FAIL|FAIL\b|FAILED\b|ERROR\b|\[(?:FAIL|ERROR)\])`)
	// file:line[:col]: message, the shape of compiler, linter and t.Errorf diagnostics.
	reduceDiagRe = regexp.MustCompile(`^\s*[\w./\\-]+\.[A-Za-z0-9]{1,8}:\d+(?::\d+)?: `)
	warnLineRe   = regexp.MustCompile(`(?i)\bwarn(?:ing|ings)?\b`)
	digitsRe     = regexp.MustCompile(`[0-9]+`)

	goEventRe  = regexp.MustCompile(`^=== (RUN|PAUSE|CONT|NAME)\s+(\S+)`)
	goResultRe = regexp.MustCompile(`^\s*--- (PASS|FAIL|SKIP): (\S+)`)
	goNoTestRe = regexp.MustCompile(`^\?\s+\S+\s+\[no test files\]\s*$`)

	pySectionRe  = regexp.MustCompile(`^={3,} (.+?) ={3,}$`)
	pyProgressRe = regexp.MustCompile(`^(?:\S+\.py\s+)?[.sxXFE]+\s*(?:\[\s*\d+%\])?$`)
	pyVerboseRe  = regexp.MustCompile(`^\S+::\S.*?\s(?:PASSED|SKIPPED|XFAIL|XPASS)\b`)
	pyHeaderRe   = regexp.MustCompile(`^(?:platform |cachedir: |rootdir: |configfile: |plugins: |testpaths: |` +
		`cacheprovider|Using --randomly-seed=|hypothesis profile |benchmark: )`)

	tracebackRe = regexp.MustCompile(`^\s*Traceback \(most recent call last\):`)
	tapNotOKRe  = regexp.MustCompile(`^\s*not ok\b`)
	tapOKRe     = regexp.MustCompile(`^\s*ok \d+\b`)
	tapSubtest  = regexp.MustCompile(`^\s*# Subtest: `)
	tapYamlEnd  = regexp.MustCompile(`^\s*\.\.\.\s*$`)
	// One line per passing test: cargo and unittest -v ("name ... ok"), jest/mocha check marks.
	passLineRe = regexp.MustCompile(`^(?:\S.* \.\.\. (?:ok|ignored)|\s*[✓✔√] .*)$`)
)

// isFailureLine reports whether a line reports an error or a failure (the fail-safe check's definition).
func isFailureLine(s string) bool {
	return failureMarkRe.MatchString(s) || failureWordRe.MatchString(s)
}

// omitMarker is the fixed form of every line the gateway puts in place of removed lines.
func omitMarker(what string) string { return "[... " + what + " ...]" }

// isOmitMarker reports whether a line is one of the gateway's own markers (so dedup does not fold it).
func isOmitMarker(s string) bool {
	return strings.HasPrefix(s, "[... ") && strings.HasSuffix(s, " ...]")
}

// (c *Config) reducerOn reports whether reducer name is switched on.
func (c *Config) reducerOn(name string) bool { return listHasStr(c.ToolOutputReducers, name) }

// parseToolReducers reads GATEWAY_TOOL_OUTPUT_REDUCERS: off/none (default) = nil, all = every reducer, else a list.
func parseToolReducers(v string) []string {
	switch v = strings.ToLower(strings.TrimSpace(v)); v {
	case "", "off", "none", "0", "false", "no":
		return nil
	case "all", "on", "1", "true", "yes":
		return slices.Clone(toolReducerNames)
	}
	return splitList(v)
}

// validToolReducerConfig checks GATEWAY_TOOL_OUTPUT_REDUCERS against its allow-list at start-up, so a typo fails
// the start instead of silently doing nothing (fail closed, NIST CM-6).
func validToolReducerConfig(c *Config) error {
	for _, r := range c.ToolOutputReducers {
		if !listHasStr(toolReducerNames, r) {
			return errors.New("GATEWAY_TOOL_OUTPUT_REDUCERS must be off, all, or a list of go_test, pytest, git_status, build_log, dedup")
		}
	}
	return nil
}

// toolReduceKind picks the typed reducer for one call: ok=false for a tool whose output is never reduced. kind ""
// with ok=true means "dedup only" (run_python prints what the model asked for).
func toolReduceKind(tool string, args Map) (string, bool) {
	switch tool {
	case "git_status":
		return reducerGitStatus, true
	case "run_tests":
		switch fw, _ := args["framework"].(string); fw {
		case "go":
			return reducerGoTest, true
		case "pytest":
			return reducerPytest, true
		}
		return reducerBuildLog, true
	case "run_command":
		return commandReduceKind(args["argv"]), true
	case "run_python":
		return "", true // the program prints what the model asked for: exact repeats folded only
	}
	// rerun_failures asks for the full output of failed tests on purpose; git_diff, read tools and checkers return
	// content or already-structured findings: never reduced.
	return "", false
}

// buildPrograms are the programs whose run_command output is a build or test log (build_log reducer). Any other
// program (cat, grep, ls, python script.py, ...) prints what the model asked to read: it gets only the folding of
// exactly repeated lines, never "similar line" folding, clipping or omission (its data must reach the model whole).
var buildPrograms = map[string]bool{
	"make": true, "gmake": true, "cmake": true, "ctest": true, "ninja": true, "meson": true, "bazel": true, "bazelisk": true,
	"cargo": true, "rustc": true, "gcc": true, "g++": true, "cc": true, "c++": true, "clang": true, "clang++": true,
	"tsc": true, "npm": true, "npx": true, "yarn": true, "pnpm": true, "jest": true, "vitest": true, "mocha": true,
	"eslint": true, "gradle": true, "gradlew": true, "mvn": true, "mvnw": true, "dotnet": true, "javac": true, "ant": true,
	"sbt": true, "mix": true, "tox": true, "nox": true, "pip": true, "pip3": true, "uv": true, "poetry": true,
	"mypy": true, "ruff": true, "flake8": true, "pylint": true, "golangci-lint": true, "swift": true, "phpunit": true,
	"rspec": true, "rake": true, "bundle": true,
}

// pythonBuildModules are the `python -m X` modules whose output is a build or test log.
var pythonBuildModules = map[string]bool{
	"unittest": true, "build": true, "pip": true, "compileall": true, "mypy": true, "ruff": true, "flake8": true,
	"pylint": true, "black": true, "tox": true, "nox": true,
}

// commandReduceKind picks the reducer for a run_command argv: go test and pytest get their typed reducer, known
// build and test programs the build_log one, and any other program "" (exact repeats folded only).
func commandReduceKind(v any) string {
	raw, _ := v.([]any)
	argv := make([]string, 0, len(raw))
	for _, a := range raw {
		s, _ := a.(string)
		argv = append(argv, s)
	}
	if len(argv) == 0 {
		return ""
	}
	prog := strings.TrimSuffix(path.Base(strings.ReplaceAll(argv[0], "\\", "/")), ".exe")
	sub := func(i int) string {
		if i < len(argv) {
			return argv[i]
		}
		return ""
	}
	switch {
	case prog == "go" && sub(1) == "test":
		return reducerGoTest
	case prog == "go" && (sub(1) == "build" || sub(1) == "vet" || sub(1) == "install" || sub(1) == "generate"):
		return reducerBuildLog
	case prog == "pytest" || prog == "py.test":
		return reducerPytest
	case strings.HasPrefix(prog, "python") && sub(1) == "-m" && sub(2) == "pytest":
		return reducerPytest
	case strings.HasPrefix(prog, "python") && sub(1) == "-m" && pythonBuildModules[sub(2)]:
		return reducerBuildLog
	case buildPrograms[prog]:
		return reducerBuildLog
	}
	return ""
}

// reduceToolResult returns res with its stdout/stderr reduced for the model, the bytes saved, and whether the
// fail-safe sent a stream back unchanged. res itself is never modified (the caller may keep it).
func (g *Gateway) reduceToolResult(tool string, args Map, res Map) (Map, int, bool) {
	if len(g.Cfg.ToolOutputReducers) == 0 {
		return res, 0, false
	}
	kind, ok := toolReduceKind(tool, args)
	s, _ := res["structured"].(Map)
	if !ok || s == nil {
		return res, 0, false
	}
	ns := maps.Clone(s)
	var used []string
	saved, before, after, fellBack := 0, 0, 0, false
	extra := Map{}
	for _, k := range []string{"stdout", "stderr"} {
		v, _ := s[k].(string)
		if v == "" {
			continue
		}
		r := reduceStream(kind, g.Cfg.reducerOn, v)
		fellBack = fellBack || r.fallback
		if !r.changed {
			continue
		}
		ns[k] = r.text
		saved += len(v) - len(r.text)
		before, after = before+r.linesBefore, after+r.linesAfter
		for _, u := range r.used {
			if !slices.Contains(used, u) {
				used = append(used, u)
			}
		}
		for ek, ev := range r.extra {
			extra[ek] = ev
		}
	}
	if saved <= 0 {
		return res, 0, fellBack
	}
	info := Map{"by": used, "lines_before": before, "lines_after": after, "note": reduceNote}
	for ek, ev := range extra {
		info[ek] = ev
	}
	ns["output_reduced"] = info
	out := maps.Clone(res)
	out["structured"] = ns
	return out, saved, fellBack
}

// typedReducers holds the typed reducers by name. Each returns the kept lines, the texts it dropped as proven
// non-failure content (the output of a passing test, a folded untracked file name), which the fail-safe then does not
// demand back, and optional numbers for output_reduced. A table, so a test can install a faulty reducer and watch the
// fail-safe catch it.
var typedReducers = map[string]func([]string) ([]string, map[string]bool, Map){
	reducerGoTest:    reduceGoTest,
	reducerPytest:    reducePytest,
	reducerGitStatus: reduceGitStatus,
	reducerBuildLog:  reduceBuildLog,
}

// streamReduction is the result of reducing one stream.
type streamReduction struct {
	text                    string
	changed, fallback       bool
	used                    []string
	linesBefore, linesAfter int
	extra                   Map
}

// reduceStream runs the enabled reducers on one stream: the typed one for kind, then long-line clipping, then
// dedup; then the fail-safe check. It returns the text unchanged when nothing was gained or the check failed.
func reduceStream(kind string, on func(string) bool, text string) streamReduction {
	norm := strings.ReplaceAll(text, "\r\n", "\n")
	trail := strings.HasSuffix(norm, "\n")
	lines := strings.Split(strings.TrimSuffix(norm, "\n"), "\n")
	same := streamReduction{text: text}
	if len(lines) < reduceMinLines || len(lines) > reduceMaxLines {
		return same
	}
	cur, exempt, extra := lines, map[string]bool{}, Map{}
	var used []string
	if kind != "" && on(kind) {
		next := cur
		if fn := typedReducers[kind]; fn != nil {
			next, exempt, extra = fn(cur)
		}
		if exempt == nil {
			exempt = map[string]bool{}
		}
		if kind != reducerGitStatus {
			next = clipLongLines(next) // a path in git status must stay whole
		}
		if !slices.Equal(next, cur) {
			cur = next
			used = append(used, kind)
		}
	}
	if kind != reducerGitStatus && on(reducerDedup) {
		// "similar" folding (lines that differ only in numbers) only for logs: the output of any other program is
		// data the model asked for, where 12 and 13 are different answers.
		if next := dedupLines(cur, kind != ""); len(next) < len(cur) {
			cur = next
			used = append(used, reducerDedup)
		}
	}
	if len(used) == 0 {
		return same
	}
	out := strings.Join(cur, "\n")
	if trail {
		out += "\n"
	}
	if len(out) >= len(text) {
		return same
	}
	// SECURITY: fail-safe. Every failure line of the original must still be there (or be the proven output of a
	// passing test); otherwise the model gets the original stream (CWE-693).
	have := make(map[string]bool, len(cur))
	for _, l := range cur {
		have[l] = true
	}
	for _, l := range lines {
		if !have[l] && !exempt[l] && isFailureLine(l) {
			same.fallback = true
			return same
		}
	}
	if len(extra) == 0 {
		extra = nil
	}
	return streamReduction{text: out, changed: true, used: used, linesBefore: len(lines), linesAfter: len(cur), extra: extra}
}

// reduceGoTest drops the output of go tests that passed. In -v output a test's lines are owned by the test named in
// the last === RUN/CONT/NAME line and are kept or dropped when its --- PASS/FAIL/SKIP line arrives; a test that never
// reports (panic, timeout) keeps its lines. Lines outside any test (build errors, panics after --- FAIL, ok/FAIL
// package lines) are kept. It returns the kept lines, the texts dropped as passing-test output (exempt from the
// fail-safe) and the count of packages without tests.
func reduceGoTest(lines []string) ([]string, map[string]bool, Map) {
	const keep, drop = 1, 2 // 0 = still waiting for its test's result
	state := make([]int8, len(lines))
	open := map[string][]int{} // test name -> its lines still waiting for the test's result
	exempt := map[string]bool{}
	cur, noTests := "", 0
	for i, l := range lines {
		if m := goEventRe.FindStringSubmatch(l); m != nil {
			// The event line belongs to its test: kept with a failing test so its logs stay labelled.
			open[m[2]] = append(open[m[2]], i)
			if cur = m[2]; m[1] == "PAUSE" {
				cur = ""
			}
			continue
		}
		if m := goResultRe.FindStringSubmatch(l); m != nil {
			idx := open[m[2]]
			delete(open, m[2])
			if m[1] == "FAIL" {
				state[i] = keep
				for _, j := range idx {
					state[j] = keep
				}
			} else {
				state[i] = drop
				for _, j := range idx {
					state[j] = drop
					exempt[lines[j]] = true // proven output of a test that passed or was skipped
				}
			}
			cur = ""
			continue
		}
		switch {
		case l == "PASS":
			state[i] = drop
		case goNoTestRe.MatchString(l):
			state[i] = drop
			noTests++
		case cur != "":
			open[cur] = append(open[cur], i)
		default:
			state[i] = keep
		}
	}
	for _, idx := range open { // never reported: a panic or a timeout cut the test short
		for _, j := range idx {
			state[j] = keep
		}
	}
	out := make([]string, 0, len(lines)/4)
	for i, l := range lines {
		if state[i] == keep {
			out = append(out, l)
		}
	}
	var extra Map
	if noTests > 0 {
		extra = Map{"go_packages_without_tests": noTests}
	}
	return out, exempt, extra
}

// reducePytest drops pytest's session header, progress and PASSED/SKIPPED lines, the PASSES section and the tail of
// a long warnings summary; FAILURES, ERRORS, the short summary and the count line stay whole.
func reducePytest(lines []string) ([]string, map[string]bool, Map) {
	exempt := map[string]bool{}
	out := make([]string, 0, len(lines)/2)
	section, warnBody := "top", 0
	for _, l := range lines {
		if m := pySectionRe.FindStringSubmatch(l); m != nil {
			switch title := m[1]; {
			case title == "test session starts":
				section = "header"
				continue
			case title == "FAILURES" || title == "ERRORS":
				section = "failures"
			case title == "warnings summary":
				section, warnBody = "warnings", 0
			case title == "PASSES":
				section = "passes"
				continue
			default:
				section = "other"
			}
			out = append(out, l)
			continue
		}
		switch section {
		case "passes": // output of tests that passed (-rP)
			exempt[l] = true
			continue
		case "warnings":
			if strings.HasPrefix(l, "-- Docs: https://docs.pytest.org/") {
				continue
			}
			if warnBody++; warnBody > pyWarnBodyMax {
				exempt[l] = true // a warning, not a failure of this run; the first pyWarnBodyMax lines stay
				continue
			}
		case "header", "top":
			if section == "header" && (pyHeaderRe.MatchString(l) || l == "") {
				continue
			}
			if pyProgressRe.MatchString(l) || pyVerboseRe.MatchString(l) {
				if pyVerboseRe.MatchString(l) {
					exempt[l] = true
				}
				continue
			}
		}
		out = append(out, l)
	}
	return out, exempt, nil
}

// reduceGitStatus folds the untracked files of `git status --porcelain=v1 --branch --untracked-files=all` below a
// folder into one line when the folder has gitCollapseMin or more of them and no tracked change. Tracked changes,
// conflicts and the branch line are never touched; quoted (escaped) paths are never folded. A folded line is a file
// name, never a failure report, so it is exempt from the fail-safe (a file named error.log must not stop the fold).
func reduceGitStatus(lines []string) ([]string, map[string]bool, Map) {
	exempt := map[string]bool{}
	tracked := map[string]bool{}
	untracked := map[string]int{}
	ancestors := func(p string) []string { // shallowest first, without "."
		var ds []string
		for d := path.Dir(strings.TrimSuffix(p, "/")); d != "." && d != "/" && d != ""; d = path.Dir(d) {
			ds = append(ds, d)
		}
		slices.Reverse(ds)
		return ds
	}
	for _, l := range lines {
		if len(l) < 4 || strings.HasPrefix(l, "## ") || l[2] != ' ' {
			continue
		}
		p := l[3:]
		if strings.HasPrefix(l, "?? ") {
			if !strings.HasPrefix(p, `"`) {
				for _, d := range ancestors(p) {
					untracked[d]++
				}
			}
			continue
		}
		for _, q := range strings.Split(p, " -> ") {
			for _, d := range ancestors(strings.Trim(q, `"`)) {
				tracked[d] = true
			}
		}
	}
	out := make([]string, 0, len(lines))
	folded := map[string]bool{}
	for _, l := range lines {
		if !strings.HasPrefix(l, "?? ") || strings.HasPrefix(l[3:], `"`) {
			out = append(out, l)
			continue
		}
		pick := ""
		for _, d := range ancestors(l[3:]) {
			if !tracked[d] && untracked[d] >= gitCollapseMin {
				pick = d
				break
			}
		}
		switch {
		case pick == "":
			out = append(out, l)
			continue
		case !folded[pick]:
			folded[pick] = true
			out = append(out, "?? "+pick+"/ ("+strconv.Itoa(untracked[pick])+" untracked files below this folder)")
		}
		exempt[l] = true
	}
	return out, exempt, nil
}

// reduceBuildLog keeps the head and tail of a log, every failure line and compiler diagnostic with context, whole
// Python tracebacks and TAP "not ok" blocks, and the first buildWarnPerKind warnings of each kind; every run of
// removed lines becomes one marker. A line that repeats a kept line right after it is kept too, so dedup can count
// the repeats instead of hiding them. The lines of passing tests (TAP "ok" blocks, "name ... ok", check marks) are
// never kept, not even as context, and are returned as exempt from the fail-safe.
func reduceBuildLog(lines []string) ([]string, map[string]bool, Map) {
	n := len(lines)
	keep, pass := make([]bool, n), make([]bool, n)
	mark := func(a, b int) {
		for i := max(0, a); i < min(n, b); i++ {
			keep[i] = true
		}
	}
	for i := 0; i < n; i++ {
		switch {
		case passLineRe.MatchString(lines[i]):
			pass[i] = true
		case tapOKRe.MatchString(lines[i]):
			if i > 0 && tapSubtest.MatchString(lines[i-1]) {
				pass[i-1] = true
			}
			pass[i] = true
			if i+1 < n && strings.TrimSpace(lines[i+1]) == "---" { // its YAML block, up to "..."
				j := i + 1
				for j < n && j-i < buildBlockMax && !tapYamlEnd.MatchString(lines[j]) {
					pass[j] = true
					j++
				}
				if j < n && tapYamlEnd.MatchString(lines[j]) {
					pass[j] = true
				}
				i = j
			}
		}
	}
	mark(0, buildHeadLines)
	mark(n-buildTailLines, n)
	warnSeen := map[string]int{}
	for i, l := range lines {
		if pass[i] {
			continue
		}
		switch {
		case tracebackRe.MatchString(l):
			j := i + 1 // frames are indented; the first unindented line is the exception
			for j < n && j-i < buildBlockMax && (lines[j] == "" || lines[j][0] == ' ' || lines[j][0] == '\t') {
				j++
			}
			mark(i-buildCtxBefore, j+1)
		case tapNotOKRe.MatchString(l):
			j := i + 1 // the YAML diagnostic block ends with "..."
			for j < n && j-i < buildBlockMax && !tapYamlEnd.MatchString(lines[j]) {
				j++
			}
			mark(i-buildCtxBefore, j+1)
		case isFailureLine(l) || reduceDiagRe.MatchString(l):
			mark(i-buildCtxBefore, i+1+buildCtxAfter)
		case warnLineRe.MatchString(l):
			k := digitsRe.ReplaceAllString(l, "0")
			if warnSeen[k]++; warnSeen[k] <= buildWarnPerKind {
				mark(i, i+3) // the warning and the two lines that usually show where
			}
		}
	}
	exempt := map[string]bool{}
	for i := 0; i < n; i++ {
		if pass[i] {
			keep[i] = false
			exempt[lines[i]] = true // proven output of a passing test
		} else if i > 0 && !keep[i] && keep[i-1] && lines[i] == lines[i-1] {
			keep[i] = true
		}
	}
	out := make([]string, 0, n/2)
	for i := 0; i < n; {
		if keep[i] {
			out = append(out, lines[i])
			i++
			continue
		}
		j := i
		for j < n && !keep[j] {
			j++
		}
		out = append(out, omitMarker(strconv.Itoa(j-i)+" lines omitted"))
		i = j
	}
	return out, exempt, nil
}

// clipLongLines shortens non-failure lines over reduceLongLine bytes (minified code, a pytest parametrize list) to
// their head and tail around a marker. Failure lines are never clipped.
func clipLongLines(lines []string) []string {
	var out []string
	for i, l := range lines {
		if len(l) <= reduceLongLine || isFailureLine(l) {
			if out != nil {
				out = append(out, l)
			}
			continue
		}
		if out == nil {
			out = append(make([]string, 0, len(lines)), lines[:i]...)
		}
		head, _ := capUTF8(l, reduceLongHead)
		tail := l[len(l)-reduceLongTail:]
		for len(tail) > 0 && !utf8.RuneStart(tail[0]) {
			tail = tail[1:]
		}
		out = append(out, head+" "+omitMarker(strconv.Itoa(len(l)-len(head)-len(tail))+" bytes omitted")+" "+tail)
	}
	if out == nil {
		return lines
	}
	return out
}

// dedupLines folds runs of 3 or more identical lines into the first line and a count and, when similar is true,
// runs of dedupSimilarMin or more lines that differ only in numbers (never failure lines or diagnostics) into the
// first and last line around a count.
func dedupLines(lines []string, similarRuns bool) []string {
	similar := func(s string) string { return digitsRe.ReplaceAllString(s, "0") }
	// SECURITY: failure lines and diagnostics (file:line: message, e.g. a table test's t.Errorf lines, which name
	// no failure word) are never folded as "similar": each one is a separate finding.
	foldable := func(s string) bool {
		return strings.TrimSpace(s) != "" && !isFailureLine(s) && !isOmitMarker(s) && !reduceDiagRe.MatchString(s)
	}
	out := make([]string, 0, len(lines))
	for i := 0; i < len(lines); {
		l := lines[i]
		j := i + 1
		for j < len(lines) && lines[j] == l {
			j++
		}
		if r := j - i; r >= 3 {
			out = append(out, l, omitMarker("previous line repeated "+strconv.Itoa(r-1)+" more times"))
			i = j
			continue
		}
		if similarRuns && foldable(l) {
			key, k := similar(l), i+1
			for k < len(lines) && foldable(lines[k]) && similar(lines[k]) == key {
				k++
			}
			if k-i >= dedupSimilarMin {
				out = append(out, l, omitMarker(strconv.Itoa(k-i-2)+" similar lines omitted"), lines[k-1])
				i = k
				continue
			}
		}
		out = append(out, l)
		i++
	}
	return out
}
