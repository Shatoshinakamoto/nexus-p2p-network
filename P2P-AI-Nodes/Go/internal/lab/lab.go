// Package lab is the native offline-security-lab engine (ADR-063, cmd/p2plab,
// docs/features/offline-security-lab.md). It runs inside a no-network sandbox over a person's own
// target code and writes a findings report.
//
// Inputs and trust boundaries: the target files in the workspace, and any model answer from the
// broker, are untrusted data. The engine reads the target, never executes it. External scanners
// are run on fixed argv with the target path as the last argument (CWE-78), only if present.
//
// Security controls: RE2 patterns, linear time (CWE-1333); bounded files, bytes and findings
// (CWE-400, CWE-770); secrets redacted in the Markdown report (CWE-532); all target-derived text
// escaped for the report (CWE-79/CWE-116 for whoever reads it); the broker request is chat JSON
// only (CWE-918). Dependencies: Go standard library.
package lab

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/auditplan"
)

const (
	maxFileBytes   = 2 << 20 // a source file larger than this is not scanned; the report names it (Report.Skipped)
	maxScanFiles   = 20000
	defMaxFindings = 2000
	// maxSkippedListed bounds the names in Report.Skipped; the count goes on.
	maxSkippedListed = 200
)

// Finding is one result. Evidence is the matching line or tool output; Secret marks a finding about a
// credential: its evidence and quoted values are removed before any report is written (redact.go).
type Finding struct {
	RuleID   string `json:"rule_id"`
	Severity string `json:"severity"` // error | warning | note
	CWE      string `json:"cwe"`
	Message  string `json:"message"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	Evidence string `json:"evidence"`
	Source   string `json:"source"` // "p2plab" or an external tool name
	Secret   bool   `json:"secret,omitempty"`
}

// Report is the whole result of one lab run.
type Report struct {
	Engine string `json:"engine"`
	Target string `json:"target"`
	// Files is the number of source files the NATIVE tree-scanner read. It is meaningful only for the
	// native engine; an agent-driven engine (ARTEX) does not tree-scan, so it leaves this 0 and the
	// report writer OMITS the "Files scanned" line for it rather than print a misleading 0 (see
	// ScansFileTree). PC e2e correction: ARTEX reports were showing "Files scanned: 0" though the count
	// never applied to them.
	Files     int       `json:"files_scanned"`
	Tools     []string  `json:"tools"`    // the catalogue tools that ran; the built-in rules always run and are not listed
	Findings  []Finding `json:"findings"` // both lists are written as [] when empty, never null
	ModelNote string    `json:"model_note,omitempty"`
	// Plan is every catalogue tool with whether it ran and why (select.go). It makes a quiet report honest:
	// "no findings" is always read next to the list of what was and was not checked.
	Plan *Plan `json:"tool_plan,omitempty"`
	// ToolErrors lists tools that were selected but failed to start or run (name and a short reason only).
	ToolErrors []string `json:"tool_errors,omitempty"`
	// Skipped lists source files and whole folders (with a / at the end) the native scanner left out and why (at most maxSkippedListed; SkippedCount is the
	// full number). SECURITY: "no findings" must not be read as covering a file nobody looked at (CWE-754, CWE-778).
	Skipped      []SkippedFile `json:"skipped_files,omitempty"`
	SkippedCount int           `json:"skipped_count,omitempty"`
	// Network says whether the engine saw a network while it ran: NetworkNone, NetworkPresent or NetworkUnknown
	// (network.go). writeReport fills it in, so every engine's report states what was seen, not what was intended.
	Network string `json:"network,omitempty"`
	// Incomplete is true when the run did NOT finish cleanly: the engine errored, the driven task
	// failed, or the wall-clock budget was hit before it ended. SECURITY (fail-closed, CWE-754): a
	// security scan that did not complete must never read as a clean result, so an empty Findings
	// list with Incomplete=true means "unknown / not assessed", not "safe". The report writer surfaces
	// this prominently in report.md and as SARIF invocation.executionSuccessful=false. The native
	// scanner always completes, so it leaves this false.
	Incomplete bool `json:"incomplete,omitempty"`
}

// SkippedFile is one source file, one folder, or the rest of the tree, that the native scanner did not read.
type SkippedFile struct {
	File   string `json:"file"`
	Reason string `json:"reason"` // fixed engine text
}

// skip records one skipped file.
func (r *Report) skip(file, reason string) {
	r.SkippedCount++
	if len(r.Skipped) < maxSkippedListed { // SECURITY: a hostile tree cannot blow up the report (CWE-770)
		r.Skipped = append(r.Skipped, SkippedFile{File: file, Reason: reason})
	}
}

// ScansFileTree reports whether this report's engine produced Files by tree-scanning source (the
// native engine). An agent-driven engine (ARTEX, Engine prefixed "artex") drives a tool-using agent
// rather than walking a file tree, so its Files count is not applicable and the human-readable report
// omits it. SECURITY/honesty (CLAUDE.md): never print a count that does not apply as if it were real.
func (r *Report) ScansFileTree() bool {
	return !strings.HasPrefix(r.Engine, "artex")
}

// Run performs the lab for mode and writes the report.
//
//	scan     profile the target, pick tools from the catalogue, run them, write the report (the lab job's step)
//	plan     profile the target and print the tool plan as JSON; runs no tool (for people and the IDE)
//	catalog  print the embedded tool catalogue as JSON
func Run(mode string) error {
	switch mode {
	case "scan", "plan", "catalog":
	default:
		return fmt.Errorf("unknown mode %q (scan, plan or catalog)", short(mode))
	}
	// SECURITY: the catalogue is validated before anything runs; a bad catalogue stops the lab (fail closed).
	cat, err := LoadCatalog()
	if err != nil {
		return err
	}
	audit, err := auditplan.Load()
	if err != nil {
		return err
	}
	if mode == "catalog" {
		_, err := os.Stdout.Write(EmbeddedCatalogJSON())
		return err
	}
	ws, err := os.Getwd()
	if err != nil {
		return err
	}
	target := ws
	if sub := os.Getenv("P2P_LAB_TARGET"); sub != "" {
		clean, ok := cleanRel(sub)
		if !ok {
			return errors.New("P2P_LAB_TARGET must be a clean relative path")
		}
		target = filepath.Join(ws, clean)
	}
	if err := checkTarget(target); err != nil {
		return err
	}
	out := os.Getenv("P2P_LAB_OUT")
	if out == "" {
		out = "/work/out"
	}
	maxFindings := defMaxFindings
	if v := os.Getenv("P2P_LAB_MAX_FINDINGS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 1 && n <= 10000 {
			maxFindings = n
		}
	}
	engine := os.Getenv("P2P_LAB_ENGINE")
	if engine == "" {
		engine = "native"
	}

	// Profile the target and decide every catalogue tool, with a reason (select.go).
	prof := ProfileTarget(target)
	opt := DefaultSelectOptions()
	// A HAR recording among the inputs gives dynamic tools a target: its replica on loopback (B5 part 2). In plan
	// mode nothing is started; the plan says what would run against it.
	var replica *runningReplica
	var replicaErr string
	if len(prof.Captures) > 0 {
		if mode == "plan" {
			opt.Dynamic, opt.DynamicTarget = true, "the recorded-capture replica of "+relToTarget(target, firstCapture(prof.Captures))+" on loopback"
		} else if r, err := startReplica(firstCapture(prof.Captures)); err != nil {
			replicaErr = "replica: " + err.Error()
		} else {
			replica = r
			defer replica.stop()
			opt.Dynamic = true
			opt.DynamicTarget = "the recorded-capture replica of " + relToTarget(target, r.file) + " on loopback (" + r.url + ")"
		}
	}
	plan := SelectTools(cat, prof, opt)
	// AUDIT-SEC-12: what kind of project it is, which other checks fit it, and what a reviewer has to ask.
	ap := audit.Build(prof.names, func(rel string) string {
		// SECURITY: rel comes from the profiler's own list of regular files below the target, never from a link (CWE-59).
		return string(readHead(target, filepath.FromSlash(rel), auditplan.MarkerBytes))
	}, "deep")
	plan.ProjectTypes = ap.Types
	for _, s := range ap.Steps {
		if s.Where == "own-computer" {
			plan.Elsewhere = append(plan.Elsewhere, s)
		}
	}
	if mode == "plan" {
		b, err := json.MarshalIndent(plan, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(b))
		return nil
	}

	rep := &Report{Engine: engine, Target: relOrDot(ws, target), Plan: &plan}
	scanTree(audit, target, maxFindings, rep)
	if replicaErr != "" {
		rep.ToolErrors = append(rep.ToolErrors, replicaErr)
	}

	// The selected external tools; their findings add to ours (capped together). A tool that fails is recorded,
	// never fatal: the other results still stand.
	if err := os.MkdirAll(out, 0o700); err != nil {
		return err
	}
	tmp, err := scratchDir(target, out)
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	byID := map[string]CatalogEntry{}
	for _, e := range cat.Tools {
		byID[e.ID] = e
	}
	rc := runCtx{target: target, profile: prof, data: opt.DataPath, tmp: tmp}
	if replica != nil {
		rc.url = replica.url
	}
	for _, it := range plan.Items {
		e := byID[it.ID]
		// The built-in passive web checks run in-process over the HAR recordings (webpassive.go).
		if it.Run && e.ID == "p2plab-web" {
			rep.Tools = append(rep.Tools, e.ID)
			fs, probs := passiveFromCaptures(target, prof.Captures)
			for _, p := range probs {
				rep.ToolErrors = append(rep.ToolErrors, e.ID+": "+p)
			}
			for _, f := range fs {
				if len(rep.Findings) >= maxFindings {
					break
				}
				rep.Findings = append(rep.Findings, f)
			}
			continue
		}
		if !it.Run || e.Status != "runnable" {
			continue
		}
		rep.Tools = append(rep.Tools, e.ID)
		fs, probs := runTool(e, rc)
		for _, p := range probs {
			rep.ToolErrors = append(rep.ToolErrors, e.ID+": "+p)
		}
		for _, f := range fs {
			if len(rep.Findings) >= maxFindings {
				break
			}
			rep.Findings = append(rep.Findings, f)
		}
	}
	// SECURITY: secret values and machine paths leave the findings before triage or any report (redact.go).
	redactFindings(rep.Findings, target, tmp, ws)
	sort.SliceStable(rep.Findings, func(i, j int) bool {
		return sevRank(rep.Findings[i].Severity) < sevRank(rep.Findings[j].Severity)
	})

	// Optional model triage over the finding summary only (never the raw target), if a broker is
	// mounted. A failure is noted, never fatal: the scan result still stands.
	if sock := os.Getenv("P2P_LAB_INFER_SOCKET"); sock != "" {
		note, err := modelTriage(sock, rep)
		if err != nil {
			rep.ModelNote = "model triage unavailable: " + err.Error()
		} else {
			rep.ModelNote = note
		}
	}

	if err := writeReport(out, rep); err != nil {
		return err
	}
	fmt.Printf("p2plab: %d findings over %d files (%d not scanned); report in %s\n", len(rep.Findings), rep.Files, rep.SkippedCount, out)
	return nil
}

// checkTarget refuses a target that is not there, so a mistyped P2P_LAB_TARGET is an error (exit code 1) and not a
// clean report over 0 files.
//
// SECURITY: fail closed (CWE-754). A symbolic link is refused as well: the scanner never follows one (CWE-59), so it
// would also give an empty, clean-looking report. The message has no absolute path (CWE-200).
func checkTarget(target string) error {
	fi, err := os.Lstat(target)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return errors.New("the target does not exist (P2P_LAB_TARGET is a folder inside the workspace)")
	case err != nil:
		return errors.New("the target cannot be read")
	case !fi.IsDir() && !fi.Mode().IsRegular():
		return errors.New("the target must be a real folder or file, not a link or a device")
	}
	return nil
}

// scratchDir makes the private directory (0700) the external tools work in: their HOME, caches and report
// files. It is placed outside the target when it can be, so no tool scans another tool's files. In a lab job the
// runner sets TMPDIR to a directory inside the workspace, which is the target; then the output directory is used
// instead (it is writable on the lab's read-only root, and is the next thing collected). The directory is removed
// when the scan ends, before the output is collected.
//
// Note on the last fallback: when even the output directory is inside the target, the scratch directory still has
// to be writable, so it is created under the OS temp directory. That is a compromise, not an escape: each tool
// gets its own private directory inside it and the lab removes the whole tree when the scan ends.
func scratchDir(target, out string) (string, error) {
	base := os.TempDir()
	if inside(target, base) {
		base = out
	}
	if inside(target, base) {
		// The output directory is in the target too: fall back to the OS temp directory, which is writable.
		// The directory is private and removed with the scan, so no other tool sees it; this is the last choice.
		base = os.TempDir()
	}
	dir, err := os.MkdirTemp(base, ".p2plab-scratch-")
	if err != nil {
		return "", errors.New("no writable scratch directory (TMPDIR or P2P_LAB_OUT)")
	}
	return dir, nil
}

// inside reports whether p is target or below it (both made absolute first).
func inside(target, p string) bool {
	t, err1 := filepath.Abs(target)
	q, err2 := filepath.Abs(p)
	if err1 != nil || err2 != nil {
		return true // unknown: treat as inside, the safer answer
	}
	r, err := filepath.Rel(t, q)
	r = filepath.ToSlash(r)
	// SECURITY: filepath.Rel returns backslash separators on Windows, so the escape check must run
	// on the slash-normalized form; testing the raw result against "../" would let a sibling path
	// (differing by "..\..\" instead of "../../") pass as inside the target (CWE-22).
	return err == nil && r != ".." && !strings.HasPrefix(r, "../")
}

func sevRank(s string) int {
	switch s {
	case "error":
		return 0
	case "warning":
		return 1
	default:
		return 2
	}
}

// cleanRel reports whether p is a clean relative path that stays inside the workspace.
func cleanRel(p string) (string, bool) {
	if p == "" || strings.HasPrefix(p, "/") || strings.ContainsRune(p, 0) {
		return "", false
	}
	c := filepath.Clean(p)
	if c == ".." || strings.HasPrefix(c, "../") || filepath.IsAbs(c) {
		return "", false
	}
	return c, true
}

func relOrDot(base, p string) string {
	if r, err := filepath.Rel(base, p); err == nil {
		return r
	}
	return "."
}
