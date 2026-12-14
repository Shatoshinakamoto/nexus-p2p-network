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
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const (
	maxFileBytes   = 2 << 20 // a source file larger than this is noted, not scanned
	maxScanFiles   = 20000
	defMaxFindings = 2000
)

// Finding is one result. Evidence is the matching line or tool output; Secret marks a finding
// whose evidence must be redacted in the human report.
type Finding struct {
	RuleID   string `json:"rule_id"`
	Severity string `json:"severity"` // error | warning | note
	CWE      string `json:"cwe"`
	Message  string `json:"message"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	Evidence string `json:"evidence"`
	Source   string `json:"source"` // "p2plab" or an external tool name
	Secret   bool   `json:"-"`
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
	Tools     []string  `json:"tools"`
	Findings  []Finding `json:"findings"`
	ModelNote string    `json:"model_note,omitempty"`
	// Incomplete is true when the run did NOT finish cleanly: the engine errored, the driven task
	// failed, or the wall-clock budget was hit before it ended. SECURITY (fail-closed, CWE-754): a
	// security scan that did not complete must never read as a clean result, so an empty Findings
	// list with Incomplete=true means "unknown / not assessed", not "safe". The report writer surfaces
	// this prominently in report.md and as SARIF invocation.executionSuccessful=false. The native
	// scanner always completes, so it leaves this false.
	Incomplete bool `json:"incomplete,omitempty"`
}

// ScansFileTree reports whether this report's engine produced Files by tree-scanning source (the
// native engine). An agent-driven engine (ARTEX, Engine prefixed "artex") drives a tool-using agent
// rather than walking a file tree, so its Files count is not applicable and the human-readable report
// omits it. SECURITY/honesty (CLAUDE.md): never print a count that does not apply as if it were real.
func (r *Report) ScansFileTree() bool {
	return !strings.HasPrefix(r.Engine, "artex")
}

// Run performs the lab for mode (only "scan" today) and writes the report.
func Run(mode string) error {
	if mode != "scan" {
		return fmt.Errorf("unknown mode %q (only scan)", mode)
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

	rep := &Report{Engine: engine, Target: relOrDot(ws, target)}
	files, fnd := scanTree(target, maxFindings)
	rep.Files = files
	rep.Findings = fnd

	// External scanners, each only if on PATH; their findings add to ours (capped together).
	for _, sc := range externalScanners() {
		if !sc.available() {
			continue
		}
		rep.Tools = append(rep.Tools, sc.name)
		for _, f := range sc.run(target) {
			if len(rep.Findings) >= maxFindings {
				break
			}
			rep.Findings = append(rep.Findings, f)
		}
	}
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

	if err := os.MkdirAll(out, 0o700); err != nil {
		return err
	}
	if err := writeReport(out, rep); err != nil {
		return err
	}
	fmt.Printf("p2plab: %d findings over %d files; report in %s\n", len(rep.Findings), rep.Files, out)
	return nil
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
