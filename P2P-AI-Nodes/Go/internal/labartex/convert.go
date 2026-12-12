// convert.go -- turns ARTEX findings (artexclient.ArtexFinding) into the lab's standard report
// structure (internal/lab.Report/Finding), so an ARTEX run produces the same findings.json +
// SARIF 2.1.0 + redacted report.md as the native engine (ADR-063 section 8.3.3).
//
// Security: every string carried over is untrusted (it comes from ARTEX driving the person's own
// code); it is passed as data into lab.Report, whose writer escapes it for Markdown and SARIF
// (CWE-79/CWE-116). A CWE id is extracted only by a fixed RE2 pattern (CWE-1333). No evidence is
// executed or interpreted here.
package labartex

import (
	"regexp"
	"strings"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/lab"
)

// cweRe matches a CWE identifier anywhere in ARTEX text. RE2, linear time (CWE-1333).
var cweRe = regexp.MustCompile(`CWE-[0-9]{1,5}`)

// severityToLevel maps ARTEX's severity (critical|high|medium|low) to the lab report's SARIF level
// (error|warning|note). Unknown values fall back to note, never dropped.
func severityToLevel(sev string) string {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical", "high":
		return "error"
	case "medium":
		return "warning"
	case "low", "info", "informational", "note":
		return "note"
	default:
		return "note"
	}
}

// findingLocation renders a stable "location" for an ARTEX finding from its first asset, so the
// SARIF/Markdown has something to anchor to. For a dynamic run the asset label is a request
// (e.g. "GET http://127.0.0.1:8080/x"); for a static run it is a source path. fallback is used when
// the finding carries no asset: the source path for static, the loopback host for dynamic — never a
// misleading "127.0.0.1" on a source-review finding (PC e2e: static findings showed 127.0.0.1).
func findingLocation(f ArtexFinding, fallback string) string {
	for _, a := range f.Assets {
		if strings.TrimSpace(a.Label) != "" {
			return a.Label
		}
	}
	if strings.TrimSpace(fallback) != "" {
		return fallback
	}
	return "127.0.0.1"
}

// toLabFinding converts one ARTEX finding. fallbackLoc anchors a finding that carries no asset.
func toLabFinding(f ArtexFinding, fallbackLoc string) lab.Finding {
	rule := strings.TrimSpace(f.VulnClass)
	if rule == "" {
		rule = strings.TrimSpace(f.Name)
	}
	if rule == "" {
		rule = "finding"
	}
	msg := strings.TrimSpace(f.Name)
	if msg == "" {
		msg = strings.TrimSpace(f.Summary)
	}
	// Keep the summary when it adds detail beyond the name (PC e2e: the summary was being dropped).
	if s := strings.TrimSpace(f.Summary); s != "" && s != msg {
		if msg == "" {
			msg = s
		} else {
			msg += " — " + s
		}
	}
	// Pull a CWE id from whichever field carries one.
	cwe := cweRe.FindString(f.VulnClass + " " + f.Name + " " + f.Summary)
	evidence := strings.TrimSpace(f.Evidence)
	if evidence == "" {
		evidence = strings.TrimSpace(f.Summary)
	}
	return lab.Finding{
		RuleID:   rule,
		Severity: severityToLevel(f.Severity),
		CWE:      cwe,
		Message:  msg,
		File:     findingLocation(f, fallbackLoc),
		Line:     0,
		Evidence: evidence,
		Source:   "artex",
	}
}

// BuildReport assembles a lab.Report from ARTEX findings. engineMode is "dynamic" or "static" and is
// recorded in the engine label (e.g. "artex (dynamic)"); target is the loopback target or the source
// path; modelNote is an optional note (e.g. the ARTEX task's final status when the budget was hit).
// maxFindings caps how many are kept (CWE-770).
func BuildReport(engineMode, target, fallbackLoc string, findings []ArtexFinding, modelNote string, maxFindings int) *lab.Report {
	if maxFindings <= 0 {
		maxFindings = 2000
	}
	engine := "artex"
	if m := strings.TrimSpace(engineMode); m != "" {
		engine = "artex (" + m + ")"
	}
	rep := &lab.Report{
		Engine:    engine,
		Target:    target,
		Files:     0, // ARTEX tests a running target, not a file tree; findings carry asset labels
		Tools:     []string{"artex"},
		ModelNote: modelNote,
	}
	// A finding with no asset is anchored to fallbackLoc: the source path for a static review, the
	// loopback target for a dynamic run — so a static finding is not mislabelled "127.0.0.1".
	loc := strings.TrimSpace(fallbackLoc)
	if loc == "" {
		loc = strings.TrimSpace(target)
	}
	for _, f := range findings {
		if len(rep.Findings) >= maxFindings {
			break
		}
		rep.Findings = append(rep.Findings, toLabFinding(f, loc))
	}
	return rep
}
