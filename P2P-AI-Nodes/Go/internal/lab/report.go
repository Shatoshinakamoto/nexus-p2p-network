package lab

// report.go -- writes the lab report (ADR-063 section 7): findings.sarif (SARIF 2.1.0, for IDEs
// and code-scanning), report.md (human-readable) and findings.json (the raw findings). These files
// land in the collect folder, which the runner zips and the gateway stores for the owner only.
//
// Security: the Markdown report escapes every target-derived string (CWE-79/CWE-116 for the
// reader). Before any file is written, redact.go removes the evidence and quoted values of credential
// findings and token-shaped values everywhere, in all three files (CWE-532).

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// WriteReport writes findings.json, findings.sarif (SARIF 2.1.0) and report.md for rep into the
// out folder, the same format every lab engine produces. The ARTEX engine driver (internal/labartex)
// uses it so an ARTEX run and a native run yield identical report shapes. SECURITY: the Markdown is
// escaped and secret evidence redacted exactly as for the native engine (CWE-79/CWE-532).
func WriteReport(out string, rep *Report) error { return writeReport(out, rep) }

// writeReport writes the three report files. It redacts first (redact.go), so every engine that builds a Report
// gets the same protection even if it did not call redactFindings itself (CWE-532).
func writeReport(out string, rep *Report) error {
	redactFindings(rep.Findings)
	// An empty list is [] in the JSON; null would mean "not known" to a program that reads it.
	if rep.Tools == nil {
		rep.Tools = []string{}
	}
	if rep.Findings == nil {
		rep.Findings = []Finding{}
	}
	if rep.Network == "" {
		rep.Network = observedNetwork()
	}
	if err := writeJSONFile(filepath.Join(out, "findings.json"), rep); err != nil {
		return err
	}
	if err := writeJSONFile(filepath.Join(out, "findings.sarif"), sarif(rep)); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(out, "report.md"), []byte(markdown(rep)), 0o600)
}

func writeJSONFile(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}

// sarif builds a minimal valid SARIF 2.1.0 document. A secret finding keeps its location but not
// its matched text.
func sarif(rep *Report) map[string]any {
	results := make([]any, 0, len(rep.Findings))
	for _, f := range rep.Findings {
		level := map[string]string{"error": "error", "warning": "warning", "note": "note"}[f.Severity]
		if level == "" {
			level = "note"
		}
		msg := f.Message
		if f.CWE != "" {
			msg += " (" + f.CWE + ")"
		}
		results = append(results, map[string]any{
			"ruleId":  f.Source + "/" + f.RuleID,
			"level":   level,
			"message": map[string]any{"text": msg},
			"locations": []any{map[string]any{"physicalLocation": map[string]any{
				"artifactLocation": map[string]any{"uri": f.File},
				"region":           map[string]any{"startLine": maxInt(f.Line, 1)},
			}}},
		})
	}
	return map[string]any{
		"version": "2.1.0",
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"runs": []any{map[string]any{
			"tool": map[string]any{"driver": map[string]any{
				"name":           "p2p-ai-offline-lab",
				"informationUri": "https://github.com/Shatoshinakamoto/nexus-p2p-network",
				"rules":          []any{},
			}},
			// SECURITY (fail-closed, CWE-754): tell SARIF consumers whether the scan actually
			// completed. executionSuccessful=false means the result set is partial/untrusted, so
			// gating "0 results == pass" is unsafe for an incomplete run.
			"invocations": []any{invocation(rep)},
			"results":     results,
		}},
	}
}

// invocation is the SARIF record of the run: whether it finished, and a warning per file or folder that was not scanned.
func invocation(rep *Report) map[string]any {
	inv := map[string]any{"executionSuccessful": !rep.Incomplete}
	var notes []any
	for _, s := range rep.Skipped {
		notes = append(notes, map[string]any{"level": "warning",
			"message": map[string]any{"text": "not scanned: " + s.Reason},
			"locations": []any{map[string]any{"physicalLocation": map[string]any{
				"artifactLocation": map[string]any{"uri": s.File}}}}})
	}
	if notes != nil {
		inv["toolExecutionNotifications"] = notes
	}
	return inv
}

// markdown renders the human report. SECURITY: all target-derived text is escaped and secret
// evidence is redacted (CWE-79, CWE-532).
func markdown(rep *Report) string {
	var b strings.Builder
	b.WriteString("# Offline security lab report\n\n")
	// SECURITY (fail-closed, CWE-754): a run that did not complete must not look clean. Lead with a
	// clear banner so a reader never mistakes an interrupted/failed scan for an all-clear.
	if rep.Incomplete {
		b.WriteString("> ⚠️ **This run did NOT complete.** The engine errored, the task failed, or the time budget was hit.\n")
		b.WriteString("> Any findings below are partial, and **zero findings here does NOT mean the target is clean** — it means the\n")
		b.WriteString("> assessment is incomplete. Re-run before relying on this result.\n\n")
	}
	fmt.Fprintf(&b, "- Engine: `%s`\n", mdCode(rep.Engine))
	fmt.Fprintf(&b, "- Target: `%s`\n", mdCode(rep.Target))
	// Only the native tree-scanner has a meaningful file count; omit the line for an agent-driven
	// engine (ARTEX) rather than print a misleading "0" (CLAUDE.md: no misleading output).
	if rep.ScansFileTree() {
		fmt.Fprintf(&b, "- Files scanned: %d\n", rep.Files)
	}
	tools := append([]string{"p2plab"}, rep.Tools...)
	fmt.Fprintf(&b, "- Tools: %s\n\n", mdText(strings.Join(tools, ", ")))

	var e, w, n int
	for _, f := range rep.Findings {
		switch f.Severity {
		case "error":
			e++
		case "warning":
			w++
		default:
			n++
		}
	}
	fmt.Fprintf(&b, "**%d findings** — %d error, %d warning, %d note.\n\n", len(rep.Findings), e, w, n)
	fmt.Fprintf(&b, "> %s\n", networkSentence(rep.Network))
	b.WriteString("> Findings are against your own code only. Verify each before acting.\n\n")
	writeSkipped(&b, rep)

	if rep.ModelNote != "" {
		b.WriteString("## Model triage\n\n")
		b.WriteString(mdText(rep.ModelNote))
		b.WriteString("\n\n")
	}

	writePlan(&b, rep)
	writeReview(&b, rep)

	if len(rep.Findings) == 0 {
		if rep.Incomplete {
			// SECURITY (fail-closed, CWE-754): never imply "clean" for an incomplete run.
			b.WriteString("No findings were recorded, but this run did not complete — treat the target as **not assessed**, not clean.\n")
		} else {
			// Keeps PR 720's wording for a complete run and adds the tool-plan caveat: a quiet report is not proof
			// of safety, so the reader is pointed at what was and was not checked (NIST AU-3).
			b.WriteString("No findings from the configured checks. This is not proof of safety: see the tool plan above\n")
			b.WriteString("for what was and was not checked.\n")
		}
		return b.String()
	}
	b.WriteString("## Findings\n\n")
	b.WriteString("| Severity | Rule | CWE | Location | Detail |\n|---|---|---|---|---|\n")
	for _, f := range rep.Findings {
		loc := f.File
		if f.Line > 0 {
			loc += ":" + fmt.Sprint(f.Line)
		}
		ev := f.Evidence
		if f.Secret {
			ev = "(redacted secret)"
		}
		detail := f.Message
		if ev != "" {
			detail += " — `" + mdCode(truncate(ev, 160)) + "`"
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n",
			mdText(f.Severity), mdText(f.Source+"/"+f.RuleID), mdText(f.CWE), mdText(loc), mdText(detail))
	}
	return b.String()
}

// writeSkipped lists the source files and folders the built-in scanner did not read, before the findings.
// SECURITY: file names come from the target and are escaped (CWE-79, CWE-116).
func writeSkipped(b *strings.Builder, rep *Report) {
	if rep.SkippedCount == 0 {
		return
	}
	fmt.Fprintf(b, "## Not scanned\n\nThe built-in scanner did not read %d source file(s) or folder(s), or did not finish them. "+
		"The findings say nothing about these:\n\n| File or folder | Why |\n|---|---|\n", rep.SkippedCount)
	for _, s := range rep.Skipped {
		fmt.Fprintf(b, "| %s | %s |\n", mdText(s.File), mdText(s.Reason))
	}
	if n := rep.SkippedCount - len(rep.Skipped); n > 0 {
		fmt.Fprintf(b, "\nand %d more.\n", n)
	}
	b.WriteString("\n")
}

// writePlan renders the tool plan (select.go): what ran, what was skipped and why, and tools that failed.
// SECURITY: plan text is engine-generated (tool names, language names, counts, fixed manifest names), but it is
// escaped like everything else (CWE-79, CWE-116).
func writePlan(b *strings.Builder, rep *Report) {
	if rep.Plan == nil {
		return
	}
	b.WriteString("## Tool plan\n\n")
	if len(rep.Plan.Languages) > 0 {
		langs := make([]string, 0, len(rep.Plan.Languages))
		for l, n := range rep.Plan.Languages {
			langs = append(langs, fmt.Sprintf("%s %d", l, n))
		}
		sort.Strings(langs)
		fmt.Fprintf(b, "Target profile: %s", mdText(strings.Join(langs, ", ")))
		if len(rep.Plan.Ecosystems) > 0 {
			fmt.Fprintf(b, "; packages: %s", mdText(strings.Join(rep.Plan.Ecosystems, ", ")))
		}
		if len(rep.Plan.IaC) > 0 {
			fmt.Fprintf(b, "; infrastructure: %s", mdText(strings.Join(rep.Plan.IaC, ", ")))
		}
		fmt.Fprintf(b, "; binaries: %d.\n\n", rep.Plan.Binaries)
	}
	b.WriteString("| Tool | Kind | Ran | Why |\n|---|---|---|---|\n")
	for _, it := range rep.Plan.Items {
		ran := "no"
		if it.Run {
			ran = "yes"
		}
		fmt.Fprintf(b, "| %s | %s | %s | %s |\n", mdText(it.ID), mdText(it.Kind), ran, mdText(it.Reason))
	}
	b.WriteString("\n")
	if len(rep.ToolErrors) > 0 {
		b.WriteString("Tools that were selected but failed: ")
		b.WriteString(mdText(strings.Join(rep.ToolErrors, "; ")))
		b.WriteString("\n\n")
	}
}

// writeReview renders the kinds of project, their review questions and the checks that need the owner's computer.
// SECURITY: example names come from the target, so they are escaped like everything else (CWE-79, CWE-116).
func writeReview(b *strings.Builder, rep *Report) {
	if rep.Plan == nil || len(rep.Plan.ProjectTypes) == 0 {
		return
	}
	b.WriteString("## What a reviewer still has to answer\n\n")
	for _, t := range rep.Plan.ProjectTypes {
		fmt.Fprintf(b, "**%s** (%d files, for example `%s`)\n\n", mdText(t.Name), t.Count, mdCode(truncate(t.Evidence[0], 160)))
		for _, q := range t.Review {
			fmt.Fprintf(b, "- [ ] %s\n", mdText(q))
		}
		b.WriteString("\n")
	}
	if len(rep.Plan.Elsewhere) > 0 {
		names := make([]string, 0, len(rep.Plan.Elsewhere))
		for _, s := range rep.Plan.Elsewhere {
			names = append(names, s.Name)
		}
		fmt.Fprintf(b, "These checks also fit this project and did not run here: %s. Run `nexus-audit` on your own computer for them.\n\n",
			mdText(strings.Join(names, ", ")))
	}
}

// mdText escapes the Markdown table and HTML metacharacters of a one-line string so nothing in the
// target can inject markup or break the table (CWE-79, CWE-116).
func mdText(s string) string {
	s = strings.NewReplacer("\n", " ", "\r", " ", "\t", " ").Replace(s)
	s = strings.NewReplacer("|", "\\|", "<", "&lt;", ">", "&gt;", "&", "&amp;").Replace(s)
	return strings.TrimSpace(s)
}

// mdCode escapes a string for a `code span`: backticks and the control characters only.
func mdCode(s string) string {
	s = strings.NewReplacer("\n", " ", "\r", " ", "\t", " ", "`", "'").Replace(s)
	return strings.TrimSpace(s)
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
