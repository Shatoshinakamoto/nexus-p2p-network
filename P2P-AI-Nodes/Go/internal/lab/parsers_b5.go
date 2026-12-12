package lab

// parsers_b5.go -- output readers for the tools made runnable in B5 part 2 of the tool-integrations plan
// (2026-12-12): WhatWeb (dynamic fingerprinting of the recorded-capture replica), REA's release exposure audit
// (binary phase) and Hadolint (Dockerfiles).
//
// Inputs and trust boundaries: each tool's JSON output is untrusted (it echoes the target's content). It is
// decoded into fixed structs with encoding/json (no reflection into arbitrary types, CWE-502), already capped at
// scannerMaxOut by the caller (CWE-400). Findings are bounded per parser (maxParsedFindings, CWE-770). Paths are
// made relative to the target and secrets redacted by the caller (redact.go). WhatWeb plugin strings can echo
// page text, e-mail addresses or cookie names, so only plugin names and version numbers are kept (CWE-200,
// CWE-359).
//
// Dependencies: Go standard library only.

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// capText bounds tool-supplied text for the report at n bytes, on a UTF-8 boundary (CWE-400).
func capText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s + "..."
}

// maxParsedFindings bounds what one tool run can add before the report's own cap applies.
const maxParsedFindings = 2000

// whatwebSkip are WhatWeb plugins that describe the request or echo page text rather than the app's software.
var whatwebSkip = map[string]bool{"IP": true, "Country": true, "Title": true, "UncommonHeaders": true, "Script": true,
	"HTML5": true, "Email": true, "Meta-Author": true, "Cookies": true, "HttpOnly": true, "Frame": true,
	"PasswordField": true, "Object": true, "Open-Graph-Protocol": true, "Strict-Transport-Security": true,
	"X-Frame-Options": true, "X-XSS-Protection": true, "Content-Security-Policy": true, "RedirectLocation": true}

// parseWhatWeb reads `whatweb --log-json=FILE`: [{"target","http_status","plugins":{name:{"version":[...],...}}}].
// Each plugin that reports a version becomes a note (CWE-200: a visible version helps match known CVEs); the
// software seen is summarised in one more note. Plugin strings are not kept.
func parseWhatWeb(out []byte) []Finding {
	var doc []struct {
		Plugins map[string]struct {
			Version []string `json:"version"`
		} `json:"plugins"`
	}
	if json.Unmarshal(out, &doc) != nil {
		return nil
	}
	seen := map[string]bool{}
	var names []string
	var f []Finding
	for _, d := range doc {
		for name, p := range d.Plugins {
			if whatwebSkip[name] || len(name) > 64 {
				continue
			}
			if !seen[name] {
				seen[name] = true
				names = append(names, name)
			}
			for _, v := range p.Version {
				if len(f) >= maxParsedFindings || len(v) > 64 || v == "" {
					continue
				}
				f = append(f, Finding{RuleID: "whatweb-version", Severity: "note", CWE: "CWE-200",
					Message:  "The app's responses reveal " + name + " " + v + "; a visible version helps match known CVEs.",
					Evidence: name + " " + v})
			}
		}
	}
	if len(names) > 0 {
		sort.Strings(names)
		if len(names) > 30 {
			names = append(names[:30], fmt.Sprintf("and %d more", len(names)-30))
		}
		f = append(f, Finding{RuleID: "whatweb-fingerprint", Severity: "note", CWE: "CWE-200",
			Message: "Software WhatWeb recognised in the recorded app.", Evidence: strings.Join(names, ", ")})
	}
	sort.SliceStable(f, func(i, j int) bool { return f[i].Evidence < f[j].Evidence })
	return f
}

// reaCWE maps REA release-exposure check ids to the weakness they show.
var reaCWE = map[string]string{
	"javascript.source_map_sources": "CWE-540", "javascript.source_maps": "CWE-540",
	"electron.run_as_node": "CWE-693", "electron.asar_integrity": "CWE-354", "electron.only_load_from_asar": "CWE-693",
	"electron.node_cli_inspect": "CWE-489", "packaging.extractable_payload": "CWE-540",
	"native.debug_companions": "CWE-215", "native.pdb_path": "CWE-200", "go.build_paths": "CWE-200",
	"rust.dependency_metadata": "CWE-200", "text.credential_markers": "CWE-798",
}

// reREACheck is the shape a REA check id must have (after '.' and '_' become '-') to be used in a rule id.
var reREACheck = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// parseREAExposure reads `rea audit-release-exposure PATH --json` (REA 7.x evidence format 2):
// normalized_result.checks[] with id, status (exposed | not_observed | unknown | not_assessed), severity
// (high | medium | low), observation.samples and remediation. Exposed checks become findings at REA's severity;
// checks REA could not complete become notes, so a quiet result is never read as "all clear" (NIST SI-11).
func parseREAExposure(out []byte) []Finding {
	var doc struct {
		Result struct {
			Checks []struct {
				ID          string `json:"id"`
				Status      string `json:"status"`
				Severity    string `json:"severity"`
				Remediation string `json:"remediation"`
				Observation struct {
					Samples []string `json:"samples"`
				} `json:"observation"`
				Locations []struct {
					Path string `json:"path"`
				} `json:"locations"`
			} `json:"checks"`
		} `json:"normalized_result"`
	}
	if json.Unmarshal(out, &doc) != nil {
		return nil
	}
	var f []Finding
	for _, c := range doc.Result.Checks {
		// SECURITY: REA's check id becomes our rule id only if it is a plain name (CWE-20). An id that is not
		// one is still reported, under a fixed rule id, so a real exposure is never dropped (NIST SI-11).
		rid := strings.NewReplacer(".", "-", "_", "-").Replace(c.ID)
		if len(f) >= maxParsedFindings {
			break
		}
		if !reREACheck.MatchString(rid) {
			rid = "unnamed-check"
		}
		rule := "rea-" + rid
		switch c.Status {
		case "exposed":
			sev := map[string]string{"high": "error", "medium": "warning", "low": "note"}[c.Severity]
			if sev == "" {
				sev = "warning"
			}
			file := ""
			if len(c.Locations) > 0 {
				file = c.Locations[0].Path
			}
			samples := c.Observation.Samples
			if len(samples) > 5 {
				samples = samples[:5]
			}
			f = append(f, Finding{RuleID: rule, Severity: sev, CWE: reaCWE[c.ID], Message: capText(c.Remediation, 400),
				File: file, Evidence: strings.Join(samples, "; "),
				// SECURITY: a credential marker's sample may quote the value; redact.go removes it (CWE-532).
				Secret: c.ID == "text.credential_markers"})
		case "unknown", "not_assessed":
			f = append(f, Finding{RuleID: rule + "-not-assessed", Severity: "note", CWE: reaCWE[c.ID],
				Message: "REA could not complete the " + capText(c.ID, 64) + " check on this target (" + c.Status + ")."})
		}
	}
	return f
}

// hadolintCWE maps Hadolint rules with a clear security meaning to a weakness.
var hadolintCWE = map[string]string{"DL3002": "CWE-250", "DL3004": "CWE-250", "DL3020": "CWE-829",
	"DL3007": "CWE-1357", "DL3006": "CWE-1357", "DL3008": "CWE-1357", "DL3013": "CWE-1357", "DL3016": "CWE-1357",
	"DL3018": "CWE-1357", "DL3028": "CWE-1357", "DL4001": "CWE-1357"}

// parseHadolint reads `hadolint -f json --no-fail FILES`: [{"code","file","line","level","message"}].
func parseHadolint(out []byte) []Finding {
	var doc []struct {
		Code    string `json:"code"`
		File    string `json:"file"`
		Line    int    `json:"line"`
		Level   string `json:"level"`
		Message string `json:"message"`
	}
	if json.Unmarshal(out, &doc) != nil {
		return nil
	}
	var f []Finding
	for _, d := range doc {
		if len(f) >= maxParsedFindings {
			break
		}
		sev := map[string]string{"error": "error", "warning": "warning"}[d.Level]
		if sev == "" {
			sev = "note" // info and style
		}
		f = append(f, Finding{RuleID: "hadolint-" + short(d.Code), Severity: sev, CWE: hadolintCWE[d.Code],
			Message: capText(d.Message, 400), File: d.File, Line: d.Line})
	}
	return f
}
