package lab

// redact.go -- removes secret values and machine paths from findings before anything is written or sent to the
// model (ADR-063; docs/features/offline-security-lab.md, "How it is secure").
//
// Why: external tools put secret values in their own messages (bandit B105 prints "Possible hardcoded password:
// '<the password>'"), the built-in secret rules keep the matching line as evidence, and some tools name files by
// absolute path. The report is stored for the owner and may be shared or pasted into a model, so none of that may
// reach it (CWE-532, CWE-200).
//
// How: one pass over every finding, run by writeReport itself (so every caller, including other lab engines
// that build a Report, gets it) and by Run before model triage:
//  1. A credential finding -- marked Secret by its tool kind or rule, or carrying CWE-798 / CWE-259 / CWE-321 --
//     loses its evidence, and every quoted value in its message becomes '(redacted)'.
//  2. In every finding, values that look like well-known token formats (GitHub, AWS, Slack, Google, OpenAI-style
//     keys, JWTs, PEM private keys) are replaced, wherever they appear (defence in depth for rules we do not know).
//  3. The target's absolute path and the lab's scratch path are cut from messages and evidence.
//
// Security: RE2 regular expressions only (linear time, no ReDoS, CWE-1333); idempotent, so running it twice is
// harmless. It errs towards removing too much: a redacted false positive costs a little context, a leaked secret
// costs a credential rotation.
// Dependencies: Go standard library only.

import (
	"regexp"
	"strings"
)

// redacted replaces a removed value.
const redacted = "(redacted)"

// credentialCWEs mark findings that are about a credential in the code: their values are never kept.
var credentialCWEs = map[string]bool{"CWE-798": true, "CWE-259": true, "CWE-321": true}

// tokenRes match well-known secret formats anywhere in text.
var tokenRes = []*regexp.Regexp{
	regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{30,}`),                                 // GitHub tokens
	regexp.MustCompile(`github_pat_[A-Za-z0-9_]{40,}`),                               // GitHub fine-grained tokens
	regexp.MustCompile(`(?:AKIA|ASIA)[0-9A-Z]{16}`),                                  // AWS access key ids
	regexp.MustCompile(`xox[abprs]-[A-Za-z0-9-]{10,}`),                               // Slack tokens
	regexp.MustCompile(`AIza[0-9A-Za-z_-]{35}`),                                      // Google API keys
	regexp.MustCompile(`sk-(?:[A-Za-z0-9_-]{2,10}-)?[A-Za-z0-9_-]{20,}`),             // OpenAI-style and similar API keys
	regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`), // JSON Web Tokens
	regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[^-]*(?:-----END [A-Z ]*PRIVATE KEY-----)?`),
}

// quotedRe matches a quoted value of 4+ characters in a credential finding's message.
var quotedRe = regexp.MustCompile(`'[^'\n]{4,}'|"[^"\n]{4,}"|` + "`[^`\\n]{4,}`")

// redactFindings applies the rules above in place. scrubPaths are absolute paths to cut from text ("" ignored).
func redactFindings(fs []Finding, scrubPaths ...string) {
	for i := range fs {
		f := &fs[i]
		if credentialCWEs[f.CWE] {
			f.Secret = true
		}
		if f.Secret {
			// SECURITY: a credential finding keeps its location only (CWE-532).
			f.Evidence = ""
			f.Message = quotedRe.ReplaceAllString(f.Message, "'"+redacted+"'")
		}
		f.Message = scrubText(f.Message, scrubPaths)
		f.Evidence = scrubText(f.Evidence, scrubPaths)
	}
}

// scrubText replaces token-shaped values and cuts the given absolute paths.
func scrubText(s string, scrubPaths []string) string {
	if s == "" {
		return s
	}
	for _, re := range tokenRes {
		s = re.ReplaceAllString(s, redacted)
	}
	for _, p := range scrubPaths {
		if p == "" || p == "/" {
			continue
		}
		// SECURITY: no machine paths in the report (CWE-200); the path inside the target stays readable.
		s = strings.ReplaceAll(s, strings.TrimSuffix(p, "/")+"/", "")
		s = strings.ReplaceAll(s, p, ".")
	}
	return s
}
