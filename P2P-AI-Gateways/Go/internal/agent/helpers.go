package agent

// helpers.go -- small shared pieces the agent helpers need (moved from package gateway by ADR-051 R-3 step 6, 2026-12-12; no
// behaviour change; package gateway keeps forwarders so a limit has one definition).
// Security: ToolNameRe/SafeField keep model-chosen names out of logs and messages (CWE-117, CWE-20); CapUTF8 cuts on a rune
// boundary so a bound never produces invalid UTF-8; the limits are CWE-770 bounds.
// Dependencies: standard library only.

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// ToolNameRe is the allow-list for tool names.
var ToolNameRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// MaxCallsPerStep bounds the tool calls read from one model answer (CWE-770).
const MaxCallsPerStep = 8

// MaxToolArgBytes caps the encoded arguments of one call (a 1 MiB write_file fits).
const MaxToolArgBytes = 2 << 20

// SafeField returns s when it is a tool-name-shaped value of at most 64 bytes, else "?" (safe to log or echo).
func SafeField(s string) string {
	if len(s) > 64 || !ToolNameRe.MatchString(strings.ToLower(s)) {
		return "?"
	}
	return s
}

// CapUTF8 cuts s to at most n bytes on a rune boundary; the bool says whether it was cut.
func CapUTF8(s string, n int) (string, bool) {
	if len(s) <= n {
		return s, false
	}
	cut := n
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut], true
}
