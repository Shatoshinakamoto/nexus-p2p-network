package agent

// clean_text.go -- control-character stripping and rune-bounded text sanitization
// (moved from package gateway missions.go by ADR-051 R-3, PRC-F-28d, 2026-12-25; no behaviour change).
//
// Security controls: removes control/format characters and collapses whitespace (CWE-117), drops invalid
// UTF-8, and caps output in runes (CWE-400).
// Dependencies: standard library only.

import (
	"strings"
	"unicode"
)

// CleanText removes control characters and collapses white space (CWE-117), drops invalid
// UTF-8, and caps the length in runes. It does not try to remove markup: the text is only ever
// rendered as text.
func CleanText(s string, max int) string {
	s = strings.ToValidUTF8(s, "")
	var b strings.Builder
	space, n := false, 0
	for _, r := range s {
		switch {
		case unicode.IsSpace(r):
			space = true
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
		default:
			if space && n > 0 {
				b.WriteByte(' ')
				n++
			}
			space = false
			if n >= max {
				return b.String()
			}
			b.WriteRune(r)
			n++
		}
	}
	return b.String()
}
