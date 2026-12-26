// improve_quality.go — ADR-051 R-3 leaf: title normalization and duplicate-idea detection for Auto Improve.
//
// Security controls:
//   - CWE-400 / CWE-1333: linear-time comparisons with no regexes on model output text.
//
// Dependencies: Go standard library only.
package agent

import (
	"strings"
	"unicode"
)

const (
	// RejectedInPrompt and KnownInPrompt cap the titles listed back to the model (newest first).
	RejectedInPrompt = 20
	KnownInPrompt    = 40
	// SimilarMin is the share of words two titles must have in common (Jaccard) to count as the same idea.
	// 0.75 keeps "Add unit tests for the parser" and "Add unit tests for the lexer" apart (3 of 5 words).
	SimilarMin = 0.75
)

// titleStop are words that carry no meaning in a short title.
var titleStop = map[string]bool{"a": true, "an": true, "the": true, "to": true, "for": true, "of": true, "and": true,
	"in": true, "on": true, "with": true, "into": true, "from": true, "by": true, "its": true, "our": true, "new": true}

// TitleWords returns the set of meaningful words of a title: lower-cased letter and digit runs, without stop words,
// with a light stem (a trailing "ing", "ed", "es" or "s" is removed when at least three characters stay), so
// "limiting" and "limits" both count as "limit".
func TitleWords(title string) map[string]bool {
	out := map[string]bool{}
	for _, w := range strings.FieldsFunc(strings.ToLower(title), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }) {
		if titleStop[w] {
			continue
		}
		for _, suf := range []string{"ing", "ed", "es", "s"} {
			if strings.HasSuffix(w, suf) && len(w)-len(suf) >= 3 {
				w = w[:len(w)-len(suf)]
				break
			}
		}
		out[w] = true
	}
	return out
}

// SimilarTitles reports whether two word sets name the same idea: at least two shared words and a Jaccard
// similarity of SimilarMin or more. Titles with fewer than two meaningful words are only equal when identical.
func SimilarTitles(a, b map[string]bool) bool {
	if len(a) < 2 || len(b) < 2 {
		return false
	}
	shared := 0
	for w := range a {
		if b[w] {
			shared++
		}
	}
	union := len(a) + len(b) - shared
	return shared >= 2 && float64(shared) >= SimilarMin*float64(union)
}

// SimilarToAny reports whether w is similar to one of the known word sets.
func SimilarToAny(w map[string]bool, known []map[string]bool) bool {
	for _, k := range known {
		if SimilarTitles(w, k) {
			return true
		}
	}
	return false
}
