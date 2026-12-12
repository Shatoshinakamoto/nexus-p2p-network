package gateway

// prompt_check.go -- check a lower-tier note against the original prompt (PRC-G-08, R-012, Jidoka).
//
// Purpose: in tiered mode the gateway asks the lower clusters for short notes and gives them to the final node
// (preStages and finalMessages in server.go). The native C++ ladder already checks each rung's response against
// the ORIGINAL prompt and stops when it drifts (PromptVerifier, PRC-D-04). This file is the same heuristic for the
// Go gateway: a note that no longer talks about what the user asked is dropped and the climb stops (Jidoka: stop
// the line when a defect is found), so drifted text never reaches the final model.
//
// Method (deterministic, no model call): the keywords of the user's last message (letters only, 4 or more
// characters, lower case, first maxPromptKeywords distinct) must appear in the note in at least a share that
// rises with the rung (15%, 20%, 25%, then 30%). An empty note fails. A note of more than noteWordsFloor words
// that is more than ten times longer than the prompt is flagged as a hallucination risk. Same thresholds as the
// C++ verifier, so the two ladders agree.
//
// Inputs / trust boundaries: the prompt and the note are untrusted text (the note comes from a contributor node).
// Security controls: CWE-20 (bounded work: the prompt is cut at maxPromptCheckBytes, the note at
// maxNoteCheckBytes, keywords capped), CWE-117 / CWE-532 (nothing of either text is logged), CWE-400. The check
// only removes untrusted content; it never adds any. It is a heuristic, not a proof of truth: a note can pass
// and still be wrong (finalMessages still labels notes untrusted).
//
// Dependencies: Go standard library only.

import (
	"strings"
	"unicode"
)

const (
	maxPromptKeywords   = 64
	maxPromptCheckBytes = 64 << 10
	maxNoteCheckBytes   = 64 << 10
	noteWordsFloor      = 128
)

// promptCheck is the verdict on one note.
type promptCheck struct {
	Consistent bool
	Confidence float64
	Risk       bool // hallucination risk
}

// OK reports whether the note may be used.
func (p promptCheck) OK() bool { return p.Consistent && !p.Risk }

// keywordSet returns up to limit distinct lower-case words of 4 or more letters from s (limit <= 0: no limit).
func keywordSet(s string, limit int) map[string]bool {
	out := map[string]bool{}
	var w []rune
	tooLong := false
	flush := func() {
		if !tooLong && len(w) >= 4 && (limit <= 0 || len(out) < limit) {
			out[string(w)] = true
		}
		w, tooLong = w[:0], false
	}
	for _, r := range s {
		if unicode.IsLetter(r) {
			if len(w) >= 64 {
				tooLong = true // an absurdly long "word" is not a keyword; stop growing memory (CWE-400)
			} else {
				w = append(w, unicode.ToLower(r))
			}
			continue
		}
		flush()
	}
	flush()
	return out
}

// cutUTF8 returns s cut to at most n bytes at a rune boundary.
func cutUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && n < len(s) && (s[n]&0xC0) == 0x80 {
		n--
	}
	return s[:n]
}

// checkNote compares a note with the original prompt. rung is the 0-based position in the climb.
func checkNote(prompt, note string, rung int) promptCheck {
	note = strings.TrimSpace(cutUTF8(note, maxNoteCheckBytes))
	if note == "" {
		return promptCheck{Consistent: false, Confidence: 0, Risk: true}
	}
	prompt = cutUTF8(prompt, maxPromptCheckBytes)
	pk := keywordSet(prompt, maxPromptKeywords)
	if rung < 0 {
		rung = 0
	}
	threshold := 0.15 + 0.05*float64(rung)
	if threshold > 0.30 {
		threshold = 0.30
	}
	res := promptCheck{Consistent: true, Confidence: 1}
	if len(pk) > 0 {
		nk := keywordSet(note, 0)
		hit := 0
		for k := range pk {
			if nk[k] {
				hit++
			}
		}
		res.Confidence = float64(hit) / float64(len(pk))
		res.Consistent = res.Confidence >= threshold
		res.Risk = res.Confidence < threshold*0.5
	}
	nw, pw := len(strings.Fields(note)), len(strings.Fields(prompt))
	if nw > noteWordsFloor && nw > pw*10 {
		res.Risk = true
	}
	return res
}

// originalPrompt is the text of the user's last message in the request as sent by the client (before any
// compression or tier notes). "" when there is none.
func originalPrompt(msgs []Map) string {
	for i := len(msgs) - 1; i >= 0; i-- {
		if msgs[i]["role"] == "user" {
			return contentOf(msgs[i])
		}
	}
	return ""
}
