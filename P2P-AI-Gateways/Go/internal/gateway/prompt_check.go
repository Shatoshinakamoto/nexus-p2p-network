package gateway

// prompt_check.go -- check a lower-tier note against the original prompt (PRC-G-08, PRC-H-05, R-012, Jidoka).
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
	// contentWordsFloor: prompts shorter than this (in words) get the full content-word requirement.
	contentWordsFloor = 12
	// contentWordRatio: a note must carry at least this fraction of the prompt's content words.
	contentWordRatio = 0.8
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
		// PRC-H-05: the keyword set alone can be passed by boilerplate words, so also require coverage of
		// the prompt's content words when the prompt has a real ask (see the constants above). A prompt
		// that is too short for the coverage check returns -1 and the keyword rule decides alone.
		if cov := contentCoverage(prompt, note); cov >= 0 && cov < contentWordRatio {
			res.Consistent = false
			res.Risk = true
		}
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

// stopWords is a small closed list of English function words. It is not a full stemmer: it only removes
// words that carry no ask on their own, so the coverage check does not demand that a note repeat every
// article and conjunction. SECURITY: the list is closed and small; a new word can only make the check
// stricter (a content word is missed and the note is refused), never looser.
var stopWords = map[string]bool{
	"about": true, "above": true, "after": true, "again": true, "against": true, "all": true,
	"also": true, "and": true, "any": true, "are": true, "as": true, "at": true, "be": true,
	"because": true, "been": true, "before": true, "being": true, "below": true, "between": true,
	"both": true, "but": true, "by": true, "can": true, "could": true, "did": true, "do": true,
	"does": true, "doing": true, "down": true, "during": true, "each": true, "few": true,
	"for": true, "from": true, "further": true, "had": true, "has": true, "have": true,
	"having": true, "he": true, "her": true, "here": true, "hers": true, "herself": true,
	"him": true, "himself": true, "his": true, "how": true, "i": true, "if": true, "in": true,
	"into": true, "is": true, "it": true, "its": true, "itself": true, "just": true, "me": true,
	"more": true, "most": true, "my": true, "myself": true, "no": true, "nor": true, "not": true,
	"now": true, "of": true, "off": true, "on": true, "once": true, "only": true, "or": true,
	"other": true, "our": true, "ours": true, "ourselves": true, "out": true, "over": true,
	"own": true, "same": true, "she": true, "should": true, "so": true, "some": true,
	"such": true, "than": true, "that": true, "the": true, "their": true, "theirs": true,
	"them": true, "themselves": true, "then": true, "there": true, "these": true, "they": true,
	"this": true, "those": true, "through": true, "to": true, "too": true, "under": true,
	"until": true, "up": true, "very": true, "was": true, "we": true, "were": true,
	"what": true, "when": true, "where": true, "which": true, "while": true, "who": true,
	"whom": true, "why": true, "will": true, "with": true, "would": true, "you": true,
	"your": true, "yours": true, "yourself": true, "yourselves": true,
}

// contentCoverage returns the fraction of the prompt's content words (the keyword set minus stop words)
// that appear in the note, or -1 when the check does not apply: the prompt carries fewer than
// contentWordsFloor content words, so it is a short ask and the keyword rule decides alone.
// 1.0 means every content word is present.
func contentCoverage(prompt, note string) float64 {
	cut := cutUTF8(prompt, maxPromptCheckBytes)
	pk := keywordSet(cut, 0)
	content := make(map[string]bool, len(pk))
	for w := range pk {
		if !stopWords[w] {
			content[w] = true
		}
	}
	if len(content) < contentWordsFloor {
		return -1
	}
	nk := keywordSet(note, 0)
	hit := 0
	for w := range content {
		if nk[w] {
			hit++
		}
	}
	return float64(hit) / float64(len(content))
}

// originalPrompt is the text of the user's last message in the request as sent by the client (before any
// compression or tier notes). "" when there is none.
