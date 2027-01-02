// irreversible.go -- ENW-12 "irreversible never remote" check for the skills segment of a nexus-embodb-pack-v1 pack
// (row ENW-12 of docs/roadmap/EMBODIED-NETWORK-PLAN.md).
//
// A commons skill is replayed automatically by other people's agents. It must never contain a step that pays,
// sends, publishes, deletes or changes credentials. Skill steps carry an action {kind, target}; the target is an
// accessibility selector such as `menuitem:File/button:Send`. IrreversibleSkills reads the last element's visible
// name (lastElement) and refuses the skill when a word of it is on a fixed list. nexus-database applies the same rule
// to packs and screen maps (crates/nxdb/src/body_pack.rs); both sides are tested with one list of targets
// (testdata/enw12-irreversible-vectors.json).
//
// Inputs / trust boundary: the skills segment text is untrusted (it already passed Parse, so its bytes match the
// signed digest, but the publisher may be anyone). Output: names of offending skills, or an error for a segment that
// is not the expected JSON shape.
//
// Security: deny list of irreversible verbs in English (OWASP LLM06, ENW-12); fail closed on an unreadable segment
// (CWE-20, CWE-636) and on one that another program could read differently (strictKeys, CWE-436); bounded work (segment
// already capped by Parse, at most 4,096 skills and 512 steps each read, and a target is read once however it is built,
// CWE-407).
// Known limit: labels in other languages or icon-only buttons are not caught here; nexus importers still classify
// every step's reversibility from the saga journal before an executor runs it, and remote hands refuse
// irreversible steps whatever a skill says (embodiedscope).
//
// Dependencies: Go standard library only.
package embodiedpack

import (
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// IrreversibleWords are the verbs a commons skill step may not target. Lower case, whole words or phrases. Common
// menu words that are harmless on their own (Notepad's "Format" menu, "Sort order") are listed only as phrases.
var IrreversibleWords = []string{
	"send", "pay", "payment", "purchase", "buy", "checkout", "place order", "donate", "transfer", "withdraw",
	"publish", "post", "tweet", "share", "submit",
	"delete", "erase", "wipe", "remove", "uninstall", "format disk", "format drive", "empty trash", "empty recycle bin",
	"password", "passcode", "credentials", "2fa", "mfa", "unsubscribe", "close account", "deactivate",
}

var labelWord = regexp.MustCompile(`[a-z0-9]+`)

// ErrSkills is returned for a skills segment that is not the nexus-embodb shape.
var ErrSkills = errors.New("bad_skills_segment")

// IrreversibleSkills returns the names of skills in a skills segment that have a step whose target names an
// irreversible action. An empty result means none was found by this check. ErrSkills: the segment is not the expected JSON,
// or repeats a key or spells one with other letters than the plain lower-case ones of the format.
func IrreversibleSkills(segment string) ([]string, error) {
	var seg struct {
		Skills []struct {
			Skill struct {
				Name  string `json:"name"`
				Steps []struct {
					Action struct {
						Kind   string `json:"kind"`
						Target string `json:"target"`
					} `json:"action"`
				} `json:"steps"`
			} `json:"skill"`
		} `json:"skills"`
	}
	// SECURITY: the segment is passed on as it is, so this check and whoever imports the skills must read the same steps in
	// it. A key that they could take in different ways makes the segment unreadable (CWE-436).
	if strictKeys(segment) != nil {
		return nil, ErrSkills
	}
	if err := json.Unmarshal([]byte(segment), &seg); err != nil || len(seg.Skills) > 4096 {
		return nil, ErrSkills
	}
	var out []string
	for _, s := range seg.Skills {
		if len(s.Skill.Steps) > 512 {
			return nil, ErrSkills
		}
		for _, st := range s.Skill.Steps {
			if targetIrreversible(st.Action.Target) {
				out = append(out, s.Skill.Name)
				break
			}
		}
	}
	return out, nil
}

// lastElement returns the last element of a selector (`role:Name/role:Name`): from the last "/" after which a role begins
// to the end. A selector in which no "/" is followed by a role is returned whole.
//
// Security: a visible name may hold a "/" itself, so a "/" alone does not end an element. Reading too little of a name
// would let a step through that the commons promises to refuse (OWASP LLM06).
func lastElement(target string) string {
	for i := len(target) - 1; i >= 0; i-- {
		if target[i] == '/' && beginsWithRole(target[i+1:]) {
			return target[i+1:]
		}
	}
	return target
}

// beginsWithRole reports whether s starts like a selector element: one word of ASCII letters, "_" or "-", then ":" and,
// without a space, the name. A time of day or a word with ": " behind it is part of a name.
//
// It stops at the first byte that cannot belong to a role, and "/" is one, so lastElement reads every byte of a target at
// most twice (CWE-407).
func beginsWithRole(s string) bool {
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == ':':
			next, _ := utf8.DecodeRuneInString(s[i+1:])
			return i > 0 && !unicode.IsSpace(next)
		case !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || c == '_' || c == '-'):
			return false
		}
	}
	return false
}

// targetIrreversible reads the visible name of the last selector element (lastElement) and matches it against
// IrreversibleWords as whole words (so "Sender" or "Postcode" do not match "send" or "post"). At most 32 words are read.
func targetIrreversible(target string) bool {
	last := lastElement(target)
	if i := strings.Index(last, ":"); i >= 0 {
		last = last[i+1:]
	}
	// "İ" becomes "i" and a combining dot, as in Rust; Go alone would join the "i" to the next letters, and both sides must
	// see the same words.
	name := strings.ToLower(strings.ReplaceAll(last, "\u0130", "i\u0307"))
	words := labelWord.FindAllString(name, 32)
	joined := " " + strings.Join(words, " ") + " "
	for _, w := range IrreversibleWords {
		if strings.Contains(joined, " "+w+" ") {
			return true
		}
	}
	return false
}
