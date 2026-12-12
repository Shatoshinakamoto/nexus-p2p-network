// irreversible.go -- ENW-12 "irreversible never remote" check for the skills segment of a nexus-embodb-pack-v1 pack
// (row ENW-12 of docs/roadmap/EMBODIED-NETWORK-PLAN.md).
//
// A commons skill is replayed automatically by other people's agents. It must never contain a step that pays,
// sends, publishes, deletes or changes credentials. Skill steps carry an action {kind, target}; the target is an
// accessibility selector such as `menuitem:File/button:Send`. IrreversibleSkills reads the last element's visible
// name and refuses the skill when a word of it is on a fixed list.
//
// Inputs / trust boundary: the skills segment text is untrusted (it already passed Parse, so its bytes match the
// signed digest, but the publisher may be anyone). Output: names of offending skills, or an error for a segment that
// is not the expected JSON shape.
//
// Security: deny list of irreversible verbs in English (OWASP LLM06, ENW-12); fail closed on an unreadable segment
// (CWE-20, CWE-636); bounded work (segment already capped by Parse, at most 4,096 skills and 512 steps each read).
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
// irreversible action. An empty result means none was found by this check.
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

// targetIrreversible reads the visible name of the last selector element (`role:Name`) and matches it against
// IrreversibleWords as whole words (so "Sender" or "Postcode" do not match "send" or "post").
func targetIrreversible(target string) bool {
	last := target
	if i := strings.LastIndex(target, "/"); i >= 0 {
		last = target[i+1:]
	}
	if i := strings.Index(last, ":"); i >= 0 {
		last = last[i+1:]
	}
	words := labelWord.FindAllString(strings.ToLower(last), 32)
	joined := " " + strings.Join(words, " ") + " "
	for _, w := range IrreversibleWords {
		if strings.Contains(joined, " "+w+" ") {
			return true
		}
	}
	return false
}
