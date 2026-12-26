package agent

// shortlist.go -- pure per-step tool shortlist and word-overlap scorer for small models
// (moved from package gateway agent_shortlist.go and orchestration_tools.go by ADR-051 R-3,
// PRC-F-28d, 2026-12-25; no behaviour change).
//
// Security: the shortlist changes only what is ADVERTISED; callers still enforce their full
// run policy. Untrusted text only reorders a subset of the run's tools. Work is bounded by
// AgentShortlistWords and AgentShortlistTextBytes (CWE-400, CWE-770).
// Dependencies: standard library only.

import (
	"sort"
	"strings"
)

const (
	// AgentSmallModelB: models below this many billion parameters get a shortlist. Unknown sizes (0) count as
	// large, so nothing changes for a model the gateway cannot size.
	AgentSmallModelB = 8
	// AgentShortlistWords bounds the words kept for ranking.
	AgentShortlistWords = 128
	// AgentShortlistTextBytes bounds the task text read per message.
	AgentShortlistTextBytes = 4000
	// AgentShortlistNote is added to the system note of a run with a shortlist that can ask for more tools.
	AgentShortlistNote = " Only the tools that fit the task best are listed. If none of them fits, call suggest_tools with a short description of what you need."
)

var suggestStop = map[string]bool{
	"the": true, "and": true, "for": true, "with": true, "that": true, "this": true, "from": true, "into": true,
	"you": true, "use": true, "all": true, "any": true, "are": true, "can": true, "not": true, "one": true, "its": true, "has": true,
}

// SuggestWords splits text into lower-case words of 3 or more letters or digits, without common
// filler words, at most 64 of them.
func SuggestWords(s string) []string {
	var out []string
	for _, w := range strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9') }) {
		if len(w) >= 3 && !suggestStop[w] {
			out = append(out, w)
			if len(out) == 64 {
				break
			}
		}
	}
	return out
}

// ToolWordScore scores a tool against wanted words: 3 for a word of its name, 1 for a word of its description,
// each word once. It returns the score and the matched words.
func ToolWordScore(t WorkspaceTool, want []string) (int, []string) {
	nameWords, descWords := map[string]bool{}, map[string]bool{}
	for _, w := range SuggestWords(strings.ReplaceAll(t.Name, "_", " ")) {
		nameWords[w] = true
	}
	for _, w := range SuggestWords(t.Desc) {
		descWords[w] = true
	}
	score := 0
	var matched []string
	seen := map[string]bool{}
	for _, w := range want {
		if seen[w] {
			continue
		}
		seen[w] = true
		switch {
		case nameWords[w]:
			score += 3
		case descWords[w]:
			score++
		default:
			continue
		}
		matched = append(matched, w)
	}
	return score, matched
}

// ToolShortlist picks which of a run's tools to advertise.
type ToolShortlist struct {
	tools []WorkspaceTool // the run's tools, in the run's order
	limit int             // most tools to advertise
	words []string        // ranking words: the task, then the model's suggest_tools requests
	used  map[string]bool // tools the run has called
	pin   map[string]bool // tools always advertised
	last  string          // names advertised at the previous step, joined (to report changes only)
}

// NewToolShortlist initializes a bounded ToolShortlist for tools and task user messages.
// Callers decide when to enable it (limit, model size, and tool count).
func NewToolShortlist(tools []WorkspaceTool, limit int, userTexts []string, finishGuard bool) *ToolShortlist {
	s := &ToolShortlist{tools: tools, limit: limit, used: map[string]bool{}, pin: map[string]bool{}}
	for _, text := range userTexts {
		s.AddWords(text)
	}
	writePinned := false
	for _, t := range tools {
		switch {
		case t.Name == "suggest_tools":
			s.pin[t.Name] = true
		case finishGuard && t.Name == "run_tests":
			s.pin[t.Name] = true
		case finishGuard && t.Name == "replace_in_file":
			// The finish guard asks for a change and a test: keep the small-edit tool and the test tool in view.
			s.pin[t.Name], writePinned = true, true
		}
	}
	if finishGuard && !writePinned {
		for _, t := range tools {
			if t.Write {
				s.pin[t.Name] = true
				break
			}
		}
	}
	return s
}

// AddWords adds the words of text to the ranking words, up to AgentShortlistWords in total.
func (s *ToolShortlist) AddWords(text string) {
	text, _ = CapUTF8(text, AgentShortlistTextBytes)
	for _, w := range SuggestWords(text) {
		if len(s.words) >= AgentShortlistWords {
			return
		}
		s.words = append(s.words, w)
	}
}

// NoteCall records a call the model made: a called tool stays advertised, and the task of a suggest_tools call
// joins the ranking words, so the tools it names appear at the next step.
func (s *ToolShortlist) NoteCall(name string, args map[string]any) {
	if s == nil {
		return
	}
	s.used[name] = true
	if name == "suggest_tools" {
		if task, isStr := args["task"].(string); isStr {
			s.AddWords(task)
		}
	}
}

// Pick returns the tools to advertise now, in the run's order: pinned and used tools first, then the best word
// matches, then the run's own order, until the limit. Pinned and used tools are kept even past the limit.
func (s *ToolShortlist) Pick() []WorkspaceTool {
	keep := map[string]bool{}
	for _, t := range s.tools {
		if s.pin[t.Name] || s.used[t.Name] {
			keep[t.Name] = true
		}
	}
	type scored struct {
		name  string
		score int
		pos   int
	}
	var rest []scored
	for i, t := range s.tools {
		if !keep[t.Name] {
			sc, _ := ToolWordScore(t, s.words)
			rest = append(rest, scored{t.Name, sc, i})
		}
	}
	sort.SliceStable(rest, func(i, j int) bool {
		if rest[i].score != rest[j].score {
			return rest[i].score > rest[j].score
		}
		return rest[i].pos < rest[j].pos
	})
	for _, r := range rest {
		if len(keep) >= s.limit {
			break
		}
		keep[r.name] = true
	}
	out := make([]WorkspaceTool, 0, len(keep))
	for _, t := range s.tools {
		if keep[t.Name] {
			out = append(out, t)
		}
	}
	return out
}

// Pinned reports whether name is always advertised in this shortlist.
func (s *ToolShortlist) Pinned(name string) bool { return s != nil && s.pin[name] }

// WordCount returns the number of ranking words currently retained (bounded by AgentShortlistWords).
func (s *ToolShortlist) WordCount() int {
	if s == nil {
		return 0
	}
	return len(s.words)
}

// Changed reports whether picked differs from the previous step's list, and remembers it.
func (s *ToolShortlist) Changed(picked []WorkspaceTool) bool {
	names := make([]string, len(picked))
	for i, t := range picked {
		names[i] = t.Name
	}
	joined := strings.Join(names, ",")
	if joined == s.last {
		return false
	}
	s.last = joined
	return true
}
