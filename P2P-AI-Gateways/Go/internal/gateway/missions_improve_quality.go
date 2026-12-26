// missions_improve_quality.go -- Auto Improve backlog quality (EXPERIMENTAL, part of ADR-022).
//
// Purpose: keep the proposal backlog worth reading when a small model runs for many cycles.
//  1. Constrained output: with GATEWAY_AUTO_IMPROVE_FORMAT (default true) the cycle's model call carries the JSON
//     Schema of the answer (improveFormat), so nodes that support the "format" field of run_inference can only
//     answer with valid proposal JSON, with "kind" and "effort" limited to the allowed words.
//  2. Duplicates: a new title that says the same as a known one in other words ("Add rate limiting to the API" /
//     "Rate limit the API") is counted and not stored (similarTitles).
//  3. "Do not propose again": ideas the owner dismissed are named first in the prompt, and a dismissed proposal blocks
//     its near-duplicates for as long as the project exists (proposals are never deleted, only decided).
//
// Inputs / trust boundary: proposal titles are model output that was already cleaned and bounded by parseProposals;
// here they are only compared and listed. Nothing is executed or fetched.
// Security controls:
//   - the schema is a constant of this gateway, inside the node's bound (16 KiB, depth 8), never built from project
//     or request text (CWE-400, CWE-770); the answer is still parsed strictly by parseProposals (CWE-20);
//   - the comparison is linear in the title length (titles are at most 120 characters) and in the number of stored
//     proposals (at most 200 per project), no regular expressions on model text here (CWE-1333, CWE-400);
//   - titles put back into the prompt stay under the SCOPE data header, where the model is told not to follow them
//     (prompt injection, OWASP LLM01), and their number is capped.
//
// Dependencies: standard library only.
package gateway

import "github.com/p2p-network-gpu/p2p-ai-gateway/internal/agent"

// improveFormat is the JSON Schema of an Auto Improve answer: the shape improveSystem asks for and parseProposals
// reads. Only keywords every structured-output grammar handles; counts and lengths are enforced by parseProposals.
var improveFormat = Map{
	"type": "object",
	"properties": Map{
		"proposals": Map{
			"type": "array",
			"items": Map{
				"type": "object",
				"properties": Map{
					"title":     Map{"type": "string"},
					"kind":      Map{"enum": []any{"feature", "route", "integration", "risk", "experiment"}},
					"rationale": Map{"type": "string"},
					"effort":    Map{"enum": []any{"small", "medium", "large"}},
					"steps":     Map{"type": "array", "items": Map{"type": "string"}},
					"sources":   Map{"type": "array", "items": Map{"type": "string"}},
				},
				"required": []any{"title", "kind", "rationale", "effort"},
			},
		},
	},
	"required": []any{"proposals"},
}

const (
	// rejectedInPrompt and knownInPrompt cap the titles listed back to the model (newest first).
	rejectedInPrompt = agent.RejectedInPrompt
	knownInPrompt    = agent.KnownInPrompt
)

func titleWords(title string) map[string]bool { return agent.TitleWords(title) }
func similarTitles(a, b map[string]bool) bool { return agent.SimilarTitles(a, b) }
func similarToAny(w map[string]bool, known []map[string]bool) bool {
	return agent.SimilarToAny(w, known)
}

// knownIdeas splits a project's proposals into the titles the owner dismissed and all other titles, newest first and
// capped, for the cycle prompt. The caller holds the mission store lock.
func knownIdeas(list []*proposal) (rejected, others []string) {
	for i := len(list) - 1; i >= 0; i-- {
		p := list[i]
		switch {
		case p.State == propDismissed && len(rejected) < rejectedInPrompt:
			rejected = append(rejected, p.Title)
		case p.State != propDismissed && len(others) < knownInPrompt:
			others = append(others, p.Title)
		}
	}
	return rejected, others
}
