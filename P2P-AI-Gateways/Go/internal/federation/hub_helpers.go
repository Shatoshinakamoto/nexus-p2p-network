package federation

// hub_helpers.go -- pure federation hub regexes, field sanitization, registry entry naming, and
// member answer validation (moved from package gateway federation_hub.go by ADR-051 R-3,
// PRC-F-28d, 2026-12-25; no behaviour change).
//
// Dependencies: standard library only.

import (
	"math"
	"regexp"
	"unicode/utf8"
)

var (
	// HubLabelRe validates an admin label for a token or member: short and printable (CWE-117).
	HubLabelRe = regexp.MustCompile(`^[A-Za-z0-9 ._:@-]{0,64}$`)
	// HubSoftwareRe validates the member's software string from hello.
	HubSoftwareRe = regexp.MustCompile(`^[A-Za-z0-9._:/+-]{1,64}$`)
	// HubTokenIDRe validates an enrollment token id ("t" + 12 hex).
	HubTokenIDRe = regexp.MustCompile(`^t[0-9a-f]{12}$`)
	// HubCodeRe validates an error code a member reports; anything else is logged as "error".
	HubCodeRe = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)
	// HubMemberPathRe and HubTokenPathRe match the admin DELETE paths.
	HubMemberPathRe = regexp.MustCompile(`^/v1/admin/federation/members/([0-9a-f]{40})$`)
	HubTokenPathRe  = regexp.MustCompile(`^/v1/admin/federation/tokens/(t[0-9a-f]{12})$`)
)

// HubEntryName builds the registry name of a federation member entry.
func HubEntryName(mid, trust string) string { return "fed-" + mid[:12] + "-" + trust }

// HubCode returns m[k] when it is a short code-like string matching HubCodeRe, else "".
func HubCode(m map[string]any, k string) string {
	s, _ := m[k].(string)
	if !HubCodeRe.MatchString(s) {
		return ""
	}
	return s
}

// HubFieldName returns a short, printable version of a client-supplied field name for an error.
func HubFieldName(k string) string {
	if len(k) > 32 || !HubLabelRe.MatchString(k) {
		return "(invalid)"
	}
	return k
}

// HubAns is a validated member answer.
type HubAns struct {
	Content            string
	Reason             string
	Prompt, Completion int
}

// ParseHubAnswer rebuilds a member's fed_infer result from allow-listed fields, capping prompt
// tokens at promptLen+64 and completion tokens at opts["num_predict"] when positive (CWE-20,
// CWE-345).
func ParseHubAnswer(v any, promptLen int, opts map[string]any, maxAnswerBytes int) (HubAns, bool) {
	r, okR := v.(map[string]any)
	msg, okM := r["message"].(map[string]any)
	content, okC := msg["content"].(string)
	role, _ := msg["role"].(string)
	usage, okU := r["usage"].(map[string]any)
	if !okR || !okM || !okC || role != "assistant" || !okU || len(content) > maxAnswerBytes || !utf8.ValidString(content) {
		return HubAns{}, false
	}
	reason, _ := r["done_reason"].(string)
	if reason != "stop" && reason != "length" {
		return HubAns{}, false
	}
	count := func(x any) (int, bool) {
		f, ok := x.(float64)
		return int(f), ok && f >= 0 && f <= 1e9 && f == math.Trunc(f)
	}
	p, okP := count(usage["prompt_tokens"])
	k, okK := count(usage["completion_tokens"])
	if !okP || !okK {
		return HubAns{}, false
	}
	p = min(p, promptLen+64)
	if np, ok := opts["num_predict"].(float64); ok && np > 0 {
		k = min(k, int(np))
	}
	return HubAns{Content: content, Reason: reason, Prompt: p, Completion: k}, true
}
