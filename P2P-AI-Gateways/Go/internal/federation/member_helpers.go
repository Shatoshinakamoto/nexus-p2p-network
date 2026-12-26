// member_helpers.go: pure protocol transcript and answer-shaping helpers for federation members
// (PRC-F-28d, extracted from internal/gateway/federation_member.go).
//
// Security controls:
//   - NIST SP 800-57: AuthBytes binds the federation domain tag, both nonces, and the hub id.
//   - CWE-345 / CWE-770: FormatAnswer keeps only assistant text, an allow-listed done reason, and
//     caller-supplied token counts, truncating on a valid UTF-8 boundary at maxAnswerBytes.
//
// Dependencies: Go standard library only.
package federation

import (
	"strings"
	"unicode/utf8"
)

// AuthBytes is the transcript a member signs in auth: tag || client nonce || server nonce || hub id.
func AuthBytes(tag, cn, sn []byte, hubID string) []byte {
	out := append(append([]byte{}, tag...), cn...)
	out = append(out, sn...)
	return append(out, hubID...)
}

// FormatAnswer converts an untrusted node result into the bounded member reply sent to a hub.
func FormatAnswer(res map[string]any, model string, promptTokens, completionTokens, maxAnswerBytes int) map[string]any {
	msg, _ := res["message"].(map[string]any)
	content, _ := msg["content"].(string)
	reason, _ := res["done_reason"].(string)
	if reason != "length" {
		reason = "stop"
	}
	truncated := false
	if maxAnswerBytes > 0 && len(content) > maxAnswerBytes {
		content, truncated, reason = strings.ToValidUTF8(content[:maxAnswerBytes], ""), true, "length"
	}
	if !utf8.ValidString(content) {
		content = strings.ToValidUTF8(content, "\uFFFD")
	}
	return map[string]any{
		"model":       model,
		"message":     map[string]any{"role": "assistant", "content": content},
		"done_reason": reason,
		"truncated":   truncated,
		"usage":       map[string]any{"prompt_tokens": promptTokens, "completion_tokens": completionTokens},
	}
}
