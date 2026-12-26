package federation

import (
	"strings"
	"testing"
)

func TestHubHelpers(t *testing.T) {
	if got := HubEntryName("0123456789abcdef", "public"); got != "fed-0123456789ab-public" {
		t.Fatalf("HubEntryName=%q", got)
	}
	if HubCode(map[string]any{"code": "ok_1"}, "code") != "ok_1" ||
		HubCode(map[string]any{"code": "BAD!\n"}, "code") != "" {
		t.Fatal("HubCode mismatch")
	}
	if HubFieldName("label") != "label" || HubFieldName(strings.Repeat("x", 33)) != "(invalid)" || HubFieldName("bad\n") != "(invalid)" {
		t.Fatal("HubFieldName mismatch")
	}
	ans, ok := ParseHubAnswer(map[string]any{
		"message":     map[string]any{"role": "assistant", "content": "hi"},
		"done_reason": "stop",
		"usage":       map[string]any{"prompt_tokens": float64(500), "completion_tokens": float64(99)},
	}, 10, map[string]any{"num_predict": float64(16)}, 1024)
	if !ok || ans.Content != "hi" || ans.Prompt != 74 || ans.Completion != 16 {
		t.Fatalf("unexpected HubAns: %+v ok=%v", ans, ok)
	}
	if _, ok := ParseHubAnswer(map[string]any{
		"message":     map[string]any{"role": "user", "content": "hi"},
		"done_reason": "stop",
		"usage":       map[string]any{"prompt_tokens": float64(1), "completion_tokens": float64(1)},
	}, 10, nil, 1024); ok {
		t.Fatal("non-assistant role must be rejected")
	}
}
