package agent

import (
	"regexp"
	"strings"
	"testing"
)

func TestCondenseMsgs(t *testing.T) {
	big := strings.Repeat("x", 600)
	msgs := []map[string]any{
		{"role": "tool", "content": big},
		{"role": "tool", "content": big},
		{"role": "tool", "content": big},
		{"role": "tool", "content": big},
	}
	folded := CondenseMsgs(msgs, 1000, 2)
	if folded != 2 {
		t.Fatalf("folded = %d, want 2", folded)
	}
	if !strings.HasPrefix(msgs[0]["content"].(string), "[folded") || !strings.HasPrefix(msgs[1]["content"].(string), "[folded") {
		t.Fatal("oldest tool results were not folded")
	}
	if msgs[2]["content"].(string) != big || msgs[3]["content"].(string) != big {
		t.Fatal("newest keepResults tool results should remain intact")
	}
}

func TestParseCallValidation(t *testing.T) {
	re := regexp.MustCompile(`^[a-z_]{1,32}$`)
	ok := ParseCall(map[string]any{
		"function": map[string]any{"name": "read_file", "arguments": `{"path":"a.go"}`},
	}, re, 1024)
	if ok.Name != "read_file" || ok.Args["path"] != "a.go" {
		t.Fatalf("valid call failed: %+v", ok)
	}
	bad := ParseCall(map[string]any{
		"function": map[string]any{"name": "../evil", "arguments": `{"x":"` + strings.Repeat("a", 200) + `"}`},
	}, re, 32)
	if bad.Name != "invalid" || bad.Args != nil {
		t.Fatalf("hostile call should be rejected: %+v", bad)
	}
}
