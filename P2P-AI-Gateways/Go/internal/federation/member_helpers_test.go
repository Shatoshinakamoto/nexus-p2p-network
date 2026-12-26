package federation

import (
	"bytes"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestMemberAuthBytes(t *testing.T) {
	got := AuthBytes([]byte("TAG"), []byte{1, 2}, []byte{3, 4}, "hub-a")
	want := []byte("TAG\x01\x02\x03\x04hub-a")
	if !bytes.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestFormatAnswerBoundsAndUTF8(t *testing.T) {
	long := strings.Repeat("é", 10) // 20 bytes
	got := FormatAnswer(map[string]any{
		"message":     map[string]any{"content": long},
		"done_reason": "evil",
	}, "m1", 5, 7, 5)
	msg := got["message"].(map[string]any)
	content := msg["content"].(string)
	if !utf8.ValidString(content) || len(content) > 5 {
		t.Fatalf("bad truncated content: %q (len %d)", content, len(content))
	}
	if got["truncated"] != true || got["done_reason"] != "length" {
		t.Fatalf("unexpected metadata: %v", got)
	}
	clean := FormatAnswer(map[string]any{
		"message":     map[string]any{"content": "ok\xff"},
		"done_reason": "stop",
	}, "m1", 2, 1, 100)
	if clean["truncated"] != false || !utf8.ValidString(clean["message"].(map[string]any)["content"].(string)) {
		t.Fatalf("invalid UTF-8 was not sanitized: %v", clean)
	}
}
