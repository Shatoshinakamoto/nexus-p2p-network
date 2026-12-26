package federation

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadSecretFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "secret")
	if err := os.WriteFile(p, []byte("  tok_abc \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadSecretFile(p, "test token", 4096)
	if err != nil || got != "tok_abc" {
		t.Fatalf("unexpected result: %q %v", got, err)
	}
	big := filepath.Join(dir, "big")
	if err := os.WriteFile(big, []byte(strings.Repeat("x", 10)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSecretFile(big, "test token", 8); err == nil {
		t.Fatal("expected oversized secret rejected")
	}
}

func TestParseFedMessagesAndOptions(t *testing.T) {
	msgs, code, _ := ParseFedMessages([]any{
		map[string]any{"role": "user", "content": "hi"},
	}, 2, 10)
	if code != "" || len(msgs) != 1 || msgs[0]["content"] != "hi" {
		t.Fatalf("unexpected msgs: %+v code=%q", msgs, code)
	}
	if _, code, _ := ParseFedMessages([]any{
		map[string]any{"role": "tool", "content": "hi"},
	}, 2, 10); code != "invalid_request" {
		t.Fatalf("expected invalid_request for bad role, got %q", code)
	}
	if _, code, _ := ParseFedMessages([]any{
		map[string]any{"role": "user", "content": "01234567890"},
	}, 2, 10); code != "too_large" {
		t.Fatalf("expected too_large, got %q", code)
	}
	opts, code, _ := FilterFedOptions(map[string]any{"temperature": 0.2}, []string{"temperature"})
	if code != "" || opts["temperature"] != 0.2 {
		t.Fatalf("unexpected opts: %+v %q", opts, code)
	}
	if _, code, _ := FilterFedOptions(map[string]any{"bad": true}, []string{"temperature"}); code != "invalid_request" {
		t.Fatalf("expected invalid_request for unknown option, got %q", code)
	}
}

func TestWholeInRangeAndAllowedKeys(t *testing.T) {
	if f, ok := WholeInRange(float64(7), 10); !ok || f != 7 {
		t.Fatalf("expected 7 ok, got %v %v", f, ok)
	}
	for _, bad := range []any{float64(-1), float64(11), float64(1.5), "7"} {
		if _, ok := WholeInRange(bad, 10); ok {
			t.Fatalf("expected %#v rejected", bad)
		}
	}
	if !HasOnlyAllowedKeys(map[string]any{"a": 1}, map[string]bool{"a": true, "b": true}) {
		t.Fatal("expected allowed keys accepted")
	}
	if HasOnlyAllowedKeys(map[string]any{"a": 1, "c": 2}, map[string]bool{"a": true}) {
		t.Fatal("expected unknown key rejected")
	}
}
