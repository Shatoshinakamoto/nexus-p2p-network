package agent

import "testing"

func TestAllowedRunBodyKey(t *testing.T) {
	if !AllowedRunBodyKey("project_id") || !AllowedRunBodyKey("tool_shares") {
		t.Fatalf("expected known keys to be accepted")
	}
	for _, bad := range []string{"", "__proto__", "admin", "command", "env"} {
		if AllowedRunBodyKey(bad) {
			t.Fatalf("unexpectedly accepted unknown key %q", bad)
		}
	}
}

func TestParseEventCursor(t *testing.T) {
	if n, ok := ParseEventCursor("", "", 100); !ok || n != 0 {
		t.Fatalf("empty cursor expected (0,true), got (%d,%v)", n, ok)
	}
	if n, ok := ParseEventCursor("12", "5", 100); !ok || n != 12 {
		t.Fatalf("Last-Event-ID must take precedence, got (%d,%v)", n, ok)
	}
	if n, ok := ParseEventCursor("", "100", 100); !ok || n != 100 {
		t.Fatalf("boundary cursor expected (100,true), got (%d,%v)", n, ok)
	}
	for _, bad := range []string{"-1", "101", "abc", "1e2", " 3"} {
		if _, ok := ParseEventCursor(bad, "", 100); ok {
			t.Fatalf("cursor %q must fail closed", bad)
		}
	}
}
