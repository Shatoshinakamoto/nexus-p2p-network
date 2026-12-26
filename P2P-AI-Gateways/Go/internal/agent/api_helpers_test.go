package agent

import "testing"

func TestWholeInAndOSBaseline(t *testing.T) {
	if n, ok := WholeIn(map[string]any{}, "steps", 1, 10, 5); !ok || n != 5 {
		t.Fatalf("default WholeIn failed: %d %v", n, ok)
	}
	if n, ok := WholeIn(map[string]any{"steps": float64(7)}, "steps", 1, 10, 5); !ok || n != 7 {
		t.Fatalf("valid WholeIn failed: %d %v", n, ok)
	}
	for _, bad := range []any{float64(0), float64(11), float64(2.5), "5"} {
		if _, ok := WholeIn(map[string]any{"steps": bad}, "steps", 1, 10, 5); ok {
			t.Fatalf("bad WholeIn accepted: %v", bad)
		}
	}
	if OSBaseline("linux", "macos", "linux") != nil {
		t.Fatal("linux must return nil baseline")
	}
	b := OSBaseline("macos", "macos", "linux")
	if b["tested_on"] != "linux" || b["requested_os_tested"] != false {
		t.Fatalf("unexpected macos baseline: %+v", b)
	}
}

func TestValidateMessages(t *testing.T) {
	msgs, errStr := ValidateMessages([]any{
		map[string]any{"role": "system", "content": "hi"},
		map[string]any{"role": "user", "content": "go"},
	}, 10, 1024)
	if errStr != "" || len(msgs) != 2 {
		t.Fatalf("valid messages rejected: %+v %q", msgs, errStr)
	}
	for _, bad := range []any{
		[]any{},
		[]any{map[string]any{"role": "system", "content": "no user"}},
		[]any{map[string]any{"role": "user", "content": "x", "extra": true}},
		[]any{map[string]any{"role": "tool", "content": "x"}},
	} {
		if _, errStr := ValidateMessages(bad, 10, 1024); errStr == "" {
			t.Fatalf("bad messages accepted: %+v", bad)
		}
	}
}
