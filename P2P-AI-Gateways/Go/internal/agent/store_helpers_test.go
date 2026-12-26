package agent

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestStoreHelpersStatesAndOwnership(t *testing.T) {
	for _, s := range []string{RunCompleted, RunFailed, RunCancelled} {
		if !IsTerminalState(s) {
			t.Fatalf("expected terminal state %q", s)
		}
	}
	for _, s := range []string{RunQueued, RunRunning, ""} {
		if IsTerminalState(s) {
			t.Fatalf("unexpected terminal state %q", s)
		}
	}
	if !IsTerminalEvent("run.completed") || !IsTerminalEvent("run.failed") || !IsTerminalEvent("run.cancelled") {
		t.Fatal("terminal events not recognized")
	}
	if IsTerminalEvent("tool.started") {
		t.Fatal("tool.started must not be terminal")
	}
	if !OwnerOK("k1", "user", "k1") || !OwnerOK("k2", "admin", "k1") || OwnerOK("k2", "user", "k1") {
		t.Fatal("OwnerOK mismatch")
	}
	if IntOf(3) != 3 || IntOf("3") != 0 || IntOf(nil) != 0 {
		t.Fatal("IntOf mismatch")
	}
}

func TestWholeEventLines(t *testing.T) {
	whole, count := WholeEventLines([]byte("a\nb\npartial"))
	if whole != 4 || count != 2 {
		t.Fatalf("got whole=%d count=%d, want 4, 2", whole, count)
	}
	whole, count = WholeEventLines([]byte("no-newline"))
	if whole != 0 || count != 0 {
		t.Fatalf("got whole=%d count=%d, want 0, 0", whole, count)
	}
	whole, count = WholeEventLines([]byte("one\n"))
	if whole != 4 || count != 1 {
		t.Fatalf("got whole=%d count=%d, want 4, 1", whole, count)
	}
}

func TestEncodeEvent(t *testing.T) {
	if _, ok := EncodeEvent("run_0", 1, 100, "not.allowed", "", "m", nil, 1024); ok {
		t.Fatal("unknown event type must be rejected")
	}
	line, ok := EncodeEvent("run_0", 2, 1234, "run.created", "job1", "m", nil, 1024)
	if !ok {
		t.Fatal("valid event rejected")
	}
	var ev Event
	if err := json.Unmarshal(line, &ev); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if ev.EventID != "run_0-2" || ev.Sequence != 2 || ev.Timestamp != 1234 || ev.Payload == nil {
		t.Fatalf("unexpected decoded event: %+v", ev)
	}
	if _, ok := EncodeEvent("run_0", 3, 1234, "run.created", "", "m", map[string]any{"x": strings.Repeat("a", 500)}, 128); ok {
		t.Fatal("oversized event must be rejected")
	}
}
