package agent

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestToolContentAndErrors(t *testing.T) {
	got, n, over := ToolContent("read_file", map[string]any{"is_error": false, "text": "hi"}, 1024)
	if over || n != len(got) {
		t.Fatalf("unexpected ToolContent: %q %d %v", got, n, over)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(got), &m); err != nil {
		t.Fatal(err)
	}
	if m["untrusted"] != true || m["result"] != "hi" {
		t.Fatalf("unexpected payload: %+v", m)
	}
	big, _, over := ToolContent("read_file", map[string]any{"text": strings.Repeat("x", 500)}, 64)
	if !over || !strings.Contains(big, "result_too_large") {
		t.Fatalf("expected result_too_large, got %q (%v)", big, over)
	}
	eh := ToolErrorHint("edit", "bad", "msg", map[string]any{"field": "path"})
	if !strings.Contains(eh, `"hint":{"field":"path"}`) || !strings.Contains(eh, `"untrusted":true`) {
		t.Fatalf("unexpected ToolErrorHint: %s", eh)
	}
}

func TestTestFileName(t *testing.T) {
	yes := []string{"a/test_foo.py", "foo_test.py", "sub/conftest.py", "pkg/a_test.go", "ui/x.test.tsx", "x.spec.js"}
	for _, p := range yes {
		if !TestFileName(p) {
			t.Fatalf("expected test file: %s", p)
		}
	}
	no := []string{"tests/fixture.txt", "main.go", "app.tsx", "foo.test.txt", ".spec.js"}
	for _, p := range no {
		if TestFileName(p) {
			t.Fatalf("unexpected test file: %s", p)
		}
	}
}

func TestRecordRunEngine(t *testing.T) {
	if RecordRunEngine("", "ollama") != "ollama" ||
		RecordRunEngine("ollama", "ollama") != "ollama" ||
		RecordRunEngine("ollama", "") != "ollama" ||
		RecordRunEngine("ollama", "other") != "ollama" ||
		RecordRunEngine("ollama", "nexus-proxy") != "mixed" {
		t.Fatal("RecordRunEngine mismatch")
	}
}
