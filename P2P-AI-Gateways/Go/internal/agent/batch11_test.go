package agent

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

func TestArtifactsExamplesAndRunTypesLeaf(t *testing.T) {
	b, ok := WrittenContent(map[string]any{"text": "hi"})
	if !ok || !bytes.Equal(b, []byte("hi")) {
		t.Fatalf("text WrittenContent failed")
	}
	enc := base64.StdEncoding.EncodeToString([]byte{1, 2, 3})
	b, ok = WrittenContent(map[string]any{"base64": enc})
	if !ok || !bytes.Equal(b, []byte{1, 2, 3}) {
		t.Fatalf("base64 WrittenContent failed")
	}
	if _, ok := WrittenContent(map[string]any{"base64": "!!!"}); ok {
		t.Fatal("invalid base64 accepted")
	}

	opts := SmallModelOptions(map[string]any{"top_p": 0.9})
	if opts["temperature"] != float64(0) || opts["top_p"] != 0.9 {
		t.Fatalf("SmallModelOptions = %+v", opts)
	}
	keep := SmallModelOptions(map[string]any{"temperature": 0.4})
	if keep["temperature"] != 0.4 {
		t.Fatalf("explicit temperature overwritten: %+v", keep)
	}
	defs := ToolDefs([]WorkspaceTool{{Name: "read_file", Desc: "Read."}}, true)
	fn := defs[0]["function"].(map[string]any)
	if !strings.Contains(fn["description"].(string), AgentExampleNote) {
		t.Fatalf("expected example note in %q", fn["description"])
	}

	if !RunIDRe.MatchString("run_0123456789abcdef0123456789abcdef") || RunIDRe.MatchString("bad") {
		t.Fatal("RunIDRe mismatch")
	}
	if !EventTypes["tool.guard"] || EventTypes["unknown.event"] {
		t.Fatal("EventTypes mismatch")
	}
	sk := SkippedTools([]map[string]any{{"tool": "shell", "reason": "policy"}})
	if len(sk) != 1 || sk[0].Tool != "shell" || sk[0].Reason != "policy" {
		t.Fatalf("SkippedTools = %+v", sk)
	}
}
