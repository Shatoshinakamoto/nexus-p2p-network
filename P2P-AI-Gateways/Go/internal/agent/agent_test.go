package agent

// agent_test.go -- ADR-051 R-3 step 6 (PRC-F-28d): direct tests of the agent leaf package; the fuller suites still run in
// package gateway through the forwarding wrappers. Controls: CWE-20 (argument checks), CWE-117 (SafeField), CWE-770 (caps).

import "testing"

func TestSafeFieldAndCap(t *testing.T) {
	if SafeField("read_file") != "read_file" || SafeField("x\ny") != "?" || SafeField("A;B") != "?" {
		t.Fatal("SafeField allow-list")
	}
	if s, cut := CapUTF8("aé", 2); s != "a" || !cut {
		t.Fatalf("CapUTF8 must cut on a rune boundary: %q %v", s, cut)
	}
}

func TestCheckArgsRefusesWrongType(t *testing.T) {
	tool := WorkspaceTool{Name: "read_file", Params: Map{"type": "object", "required": []any{"path"},
		"properties": Map{"path": Map{"type": "string"}}}}
	if p := AgentCheckArgs(tool, Map{"path": 7.0}); p == nil || p.Field != "path" {
		t.Fatalf("number for a string accepted: %+v", p)
	}
	if p := AgentCheckArgs(tool, Map{"path": "a.txt"}); p != nil {
		t.Fatalf("valid args refused: %+v", p)
	}
}

func TestEnvironmentNoteAndExamples(t *testing.T) {
	if AgentEnvironmentNote("", nil) != "" {
		t.Fatal("unknown environment must claim nothing")
	}
	if ToolExample("read_file") == nil || ToolExample("no_such_tool") != nil {
		t.Fatal("ToolExample lookup")
	}
}
