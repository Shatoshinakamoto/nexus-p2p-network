package agent

import "testing"

func TestCleanTextPyQuickAndWriteGuardLeaf(t *testing.T) {
	if got := CleanText("  a\x00\tb\n  c  ", 5); got != "a b c" {
		t.Fatalf("CleanText = %q", got)
	}
	if line, msg := PyQuickCheck("def f():\nreturn 1\n"); line != 2 || msg != PyMsgBlock {
		t.Fatalf("PyQuickCheck = (%d, %q)", line, msg)
	}
	if WriteFamily("app.js") != FamNone || WriteFamily("main.go") != FamGo || !WriteGuardExempt("pkg/testdata/bad.py") {
		t.Fatalf("WriteFamily / WriteGuardExempt mismatch")
	}
	args, fixed, problem := AgentWriteGuard(map[string]any{"path": "a.py", "text": `def f():\n    return 1`})
	if problem != "" || fixed != 1 || args["text"] != "def f():\n    return 1" {
		t.Fatalf("AgentWriteGuard fix failed: fixed=%d problem=%q text=%q", fixed, problem, args["text"])
	}
	if _, _, p := AgentWriteGuard(map[string]any{"path": "bad.go", "text": "package main\nfunc {\n"}); p == "" {
		t.Fatal("expected Go syntax refusal")
	}
}
