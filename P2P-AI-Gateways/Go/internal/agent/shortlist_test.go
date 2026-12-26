package agent

import "testing"

func TestSuggestWordsAndShortlist(t *testing.T) {
	words := SuggestWords("The quick brown fox jumps over the lazy dog and 42")
	if len(words) == 0 || words[0] != "quick" {
		t.Fatalf("unexpected SuggestWords: %v", words)
	}
	// Stop words excluded, capped at 64.
	var big string
	for i := 0; i < 100; i++ {
		big += "alpha "
	}
	if len(SuggestWords(big)) != 64 {
		t.Fatalf("SuggestWords cap failed: %d", len(SuggestWords(big)))
	}

	tools := []WorkspaceTool{
		{Name: "read_file", Desc: "read a workspace file"},
		{Name: "write_file", Desc: "write content", Write: true},
		{Name: "run_tests", Desc: "execute tests"},
		{Name: "search_code", Desc: "grep symbols"},
		{Name: "suggest_tools", Desc: "request tools"},
	}
	score, matched := ToolWordScore(tools[3], []string{"search", "symbols", "search"})
	if score != 4 || len(matched) != 2 {
		t.Fatalf("ToolWordScore = (%d, %v), want (4, 2)", score, matched)
	}

	s := NewToolShortlist(tools, 2, []string{"search symbols"}, true)
	picked := s.Pick()
	if !s.Changed(picked) || s.Changed(picked) {
		t.Fatalf("Changed state transition failed")
	}
	// Finish guard pins suggest_tools, run_tests, and first write tool even past limit=2.
	names := map[string]bool{}
	for _, p := range picked {
		names[p.Name] = true
	}
	if !names["suggest_tools"] || !names["run_tests"] || !names["write_file"] {
		t.Fatalf("missing pinned tools: %v", names)
	}
	s.NoteCall("suggest_tools", map[string]any{"task": "read workspace"})
	var nilS *ToolShortlist
	nilS.NoteCall("noop", nil) // safe on nil
}
