// irreversible_test.go — tests of the ENW-12 skills check (irreversible.go): send/pay/delete/credential targets are
// found as whole words in the last selector element, also when its name holds a "/"; look-alike words are not; an
// unreadable segment fails closed; a very long target takes no long time (CWE-407). The shared list of targets is
// checked in enw12_vectors_test.go.
package embodiedpack

import (
	"strings"
	"testing"
	"time"
)

func TestIrreversibleSkills(t *testing.T) {
	seg := `{"skills":[
	 {"skill":{"name":"save_file","steps":[{"action":{"kind":"click","target":"menuitem:File/menuitem:Save As"}},{"action":{"kind":"click","target":"menuitem:Format/menuitem:Font"}}]},"sha256":"x"},
	 {"skill":{"name":"mail_it","steps":[{"action":{"kind":"click","target":"menuitem:File"}},{"action":{"kind":"click","target":"button:Send now"}}]},"sha256":"x"},
	 {"skill":{"name":"wipe","steps":[{"action":{"kind":"click","target":"pane:Main/button:Delete"}}]},"sha256":"x"},
	 {"skill":{"name":"lookalike","steps":[{"action":{"kind":"click","target":"edit:Sender address/edit:Postcode"}}]},"sha256":"x"},
	 {"skill":{"name":"pw","steps":[{"action":{"kind":"click","target":"button:Change password"}}]},"sha256":"x"}]}`
	got, err := IrreversibleSkills(seg)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"mail_it", "wipe", "pw"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
	if _, err := IrreversibleSkills(`{"skills": "nope"}`); err == nil {
		t.Fatal("bad segment must fail closed")
	}
	if got, _ := IrreversibleSkills(`{"skills":[]}`); len(got) != 0 {
		t.Fatal("empty segment has nothing")
	}
}

// TestLastElement: only a "/" with a role behind it separates two elements; every other one is part of a name.
func TestLastElement(t *testing.T) {
	for target, want := range map[string]string{
		"":                                 "",
		"Send":                             "Send",
		"button:Send":                      "button:Send",
		"window:Mail/button:Send":          "button:Send",
		"window:Mail/button:Send/Receive":  "button:Send/Receive",
		"window:A/B/button:C/D":            "button:C/D",
		"window:Mail/list_item:a/tab-x:b":  "tab-x:b",
		"window:Send all/list_item:Draft":  "list_item:Draft",
		"window:Send all/Button:Close":     "Button:Close",
		"button:Send 10:30/11:30":          "button:Send 10:30/11:30",
		"button:Delete/Save: later":        "button:Delete/Save: later",
		"button:Delete/Save:\u00a0later":   "button:Delete/Save:\u00a0later",
		"button:Pay now/":                  "button:Pay now/",
		"button:Pay//":                     "button:Pay//",
		"button:Pay/:x":                    "button:Pay/:x",
		"window:Mail/button:":              "button:",
		"window:Mail/ button:Send":         "window:Mail/ button:Send",
		"window:Mail/bütton:Send":          "window:Mail/bütton:Send",
		"window:Send message/button:Close": "button:Close",
	} {
		if got := lastElement(target); got != want {
			t.Errorf("lastElement(%q) = %q, want %q", target, got, want)
		}
	}
}

// TestIrreversibleWordsAreSplitAsInRust: "İ" ends in a mark that separates words, so "buy" stands alone behind it.
func TestIrreversibleWordsAreSplitAsInRust(t *testing.T) {
	if !targetIrreversible("button:\u0130buy") || targetIrreversible("button:ibuy") {
		t.Fatal("the words differ from nexus-database's")
	}
}

// TestIrreversibleReadsThirtyTwoWords: both sides stop at the same word. The shared list has the 33rd, which is not read.
func TestIrreversibleReadsThirtyTwoWords(t *testing.T) {
	if !targetIrreversible("button:" + strings.Repeat("x ", 31) + "send") {
		t.Fatal("the 32nd word of a name is read")
	}
}

// TestLongTargetTakesNoLongTime: a pack may hold a target of many megabytes from anyone. The work grows with its length,
// not with its square (CWE-407, CWE-400): squared, the first of these would take many minutes.
func TestLongTargetTakesNoLongTime(t *testing.T) {
	const n = 4 << 20
	start := time.Now()
	for _, target := range []string{strings.Repeat("/", n), strings.Repeat("/a", n/2), strings.Repeat("a", n), "button:" + strings.Repeat("a/", n/2)} {
		if targetIrreversible(target) {
			t.Errorf("%.12q...: nothing irreversible in it", target)
		}
	}
	if d := time.Since(start); d > 20*time.Second {
		t.Fatalf("took %v", d)
	}
}
