// irreversible_test.go — tests of the ENW-12 skills check (irreversible.go): send/pay/delete/credential targets are
// found as whole words in the last selector element; look-alike words are not; an unreadable segment fails closed.
package embodiedpack

import "testing"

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
