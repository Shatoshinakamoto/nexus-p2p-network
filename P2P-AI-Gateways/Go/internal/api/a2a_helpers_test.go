package api

import "testing"

func TestA2AHelpers(t *testing.T) {
	if st, gr, rs := A2AHTTP(A2AErrTaskNotFound); st != 404 || gr != "NOT_FOUND" || rs != "TASK_NOT_FOUND" {
		t.Fatalf("A2AHTTP not found = %d %s %s", st, gr, rs)
	}
	if st, _, _ := A2AHTTP(A2AErrVersion); st != 400 {
		t.Fatalf("A2AHTTP version = %d", st)
	}
	if !PrintableText("Nexus Agent 1.0") || PrintableText("bad\u202etext") || PrintableText("bad\x00x") || PrintableText("bom\ufeff") {
		t.Fatalf("unexpected PrintableText")
	}
	got, err := A2ABaseURL("https://gw.example.com/prefix/")
	if err != nil || got != "https://gw.example.com/prefix" {
		t.Fatalf("A2ABaseURL valid = (%q, %v)", got, err)
	}
	for _, bad := range []string{"", "http://gw.example.com", "https://u:p@gw.example.com", "https://gw.example.com?q=1", "https://gw.example.com#f"} {
		if _, err := A2ABaseURL(bad); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
}
