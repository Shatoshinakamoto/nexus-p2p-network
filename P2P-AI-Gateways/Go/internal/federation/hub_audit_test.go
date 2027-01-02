package federation

import "testing"

func TestSortedAuditAttrs(t *testing.T) {
	got := SortedAuditAttrs("member_joined", "abc", map[string]any{
		"zeta":  2,
		"alpha": "ok",
	})
	want := []any{"event", "member_joined", "member_id", "abc", "alpha", "ok", "zeta", 2}
	if len(got) != len(want) {
		t.Fatalf("len mismatch: got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("index %d: got %v, want %v", i, got[i], want[i])
		}
	}
}
