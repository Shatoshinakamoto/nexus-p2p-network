package federation

import "testing"

func TestPlanHubEntriesEffectiveTrustAndFailClosed(t *testing.T) {
	models := []HubCapModelSummary{
		{Name: "m1", ModelKey: "m1", Digests: []string{"sha256:aaa"}, HighNodes: 2, PublicNodes: 0},
		{Name: "m2", ModelKey: "m2", Digests: []string{"sha256:b1", "sha256:b2"}, HighNodes: 0, PublicNodes: 1},
	}
	got := PlanHubEntries(true, 100, false, 2, 1, 2, models)
	if len(got["trusted"].Models) != 1 || got["trusted"].Models[0] != "m1" {
		t.Fatalf("expected m1 on trusted, got %+v", got)
	}
	if got["trusted"].Digests["m1"] != "sha256:aaa" {
		t.Fatalf("single digest should pin m1, got %+v", got["trusted"].Digests)
	}
	if len(got["public"].Models) != 1 || got["public"].Models[0] != "m2" {
		t.Fatalf("expected m2 on public, got %+v", got)
	}
	if _, pinned := got["public"].Digests["m2"]; pinned {
		t.Fatalf("ambiguous multi-digest must not pin")
	}
	if _, hasPriv := got["private"]; hasPriv {
		t.Fatalf("members must never receive private entries")
	}
	// Excess depth fails closed.
	if empty := PlanHubEntries(true, 100, false, 2, 3, 2, models); len(empty) != 0 {
		t.Fatalf("excess depth must return empty plan, got %+v", empty)
	}
	// Exhausted quota fails closed.
	if empty := PlanHubEntries(true, 0, false, 2, 1, 2, models); len(empty) != 0 {
		t.Fatalf("zero quota must return empty plan, got %+v", empty)
	}
}
