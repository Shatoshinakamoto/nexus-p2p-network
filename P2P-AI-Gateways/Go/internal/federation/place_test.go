package federation

import "testing"

func TestPlaceDeterministicAndBounded(t *testing.T) {
	ms := []PlaceMember{
		{ID: "m1", Slots: 4, Rel: 0.9, Online: true, Approved: true, Cluster: "eu"},
		{ID: "m2", Slots: 2, Rel: 0.8, Online: true, Approved: true, Cluster: "us"},
		{ID: "m3", Slots: 4, Rel: 0.1, Online: true, Approved: true, Cluster: "eu"}, // below PlaceMinRel
		{ID: "m4", Slots: 0, Rel: 0.9, Online: true, Approved: true, Cluster: "eu"}, // 0 slots
	}
	u := PlaceU("proj-a", "m1")
	if !(u > 0 && u < 1) {
		t.Fatalf("PlaceU out of (0,1): %v", u)
	}
	e := PlaceEligible(ms, "eu")
	if len(e) != 1 || e[0].ID != "m1" {
		t.Fatalf("expected only m1 in eu, got %+v", e)
	}
	p1 := Place("proj-a", "", ms, 2)
	p2 := Place("proj-a", "", ms, 2)
	if len(p1) != 2 || p1[0] != p2[0] || p1[1] != p2[1] {
		t.Fatalf("non-deterministic placement: %v vs %v", p1, p2)
	}
	if !HubProjectRe.MatchString("0123456789abcdef0123456789abcdef") || HubProjectRe.MatchString("bad") {
		t.Fatal("HubProjectRe mismatch")
	}
}
