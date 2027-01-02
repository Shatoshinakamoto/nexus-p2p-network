package licroute

import "testing"

func TestEvaluateLicenceMatrix(t *testing.T) {
	strict := Policy{}
	if d := Evaluate("permissive", strict); !d.Allowed {
		t.Fatalf("permissive should pass: %+v", d)
	}
	if d := Evaluate("non_commercial", strict); d.Allowed || d.Code != "licence_denied" {
		t.Fatalf("NC should deny: %+v", d)
	}
	if d := Evaluate("copyleft", strict); d.Allowed || d.Code != "licence_denied" {
		t.Fatalf("copyleft should deny: %+v", d)
	}
	if d := Evaluate("contradictory", Policy{AllowNonCommercial: true, AllowCopyleft: true, AllowUnknown: true}); d.Allowed || d.Code != "licence_conflict" {
		t.Fatalf("contradictory must always refuse: %+v", d)
	}
	if d := Evaluate("unknown", strict); d.Allowed || d.Code != "licence_unknown" {
		t.Fatalf("unknown must fail closed: %+v", d)
	}
}
