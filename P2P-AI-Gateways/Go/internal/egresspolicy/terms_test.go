package egresspolicy

import "testing"

func TestEvaluateAllTermStates(t *testing.T) {
	if d := Evaluate("allowed"); !d.ShouldFetch || d.Action != ActionFetch {
		t.Fatalf("allowed should fetch: %+v", d)
	}
	if d := Evaluate("disallowed"); d.ShouldFetch || d.Action != ActionRefuse || d.Reason != "terms_disallowed" {
		t.Fatalf("disallowed should refuse: %+v", d)
	}
	if d := Evaluate("denied"); d.ShouldFetch || d.Action != ActionRefuse || d.Reason != "egress_denied" {
		t.Fatalf("denied should refuse: %+v", d)
	}
	if d := Evaluate("unknown"); d.ShouldFetch || d.Action != ActionAsk {
		t.Fatalf("unknown must ask and never fetch: %+v", d)
	}
	if d := Evaluate("unrecognized"); d.ShouldFetch || d.Action != ActionAsk {
		t.Fatalf("unrecognized must default to ask: %+v", d)
	}
}
