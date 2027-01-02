package replayfilter

import "testing"

func TestEvaluateEnforcesENW28(t *testing.T) {
	good := ReplayRecord{
		RunID:         "r-1",
		Succeeded:     true,
		Consented:     true,
		Witnessed:     true,
		ValueStripped: true,
		Steps:         []string{"click <btn>", "verify <state>"},
	}
	if d := Evaluate(good); !d.Accepted {
		t.Fatalf("expected accepted, got %+v", d)
	}
	noConsent := good
	noConsent.Consented = false
	if d := Evaluate(noConsent); d.Accepted || d.Reason != "missing_consent" {
		t.Fatalf("expected missing_consent, got %+v", d)
	}
	noWitness := good
	noWitness.Witnessed = false
	if d := Evaluate(noWitness); d.Accepted || d.Reason != "missing_witness" {
		t.Fatalf("expected missing_witness, got %+v", d)
	}
	leaky := good
	leaky.Steps = []string{"header Bearer abc123"}
	if d := Evaluate(leaky); d.Accepted || d.Reason != "residual_secret_pattern" {
		t.Fatalf("expected residual_secret_pattern, got %+v", d)
	}
}
