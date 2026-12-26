package licence

// or_accepted_test.go — regression tests (2026-12-07) for two licence-matching bugs found by the
// the private master's studio's parity run:
//   - an accepted entry that is an expression ("MIT OR GPL-3.0-or-later", sent by the CLI's
//     --licence-any) matched no model (it now accepts each id it names);
//   - "unknown" / NOASSERTION resolved like a real licence, so an accepted list naming it routed
//     unidentified models without the per-request allow (CWE-863), and a NOASSERTION declaration
//     got licence_denied instead of licence_unknown.

import "testing"

func TestAcceptedExpressionEntryAcceptsEachID(t *testing.T) {
	acc := Accepted{Licences: []string{"MIT OR GPL-3.0-or-later"}, MaxEntries: 64}
	for _, declared := range []string{"mit", "GPL-3.0-or-later", "MIT OR GPL-3.0-or-later"} {
		if d := Evaluate("m", declared, Requirement{MaxEntries: 64}, acc); d.Outcome != Routed {
			t.Errorf("%q with accepted %v: %s (%s), want routed", declared, acc.Licences, d.Outcome, d.Reason)
		}
	}
	// Ids the entry does not name stay refused (no widening).
	for _, declared := range []string{"apache-2.0", "mit AND apache-2.0", "cc-by-nc-4.0"} {
		if d := Evaluate("m", declared, Requirement{MaxEntries: 64}, acc); d.Outcome == Routed {
			t.Errorf("%q routed with accepted %v", declared, acc.Licences)
		}
	}
	// Lower-case operators are operators (tokenise upper-cases), and a malformed entry adds nothing.
	if d := Evaluate("m", "apache-2.0", Requirement{MaxEntries: 64}, Accepted{Licences: []string{"mit or apache-2.0"}, MaxEntries: 64}); d.Outcome != Routed {
		t.Errorf("lower-case or entry: %s", d.Outcome)
	}
	if d := Evaluate("m", "mit", Requirement{MaxEntries: 64}, Accepted{Licences: []string{"(MIT OR"}, MaxEntries: 64}); d.Outcome == Routed {
		t.Error("malformed accepted entry widened the set")
	}
}

func TestUnknownIsNeverAnAcceptedLicence(t *testing.T) {
	acc := Accepted{Licences: []string{"unknown", "mit"}, MaxEntries: 64}
	for _, declared := range []string{"unknown", "NOASSERTION", "made-up-licence", "MIT OR NOASSERTION", "unknown AND mit"} {
		d := Evaluate("m", declared, Requirement{MaxEntries: 64}, acc)
		if d.Outcome != OutcomeUnknown {
			t.Errorf("%q: %s (%s), want %s", declared, d.Outcome, d.Reason, OutcomeUnknown)
		}
	}
	// The explicit per-request allow is still the one way through.
	acc.AllowUnknown = true
	if d := Evaluate("m", "NOASSERTION", Requirement{MaxEntries: 64}, acc); d.Outcome != Routed {
		t.Errorf("allow-this-request: %s", d.Outcome)
	}
}
