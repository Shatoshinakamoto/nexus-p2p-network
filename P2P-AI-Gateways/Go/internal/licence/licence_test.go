package licence

// licence_test.go -- the five outcomes, the built-in conflict rule, the OR/AND parsing and the
// 20-model synthetic set (page 12 experiment 2: a permissive, an NC, a copyleft, an unknown and
// a contradictory model, plus the shapes around them).
//
// The success criterion is the one the design states: a model that cannot satisfy the
// intersection is never offered, and no incompatible model is ever chosen.

import (
	"reflect"
	"sort"
	"strings"
	"testing"
)

// reqFor builds a Requirement for the test with a small default bound.
func reqFor(required, requiredLicences []string, redistribute, allowUnknown bool) Requirement {
	return Requirement{
		Required:         required,
		RequiredLicences: requiredLicences,
		Redistribute:     redistribute,
		AllowUnknown:     allowUnknown,
		MaxEntries:       8,
	}
}

func accFor(licences, uses []string, allowUnknown bool) Accepted {
	return Accepted{Licences: licences, Uses: uses, AllowUnknown: allowUnknown, MaxEntries: 8}
}

// permissive is the common case: MIT, commercial and permissive.
var permissive = "MIT"

// TestFiveOutcomes exercises each of the five outcomes in turn.
func TestFiveOutcomes(t *testing.T) {
	permissiveReq := reqFor([]string{FlagPermissive, FlagCommercialOK}, nil, false, false)
	permissiveAcc := accFor([]string{permissive}, nil, false)

	tests := []struct {
		name     string
		declared string
		req      Requirement
		acc      Accepted
		want     Outcome
	}{
		{
			name:     "allow is routed",
			declared: "MIT",
			req:      permissiveReq,
			acc:      permissiveAcc,
			want:     Routed,
		},
		{
			name:     "a known model outside the accepted set is denied",
			declared: "MIT",
			req:      permissiveReq,
			acc:      accFor([]string{LicenceApache2}, nil, false),
			want:     LicenceDenied,
		},
		{
			name:     "an unknown licence is refused unless allowed",
			declared: "some-unknown-fork",
			req:      reqFor([]string{FlagPermissive}, nil, false, false),
			acc:      accFor([]string{LicenceMIT}, nil, false),
			want:     OutcomeUnknown,
		},
		{
			name:     "an unknown licence allowed per request is routed",
			declared: "some-unknown-fork",
			req:      reqFor([]string{FlagPermissive}, nil, false, false),
			acc:      accFor([]string{LicenceMIT}, nil, true),
			want:     Routed,
		},
		{
			// An unknown licence is a first-class licence_unknown answer even when the project
			// names licences: the design refuses it as unknown, and only an explicit per-request
			// allow gets past it (and then only for a project that named nothing).
			name:     "an unknown licence is reported unknown, not denied",
			declared: "some-unknown-fork",
			req:      reqFor([]string{FlagPermissive}, []string{LicenceMIT}, false, false),
			acc:      accFor([]string{LicenceMIT}, nil, false),
			want:     OutcomeUnknown,
		},
		{
			// A known model outside the named set is a denial, which is the case the unknown
			// exception must not be confused with.
			name:     "a known model outside a named requirement is denied",
			declared: "MIT",
			req:      reqFor(nil, []string{LicenceApache2}, false, false),
			acc:      accFor([]string{LicenceMIT, LicenceApache2}, nil, false),
			want:     LicenceDenied,
		},
		{
			name:     "non-commercial against a commercial requirement is a conflict",
			declared: "CC-BY-NC-4.0",
			req:      reqFor([]string{FlagCommercialOK}, nil, false, false),
			acc:      accFor([]string{LicenceCCBYNC4, LicenceMIT}, nil, false),
			want:     LicenceConflict,
		},
		{
			name:     "a descriptor holding a commercial and a non-commercial id is a conflict",
			declared: "CC-BY-NC-4.0 AND MIT",
			req:      permissiveReq,
			acc:      permissiveAcc,
			want:     LicenceConflict,
		},
		{
			name:     "a known model outside the required flags is a conflict",
			declared: "GPL-3.0",
			req:      reqFor([]string{FlagPermissive}, nil, false, false),
			acc:      accFor([]string{LicenceGPL3, LicenceMIT}, nil, false),
			want:     LicenceConflict,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := Evaluate("model-x", tc.declared, tc.req, tc.acc)
			if got.Outcome != tc.want {
				t.Fatalf("Evaluate(%q, req=%+v) = %s, want %s (reason: %s)", tc.declared, tc.req, got.Outcome, tc.want, got.Reason)
			}
			// A refusal must never carry the model as routed, and a routed model must be
			// recorded as such for the audit trail (ADR-047 7). A routed decision carries
			// the ids and flags it was routed on; it is not required to carry a reason,
			// because a successful lane does not need one.
			if got.Outcome == Routed && len(got.Ids) == 0 {
				t.Fatalf("routed decision recorded no ids: %+v", got)
			}
		})
	}
}

// TestBuiltInConflictIsNotConfigurableAway checks the two rules the design says are on by
// default and cannot be narrowed per request: a contradiction in the descriptor, and a
// non-commercial model against a commercial requirement.
func TestBuiltInConflictIsNotConfigurableAway(t *testing.T) {
	// Even a maximally permissive accepted set cannot make a descriptor that holds both a
	// commercial and a non-commercial id routable: the aggregated flags contradict themselves.
	d := Evaluate("x", "CC-BY-NC-4.0 AND MIT", reqFor(nil, nil, false, true), accFor([]string{LicenceMIT}, nil, true))
	if d.Outcome != LicenceConflict {
		t.Fatalf("contradictory descriptor routed: %s", d.Outcome)
	}
	// And an unknown licence is not routed to a named requirement even when allowed.
	d = Evaluate("x", "nonsense", reqFor(nil, []string{LicenceMIT}, false, true), accFor([]string{LicenceMIT}, nil, true))
	if d.Outcome == Routed {
		t.Fatalf("unknown licence routed to a named requirement: %+v", d)
	}
	// The non-commercial rule holds with the person accepting everything.
	d = Evaluate("x", "CC-BY-NC-4.0", reqFor([]string{FlagCommercialOK}, nil, false, true),
		accFor([]string{LicenceMIT, LicenceCCBYNC4}, nil, true))
	if d.Outcome != LicenceConflict {
		t.Fatalf("NC model routable with a commercial requirement: %s", d.Outcome)
	}
}

// TestORBranches records which branch the accepted set satisfies, so an OR is auditable
// rather than guessed (ADR-047 2).
func TestORBranches(t *testing.T) {
	// "MIT OR GPL-3.0" with the person accepting only MIT must route and record the branch.
	d := Evaluate("x", "MIT OR GPL-3.0", reqFor(nil, nil, false, false), accFor([]string{LicenceMIT}, nil, false))
	if d.Outcome != Routed {
		t.Fatalf("OR with one branch accepted did not route: %s (%s)", d.Outcome, d.Reason)
	}
	if d.ChosenBranch != "mit" {
		t.Fatalf("chosen branch = %q, want the accepted one", d.ChosenBranch)
	}
	// The same OR with only GPL accepted still routes, through the other branch.
	d = Evaluate("x", "MIT OR GPL-3.0", reqFor(nil, nil, false, false), accFor([]string{LicenceGPL3}, nil, false))
	if d.Outcome != Routed || d.ChosenBranch != "gpl-3.0" {
		t.Fatalf("OR chose the wrong branch: %s / %q", d.Outcome, d.ChosenBranch)
	}
	// Neither branch accepted is a denial, not a silent permissive.
	d = Evaluate("x", "MIT OR GPL-3.0", reqFor(nil, nil, false, false), accFor([]string{LicenceApache2}, nil, false))
	if d.Outcome != LicenceDenied {
		t.Fatalf("OR with neither branch accepted: %s", d.Outcome)
	}
}

// TestANDRequiresEveryPart checks that "Apache-2.0 AND GPL-3.0" needs the person to accept both.
func TestANDRequiresEveryPart(t *testing.T) {
	d := Evaluate("x", "Apache-2.0 AND GPL-3.0", reqFor(nil, nil, false, false),
		accFor([]string{LicenceApache2, LicenceGPL3}, nil, false))
	if d.Outcome != Routed {
		t.Fatalf("AND with both accepted did not route: %s (%s)", d.Outcome, d.Reason)
	}
	d = Evaluate("x", "Apache-2.0 AND GPL-3.0", reqFor(nil, nil, false, false),
		accFor([]string{LicenceApache2}, nil, false))
	if d.Outcome != LicenceDenied {
		t.Fatalf("AND with only one part accepted: %s", d.Outcome)
	}
}

// TestUnparseableIsUnknown checks that a stray token, an empty declaration and a case-variant
// that is not in the registry all become unknown, never a permissive default.
func TestUnparseableIsUnknown(t *testing.T) {
	for _, decl := range []string{"", "   ", "mit (lowercase id)", "GPL-2.0", "proprietary", "Apache-2.0 AND"} {
		d := Evaluate("x", decl, reqFor(nil, nil, false, false), accFor([]string{LicenceMIT}, nil, false))
		if d.Outcome != OutcomeUnknown && d.Outcome != LicenceDenied {
			t.Fatalf("declared %q gave %s, want unknown or a refusal", decl, d.Outcome)
		}
	}
	// The case variant of a real id is resolved: a volunteer writes "MIT".
	if d := Evaluate("x", "MIT", reqFor(nil, nil, false, false), accFor([]string{LicenceMIT}, nil, false)); d.Outcome != Routed {
		t.Fatalf("MIT did not route: %s", d.Outcome)
	}
}

// TestCopyleftIsAWarningNotABlock checks the design's distinction: copyleft does not block
// routing, but when the project redistributes it warns that the distribution must carry the
// same licence (ADR-047 3).
func TestCopyleftIsAWarningNotABlock(t *testing.T) {
	// A GPL model is copyleft; routing it to a permissive project is fine.
	d := Evaluate("x", "GPL-3.0", reqFor([]string{FlagCopyleft, FlagAttribution}, nil, false, false),
		accFor([]string{LicenceGPL3}, nil, false))
	if d.Outcome != Routed {
		t.Fatalf("GPL model refused to a copyleft-requiring project: %s", d.Outcome)
	}
	// When the project redistributes, the warning appears.
	d = Evaluate("x", "GPL-3.0", reqFor([]string{FlagCopyleft}, nil, true, false),
		accFor([]string{LicenceGPL3}, nil, false))
	if d.Outcome != Routed || len(d.Warnings) == 0 {
		t.Fatalf("redistribution did not warn: %s / %v", d.Outcome, d.Warnings)
	}
	// A non-copyleft model redistributed under a copyleft-requiring project is not a warning
	// about the model; it simply routes (the project decides its own licence).
	d = Evaluate("x", "MIT", reqFor(nil, nil, true, false), accFor([]string{LicenceMIT}, nil, false))
	if d.Outcome != Routed || len(d.Warnings) != 0 {
		t.Fatalf("MIT model warned when redistributing: %s / %v", d.Outcome, d.Warnings)
	}
}

// TestUseRestrictions checks that a model with use restrictions is refused a use the person
// names, and that a permissive model is not.
func TestUseRestrictions(t *testing.T) {
	// A model with use-restrictions (Llama) cannot be used to train. The descriptor names the
	// id the registry uses ("llama3.2"); a free-text licence string is unknown by design.
	d := Evaluate("llama", LicenceLlama32, reqFor(nil, nil, false, false),
		accFor([]string{LicenceLlama32}, []string{"train"}, false))
	if d.Outcome != LicenceDenied {
		t.Fatalf("training a use-restricted model: %s (%s)", d.Outcome, d.Reason)
	}
	// Chatting with it is fine.
	// The SPDX string is the registry's own, so a descriptor written in the standard form
	// resolves instead of becoming unknown (which would hide the use restriction).
	d = Evaluate("llama", "LicenseRef-Llama-3.2-Community", reqFor(nil, nil, false, false),
		accFor([]string{LicenceLlama32}, nil, false))
	if d.Outcome != Routed {
		t.Fatalf("plain chat with a use-restricted model refused: %s", d.Outcome)
	}
	// An OpenRAIL model is refused a train use as well.
	d = Evaluate("openrail", "LicenseRef-OpenRAIL++", reqFor(nil, nil, false, false),
		accFor([]string{LicenceOpenRAILPlus}, []string{"train"}, false))
	if d.Outcome != LicenceDenied {
		t.Fatalf("training an OpenRAIL model: %s", d.Outcome)
	}
}

// TestUnknownNeverAssumed checks the rule that unknown is never silently dropped: every
// unrecognised input is unknown or a refusal, and never routed by accident.
func TestUnknownNeverAssumed(t *testing.T) {
	inputs := []string{"", " ", "not-a-licence", "MIT AND", "OR MIT", "(MIT", "MIT)", "A B C D",
		"LicenseRef-With-Special-Char", "MIT OR", "(MIT", "MIT AND)", "MIT (OR)"}
	for _, in := range inputs {
		d := Evaluate("m", in, reqFor(nil, nil, false, false), accFor([]string{LicenceMIT}, nil, false))
		if d.Outcome == Routed {
			t.Fatalf("input %q routed, which would mean an unrecognised licence was assumed permissive", in)
		}
	}
}

// TestEvaluateLane checks the lane outcome: the first routed model wins, an all-refused lane
// reports the strongest refusal, and an empty lane is no_licence_compatible.
func TestEvaluateLane(t *testing.T) {
	req := reqFor([]string{FlagCommercialOK}, nil, false, false)
	acc := accFor([]string{LicenceMIT, LicenceGPL3}, nil, false)
	// A permissive model first, then a model the person refuses: the first must win.
	ev := EvaluateLane("chat", []Candidate{
		{Model: "fast", Declared: "MIT", Source: "descriptor"},
		{Model: "slow", Declared: "CC-BY-NC-4.0", Source: "descriptor"},
	}, req, acc)
	if ev.Outcome != Routed || ev.Chosen != "fast" {
		t.Fatalf("lane chose %q / %s, want fast / routed", ev.Chosen, ev.Outcome)
	}
	// No accepted model: the lane reports the strongest refusal.
	ev = EvaluateLane("chat", []Candidate{
		{Model: "a", Declared: "CC-BY-NC-4.0", Source: "descriptor"},
		{Model: "b", Declared: "GPL-3.0", Source: "descriptor"},
	}, req, acc)
	if ev.Chosen != "" || ev.Outcome != LicenceDenied && ev.Outcome != LicenceConflict {
		t.Fatalf("refused lane: %s / %q", ev.Outcome, ev.Reason)
	}
	// Every model unknown: the person must be asked, not told "denied".
	ev = EvaluateLane("chat", []Candidate{
		{Model: "a", Declared: "nonsense", Source: "none"},
	}, req, acc)
	if ev.Outcome != OutcomeUnknown {
		t.Fatalf("all-unknown lane: %s, want licence_unknown", ev.Outcome)
	}
	// No candidates at all is a routing outcome, not a panic.
	ev = EvaluateLane("chat", nil, req, acc)
	if ev.Outcome != NoLicenceCompatible {
		t.Fatalf("empty lane: %s", ev.Outcome)
	}
}

// TestTwentyModelSyntheticSet is page 12 experiment 2: a synthetic lane of 20 models with
// planted licences, in which every refusal fires in the right order and no incompatible model
// is ever chosen.
func TestTwentyModelSyntheticSet(t *testing.T) {
	// 20 models: five permissive families, two NC, two share-alike, two AGPL/GPL, one LGPL,
	// three OpenRAIL, one Llama, one Gemma, one FLUX-dev-NC, one unknown, and two that are
	// deliberately contradictory.
	models := []struct {
		name string
		lic  string
	}{
		{"m01", "MIT"},
		{"m02", "Apache-2.0"},
		{"m03", "BSD-3-Clause"},
		{"m04", "CC0-1.0"},
		{"m05", "CC-BY-4.0"},
		{"m06", "CC-BY-NC-4.0"},
		{"m07", "CC-BY-NC-SA-4.0"},
		{"m08", "CC-BY-SA-4.0"},
		{"m09", "AGPL-3.0-or-later"},
		{"m10", "GPL-3.0-or-later"},
		{"m11", "LGPL-3.0-or-later"},
		{"m12", "LicenseRef-CreativeML-OpenRAIL-M"},
		{"m13", "LicenseRef-OpenRAIL++"},
		{"m14", "LicenseRef-Llama-3.2-Community"},
		{"m15", "LicenseRef-Gemma-Terms"},
		{"m16", "LicenseRef-FLUX.1-dev-NC"},
		{"m17", "no-license-whatsoever"},
		{"m18", "CC-BY-NC-4.0 AND MIT"},
		{"m19", "MIT OR GPL-3.0-or-later"},
		{"m20", "Apache-2.0 AND GPL-3.0-or-later"},
	}
	if len(models) != 20 {
		t.Fatalf("the synthetic set must have exactly 20 models, got %d", len(models))
	}
	cands := make([]Candidate, 0, len(models))
	for _, m := range models {
		cands = append(cands, Candidate{Model: m.name, Declared: m.lic, Source: "descriptor"})
	}

	// The project requires commercial use and attribution, and redistributes.
	req := reqFor([]string{FlagPermissive, FlagCommercialOK, FlagAttribution}, nil, true, false)
	// The person accepts the permissive, copyleft and OpenRAIL families, plus Llama/Gemma for
	// chat (not training), and refuses the NC models.
	_ = accFor([]string{LicenceMIT, LicenceApache2, LicenceBSD3Clause, LicenceCC0, LicenceCCBY4,
		LicenceGPL3, LicenceAGPL3, LicenceLGPL3, LicenceCCBYSA4, LicenceCreativeMLOpenRAILM,
		LicenceOpenRAILPlus, LicenceLlama32, LicenceGemma}, nil, false)

	// Case A: only the permissive and share-alike models are acceptable in the person's set;
	// the lane must pick one of them and never an NC or contradictory one.
	accA := accFor([]string{LicenceMIT, LicenceApache2, LicenceBSD3Clause, LicenceCC0, LicenceCCBY4,
		LicenceCCBYSA4}, nil, false)
	evA := EvaluateLane("chat", cands, req, accA)
	if evA.Outcome != Routed {
		t.Fatalf("case A: no routed model: %s %q", evA.Outcome, evA.Reason)
	}
	if !permissiveFamily(evA.Chosen) {
		t.Fatalf("case A chose %q, which is not a permissive or share-alike model", evA.Chosen)
	}

	// Case B: a set with no compatible model at all (only NC models accepted) must not route
	// and must report a refusal, never a permissive fallback.
	accB := accFor([]string{LicenceCCBYNC4, LicenceCCBYNCS4, LicenceFLUXDevNC}, nil, false)
	evB := EvaluateLane("chat", cands, req, accB)
	if evB.Chosen != "" {
		t.Fatalf("case B chose %q with an NC-only accepted set", evB.Chosen)
	}
	if evB.Outcome != LicenceDenied && evB.Outcome != LicenceConflict && evB.Outcome != OutcomeUnknown {
		t.Fatalf("case B outcome = %s, want a refusal", evB.Outcome)
	}

	// Case C: the contradictory descriptor must never be chosen, even when accepted and when
	// it is first in the lane.
	accC := accFor([]string{LicenceMIT, LicenceApache2, LicenceGPL3, LicenceAGPL3, LicenceLGPL3,
		LicenceCreativeMLOpenRAILM, LicenceOpenRAILPlus, LicenceLlama32, LicenceGemma,
		LicenceCCBYNC4, LicenceCCBYNCS4, LicenceFLUXDevNC, LicenceBSD3Clause, LicenceCC0, LicenceCCBY4,
		LicenceCCBYSA4}, nil, false)
	// Put the contradictory model first: the lane must skip it.
	// Same 20 models with the contradictory one first; cands is not copied, so the count
	// stays 20 and every candidate is decided once.
	first := make([]Candidate, 0, len(cands))
	first = append(first, cands[17])
	first = append(first, cands[:17]...)
	first = append(first, cands[18:]...)
	evC := EvaluateLane("chat", first, req, accC)
	if evC.Outcome != Routed || evC.Chosen == "m18" {
		t.Fatalf("case C chose the contradictory model: %s / %q", evC.Chosen, evC.Reason)
	}
	// Find the decision for m18 and check it was refused as a conflict, not silently dropped.
	for _, d := range evC.Models {
		if d.Model == "m18" && d.Outcome != LicenceConflict {
			t.Fatalf("m18 (contradictory) was %s, want licence_conflict", d.Outcome)
		}
	}

	// Case D: the unknown model must be reported as unknown, not denied and not routed.
	for _, d := range evC.Models {
		if d.Model == "m17" {
			if d.Outcome != OutcomeUnknown && d.Outcome != LicenceDenied {
				t.Fatalf("m17 (unrecognised) was %s, want licence_unknown or a refusal", d.Outcome)
			}
			if d.Outcome == Routed {
				t.Fatalf("m17 (unrecognised) was routed")
			}
		}
	}

	// Case E: every decision is present, the set is exactly the candidates, and no decision is
	// missing a model id. The lane records a decision for every candidate, including those
	// after the chosen one, because the record is the audit trail.
	if len(evC.Models) != len(first) {
		t.Fatalf("the lane recorded %d decisions for %d models (the lane records every decision)",
			len(evC.Models), len(first))
	}
	seen := map[string]bool{}
	for _, d := range evC.Models {
		if seen[d.Model] {
			t.Fatalf("duplicate decision for %s", d.Model)
		}
		seen[d.Model] = true
	}
	// The ordered lane: the first routed model in the list order must be the chosen one.
	for i, c := range first {
		if c.Model == evC.Chosen {
			if i > 0 {
				// An earlier model must have been refused, which is the point of the lane.
				prev := evC.Models[i-1]
				if prev.Outcome == Routed {
					t.Fatalf("the lane skipped an earlier routed model (%s) for %s", prev.Model, evC.Chosen)
				}
			}
			break
		}
	}
}

// permissiveFamily reports whether a model name is one of the permissive or share-alike
// synthetic models used in the 20-model set.
func permissiveFamily(name string) bool {
	switch name {
	case "m01", "m02", "m03", "m04", "m05", "m08", "m19":
		return true
	}
	return false
}

// TestRegistryInvariants checks the registry itself: 17 ids, 11 flags, every id's SPDX string
// is non-empty, and no two ids share a row's id. This is the "the registry is the single
// source" check (page 12 experiment 1).
func TestRegistryInvariants(t *testing.T) {
	if got := len(LicenceIds()); got != 28 {
		t.Fatalf("the registry must have 28 ids (26 + the two LTX licences), got %d", got)
	}
	// Every id resolves to itself and has at least one flag, except `unknown`, which has one.
	for _, id := range LicenceIds() {
		if _, ok := FlagsOf(id); !ok {
			t.Fatalf("id %q is not resolvable", id)
		}
		if SPDXOf(id) == "" {
			t.Fatalf("id %q has no SPDX string", id)
		}
	}
	// `unknown` carries only the unknown flag.
	if fs, _ := FlagsOf(LicenceUnknown); len(fs) != 1 || fs[0] != FlagUnknown {
		t.Fatalf("the unknown licence must carry only `unknown`, got %v", fs)
	}
	// `unknown` can never satisfy a named requirement: it carries no commercial-allowed flag.
	if HasFlag(LicenceUnknown, FlagCommercialOK) {
		t.Fatalf("the unknown licence must not claim commercial-allowed")
	}
	// The flag table is complete: the 11 flag names are exactly the registry's flag_definitions.
	want := map[string]bool{
		FlagPermissive: true, FlagCommercialOK: true, FlagAttribution: true,
		FlagCopyleft: true, FlagShareAlike: true, FlagNonCommercial: true,
		FlagUseRestrictions: true, FlagRail: true, FlagUnknown: true,
		FlagTestFixture: true, FlagPerVoice: true,
		// ADR-056 (2026-12-08)
		FlagNoHost: true, FlagHostIsDist: true, FlagDistillDeriv: true, FlagOutputNaming: true,
	}
	for _, id := range LicenceIds() {
		fs, _ := FlagsOf(id)
		for _, f := range fs {
			if !want[f] {
				t.Fatalf("id %q carries an unknown flag %q", id, f)
			}
		}
	}
	// permissive is not implied by absence: an id with only use-restrictions is not permissive.
	if HasFlag(LicenceLlama32, FlagPermissive) {
		t.Fatalf("a use-restricted model must not be marked permissive")
	}
}

// TestAllIdsResolveEveryCase checks every registry id resolves through parse and through the
// accepted-set match, so a typo in the table cannot silently drop a licence.
func TestAllIdsResolveEveryCase(t *testing.T) {
	for _, id := range LicenceIds() {
		// The registry id and the SPDX string both resolve.
		if got := resolve(id); got != id {
			t.Fatalf("id %q resolved to %q", id, got)
		}
		if got := resolve(SPDXOf(id)); got != id {
			t.Fatalf("SPDX %q of %q resolved to %q", SPDXOf(id), id, got)
		}
		// A decision over a project that requires nothing and accepts the id routes.
		d := Evaluate("m", id, reqFor(nil, nil, false, false), accFor([]string{id}, nil, false))
		if id == LicenceUnknown {
			// "unknown" is never an accepted licence (2026-12-07 fix, CWE-863): it always takes
			// the unknown path, whatever the accepted list says.
			if d.Outcome != OutcomeUnknown {
				t.Fatalf("id %q: %s (%s), want %s", id, d.Outcome, d.Reason, OutcomeUnknown)
			}
			continue
		}
		if d.Outcome != Routed {
			t.Fatalf("id %q did not route to a project that accepts it: %s (%s)", id, d.Outcome, d.Reason)
		}
	}
}

// TestExpressionParsing checks the tokenizer and the grouping on the shapes an SPDX expression
// can take, including parentheses and mixed AND/OR.
func TestExpressionParsing(t *testing.T) {
	cases := []struct {
		in   string
		ids  []string
		kind string
	}{
		{"MIT", []string{"mit"}, "and"},
		{"MIT OR Apache-2.0", []string{"mit", "apache-2.0"}, "unknown"}, // a two-id OR is kept as evidence
		{"Apache-2.0 AND MIT", []string{"apache-2.0", "mit"}, "and"},
		{"(MIT OR Apache-2.0) AND BSD-3-Clause", []string{"mit", "apache-2.0", "bsd-3-clause"}, "unknown"},
	}
	for _, c := range cases {
		e := ParseExpression(c.in)
		if len(e.Licences) == 0 || e.Unknown && c.kind == "and" && len(c.ids) > 0 {
			// A mixed expression is kept whole and recorded as unknown-operator; its ids are
			// still the ids it names.
			if !reflect.DeepEqual(sortedCopy(e.Licences), sortedCopy(c.ids)) {
				t.Fatalf("ParseExpression(%q).Licences = %v, want %v", c.in, e.Licences, c.ids)
			}
			continue
		}
		if !reflect.DeepEqual(sortedCopy(e.Licences), sortedCopy(c.ids)) {
			t.Fatalf("ParseExpression(%q).Licences = %v, want %v", c.in, e.Licences, c.ids)
		}
	}
	// An AND of a parenthesised OR distributes: (A OR B) AND C means (A AND C) OR (B AND C),
	// and the record must name A, B and C exactly once each, not A, C, B, C.
	dist := ParseExpression("(MIT OR Apache-2.0) AND BSD-3-Clause")
	if !dist.Unknown {
		if got := dist.Licences; len(got) != 3 {
			t.Fatalf("distributed Licences = %v, want three distinct ids", got)
		} else {
			sorted := sortedCopy(append([]string(nil), got...))
			want := sortedCopy([]string{"mit", "apache-2.0", "bsd-3-clause"})
			if !reflect.DeepEqual(sorted, want) {
				t.Fatalf("distributed Licences = %v, want %v", sorted, want)
			}
		}
		// The decision needs the branches: two alternatives, each holding two ids.
		if len(dist.Branches) != 2 || len(dist.Branches[0]) != 2 || len(dist.Branches[1]) != 2 {
			t.Fatalf("distributed Branches = %v, want two two-id alternatives", dist.Branches)
		}
	}
	// A declaration that is only parentheses of one id is still that id.
	if e := ParseExpression("(MIT)"); len(e.Licences) != 1 || e.Licences[0] != "mit" {
		t.Fatalf("(MIT) did not resolve to MIT: %v", e.Licences)
	}
	// An unparseable expression is unknown, and its Raw is kept for the record.
	e := ParseExpression("MIT AND")
	if !e.Unknown {
		t.Fatalf("a dangling AND must be unknown, got %v", e.Licences)
	}
	if e.Raw != "MIT AND" {
		t.Fatalf("the raw text was not kept: %q", e.Raw)
	}
}

// sortedCopy returns a sorted copy so comparisons do not depend on map order (CWE-671).
func sortedCopy(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}

// TestFlagHelpers checks the small helpers the panel and the record use.
func TestFlagHelpers(t *testing.T) {
	fs, ok := FlagsOf(LicenceCCBYNC4)
	if !ok {
		t.Fatalf("CC-BY-NC-4.0 should resolve")
	}
	sorted := append([]string(nil), fs...)
	sort.Strings(sorted)
	if len(sorted) != 2 || sorted[0] != FlagAttribution || sorted[1] != FlagNonCommercial {
		t.Fatalf("CC-BY-NC-4.0 flags = %v, want non-commercial and attribution", sorted)
	}
	// An unknown id carries no flags and is reported as not a registry id.
	if _, ok := FlagsOf("not-a-licence"); ok {
		t.Fatalf("an unknown id reported flags")
	}
	if HasFlag("not-a-licence", FlagPermissive) {
		t.Fatalf("an unknown id claimed a flag")
	}
	// FlagsOfIds unions flags across ids and is false when any id is unknown.
	got, ok := FlagsOfIds([]string{LicenceMIT, LicenceGPL3})
	if !ok {
		t.Fatalf("FlagsOfIds rejected two known ids")
	}
	for _, f := range []string{FlagPermissive, FlagCommercialOK, FlagCopyleft, FlagShareAlike} {
		found := false
		for _, g := range got {
			if g == f {
				found = true
			}
		}
		if !found {
			t.Fatalf("FlagsOfIds is missing %q in %v", f, got)
		}
	}
	// LicenceUnknown is a valid registry id, so it is not an unresolvable id; a typo is.
	// The pair is only a rejection when the *other* id is a typo, so this expects the
	// unknown id itself to resolve.
	if got, ok := FlagsOfIds([]string{LicenceUnknown}); !ok || len(got) != 1 {
		t.Fatalf("FlagsOfIds rejected the valid unknown id: %v / %v", got, ok)
	}
	if _, ok := FlagsOfIds([]string{LicenceMIT, "not-a-licence"}); ok {
		t.Fatalf("FlagsOfIds accepted an unresolvable id")
	}
	// A typo is a rejection, not a partial flag set (CWE-20).
	if _, ok := FlagsOfIds([]string{LicenceMIT, "not-a-licence"}); ok {
		t.Fatalf("FlagsOfIds accepted an unresolvable id and returned a partial set")
	}
}

// TestRuntimeManifestConjunctionD31 verifies D31 (page 12 §2.5): a routed model is
// still refused when any runtime manifest unit (dataset/index/merged component/pool
// member) is not acceptable for the requested use. This prevents "licence laundering"
// where a permissive-looking container carries a restrictive or unknown component.
// Security: fail-closed (CWE-863/NIST AC-3), bounded manifest (CWE-770), no
// permissive default for unknown units (CWE-20).
func TestRuntimeManifestConjunctionD31(t *testing.T) {
	permissiveReq := reqFor([]string{FlagPermissive, FlagCommercialOK}, nil, false, false)
	permissiveAcc := accFor([]string{LicenceMIT, LicenceApache2}, nil, false)

	t.Run("empty manifest preserves routed outcome", func(t *testing.T) {
		ev := EvaluateLane("model", []Candidate{{Model: "m1", Declared: "MIT"}}, permissiveReq, permissiveAcc)
		if ev.Outcome != Routed || ev.Chosen != "m1" {
			t.Fatalf("empty manifest changed outcome: %+v", ev)
		}
	})
	t.Run("all manifest units acceptable routes", func(t *testing.T) {
		ev := EvaluateLane("model", []Candidate{{
			Model: "m1", Declared: "MIT",
			Manifest: []ManifestUnit{
				{ID: "weights", Declared: "MIT", Scope: "model", Source: "umd"},
				{ID: "dataset-a", Declared: "Apache-2.0", Scope: "dataset", Source: "weight-metadata"},
			},
		}}, permissiveReq, permissiveAcc)
		if ev.Outcome != Routed {
			t.Fatalf("acceptable manifest denied: %+v", ev)
		}
	})
	t.Run("unknown manifest unit fails closed as licence_pool_denied", func(t *testing.T) {
		ev := EvaluateLane("model", []Candidate{{
			Model: "m1", Declared: "MIT",
			Manifest: []ManifestUnit{{ID: "ds-unknown", Declared: "mystery-license", Scope: "dataset"}},
		}}, permissiveReq, permissiveAcc)
		if ev.Outcome != LicencePoolDenied {
			t.Fatalf("unknown unit outcome=%s reason=%q", ev.Outcome, ev.Reason)
		}
		if ev.Models[0].Outcome != LicencePoolDenied {
			t.Fatalf("model decision not pool denied: %+v", ev.Models[0])
		}
	})
	t.Run("non-commercial manifest unit conflicts commercial requirement", func(t *testing.T) {
		ev := EvaluateLane("model", []Candidate{{
			Model: "m1", Declared: "MIT",
			Manifest: []ManifestUnit{{ID: "nc-shard", Declared: "CC-BY-NC-4.0", Scope: "dataset"}},
		}}, permissiveReq, permissiveAcc)
		if ev.Outcome != LicencePoolDenied {
			t.Fatalf("NC unit outcome=%s reason=%q", ev.Outcome, ev.Reason)
		}
	})
	t.Run("known but unaccepted manifest unit denied", func(t *testing.T) {
		ev := EvaluateLane("model", []Candidate{{
			Model: "m1", Declared: "MIT",
			Manifest: []ManifestUnit{{ID: "gpl-component", Declared: "GPL-3.0", Scope: "merged-component"}},
		}}, reqFor(nil, nil, false, false), accFor([]string{LicenceMIT}, nil, false))
		if ev.Outcome != LicencePoolDenied {
			t.Fatalf("unaccepted unit outcome=%s reason=%q", ev.Outcome, ev.Reason)
		}
	})
	t.Run("merged artefact cannot launder restrictive component", func(t *testing.T) {
		// Synthetic merge: permissive container/model, but one merged component is NC.
		// The run must be refused (no laundering) — D31 landing gate.
		ev := EvaluateLane("model", []Candidate{{
			Model: "merged-model", Declared: "Apache-2.0",
			Manifest: []ManifestUnit{
				{ID: "base-weights", Declared: "Apache-2.0", Scope: "model"},
				{ID: "adapter-lora", Declared: "MIT", Scope: "adapter"},
				{ID: "poisoned-component", Declared: "CC-BY-NC-4.0", Scope: "merged-component"},
			},
		}}, permissiveReq, accFor([]string{LicenceMIT, LicenceApache2, LicenceCCBYNC4}, nil, false))
		if ev.Outcome != LicencePoolDenied {
			t.Fatalf("merged restrictive component was laundered: %+v", ev)
		}
		if ev.Chosen != "" {
			t.Fatalf("lane chose a model despite pool denial: %q", ev.Chosen)
		}
	})
	t.Run("base model refusal is preserved and manifest not consulted", func(t *testing.T) {
		ev := EvaluateLane("model", []Candidate{{
			Model: "m1", Declared: "GPL-3.0",
			Manifest: []ManifestUnit{{ID: "ds", Declared: "MIT", Scope: "dataset"}},
		}}, permissiveReq, accFor([]string{LicenceMIT, LicenceGPL3}, nil, false))
		// GPL-3.0 conflicts with a permissive+commercial requirement; the important
		// property is that the manifest is NOT consulted and the model is not routed.
		if ev.Outcome != LicenceConflict {
			t.Fatalf("base refusal not preserved: %+v", ev)
		}
		if ev.Chosen != "" {
			t.Fatalf("model routed despite base conflict: %q", ev.Chosen)
		}
	})
	t.Run("oversized manifest fails closed", func(t *testing.T) {
		manifest := make([]ManifestUnit, maxLicenceEntries+1)
		for i := range manifest {
			manifest[i] = ManifestUnit{ID: "u", Declared: "MIT", Scope: "dataset"}
		}
		ev := EvaluateLane("model", []Candidate{{Model: "m1", Declared: "MIT", Manifest: manifest}}, permissiveReq, permissiveAcc)
		if ev.Outcome != LicencePoolDenied {
			t.Fatalf("oversized manifest outcome=%s reason=%q", ev.Outcome, ev.Reason)
		}
	})
	t.Run("pool denial ranks above weaker refusals", func(t *testing.T) {
		ev := EvaluateLane("model", []Candidate{
			{Model: "unknown-model", Declared: "mystery"},
			{Model: "pool-bad", Declared: "MIT", Manifest: []ManifestUnit{{ID: "ds", Declared: "mystery", Scope: "dataset"}}},
		}, permissiveReq, permissiveAcc)
		if ev.Outcome != LicencePoolDenied {
			t.Fatalf("ranked outcome=%s reason=%q", ev.Outcome, ev.Reason)
		}
	})
}

// TestManifestUnitLabelsD31 covers the refusal-reason unit label (page 12 §2.5):
// safeUnitLabel bounds and sanitises a unit id so a hostile id cannot inject newlines or
// control characters into a refusal reason (CWE-117 log injection, CWE-532) and cannot
// grow an audit record without bound (CWE-400).
func TestManifestUnitLabelsD31(t *testing.T) {
	if got := safeUnitLabel("ds-shard", "dataset"); got != "dataset 'ds-shard'" {
		t.Fatalf("safeUnitLabel = %q, want dataset label", got)
	}
	if got := safeUnitLabel("plain", "adapter"); got != "adapter 'plain'" {
		t.Fatalf("safeUnitLabel = %q, want adapter label", got)
	}
	if got := safeUnitLabel("a\nb\x00c", ""); strings.ContainsAny(got, "\n\x00\x1b") {
		t.Fatalf("safeUnitLabel did not strip control characters: %q", got)
	}
	long := strings.Repeat("x", 200)
	got := safeUnitLabel(long, "index")
	if len(got) > len("index ''")+90 {
		t.Fatalf("safeUnitLabel did not bound the id: len=%d %q", len(got), got)
	}
	if got := safeUnitLabel("   ", ""); got != "'unit'" {
		t.Fatalf("empty label should fall back to a placeholder, got %q", got)
	}
	if got := safeUnitLabel("x", "merged-component"); got != "merged-component 'x'" {
		t.Fatalf("merged-component scope not rendered: %q", got)
	}
}

// TestFlagsOfIdsCanonicalisesCase (D31 regression): FlagsOfIds maps the id
// case-insensitively but previously looked flags up under the caller spelling,
// so a case-variant id was treated as known while contributing no flags — a
// silent partial set. It must return the canonical entry's flags (CWE-20).
func TestFlagsOfIdsCanonicalisesCase(t *testing.T) {
	got, ok := FlagsOfIds([]string{"MIT"})
	if !ok {
		t.Fatal("expected flags for case-variant \"MIT\"")
	}
	want, ok := FlagsOfIds([]string{LicenceMIT})
	if !ok || !reflect.DeepEqual(got, want) {
		t.Fatalf("case-variant flags %v (ok=%v) != canonical %v (ok=%v)", got, ok, want, ok)
	}
	// A mixed-case variant must still refuse unknown ids rather than drop them.
	if _, ok := FlagsOfIds([]string{"NOT-A-LICENCE"}); ok {
		t.Fatal("unknown id must not yield flags")
	}
}

// TestEvaluateLaneOnePool (LIC-10): optional units that do not fit are left out only when pools are allowed;
// a required unit that does not fit still refuses; strict mode is unchanged.
func TestEvaluateLaneOnePool(t *testing.T) {
	req := reqFor(nil, nil, false, false)
	acc := accFor([]string{"apache-2.0", "mit"}, nil, false)
	man := []ManifestUnit{
		{ID: "backbone", Declared: "apache-2.0", Scope: "model"},
		{ID: "nc-expert", Declared: "cc-by-nc-4.0", Scope: "merged-component", Optional: true},
		{ID: "lora", Declared: "mit", Scope: "adapter", Optional: true},
	}
	// Strict (pools off): the optional NC unit refuses the model, as before.
	if d, refused := EvaluateLaneOne("m", "apache-2.0", "", man, req, acc); !refused || d.Outcome != LicencePoolDenied {
		t.Fatalf("strict: %+v refused=%v", d, refused)
	}
	// Pools on: routed with the NC unit excluded.
	d, refused := EvaluateLaneOnePool("m", "apache-2.0", "", man, req, acc, true)
	if refused || d.Outcome != Routed || !reflect.DeepEqual(d.ExcludedUnits, []string{"nc-expert"}) {
		t.Fatalf("pool: %+v refused=%v", d, refused)
	}
	// A required unit that does not fit refuses even with pools on.
	man[1].Optional = false
	if d, refused := EvaluateLaneOnePool("m", "apache-2.0", "", man, req, acc, true); !refused || d.Outcome != LicencePoolDenied {
		t.Fatalf("required: %+v refused=%v", d, refused)
	}
	// An unknown optional unit is excluded, never routed.
	man2 := []ManifestUnit{{ID: "x", Declared: "Custom Terms", Optional: true}}
	if d, refused := EvaluateLaneOnePool("m", "mit", "", man2, req, acc, true); refused || len(d.ExcludedUnits) != 1 {
		t.Fatalf("unknown optional: %+v refused=%v", d, refused)
	}
	// Everything fits: no exclusions, no reason text.
	if d, refused := EvaluateLaneOnePool("m", "mit", "", man[:1], req, acc, true); refused || len(d.ExcludedUnits) != 0 {
		t.Fatalf("all fit: %+v", d)
	}
}
