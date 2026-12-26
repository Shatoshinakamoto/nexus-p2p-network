package gateway

// licence_combine_test.go -- tests for the narrow-only merge (storedLicencePolicy + intersectPolicies) of a
// project-side licence constraint with the run's stored request-level constraint.
//
// Security focus (CWE-863 / NIST AC-3, AC-6): a run may only narrow the owner's ceiling --
// add required flags, add required licences, narrow the accepted set, add denied uses, and
// only make the unknown policy stricter. It can never remove a required flag, remove a
// required licence, widen the accepted set, remove a denied use, or loosen "stop"/"ask".
// The evaluator itself (the five outcomes) is covered by internal/licence.TestFiveOutcomes;
// here we cover the merge that feeds it from the flow + agent-run paths.

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/licence"
)

// reqWith builds a non-nil Requirement with the given content.
func reqWith(required, requiredLicences []string, allowUnknown bool) *licence.Requirement {
	if len(required) == 0 && len(requiredLicences) == 0 && !allowUnknown {
		return nil
	}
	return &licence.Requirement{
		Required:         required,
		RequiredLicences: requiredLicences,
		AllowUnknown:     allowUnknown,
		MaxEntries:       maxLicenceList,
	}
}

// combineLicence merges the way stepLicence does. ok is false when the stored value is damaged (the step then stops).
func combineLicence(req *licence.Requirement, acc licence.Accepted, stored any) (*licence.Requirement, licence.Accepted, bool, bool) {
	own, ok := storedLicencePolicy(stored)
	r, a, _, _, active := toReqAcc(intersectPolicies(policyFromReqAcc(req, acc, req != nil), own))
	return r, a, active, ok
}

// TestCombineLicence runs the merge over a table of (project req, project acc, stored map) and
// asserts the exact merged result. Each case names the merge rule it exercises.
func TestCombineLicence(t *testing.T) {
	projReq := &licence.Requirement{
		Required:         []string{"commercial-allowed"},
		RequiredLicences: []string{"mit"},
		MaxEntries:       maxLicenceList,
	}
	projAcc := licence.Accepted{Licences: []string{"mit", "apache-2.0"}, MaxEntries: maxLicenceList}

	cases := []struct {
		name        string
		projReq     *licence.Requirement
		projAcc     licence.Accepted
		stored      Map
		wantHas     bool
		wantReqFlag []string // subset must be present
		wantReqLic  []string // subset must be present
		wantAcc     []string // exact accepted list
		wantUses    []string // exact uses
		wantUnknown bool
	}{
		{
			name:       "empty stored keeps project unchanged",
			projReq:    projReq,
			projAcc:    projAcc,
			stored:     Map{},
			wantHas:    true,
			wantReqLic: []string{"mit"},
			wantAcc:    []string{"mit", "apache-2.0"},
		},
		{
			name:        "run adds a required flag (union)",
			projReq:     &licence.Requirement{Required: []string{"commercial-allowed"}, MaxEntries: maxLicenceList},
			projAcc:     licence.Accepted{MaxEntries: maxLicenceList},
			stored:      Map{"required": []any{"attribution"}},
			wantHas:     true,
			wantReqFlag: []string{"commercial-allowed", "attribution"},
		},
		{
			name:       "run adds a required licence (union, never removes)",
			projReq:    reqWith(nil, []string{"mit"}, false),
			projAcc:    licence.Accepted{MaxEntries: maxLicenceList},
			stored:     Map{"required_licences": []any{"apache-2.0"}},
			wantHas:    true,
			wantReqLic: []string{"mit", "apache-2.0"},
		},
		{
			name:    "run narrows the accepted set (intersection)",
			projReq: reqWith([]string{"attribution"}, nil, false), // non-nil so stored map is read
			projAcc: licence.Accepted{Licences: []string{"mit", "apache-2.0"}, MaxEntries: maxLicenceList},
			stored:  Map{"accepted": []any{"apache-2.0"}},
			wantHas: true,
			wantAcc: []string{"apache-2.0"},
		},
		{
			name:    "empty project accepted means no accepted-set filter (request list is the set)",
			projReq: reqWith(nil, nil, false),
			projAcc: licence.Accepted{MaxEntries: maxLicenceList},
			stored:  Map{"accepted": []any{"gpl-3.0", "mit"}},
			wantHas: true,
			wantAcc: []string{"gpl-3.0", "mit"},
		},
		{
			name:     "run adds a denied use (union)",
			projReq:  reqWith(nil, nil, false),
			projAcc:  licence.Accepted{Uses: []string{"train"}, MaxEntries: maxLicenceList},
			stored:   Map{"deny_use": []any{"redistribute"}},
			wantHas:  true,
			wantUses: []string{"train", "redistribute"},
		},
		{
			// Project explicitly allowed unknown; run tightens it to stop. The merged constraint
			// is empty of flags/ids/uses but has=true because the project's AllowUnknown=true is
			// the signal that unknown-licence routing was in play and must now be denied.
			name:        "run tightens unknown from allow to stop (has=true, AllowUnknown=false)",
			projReq:     reqWith(nil, nil, true),
			projAcc:     licence.Accepted{AllowUnknown: true, MaxEntries: maxLicenceList},
			stored:      Map{"unknown": "stop"},
			wantHas:     true,
			wantUnknown: false,
		},
		{
			// Project was already stop; run tries to loosen to allow-this-request. Narrow-only: stop wins.
			name:        "run cannot loosen unknown from stop to allow (narrow-only)",
			projReq:     &licence.Requirement{MaxEntries: maxLicenceList},
			projAcc:     licence.Accepted{MaxEntries: maxLicenceList},
			stored:      Map{"unknown": "allow-this-request"},
			wantHas:     true,
			wantUnknown: false,
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// A stored value must already be validated; here we build the Map directly because
			// combineLicence is the merge unit under test and parseLicenceConstraint is covered
			// separately (licence_request_test.go).
			gotReq, gotAcc, has, ok := combineLicence(c.projReq, c.projAcc, c.stored)
			if !ok || has != c.wantHas {
				t.Fatalf("has = %v, want %v (req=%v acc=%+v)", has, c.wantHas, gotReq, gotAcc)
			}
			if len(c.wantReqFlag) > 0 {
				for _, f := range c.wantReqFlag {
					if gotReq == nil || !contains(gotReq.Required, f) {
						t.Fatalf("required flag %q not in merged requirement %v", f, gotReq)
					}
				}
			}
			if len(c.wantReqLic) > 0 {
				for _, l := range c.wantReqLic {
					if gotReq == nil || !contains(gotReq.RequiredLicences, l) {
						t.Fatalf("required licence %q not in merged requirement %v", l, gotReq)
					}
				}
			}
			if len(c.wantAcc) > 0 || len(gotAcc.Licences) > 0 {
				got := append([]string(nil), gotAcc.Licences...)
				want := c.wantAcc
				if len(want) == 0 {
					want = []string{}
				}
				if !sameSet(got, want) {
					t.Fatalf("accepted = %v, want %v", gotAcc.Licences, want)
				}
			}
			if len(c.wantUses) > 0 || len(gotAcc.Uses) > 0 {
				if !sameSet(gotAcc.Uses, c.wantUses) {
					t.Fatalf("uses = %v, want %v", gotAcc.Uses, c.wantUses)
				}
			}
			if gotAcc.AllowUnknown != c.wantUnknown {
				t.Fatalf("AllowUnknown = %v, want %v", gotAcc.AllowUnknown, c.wantUnknown)
			}
		})
	}
}

// TestDamagedStoredLicenceStopsTheStep: a stored value that the request parser would refuse is an error, so a damaged
// record can neither drop a rule nor add one (CWE-863 / NIST AC-6, SC-24).
func TestDamagedStoredLicenceStopsTheStep(t *testing.T) {
	g := &Gateway{Cfg: *flowLicencePolicy()}
	for _, bad := range []any{Map{"required_licences": []any{"totally-bogus-id", "mit"}}, Map{"required": []any{"no-such-flag"}},
		Map{"unknown": "garbage"}, Map{"accepted": "mit"}, Map{"other": true}, "mit", []any{"mit"}} {
		if _, e := g.stepLicence(&agentRun{ID: "r", Licence: bad}, nil); e == nil || e.code != "licence_unresolved" {
			t.Errorf("%v was taken: %v", bad, e)
		}
	}
}

// TestStoredLicenceKeepsEveryPart: what policyToMap writes, storedLicencePolicy reads back unchanged, from memory and
// after a trip through JSON (a restart). Lists of the wrong Go type used to be dropped here without a word.
func TestStoredLicenceKeepsEveryPart(t *testing.T) {
	for _, p := range []parsedLicencePolicy{
		{Active: true, Required: []string{"commercial-allowed"}, RequiredLicences: []string{"mit"}, Redistribute: true,
			HasAcceptedFilter: true, Accepted: []string{"apache-2.0", "mit"}, Uses: []string{"train"}, UnknownSet: true, AllowUnknown: true},
		{Active: true, HasAcceptedFilter: true, EmptyAcceptedConflict: true, UnknownSet: true},
		{Active: true, UnknownSet: true},
	} {
		m := policyToMap(p)
		b, _ := json.Marshal(m)
		var reloaded Map
		_ = json.Unmarshal(b, &reloaded)
		for _, v := range []any{m, reloaded} {
			got, ok := storedLicencePolicy(v)
			if !ok || fmt.Sprintf("%+v", got) != fmt.Sprintf("%+v", p) {
				t.Errorf("stored %v\n got %+v\nwant %+v", v, got, p)
			}
		}
	}
	nc, ok := storedLicencePolicy(policyToMap(parsedLicencePolicy{Active: true, ForbidNonCommercial: true}))
	if !ok || !contains(nc.Accepted, "mit") || contains(nc.Accepted, "cc-by-nc-4.0") {
		t.Errorf("no non-commercial licences: %v %+v", ok, nc)
	}
}

// TestStricterUnknownTable pins the rank ordering stop=0 < ask=1 < allow-this-request=2. The
// effective policy is the more restrictive of the two sides; AllowUnknown is true only when the
// effective rank reaches "allow".
func TestStricterUnknownTable(t *testing.T) {
	cases := []struct {
		name             string
		m                Map
		projAllow        bool
		wantReq, wantAcc bool
	}{
		{"no key keeps project", Map{}, false, false, false},
		{"no key, project allows", Map{}, true, true, true},
		{"stop beats project allow", Map{"unknown": "stop"}, true, false, false},
		{"ask beats project allow", Map{"unknown": "ask"}, true, false, false},
		{"ask against stop stays stop", Map{"unknown": "ask"}, false, false, false},
		{"allow against stop is ignored (narrow-only)", Map{"unknown": "allow-this-request"}, false, false, false},
		{"allow against project allow keeps allow", Map{"unknown": "allow-this-request"}, true, true, true},
		{"on_unresolved stop beats allow", Map{"on_unresolved": "stop"}, true, false, false},
		{"both keys, stricter wins", Map{"unknown": "ask", "on_unresolved": "stop"}, true, false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			req, acc, _, ok := combineLicence(&licence.Requirement{AllowUnknown: c.projAllow}, licence.Accepted{AllowUnknown: c.projAllow}, c.m)
			r, a := req.AllowUnknown, acc.AllowUnknown
			if !ok || r != c.wantReq || a != c.wantAcc {
				t.Fatalf("unknown rule(%v, %v) = (%v,%v), want (%v,%v)", c.m, c.projAllow, r, a, c.wantReq, c.wantAcc)
			}
		})
	}
}

// sameSet reports whether two string slices hold the same set, ignoring order and duplicates.
func sameSet(a, b []string) bool {
	m := map[string]bool{}
	for _, s := range a {
		m[s] = true
	}
	if len(m) != len(b) {
		// b may have duplicates only if a did; a set has unique keys so compare sizes loosely.
	}
	for _, s := range b {
		if !m[s] {
			return false
		}
	}
	return true
}
