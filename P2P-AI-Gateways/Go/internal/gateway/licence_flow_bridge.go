package gateway

// licence_flow_bridge.go -- bridge a project's resolved flow "licence" block into the routing
// decision inputs used by plan() (internal/licence.Evaluate).
//
// Purpose: make the licence gate active for real runs. The gate in plan() is fail-closed but
// inert until Canon.Licence is populated; this file resolves the project's effective flow and maps
// its licence block into the Requirement/Accepted pair.
//
// Trust boundaries / inputs: the flow file is project content (untrusted, written by members and,
// via promoted drafts, by models). The owner's policy ceiling comes from gateway/project settings
// (trusted config). Resolution uses flow.Resolve which enforces narrow-only against Policy.Licence.
//
// Security controls:
//   - CWE-863 / NIST AC-3, AC-6: the result is an authorization constraint applied server-side in
//     plan(); it never grants access. Unknown/unresolvable declarations resolve to "unknown" and
//     are denied unless the effective policy explicitly allows allow-this-request, and never when
//     named required licences are present (internal/licence.Evaluate).
//   - CWE-15 / NIST CM-7: the flow is read from the main project version and resolved through the
//     narrow-only policy merge; a flow cannot widen an owner/gateway ceiling.
//   - CWE-20: values were already validated against the registry vocabulary by flow.Parse/Resolve;
//     this bridge only maps validated fields and ignores empty blocks.
//   - CWE-209 / CWE-532: no prompt text, secrets, node names, or raw file content in errors/logs.
//
// Dependencies: internal/flow and internal/licence (this repository) and the standard library.

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/flow"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/licence"
)

// stepLicence returns the licence policy for one agent step: the project's flow block (of the project the step just
// re-authorized, NIST AC-3) and the constraint of the run itself, merged by intersectPolicies, the same narrow-only
// merge that chats and key ceilings use. Either side alone is enough to make the policy active.
//
// Errors: 503 licence_unresolved when the project's flow or the stored constraint cannot be read; the step must then
// stop, and the model call never runs (CWE-863, NIST SC-24).
//
// SECURITY: until 2026-12-26 a run constraint was applied only together with a project block, a project block only
// together with a run constraint, and the merge could not read the list type the constraint was stored with, so
// neither held. Errors carry no flow content (CWE-209).
func (g *Gateway) stepLicence(run *agentRun, pr *Project) (parsedLicencePolicy, *apiErr) {
	unresolved := newErr(503, "the project's licence policy could not be resolved", "licence_unresolved")
	project, e := g.projectLicencePolicy(pr)
	if e != nil {
		return parsedLicencePolicy{}, e
	}
	if run == nil {
		return project, nil
	}
	own, ok := storedLicencePolicy(run.Licence)
	if !ok {
		return parsedLicencePolicy{}, unresolved
	}
	return intersectPolicies(project, own), nil
}

// projectLicencePolicy is the licence block of a project's flow as a policy (inactive without a project or a block).
// Errors: 503 licence_unresolved. SECURITY: the caller must not route after an error (CWE-863, NIST SC-24).
func (g *Gateway) projectLicencePolicy(pr *Project) (parsedLicencePolicy, *apiErr) {
	req, acc, has, err := g.resolveProjectLicence(pr)
	if err != nil {
		return parsedLicencePolicy{}, newErr(503, "the project's licence policy could not be resolved", "licence_unresolved")
	}
	return policyFromReqAcc(req, acc, has), nil
}

// licenceCtxKey carries a project's licence rule to completeOnceFormat.
type licenceCtxKey struct{}

// withProjectLicence returns ctx with the licence rule of pr's flow, for a model call made on the project's behalf that
// is not an agent step (the planning and improving calls of a mission, a schedule). pr may be nil (no rule).
// Errors: 503 licence_unresolved. SECURITY: the caller must not call the model after an error (CWE-863, NIST SC-24).
func (g *Gateway) withProjectLicence(ctx context.Context, pr *Project) (context.Context, *apiErr) {
	lic, e := g.projectLicencePolicy(pr)
	if e != nil {
		return ctx, e
	}
	return context.WithValue(ctx, licenceCtxKey{}, lic), nil
}

// licenceFrom is the rule withProjectLicence stored; the zero value (no rule) when there is none.
func licenceFrom(ctx context.Context) parsedLicencePolicy {
	lic, _ := ctx.Value(licenceCtxKey{}).(parsedLicencePolicy)
	return lic
}

// storedLicencePolicy reads the constraint a run was stored with (policyToMap). nil means none; ok is false for
// anything the request parser would refuse.
//
// SECURITY: the value goes through JSON and the request's own strict parser, so a record in memory and one read back
// from disk or Redis give the same policy, and a damaged one stops the run instead of losing its rule (CWE-502,
// CWE-863). An "accepted" list that is there but empty means that nothing is acceptable, never "no list".
func storedLicencePolicy(v any) (parsedLicencePolicy, bool) {
	if v == nil {
		return parsedLicencePolicy{}, true
	}
	b, err := json.Marshal(v)
	if err != nil {
		return parsedLicencePolicy{}, false
	}
	var m Map
	if json.Unmarshal(b, &m) != nil {
		return parsedLicencePolicy{}, false
	}
	req, acc, e := parseLicenceConstraint(m)
	if e != nil {
		return parsedLicencePolicy{}, false
	}
	p := policyFromReqAcc(req, acc, req != nil)
	if l, present := m["accepted"]; present && len(acc.Licences) == 0 && l != nil {
		p.HasAcceptedFilter, p.EmptyAcceptedConflict = true, true
	}
	return p, true
}

// resolveProjectLicence returns the licence Requirement/Accepted to apply to model routing for
// project pr. ok is false when no licence filter applies (no flow licence block / no project).
//
// SECURITY: the project's flow is loaded from the main version only (loadProjectFlow) and merged
// through flow.Resolve against flowPolicy(pr), so a draft or a wider-than-ceiling block cannot
// take effect (CWE-15, CWE-269). An unreadable/invalid flow fails closed by returning an error;
// callers must not route when this returns an error.
func (g *Gateway) resolveProjectLicence(pr *Project) (*licence.Requirement, licence.Accepted, bool, error) {
	if pr == nil {
		return nil, licence.Accepted{}, false, nil
	}
	pf, err := g.loadProjectFlow(pr, "")
	if err != nil {
		return nil, licence.Accepted{}, false, fmt.Errorf("resolve project licence: %w", err)
	}
	var file *flow.Flow
	if pf != nil && pf.parsed != nil {
		file = pf.parsed.Flow
	}
	// Resolve applies preset + file + policy narrow-only checks (including licence ceiling).
	// A flow without a licence block resolves to an effective flow whose Licence may be nil.
	eff, err := flow.Resolve(g.flowPolicy(pr), file, "")
	if err != nil {
		return nil, licence.Accepted{}, false, fmt.Errorf("resolve project licence policy: %w", err)
	}
	req, acc, has := licenceFromFlowSettings(eff.Flow)
	return req, acc, has, nil
}

// licenceFromFlowSettings maps a resolved flow's licence block to internal/licence inputs.
// It returns has=false when f or f.Licence is nil/empty, meaning "no licence filter".
//
// Mapping (page 12 / ADR-047 / flow schema):
//   - required        -> Requirement.Required (registry flags; schema-validated)
//   - accepted        -> Accepted.Licences (ids/SPDX expressions the project will use)
//   - deny_use        -> Accepted.Uses (uses the evaluator denies for restricted models)
//   - unknown / on_unresolved == allow-this-request -> AllowUnknown on both sides
//     (ask/stop mean do not route unknown; Evaluate enforces that boolean)
//
// SECURITY: AllowUnknown is set only for the explicit allow-this-request value. It never makes an
// unknown licence satisfy named required licences; Evaluate enforces that invariant (CWE-863).
func licenceFromFlowSettings(f *flow.Flow) (*licence.Requirement, licence.Accepted, bool) {
	if f == nil || f.Licence == nil {
		return nil, licence.Accepted{}, false
	}
	ls := f.Licence
	// An empty block is a no-op (same as absent) so a placeholder block does not deny everything.
	if len(ls.Required) == 0 && len(ls.Accepted) == 0 && ls.Unknown == "" && ls.OnUnresolved == "" && len(ls.DenyUse) == 0 {
		return nil, licence.Accepted{}, false
	}
	allowUnknown := ls.Unknown == flow.LicenceAllowThisRequest || ls.OnUnresolved == flow.LicenceAllowThisRequest
	req := &licence.Requirement{
		Required:     append([]string(nil), ls.Required...),
		Redistribute: false, // not represented in flow schema; project-level shipping decision is separate
		AllowUnknown: allowUnknown,
		MaxEntries:   maxLicenceList,
	}
	acc := licence.Accepted{
		Licences:     append([]string(nil), ls.Accepted...),
		Uses:         append([]string(nil), ls.DenyUse...),
		AllowUnknown: allowUnknown,
		MaxEntries:   maxLicenceList,
	}
	// SECURITY: normalise accepted entries through ParseExpression so canonical ids are used where
	// possible, matching parseLicenceConstraint behaviour. Invalid entries are impossible after
	// flow.Parse/Resolve, but fail closed by dropping them rather than passing a malformed value.
	if len(acc.Licences) > 0 {
		norm := make([]string, 0, len(acc.Licences))
		for _, s := range acc.Licences {
			e := licence.ParseExpression(s)
			if e.Unknown || len(e.Licences) == 0 {
				// Fail closed: an unresolvable entry would make Evaluate treat the model as
				// not accepted; keep the raw value so the evaluator's normal path refuses it.
				norm = append(norm, s)
				continue
			}
			if len(e.Licences) == 1 {
				norm = append(norm, e.Licences[0])
			} else {
				norm = append(norm, s)
			}
		}
		acc.Licences = norm
	}
	// SECURITY: an empty accepted list matches no known licence (licence.matchAccepted), so a block with only required
	// flags or an unknown rule refuses every model with a known licence. That is the strict reading, kept on purpose; the
	// pages and the app say so (CWE-863, NIST SC-24).
	return req, acc, true
}
