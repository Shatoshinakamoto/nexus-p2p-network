package gateway

// licence_headers.go -- ADR-056 P2: request headers (X-P2P-Project-License,
// X-P2P-Accept-Licenses, X-P2P-License-Use), body p2p.license, per-API-key licence
// policy ceilings, and unified narrow-only policy intersection across chat, dialects,
// completions, embeddings, agent runs, failover, combos, and side models.
//
// Security controls:
//   - CWE-20 / ASVS V5: single header values only (repeated headers rejected with 400),
//     byte bounds enforced before tokenizing, control bytes refused, strict allow-lists.
//   - CWE-863 / NIST AC-3 / AC-6: narrow-only intersection across key ceiling, project
//     policy, request headers, and request body; empty accepted-set intersections fail
//     closed (LicenceConflictEmpty -> 403 licence_conflict) rather than turning unfiltered.

import (
	"encoding/json"
	"net/http"
	"sort"
	"strings"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/flow"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/licence"
)

const (
	hdrProjectLicense = "X-P2P-Project-License"
	hdrAcceptLicenses = "X-P2P-Accept-Licenses"
	hdrLicenseUse     = "X-P2P-License-Use"

	maxHdrProjectBytes = 256
	maxHdrAcceptBytes  = 1024
	maxHdrUseBytes     = 256
	maxP2PLicenceKeys  = 8
)

var acceptGroups = map[string][]string{
	"permissive": {
		licence.LicenceApache2, licence.LicenceMIT, licence.LicenceBSD3Clause,
		licence.LicenceCC0, licence.LicenceCCBY4,
	},
	"copyleft": {
		licence.LicenceAGPL3, licence.LicenceGPL3, licence.LicenceLGPL3,
	},
	"open-weights-policy": {
		licence.LicenceCCBYSA4, licence.LicenceCreativeMLOpenRAILM, licence.LicenceOpenRAILPlus,
		licence.LicenceLlama31, licence.LicenceLlama32, licence.LicenceLlama33, licence.LicenceLlama4,
		licence.LicenceGemma, licence.LicenceQwen, licence.LicenceStabilityCommunity,
		licence.LicenceDeepSeek,
	},
	"non-commercial": {
		licence.LicenceCCBYNC4, licence.LicenceCCBYNCS4, licence.LicenceFLUXDevNC,
		licence.LicenceQwenResearch, licence.LicenceMistralResearch, licence.LicenceMNPL,
	},
}

func allLicencesExceptFlags(forbidden ...string) []string {
	var out []string
	for _, id := range licence.LicenceIds() {
		if id == licence.LicenceUnknown {
			continue
		}
		skip := false
		for _, f := range forbidden {
			if licence.HasFlag(id, f) {
				skip = true
				break
			}
		}
		if !skip {
			out = append(out, id)
		}
	}
	return out
}

type parsedLicencePolicy struct {
	Active                bool
	Required              []string
	RequiredLicences      []string
	Redistribute          bool
	Accepted              []string
	HasAcceptedFilter     bool
	EmptyAcceptedConflict bool
	Uses                  []string
	ForbidNonCommercial   bool
	UnknownSet            bool
	AllowUnknown          bool
}

func hasControlBytes(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 {
			return true
		}
	}
	return false
}

func singleCleanHeader(r *http.Request, name string, maxBytes int) (string, bool, *apiErr) {
	if r == nil {
		return "", false, nil
	}
	vals := r.Header.Values(name)
	if len(vals) == 0 {
		return "", false, nil
	}
	if len(vals) > 1 {
		return "", false, newErr(400, name+" must appear at most once", "invalid_request")
	}
	v := strings.TrimSpace(vals[0])
	if v == "" {
		return "", false, newErr(400, name+" must not be empty", "invalid_request")
	}
	if len(v) > maxBytes || hasControlBytes(v) {
		return "", false, newErr(400, name+" is invalid or too large", "invalid_request")
	}
	return v, true, nil
}

func parseAcceptEntries(items []string) ([]string, *apiErr) {
	if len(items) > maxLicenceList {
		return nil, newErr(400, "too many entries in accepted licences", "invalid_request")
	}
	seen := map[string]bool{}
	var out []string
	add := func(id string) error {
		if len(out) >= maxLicenceList && !seen[id] {
			return errTooManyAccept()
		}
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
		return nil
	}
	for _, raw := range items {
		tok := strings.TrimSpace(raw)
		if tok == "" {
			return nil, newErr(400, "accepted licence entry must not be empty", "invalid_request")
		}
		low := strings.ToLower(tok)
		if groupIDs, isGroup := acceptGroups[low]; isGroup {
			for _, id := range groupIDs {
				if err := add(id); err != nil {
					return nil, newErr(400, err.Error(), "invalid_request")
				}
			}
			continue
		}
		if !licence.ValidAcceptedEntry(tok) {
			return nil, newErr(400, "unknown licence id or group in accepted licences", "invalid_request")
		}
		e := licence.ParseExpression(tok)
		val := tok
		if len(e.Licences) == 1 {
			val = e.Licences[0]
		}
		if err := add(val); err != nil {
			return nil, newErr(400, err.Error(), "invalid_request")
		}
	}
	return out, nil
}

type maxAcceptErr struct{}

func (maxAcceptErr) Error() string { return "accepted licences exceeds maximum entries" }
func errTooManyAccept() error      { return maxAcceptErr{} }

func parseUseTokens(items []string) (forbidNC, forbidDistill, redist, strictOpen, research bool, uses []string, e *apiErr) {
	if len(items) > 16 {
		return false, false, false, false, false, nil, newErr(400, "too many use tokens", "invalid_request")
	}
	seenUse := map[string]bool{}
	addUse := func(u string) {
		if !seenUse[u] {
			seenUse[u] = true
			uses = append(uses, u)
		}
	}
	for _, raw := range items {
		u := strings.ToLower(strings.TrimSpace(raw))
		switch u {
		case "":
			return false, false, false, false, false, nil, newErr(400, "use token must not be empty", "invalid_request")
		case "commercial":
			forbidNC = true
		case "research", "non-commercial":
			research = true
		case "train":
			forbidDistill = true
			addUse("train")
		case "redistribute":
			redist = true
			addUse("redistribute")
		case "copy-outputs":
			addUse("copy-outputs")
		case "strict-open":
			strictOpen = true
		default:
			return false, false, false, false, false, nil, newErr(400, "unknown use in license use policy", "invalid_request")
		}
	}
	if forbidNC && research {
		return false, false, false, false, false, nil, newErr(400, "commercial and non-commercial uses conflict", "invalid_request")
	}
	return forbidNC, forbidDistill, redist, strictOpen, research, uses, nil
}

func policyFromProjectAndUses(projExpr string, hasProj bool, acceptItems []string, hasAccept bool, useItems []string, hasUse bool) (parsedLicencePolicy, *apiErr) {
	var p parsedLicencePolicy
	if !hasProj && !hasAccept && !hasUse {
		return p, nil
	}
	p.Active = true

	projectHasNC := false
	if hasProj {
		low := strings.ToLower(strings.TrimSpace(projExpr))
		if low != "proprietary" && low != "all-rights-reserved" {
			expr := licence.ParseExpression(projExpr)
			if expr.Unknown || len(expr.Licences) == 0 {
				return p, newErr(400, "invalid X-P2P-Project-License", "invalid_request")
			}
			for _, id := range expr.Licences {
				if id == licence.LicenceUnknown {
					return p, newErr(400, "invalid X-P2P-Project-License", "invalid_request")
				}
				if licence.HasFlag(id, licence.FlagNonCommercial) {
					projectHasNC = true
				}
			}
		}
	}

	var forbidNC, forbidDistill, redist, strictOpen, research bool
	var uses []string
	if hasUse {
		var e *apiErr
		forbidNC, forbidDistill, redist, strictOpen, research, uses, e = parseUseTokens(useItems)
		if e != nil {
			return p, e
		}
	}
	if hasProj && !research && !projectHasNC {
		// Standard project licence (e.g. MIT / Apache-2.0 / GPL-3.0 / proprietary) defaults commercial.
		forbidNC = true
	}

	p.ForbidNonCommercial = forbidNC
	p.Redistribute = redist
	p.Uses = uses

	var accLists [][]string
	if hasAccept {
		acc, e := parseAcceptEntries(acceptItems)
		if e != nil {
			return p, e
		}
		accLists = append(accLists, acc)
	}
	if forbidNC {
		accLists = append(accLists, allLicencesExceptFlags(licence.FlagNonCommercial))
	}
	if forbidDistill {
		accLists = append(accLists, allLicencesExceptFlags(licence.FlagDistillDeriv))
	}
	if strictOpen {
		accLists = append(accLists, append(append([]string(nil), acceptGroups["permissive"]...), acceptGroups["copyleft"]...))
	}

	if len(accLists) > 0 {
		cur := accLists[0]
		for _, nxt := range accLists[1:] {
			cur = intersectEntrySets(cur, nxt)
		}
		p.HasAcceptedFilter = true
		p.Accepted = cur
		if len(cur) == 0 {
			p.EmptyAcceptedConflict = true
		}
	}
	return p, nil
}

func policyFromHeaders(r *http.Request) (parsedLicencePolicy, *apiErr) {
	proj, hasProj, e := singleCleanHeader(r, hdrProjectLicense, maxHdrProjectBytes)
	if e != nil {
		return parsedLicencePolicy{}, e
	}
	accRaw, hasAcc, e := singleCleanHeader(r, hdrAcceptLicenses, maxHdrAcceptBytes)
	if e != nil {
		return parsedLicencePolicy{}, e
	}
	useRaw, hasUse, e := singleCleanHeader(r, hdrLicenseUse, maxHdrUseBytes)
	if e != nil {
		return parsedLicencePolicy{}, e
	}
	var accItems, useItems []string
	if hasAcc {
		accItems = strings.Split(accRaw, ",")
	}
	if hasUse {
		useItems = strings.Split(useRaw, ",")
	}
	return policyFromProjectAndUses(proj, hasProj, accItems, hasAcc, useItems, hasUse)
}

func policyFromReqAcc(req *licence.Requirement, acc licence.Accepted, has bool) parsedLicencePolicy {
	if !has && req == nil && len(acc.Licences) == 0 && len(acc.Uses) == 0 && !acc.AllowUnknown {
		return parsedLicencePolicy{}
	}
	var p parsedLicencePolicy
	p.Active = true
	if req != nil {
		p.Required = append([]string(nil), req.Required...)
		p.RequiredLicences = append([]string(nil), req.RequiredLicences...)
		p.Redistribute = req.Redistribute
	}
	if len(acc.Licences) > 0 {
		p.HasAcceptedFilter = true
		p.Accepted = append([]string(nil), acc.Licences...)
	}
	p.Uses = append([]string(nil), acc.Uses...)
	p.UnknownSet = true
	p.AllowUnknown = acc.AllowUnknown || (req != nil && req.AllowUnknown)
	return p
}

func policyFromKeyCeiling(ls *flow.LicenceSettings) parsedLicencePolicy {
	if ls == nil {
		return parsedLicencePolicy{}
	}
	req, acc, has := licenceFromFlowSettings(&flow.Flow{Licence: ls})
	return policyFromReqAcc(req, acc, has)
}

func parseP2PLicenseValue(v any) (parsedLicencePolicy, *apiErr) {
	if v == nil {
		return parsedLicencePolicy{}, nil
	}
	m, ok := v.(Map)
	if !ok {
		return parsedLicencePolicy{}, newErr(400, "p2p.license must be an object", "invalid_request")
	}
	if len(m) == 0 {
		return parsedLicencePolicy{}, nil
	}
	if len(m) > maxP2PLicenceKeys {
		return parsedLicencePolicy{}, newErr(400, "p2p.license has too many keys", "invalid_request")
	}
	allowed := map[string]bool{
		"required": true, "accepted": true, "unknown": true, "deny_use": true, "on_unresolved": true,
		"project": true, "project_license": true, "accept": true, "use": true, "uses": true,
	}
	for k := range m {
		if !allowed[k] {
			return parsedLicencePolicy{}, newErr(400, "unknown field in p2p.license: "+safeField(k), "invalid_request")
		}
	}

	// 1. Standard 5-key licence block subset (if any of its keys are present).
	stdMap := Map{}
	for _, k := range []string{"required", "accepted", "unknown", "deny_use", "on_unresolved"} {
		if val, has := m[k]; has {
			stdMap[k] = val
		}
	}
	var stdPolicy parsedLicencePolicy
	if len(stdMap) > 0 {
		req, acc, e := parseLicenceConstraint(stdMap)
		if e != nil {
			return parsedLicencePolicy{}, e
		}
		stdPolicy = policyFromReqAcc(req, acc, req != nil)
	}

	// 2. Header-style convenience fields (`project` / `project_license`, `accept`, `use` / `uses`).
	proj := ""
	hasProj := false
	for _, k := range []string{"project_license", "project"} {
		if val, has := m[k]; has && val != nil {
			s, isStr := val.(string)
			if !isStr || strings.TrimSpace(s) == "" || len(s) > maxHdrProjectBytes || hasControlBytes(s) {
				return parsedLicencePolicy{}, newErr(400, "invalid p2p.license."+k, "invalid_request")
			}
			if hasProj && proj != strings.TrimSpace(s) {
				return parsedLicencePolicy{}, newErr(400, "conflicting project_license fields in p2p.license", "invalid_request")
			}
			proj, hasProj = strings.TrimSpace(s), true
		}
	}

	readListOrCSV := func(val any, field string) ([]string, bool, *apiErr) {
		switch x := val.(type) {
		case string:
			if strings.TrimSpace(x) == "" || len(x) > maxHdrAcceptBytes || hasControlBytes(x) {
				return nil, false, newErr(400, "invalid p2p.license."+field, "invalid_request")
			}
			return strings.Split(x, ","), true, nil
		case []any:
			if len(x) > maxLicenceList {
				return nil, false, newErr(400, "too many items in p2p.license."+field, "invalid_request")
			}
			out := make([]string, 0, len(x))
			for _, it := range x {
				s, ok := it.(string)
				if !ok || strings.TrimSpace(s) == "" || hasControlBytes(s) {
					return nil, false, newErr(400, "invalid entry in p2p.license."+field, "invalid_request")
				}
				out = append(out, s)
			}
			return out, true, nil
		default:
			return nil, false, newErr(400, "p2p.license."+field+" must be a string or array", "invalid_request")
		}
	}

	var accItems []string
	hasAcc := false
	if val, has := m["accept"]; has && val != nil {
		var e *apiErr
		if accItems, hasAcc, e = readListOrCSV(val, "accept"); e != nil {
			return parsedLicencePolicy{}, e
		}
	}

	var useItems []string
	hasUse := false
	for _, k := range []string{"use", "uses"} {
		if val, has := m[k]; has && val != nil {
			items, _, e := readListOrCSV(val, k)
			if e != nil {
				return parsedLicencePolicy{}, e
			}
			useItems = append(useItems, items...)
			hasUse = true
		}
	}

	convPolicy, e := policyFromProjectAndUses(proj, hasProj, accItems, hasAcc, useItems, hasUse)
	if e != nil {
		return parsedLicencePolicy{}, e
	}
	return intersectPolicies(stdPolicy, convPolicy), nil
}

func intersectEntrySets(a, b []string) []string {
	setB := map[string]bool{}
	for _, x := range b {
		setB[x] = true
	}
	var out []string
	seen := map[string]bool{}
	for _, x := range a {
		if setB[x] && !seen[x] {
			seen[x] = true
			out = append(out, x)
			continue
		}
		// Match single id against an SPDX expression if present.
		ea := licence.ParseExpression(x)
		if len(ea.Licences) == 1 && setB[ea.Licences[0]] && !seen[ea.Licences[0]] {
			seen[ea.Licences[0]] = true
			out = append(out, ea.Licences[0])
		}
	}
	return out
}

func unionStrings(lists ...[]string) []string {
	seen := map[string]bool{}
	var out []string
	for _, l := range lists {
		for _, s := range l {
			if s != "" && !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	return out
}

func intersectPolicies(policies ...parsedLicencePolicy) parsedLicencePolicy {
	var res parsedLicencePolicy
	anyUnknownFalse := false
	anyUnknownTrue := false
	for _, p := range policies {
		if !p.Active {
			continue
		}
		res.Active = true
		res.Required = unionStrings(res.Required, p.Required)
		res.RequiredLicences = unionStrings(res.RequiredLicences, p.RequiredLicences)
		res.Redistribute = res.Redistribute || p.Redistribute
		res.ForbidNonCommercial = res.ForbidNonCommercial || p.ForbidNonCommercial
		res.Uses = unionStrings(res.Uses, p.Uses)
		if p.EmptyAcceptedConflict {
			res.HasAcceptedFilter = true
			res.EmptyAcceptedConflict = true
			res.Accepted = nil
		} else if p.HasAcceptedFilter {
			if !res.HasAcceptedFilter {
				res.HasAcceptedFilter = true
				res.Accepted = append([]string(nil), p.Accepted...)
			} else if !res.EmptyAcceptedConflict {
				res.Accepted = intersectEntrySets(res.Accepted, p.Accepted)
				if len(res.Accepted) == 0 {
					res.EmptyAcceptedConflict = true
				}
			}
		}
		if p.UnknownSet {
			if p.AllowUnknown {
				anyUnknownTrue = true
			} else {
				anyUnknownFalse = true
			}
		} else {
			// A policy layer without explicit unknown: allow-this-request keeps unknown denied.
			anyUnknownFalse = true
		}
	}
	if res.Active {
		res.UnknownSet = true
		res.AllowUnknown = anyUnknownTrue && !anyUnknownFalse
	}
	return res
}

func toReqAcc(p parsedLicencePolicy) (req *licence.Requirement, acc licence.Accepted, forbidNC, conflictEmpty, active bool) {
	if !p.Active {
		return nil, licence.Accepted{}, false, false, false
	}
	r := &licence.Requirement{
		Required:         p.Required,
		RequiredLicences: p.RequiredLicences,
		Redistribute:     p.Redistribute,
		AllowUnknown:     p.AllowUnknown,
		MaxEntries:       maxLicenceList,
	}
	a := licence.Accepted{
		Licences:     p.Accepted,
		Uses:         p.Uses,
		AllowUnknown: p.AllowUnknown,
		MaxEntries:   maxLicenceList,
	}
	return r, a, p.ForbidNonCommercial, p.EmptyAcceptedConflict, true
}

// extractP2PLicense parses optional b["p2p"]["license"] and strips it from a cloned/clean
// b["p2p"] map so requests carrying only {"p2p": {"license": ...}} take normal chat routing
// rather than failing or invoking chatWithTools.
func extractP2PLicense(b Map) (parsedLicencePolicy, *apiErr) {
	if b == nil {
		return parsedLicencePolicy{}, nil
	}
	raw, has := b["p2p"]
	if !has {
		return parsedLicencePolicy{}, nil
	}
	p2pMap, ok := raw.(Map)
	if !ok {
		return parsedLicencePolicy{}, nil // leave type validation to chatWithTools
	}
	licRaw, hasLic := p2pMap["license"]
	if !hasLic {
		return parsedLicencePolicy{}, nil
	}
	pol, e := parseP2PLicenseValue(licRaw)
	if e != nil {
		return parsedLicencePolicy{}, e
	}
	// Strip "license" before chatWithTools sees b["p2p"].
	cp := make(Map, len(p2pMap))
	for k, v := range p2pMap {
		if k != "license" {
			cp[k] = v
		}
	}
	if len(cp) == 0 {
		delete(b, "p2p")
	} else {
		b["p2p"] = cp
	}
	return pol, nil
}

// resolveRequestLicence merges key ceiling, request headers, request body `licence`, and
// already-parsed `p2p.license` (all narrow-only).
func resolveRequestLicence(r *http.Request, key *APIKey, b Map, p2pPol parsedLicencePolicy) (parsedLicencePolicy, *apiErr) {
	var keyPol parsedLicencePolicy
	if key != nil && key.Licence != nil {
		keyPol = policyFromKeyCeiling(key.Licence)
	}
	hdrPol, e := policyFromHeaders(r)
	if e != nil {
		return parsedLicencePolicy{}, e
	}
	var bodyPol parsedLicencePolicy
	if b != nil {
		// SECURITY: "license" at the top level was ignored, so a caller believed in a rule that did not hold
		// (CWE-863). Both spellings stay valid inside "p2p".
		if _, wrong := b["license"]; wrong {
			return parsedLicencePolicy{}, newErr(400, "the field is spelled \"licence\"", "invalid_request")
		}
		if req, acc, e := parseLicenceConstraint(b["licence"]); e != nil {
			return parsedLicencePolicy{}, e
		} else {
			bodyPol = policyFromReqAcc(req, acc, req != nil)
		}
	}
	return intersectPolicies(keyPol, hdrPol, bodyPol, p2pPol), nil
}

// applyRequestLicence applies key ceiling + headers + body `licence` + `p2p.license` onto c.
func (g *Gateway) applyRequestLicence(r *http.Request, key *APIKey, b Map, p2pPol parsedLicencePolicy, c *Canon) *apiErr {
	if c == nil {
		return nil
	}
	merged, e := resolveRequestLicence(r, key, b, p2pPol)
	if e != nil {
		return e
	}
	req, acc, forbidNC, conflictEmpty, active := toReqAcc(merged)
	if active {
		c.Licence = req
		c.LicenceAccepted = acc
		c.LicenceForbidNC = forbidNC
		c.LicenceConflictEmpty = conflictEmpty
	}
	return nil
}

// checkModelLicence evaluates a single model (e.g. embeddings or combo precheck) against
// ADR-056 L0 + request licence policy without selecting/dialing any node.
func (g *Gateway) checkModelLicence(c *Canon, model string) *apiErr {
	tmp := *c
	tmp.Model = model
	if reason := g.licenceReasonLocked(&tmp, nil); reason != "" {
		return licenceReasonToErr(reason)
	}
	return nil
}

func licenceReasonToErr(reason string) *apiErr {
	code := licenceErrorCode(reason)
	if code == "licence_conflict" {
		if reason == licence.ServingReason(licence.LicenceMNPL, true) {
			return newErr(403, "this model's licence forbids serving it on a shared network", code)
		}
		return newErr(403, "this model's licence conflicts with the request's licence policy", code)
	}
	e := newErr(503, "no model in this request's licence set can run on this network: "+reason, code)
	e.retry = 5
	return e
}

func hasNonCommercialFlag(declared string) bool {
	if declared == "" {
		return false
	}
	e := licence.ParseExpression(declared)
	if e.Unknown || len(e.Licences) == 0 {
		return false
	}
	// If any branch lacks NC (OR expression), commercial is possible only on that branch;
	// for single / AND expressions all ids in the branch carry NC if one does.
	for _, id := range e.Licences {
		if licence.HasFlag(id, licence.FlagNonCommercial) && e.Kind != "or" {
			return true
		}
	}
	if e.Kind == "or" {
		for _, id := range e.Licences {
			if !licence.HasFlag(id, licence.FlagNonCommercial) {
				return false
			}
		}
		return len(e.Licences) > 0
	}
	return false
}

// parseKeyLicence validates an admin-supplied key licence ceiling (POST / PATCH /v1/admin/keys).
func parseKeyLicence(b Map) (set bool, ls *flow.LicenceSettings, e *apiErr) {
	raw, has := b["licence"]
	if !has {
		return false, nil, nil
	}
	if raw == nil {
		return true, nil, nil
	}
	data, err := json.Marshal(raw)
	if err != nil {
		return false, nil, newErr(400, "invalid licence block", "invalid_request")
	}
	parsed, err := flow.ParseLicenceBlock(data)
	if err != nil {
		return false, nil, newErr(400, err.Error(), "invalid_request")
	}
	return true, parsed, nil
}

// validateStoredKeyLicence re-validates an APIKey.Licence read from disk or Redis (fail closed).
func validateStoredKeyLicence(ls *flow.LicenceSettings) bool {
	if ls == nil {
		return true
	}
	b, err := json.Marshal(ls)
	if err != nil {
		return false
	}
	_, err = flow.ParseLicenceBlock(b)
	return err == nil
}

// anyList copies names into the list type that JSON decoding gives, so that a policy reads the same before and after
// a run is stored, and parseLicenceStringList accepts it.
func anyList(names []string) []any {
	out := make([]any, len(names))
	for i, s := range names {
		out[i] = s
	}
	return out
}

// policyToMap serialises a parsedLicencePolicy into the JSON map used by agent runs; storedLicencePolicy reads it.
// SECURITY: every part of the policy is written, also the accepted list that a conflict left empty, because a part
// that is left out here is a rule that no longer holds (CWE-863).
func policyToMap(p parsedLicencePolicy) Map {
	if !p.Active {
		return nil
	}
	m := Map{}
	reqFlags := append([]string(nil), p.Required...)
	if p.ForbidNonCommercial {
		// Propagate NC exclusion via accepted list if no explicit accepted set existed.
		if !p.HasAcceptedFilter {
			p.Accepted = allLicencesExceptFlags(licence.FlagNonCommercial)
			p.HasAcceptedFilter = true
		}
	}
	if len(reqFlags) > 0 {
		sort.Strings(reqFlags)
		m["required"] = anyList(reqFlags)
	}
	if len(p.RequiredLicences) > 0 {
		m["required_licences"] = anyList(sortedCopy(p.RequiredLicences))
	}
	if p.Redistribute {
		m["redistribute"] = true
	}
	if p.HasAcceptedFilter || p.EmptyAcceptedConflict {
		acc := append([]string(nil), p.Accepted...)
		sort.Strings(acc)
		m["accepted"] = anyList(acc)
	}
	if len(p.Uses) > 0 {
		uses := append([]string(nil), p.Uses...)
		sort.Strings(uses)
		m["deny_use"] = anyList(uses)
	}
	if p.AllowUnknown {
		m["unknown"] = "allow-this-request"
	} else {
		m["unknown"] = "stop"
	}
	return m
}
