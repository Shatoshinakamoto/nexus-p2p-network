package gateway

// recommend_route.go -- GET /v1/admin/recommend: Auto mode's "which model should this machine
// run?" answer, as the gateway (and the future `p2pai recommend` CLI) computes it.
//
// Purpose: expose the Recommend() pure function (models_umd.go) over HTTP so the desktop app /
// admin UI can show the ranked model pick, and so operators can script it. The answer is a pure
// function of the catalog, the declared UMD priors and the caller-supplied machine numbers; it
// reads no secrets and changes no state.
//
// Inputs / trust boundaries: every query parameter is an untrusted number or short token (the
// caller states its own machine's memory and measured speed). Each is bounds-checked (CWE-20);
// a bad value is a 400, never a guess. The licence policy (required/accepted/allow_unknown)
// is applied with the same EvaluateLaneOne gate as routing, so the recommendation cannot
// surface a model the licence policy would refuse (CWE-863, NIST AC-6).
//
// Security controls:
//   - CWE-20 / NIST SI-10: memory/tps/context/slots bounded to sane ranges; invalid use or
//     licence token rejected.
//   - CWE-863: licence gate delegated to EvaluateLaneOne (per-unit manifest conjunction, D31).
//   - CWE-532 / NIST AU-12: no prompt, token, path or node identity in the response; only the
//     catalog model names and the formula terms.
//   - CWE-770: the ranked list is bounded by the catalog (≤1024) and the formula is O(n log n).
//
// Dependencies: Go standard library and internal/licence only. No new third-party package.

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/licence"
)

const (
	// maxRecommendMemoryGB caps the usable-memory input (CWE-20): 64 TiB is far above any real
	// host but finite, so a typo cannot drive the math into nonsense.
	maxRecommendMemoryGB = 65536
	// maxRecommendTPS caps a reported decode rate (CWE-20).
	maxRecommendTPS = 10000000
	// maxRecommendCtx caps the requested context window (CWE-20). Matches maxNumCtx range.
	maxRecommendCtx = 131072
)

// handleRecommend answers GET /v1/admin/recommend. It requires an admin key (checked by the
// server router, like every other /v1/admin/* route).
func (g *Gateway) handleRecommend(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	if r.Method != http.MethodGet {
		return newErr(http.StatusMethodNotAllowed, "method not allowed", "method_not_allowed")
	}
	q := r.URL.Query()
	mem, err := parseRecommendFloat(q.Get("memory_gb"), 0, maxRecommendMemoryGB)
	if err != nil {
		return newErr(http.StatusBadRequest, "memory_gb: "+err.Error(), "invalid_request")
	}
	tps, err := parseRecommendFloat(q.Get("decode_tps"), 0, maxRecommendTPS)
	if err != nil {
		return newErr(http.StatusBadRequest, "decode_tps: "+err.Error(), "invalid_request")
	}
	ref, err := parseRecommendFloat(q.Get("reference_params_b"), 0, 100000)
	if err != nil {
		return newErr(http.StatusBadRequest, "reference_params_b: "+err.Error(), "invalid_request")
	}
	ctx, err := parseRecommendInt(q.Get("context_tokens"), 0, maxRecommendCtx)
	if err != nil {
		return newErr(http.StatusBadRequest, "context_tokens: "+err.Error(), "invalid_request")
	}
	slots, err := parseRecommendInt(q.Get("max_slots"), 0, RecMaxSlots)
	if err != nil {
		return newErr(http.StatusBadRequest, "max_slots: "+err.Error(), "invalid_request")
	}

	use := strings.TrimSpace(q.Get("use"))
	if use == "" {
		use = "chat"
	}
	// Validate use against the closed set (unknown defaults to chat inside Recommend, but we
	// reject an explicit bad value so the caller sees the typo, CWE-20).
	if _, ok := validUses[strings.ToLower(use)]; !ok {
		return newErr(http.StatusBadRequest, "use must be one of chat, agent, batch", "invalid_request")
	}

	req, acc, e := parseRecommendLicence(q)
	if e != nil {
		return e
	}

	cat := g.Reg.catalog
	res := cat.Recommend(RecommendInputs{
		UsableMemoryGB:      mem,
		TargetContextTokens: ctx,
		Use:                 use,
		MaxSlots:            slots,
		DecodeTPS:           tps,
		ReferenceParamsB:    ref,
		Requirement:         req,
		Accepted:            acc,
	})

	out := Map{
		"enabled":         cat != nil,
		"use":             res.Use,
		"memory_gb":       mem,
		"context_tokens":  ctxOrDefault(ctx),
		"sentence":        res.Sentence,
		"picks":           res.Picks,
		"skipped_licence": res.SkippedLen,
		"licence_gate":    len(req.Required) > 0 || len(acc.Licences) > 0 || req.AllowUnknown || acc.AllowUnknown,
	}
	if res.Faster != nil {
		out["faster"] = res.Faster
	}
	if res.Smarter != nil {
		out["smarter"] = res.Smarter
	}
	// Echo the effective licence policy so the operator can confirm what was applied (never the
	// request body of a chat call, only these bounded tokens, CWE-532).
	out["require"] = req.Required
	out["accepted"] = acc.Licences
	out["allow_unknown"] = req.AllowUnknown || acc.AllowUnknown
	return ok(w, out)
}

func ctxOrDefault(ctx int) int {
	if ctx <= 0 {
		return 4096
	}
	return ctx
}

// parseRecommendFloat reads an optional non-negative float query value.
func parseRecommendFloat(s string, min, max float64) (float64, error) {
	if strings.TrimSpace(s) == "" {
		return 0, nil
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || v != v || v < min || v > max { // NaN check via v!=v
		return 0, errBadNumber
	}
	return v, nil
}

// parseRecommendInt reads an optional non-negative int query value.
func parseRecommendInt(s string, min, max int) (int, error) {
	if strings.TrimSpace(s) == "" {
		return 0, nil
	}
	v, err := strconv.Atoi(s)
	if err != nil || v < min || v > max {
		return 0, errBadNumber
	}
	return v, nil
}

var errBadNumber = &numberFormatError{}

type numberFormatError struct{}

func (numberFormatError) Error() string { return "must be a number in range" }

// parseRecommendLicence builds the licence gate from query params. Empty policy = no gate
// (the route still ranks every model; the caller opted out of a licence filter).
func parseRecommendLicence(q interface{ Get(string) string }) (licence.Requirement, licence.Accepted, *apiErr) {
	reqFlags := splitCSV(q.Get("require"))
	accIDs := splitCSV(q.Get("accepted"))
	allowUnknown := strings.EqualFold(strings.TrimSpace(q.Get("allow_unknown")), "true") || strings.TrimSpace(q.Get("allow_unknown")) == "1"

	// Bound the lists (CWE-770) before they reach ParseExpression.
	if len(reqFlags) > 16 || len(accIDs) > 64 {
		return licence.Requirement{}, licence.Accepted{}, newErr(http.StatusBadRequest, "too many licence tokens", "invalid_request")
	}
	// Validate each token resolves (flag names for require, licence id/expression for accepted).
	// Flags are checked with the same package the gate uses, so the route can never name a flag
	// the gateway does not know (CWE-20).
	flags := map[string]bool{}
	for _, id := range reqFlags {
		if f, ok := licence.FlagsOf(id); ok {
			for _, known := range f {
				flags[known] = true
			}
			continue
		}
		// A flag is not a licence id; validate it as one of the package's flag constants.
		if !isKnownRequirementFlag(id) {
			return licence.Requirement{}, licence.Accepted{}, newErr(http.StatusBadRequest, "unknown require flag: "+safeShortToken(id), "invalid_request")
		}
	}
	for _, id := range accIDs {
		if _, bad := validateCatalogueLicence(id); bad {
			return licence.Requirement{}, licence.Accepted{}, newErr(http.StatusBadRequest, "unknown accepted licence: "+safeShortToken(id), "invalid_request")
		}
	}
	return licence.Requirement{Required: reqFlags, AllowUnknown: allowUnknown, MaxEntries: 32},
		licence.Accepted{Licences: accIDs, AllowUnknown: allowUnknown, MaxEntries: 64}, nil
}

func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// isKnownRequirementFlag accepts the closed set of routing flag names the licence package
// defines (see licence.go Flags/entry table). Kept here so the HTTP surface is a strict
// allow-list that does not drift silently: an unknown token is a 400, never ignored (CWE-20).
func isKnownRequirementFlag(f string) bool {
	switch strings.ToLower(strings.TrimSpace(f)) {
	case "permissive", "commercial-allowed", "attribution", "copyleft", "share-alike",
		"non-commercial", "use-restrictions", "rail", "unknown", "test-fixture",
		"per-voice-dataset-license-varies":
		return true
	default:
		return false
	}
}

// safeShortToken returns a bounded, printable token for an error message (no control chars,
// no newlines) so a bad query value cannot inject into logs or responses (CWE-117/CWE-532).
func safeShortToken(s string) string {
	const max = 64
	if len(s) > max {
		s = s[:max]
	}
	var b strings.Builder
	for _, r := range s {
		if r >= 0x20 && r <= 0x7e {
			b.WriteRune(r)
		}
	}
	out := b.String()
	if out == "" {
		return "(invalid)"
	}
	return out
}
