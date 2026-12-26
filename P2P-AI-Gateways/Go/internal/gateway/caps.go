package gateway

// caps.go -- monthly request caps, per-project caps and the pre-dispatch cap check
// (PRC-F-35, PRC-F-38).
//
// Purpose: the gateway already limits the tokens a user key may use per UTC month
// (APIKey.MonthlyCap, enforce in server.go). This file extends that design, all of it opt-in per key:
//
//   - MonthlyRequests: at most N requests per UTC month for the key (any endpoint that calls enforce).
//   - ProjectTokens / ProjectRequests: at most N tokens / requests per UTC month for each project of the
//     key. A project is named by the X-P2P-Project header (32 lowercase hex, the same pseudonym the
//     Federation Hub uses, federation_hub_place.go). A request without the header counts under the
//     bucket "none", so omitting the header is not a way around the cap.
//   - capPrecheck: before a request is dispatched, the prompt estimate (EstimateTokens) plus the output
//     limit it asked for is added to the month's use and compared with the caps, so a request that cannot
//     fit is refused with 429 before any node works on it. The counters are reconciled after completion
//     by the existing RecordModel (measured counts, estimate fallback) and recordProject.
//
// Inputs / trust boundaries: cap values come from the admin PATCH /v1/admin/keys/{id} body (admin-only,
// validated by parseExtraCaps) or from GATEWAY_STATE_FILE (checked again when used). The project header is
// client input and is validated before use.
//
// Security controls:
//   - CWE-20 / ASVS V5: caps are whole numbers 0..1e15; a negative or oversized stored value is treated as 0
//     (blocks) and never as "no cap" (fail closed, CWE-636).
//   - CWE-190: every addition saturates at MaxInt64; no unchecked int64 arithmetic on client-derived numbers.
//   - CWE-770 / OWASP API4: per key at most maxCapProjectsPerKey distinct projects are tracked per month, so a
//     client cannot grow server memory by sending many project ids. Older months of a project are dropped.
//   - CWE-117: refusal messages are fixed text; the header value is never echoed.
//   - NIST SC-5, AC-6. Month boundaries are UTC (MonthKey); a clock that moves backwards only re-opens an
//     older month's counters (never a fresh zero), a clock that moves forward starts the new month early;
//     both are bounded by the host clock and are documented limits.
//
// Persistence: project counters live in KeyStore.usage under the id "<key id>|p|<project>" so they are
// saved and loaded with the existing GATEWAY_STATE_FILE logic. With shared state (Redis) the key-level
// request count is shared as before; project counters are per replica (documented limit).
//
// Dependencies: Go standard library only.

import (
	"errors"
	"math"
	"net/http"
	"strings"
	"time"
)

// maxCapValue bounds every cap an admin may set (same bound as monthly_token_cap).
const maxCapValue = 1e15

// maxCapProjectsPerKey bounds the distinct projects tracked for one key in one month (CWE-770).
const maxCapProjectsPerKey = 1024

// capNow is the clock of the project counters; tests replace it (never in production code).
var capNow = time.Now

// capMonth is the UTC YYYY-MM period of the project counters.
func capMonth() string { return capNow().UTC().Format("2006-01") }

// capSatAdd adds two non-negative-or-negative int64 values, saturating at the int64 limits (CWE-190).
func capSatAdd(a, b int64) int64 {
	if b > 0 && a > math.MaxInt64-b {
		return math.MaxInt64
	}
	if b < 0 && a < math.MinInt64-b {
		return math.MinInt64
	}
	return a + b
}

// effCap turns a stored cap into the value to enforce: nil stays nil (off), a negative value (a damaged
// state file) becomes 0, which blocks (fail closed).
func effCap(c *int64) *int64 {
	if c == nil {
		return nil
	}
	v := *c
	if v < 0 {
		v = 0
	}
	return &v
}

// extraCaps is the set of new fields of a PATCH; a field is changed only when its Set flag is true, and a nil
// value then switches that cap off.
type extraCaps struct {
	SetReq, SetPTok, SetPReq bool
	Req, PTok, PReq          *int64
}

func (e extraCaps) any() bool { return e.SetReq || e.SetPTok || e.SetPReq }

// keyCreateFields are the fields of POST /v1/admin/keys besides capFieldNames.
var keyCreateFields = map[string]bool{"name": true, "role": true, "monthly_token_cap": true, "rps": true, "models": true,
	"min_trust": true, "licence": true}

// capFieldNames are the cap fields of POST and PATCH handled here.
var capFieldNames = map[string]bool{"monthly_request_cap": true, "project_monthly_token_cap": true, "project_monthly_request_cap": true}

// parseCap reads one cap: absent -> not set; null -> set to off; a whole number 0..1e15 -> set.
func parseCap(b Map, name string) (set bool, v *int64, err error) {
	raw, has := b[name]
	if !has {
		return false, nil, nil
	}
	if raw == nil {
		return true, nil, nil
	}
	f, isNum := raw.(float64)
	// SECURITY: NaN, infinities, negatives, fractions and huge values are refused (CWE-20, CWE-190).
	if !isNum || math.IsNaN(f) || f < 0 || f != math.Trunc(f) || f > maxCapValue {
		return false, nil, errors.New(name + " must be a whole number from 0 up, or null")
	}
	n := int64(f)
	return true, &n, nil
}

// parseExtraCaps reads the three new cap fields of a PATCH body.
func parseExtraCaps(b Map) (extraCaps, error) {
	var e extraCaps
	var err error
	if e.SetReq, e.Req, err = parseCap(b, "monthly_request_cap"); err != nil {
		return e, err
	}
	if e.SetPTok, e.PTok, err = parseCap(b, "project_monthly_token_cap"); err != nil {
		return e, err
	}
	if e.SetPReq, e.PReq, err = parseCap(b, "project_monthly_request_cap"); err != nil {
		return e, err
	}
	return e, nil
}

// SetExtraCaps changes the opt-in caps of a user key and keeps everything else (id, secret, usage, token cap).
//
// SECURITY: admin-only caller; admin, monitor and issuer keys and admin-root are refused like UpdateLimits
// (NIST AC-6). With shared state Redis is written first (fail closed), as in UpdateLimits.
func (k *KeyStore) SetExtraCaps(id string, e extraCaps) (*APIKey, error) {
	if id == "admin-root" {
		return nil, errKeyNotUser
	}
	cur := k.lookup(id)
	if cur == nil {
		return nil, errKeyNotFound
	}
	if cur.Role != "user" {
		return nil, errKeyNotUser
	}
	next := *cur // a copy: readers of the old record never see a half-changed one
	if e.SetReq {
		next.MonthlyRequests = e.Req
	}
	if e.SetPTok {
		next.ProjectTokens = e.PTok
	}
	if e.SetPReq {
		next.ProjectRequests = e.PReq
	}
	k.mu.Lock()
	s := k.shared
	k.mu.Unlock()
	if s != nil {
		if err := s.PutKey(&next, false); err != nil {
			return nil, errors.New("could not store key in shared state")
		}
	}
	k.mu.Lock()
	if _, here := k.keys[id]; here || s == nil {
		k.keys[id] = &next
		k.dirty = true
	}
	k.mu.Unlock()
	return &next, nil
}

// capsPublic adds the opt-in caps to a key's public record (nil = no cap).
func capsPublic(key *APIKey, m Map) {
	m["monthly_request_cap"], m["project_monthly_token_cap"], m["project_monthly_request_cap"] = nil, nil, nil
	if key.MonthlyRequests != nil {
		m["monthly_request_cap"] = *effCap(key.MonthlyRequests)
	}
	if key.ProjectTokens != nil {
		m["project_monthly_token_cap"] = *effCap(key.ProjectTokens)
	}
	if key.ProjectRequests != nil {
		m["project_monthly_request_cap"] = *effCap(key.ProjectRequests)
	}
}

// requestCapErr is the monthly request cap check used by enforce: req is this month's request count.
// A cap of N allows N requests; the (N+1)th is refused. nil cap = off.
func requestCapErr(k *APIKey, req int64) *apiErr {
	c := effCap(k.MonthlyRequests)
	if c == nil || req < *c {
		return nil
	}
	e := newErr(429, "monthly request quota exceeded", "quota_exceeded")
	e.retry = 3600
	return e
}

// ---- per-project counters

func projUsageID(keyID, project string) string { return keyID + "|p|" + project }

// hasProjectCaps reports whether the key has any per-project cap.
func hasProjectCaps(k *APIKey) bool { return k.ProjectTokens != nil || k.ProjectRequests != nil }

// projectUsed returns this month's tokens and requests of one project of a key.
func (k *KeyStore) projectUsed(keyID, project string) (tokens, req int64) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if u := k.usage[projUsageID(keyID, project)][capMonth()]; u != nil {
		return capSatAdd(u.Prompt, u.Compl), u.Requests
	}
	return 0, 0
}

// recordProject adds one finished request to a project's counters. It returns false when the key already
// tracks maxCapProjectsPerKey other projects this month (the new project is not recorded; capPrecheck refuses
// such requests first, so this only happens for requests that raced past it).
func (k *KeyStore) recordProject(keyID, project string, p, c int) bool {
	if p < 0 {
		p = 0
	}
	if c < 0 {
		c = 0
	}
	id, mk := projUsageID(keyID, project), capMonth()
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.usage[id] == nil {
		if k.projectCountLocked(keyID, mk) >= maxCapProjectsPerKey {
			return false
		}
		k.usage[id] = map[string]*Usage{}
	}
	for m := range k.usage[id] {
		if m < mk {
			delete(k.usage[id], m) // old months of a project are not kept (CWE-770)
		}
	}
	u := k.usage[id][mk]
	if u == nil {
		u = &Usage{}
		k.usage[id][mk] = u
	}
	u.Prompt = capSatAdd(u.Prompt, int64(p))
	u.Compl = capSatAdd(u.Compl, int64(c))
	u.Requests = capSatAdd(u.Requests, 1)
	k.dirty = true
	return true
}

// projectCountLocked counts the projects of a key with counters in month mk. Caller holds k.mu.
func (k *KeyStore) projectCountLocked(keyID, mk string) int {
	n, prefix := 0, keyID+"|p|"
	for id, months := range k.usage {
		if strings.HasPrefix(id, prefix) && months[mk] != nil {
			n++
		}
	}
	return n
}

// projectOf reads the project of a request: the validated X-P2P-Project value, or "none" when the header is
// absent (so the caps cannot be skipped by leaving it out).
func projectOf(r *http.Request) (string, *apiErr) {
	p, e := hubProjectHeader(r)
	if e != nil {
		return "", e
	}
	if p == "" {
		return "none", nil
	}
	return p, nil
}

// Chat-template overhead in the pre-dispatch estimate (decided 2026-12-12 after the PC run of the gateway x Go node
// matrix, run 2026-12-12_182647Z_gateway_72e270e): a model sees more than the message text. Each message is wrapped
// in role markers (about 4 tokens in ChatML/Llama-3 style templates) and the reply is primed (about 3 tokens), and
// any answer is at least one token. Without these, a one-word request "fit" a 5-token cap and then overshot it.
// The values are deliberately conservative; the measured count still reconciles the ledger afterwards.
const (
	estPerMessageTokens = 4
	estReplyPrimeTokens = 3
	estMinOutputTokens  = 1
)

// promptEstimate is the token estimate of a request before dispatch: the prompt (EstimateTokens) plus chat-template
// overhead (estPerMessageTokens per message + estReplyPrimeTokens) plus the output limit the client asked for
// (num_predict, lowered to maxOut; absent or invalid = estMinOutputTokens), saturating (CWE-190).
func promptEstimate(c *Canon, maxOut int) int64 {
	est := int64(EstimateTokens(msgText(c.Messages)))
	// SECURITY: len(c.Messages) is bounded by request validation; capSatAdd keeps the sum from wrapping (CWE-190).
	est = capSatAdd(est, capSatMul(int64(len(c.Messages)), estPerMessageTokens))
	est = capSatAdd(est, estReplyPrimeTokens)
	out := int64(estMinOutputTokens)
	if f, ok := c.Options["num_predict"].(float64); ok && f > 0 && f <= maxCapValue {
		if maxOut > 0 && f > float64(maxOut) {
			f = float64(maxOut) // capOutput will lower it to this
		}
		if int64(f) > out {
			out = int64(f)
		}
	}
	est = capSatAdd(est, out)
	if est < 0 {
		est = 0
	}
	return est
}

// capCheck is the pure decision of capPrecheck, so tests can drive it with numbers.
//   - tokUsed/reqUsed: this month's key use; est: the request's estimate.
//   - A token cap refuses when use+est would pass it (the cap is a hard ceiling); the request cap refuses at N.
func capCheck(k *APIKey, tokUsed, reqUsed, est int64, skipTokens bool, projTok, projReq int64, hasProject bool) *apiErr {
	over := func(msg string) *apiErr {
		e := newErr(429, msg, "quota_exceeded")
		e.retry = 3600
		return e
	}
	if c := effCap(k.MonthlyCap); c != nil && !skipTokens && capSatAdd(tokUsed, est) > *c {
		return over("monthly token quota would be exceeded by this request")
	}
	if e := requestCapErr(k, reqUsed); e != nil {
		return e
	}
	if hasProject {
		if c := effCap(k.ProjectTokens); c != nil && capSatAdd(projTok, est) > *c {
			return over("project monthly token quota would be exceeded by this request")
		}
		if c := effCap(k.ProjectRequests); c != nil && projReq >= *c {
			return over("project monthly request quota exceeded")
		}
	}
	return nil
}

// capPrecheck runs before a request is dispatched to a node (PRC-F-38). It returns the project name to record the
// finished request under ("" when the key has no per-project cap).
//
// Preconditions: key was authenticated and passed enforce. Admin keys are never limited.
// SECURITY: a usage-service error denies the request (fail closed, CWE-636). A key that has a credit record is left
// to the existing credit logic for tokens (credits may cover overage); its request and project caps still apply.
func (g *Gateway) capPrecheck(r *http.Request, key *APIKey, c *Canon) (string, *apiErr) {
	if key.Role == "admin" || (key.MonthlyCap == nil && key.MonthlyRequests == nil && !hasProjectCaps(key)) {
		return "", nil
	}
	est := promptEstimate(c, g.Cfg.MaxOutputTokens)
	var tokUsed, reqUsed int64
	if key.MonthlyCap != nil || key.MonthlyRequests != nil {
		p, cc, req, err := g.Keys.UsedChecked(key.ID)
		if err != nil {
			e := newErr(503, "usage service unavailable", "usage_unavailable")
			e.retry = 5
			return "", e
		}
		tokUsed, reqUsed = capSatAdd(p, cc), req
	}
	skipTokens := g.credits != nil && g.credits.view(key.ID) != nil
	project, hasProject := "", false
	var projTok, projReq int64
	if hasProjectCaps(key) {
		var pe *apiErr
		if project, pe = projectOf(r); pe != nil {
			return "", pe
		}
		hasProject = true
		projTok, projReq = g.Keys.projectUsed(key.ID, project)
		if projTok == 0 && projReq == 0 {
			// SECURITY: a new project beyond the per-key bound is refused (CWE-770).
			g.Keys.mu.Lock()
			n := g.Keys.projectCountLocked(key.ID, capMonth())
			g.Keys.mu.Unlock()
			if n >= maxCapProjectsPerKey {
				e := newErr(429, "too many projects for this key this month", "quota_exceeded")
				e.retry = 3600
				return "", e
			}
		}
	}
	if e := capCheck(key, tokUsed, reqUsed, est, skipTokens, projTok, projReq, hasProject); e != nil {
		return "", e
	}
	if hasProject {
		return project, nil
	}
	return "", nil
}

// capSatMul multiplies two non-negative counts, saturating at MaxInt64 instead of wrapping (CWE-190).
func capSatMul(a, b int64) int64 {
	if a <= 0 || b <= 0 {
		return 0
	}
	if a > math.MaxInt64/b {
		return math.MaxInt64
	}
	return a * b
}
