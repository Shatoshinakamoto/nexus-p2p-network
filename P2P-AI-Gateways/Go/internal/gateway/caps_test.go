// caps_test.go -- tests for monthly request caps, per-project caps and the pre-dispatch cap check
// (PRC-F-35, PRC-F-38; caps.go).
//
// Security exercised: negative, fractional, NaN-like and oversized cap values are refused (CWE-20, CWE-190);
// saturating arithmetic (no int64 overflow); a negative stored cap fails closed (CWE-636); the project header is
// validated and omitting it cannot skip a project cap; the number of tracked projects is bounded (CWE-770);
// month rollover in UTC and clock skew; counters persist through the state file; only admins set caps (NIST AC-6).
package gateway

import (
	"math"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// capKey creates a user key and returns its id and secret.
func capKey(e *env, body Map) (id, secret string) {
	body["name"] = "capuser"
	r := e.call("POST", "/v1/admin/keys", adminKey, body)
	mustStatus(e.t, r, 201, "create")
	return r.json["id"].(string), r.json["key"].(string)
}

const projA = "0123456789abcdef0123456789abcdef"
const projB = "fedcba9876543210fedcba9876543210"

func TestCapPatchValidation(t *testing.T) {
	e := setup(t, nil)
	id, secret := capKey(e, Map{})
	path := "/v1/admin/keys/" + id
	mustStatus(t, e.call("PATCH", path, secret, Map{"monthly_request_cap": 5}), 403, "user key cannot set caps")
	mustStatus(t, e.call("PATCH", path, "", Map{"monthly_request_cap": 5}), 401, "no key")
	for name, v := range map[string]any{"negative": -1, "fraction": 1.5, "huge": 2e15, "string": "5", "bool": true, "overflow": 1e300} {
		for _, f := range []string{"monthly_request_cap", "project_monthly_token_cap", "project_monthly_request_cap"} {
			mustStatus(t, e.call("PATCH", path, adminKey, Map{f: v}), 400, name+" "+f)
		}
	}
	r := e.call("PATCH", path, adminKey, Map{"monthly_request_cap": 7, "project_monthly_token_cap": 900, "project_monthly_request_cap": 0})
	mustStatus(t, r, 200, "set")
	eq(t, r.json["monthly_request_cap"], 7.0, "req cap")
	eq(t, r.json["project_monthly_token_cap"], 900.0, "ptok")
	eq(t, r.json["project_monthly_request_cap"], 0.0, "preq 0 is a real cap")
	// null switches one cap off and leaves the others.
	r = e.call("PATCH", path, adminKey, Map{"monthly_request_cap": nil})
	mustStatus(t, r, 200, "off")
	eq(t, r.json["monthly_request_cap"], nil, "off")
	eq(t, r.json["project_monthly_token_cap"], 900.0, "kept")
	// The token cap path still works next to the new ones.
	r = e.call("PATCH", path, adminKey, Map{"monthly_token_cap": 5000})
	mustStatus(t, r, 200, "token cap")
	eq(t, r.json["project_monthly_token_cap"], 900.0, "extra caps kept by UpdateLimits")
	// Defaults: a new key has no opt-in caps.
	_, _ = capKey(e, Map{})
	for _, k := range e.call("GET", "/v1/admin/keys", adminKey, nil).json["keys"].([]any) {
		m := k.(map[string]any)
		if m["id"] != id && m["role"] == "user" {
			eq(t, m["monthly_request_cap"], nil, "default off")
		}
	}
}

func TestMonthlyRequestCap(t *testing.T) {
	e := setup(t, nil)
	e.addNode("n1", 24, nil)
	id, k := capKey(e, Map{})
	mustStatus(t, e.call("PATCH", "/v1/admin/keys/"+id, adminKey, Map{"monthly_request_cap": 2}), 200, "set")
	mustStatus(t, e.call("POST", "/v1/chat/completions", k, chat("one", nil)), 200, "1")
	mustStatus(t, e.call("POST", "/v1/chat/completions", k, chat("two", nil)), 200, "2")
	r := e.call("POST", "/v1/chat/completions", k, chat("three", nil))
	mustStatus(t, r, 429, "3rd refused")
	eq(t, r.json["error"].(map[string]any)["code"], "quota_exceeded", "code")
	// Cap 0 blocks everything.
	mustStatus(t, e.call("PATCH", "/v1/admin/keys/"+id, adminKey, Map{"monthly_request_cap": 0}), 200, "zero")
	mustStatus(t, e.call("POST", "/v1/chat/completions", k, chat("x", nil)), 429, "zero cap")
	// Off again: allowed.
	mustStatus(t, e.call("PATCH", "/v1/admin/keys/"+id, adminKey, Map{"monthly_request_cap": nil}), 200, "off")
	mustStatus(t, e.call("POST", "/v1/chat/completions", k, chat("x", nil)), 200, "off works")
}

func TestProjectCaps(t *testing.T) {
	e := setup(t, nil)
	e.addNode("n1", 24, nil)
	id, k := capKey(e, Map{})
	mustStatus(t, e.call("PATCH", "/v1/admin/keys/"+id, adminKey, Map{"project_monthly_request_cap": 1}), 200, "set")
	post := func(proj string) resp {
		if proj == "" {
			return e.call("POST", "/v1/chat/completions", k, chat("hi", nil))
		}
		return e.call("POST", "/v1/chat/completions", k, chat("hi", nil), "X-P2P-Project", proj)
	}
	mustStatus(t, post(projA), 200, "A first")
	mustStatus(t, post(projA), 429, "A second refused")
	mustStatus(t, post(projB), 200, "B has its own count")
	mustStatus(t, post(""), 200, "no header = bucket none, first")
	mustStatus(t, post(""), 429, "omitting the header does not skip the cap")
	for _, bad := range []string{"short", "0123456789ABCDEF0123456789ABCDEF", projA + "00", "zz" + projA[2:]} {
		r := post(bad)
		mustStatus(t, r, 400, "bad project header")
		if strings.Contains(r.text, bad) {
			t.Fatal("header value echoed")
		}
	}
	// A key without project caps ignores the header entirely (opt-in).
	_, k2 := capKey(e, Map{})
	mustStatus(t, e.call("POST", "/v1/chat/completions", k2, chat("hi", nil), "X-P2P-Project", "not-valid"), 200, "opt-in only")
}

func TestProjectTokenCapPrecheck(t *testing.T) {
	e := setup(t, nil)
	e.addNode("n1", 24, nil)
	id, k := capKey(e, Map{})
	// Estimate = prompt 3 + template 4 (one message) + 3 (reply prime) + max_tokens 100 = 110 > cap 50: refused.
	mustStatus(t, e.call("PATCH", "/v1/admin/keys/"+id, adminKey, Map{"project_monthly_token_cap": 50}), 200, "set")
	r := e.call("POST", "/v1/chat/completions", k, chat("hello there", Map{"max_tokens": 100}), "X-P2P-Project", projA)
	mustStatus(t, r, 429, "estimate does not fit")
	eq(t, e.gw.Reg.Nodes != nil, true, "sanity")
	// A request that fits is served, and reconciled with the measured count afterwards.
	mustStatus(t, e.call("PATCH", "/v1/admin/keys/"+id, adminKey, Map{"project_monthly_token_cap": 130}), 200, "raise")
	mustStatus(t, e.call("POST", "/v1/chat/completions", k, chat("hello there", Map{"max_tokens": 100}), "X-P2P-Project", projA), 200, "fits")
	tok, req := e.gw.Keys.projectUsed(id, projA)
	eq(t, req, int64(1), "request counted")
	eq(t, tok, int64(15), "measured 10+5 tokens reconciled")
	// 15 used + 110 estimate = 125 <= 130 fits; then 30 + 110 = 140 > 130 does not.
	mustStatus(t, e.call("POST", "/v1/chat/completions", k, chat("hello there", Map{"max_tokens": 100}), "X-P2P-Project", projA), 200, "second fits")
	mustStatus(t, e.call("POST", "/v1/chat/completions", k, chat("hello there", Map{"max_tokens": 100}), "X-P2P-Project", projA), 429, "third: 140 > 130")
}

func TestKeyTokenPrecheck(t *testing.T) {
	e := setup(t, nil)
	e.addNode("n1", 24, nil)
	// A cap of 60 tokens: used is 0 so the old check passes, but prompt + max_tokens 100 cannot fit.
	k := e.userKey(60)
	mustStatus(t, e.call("POST", "/v1/chat/completions", k, chat("hi", Map{"max_tokens": 100})), 429, "pre-check refuses")
	mustStatus(t, e.call("POST", "/v1/chat/completions", k, chat("hi", Map{"max_tokens": 20})), 200, "small request fits")
}

func TestCapCheckEdgeCases(t *testing.T) {
	i := func(v int64) *int64 { return &v }
	k := &APIKey{MonthlyCap: i(100)}
	// Overflow: used near MaxInt64 saturates and is refused, never wraps to a small number.
	if capCheck(k, math.MaxInt64-1, 0, math.MaxInt64, false, 0, 0, false) == nil {
		t.Fatal("overflow wrapped")
	}
	// Negative stored caps fail closed (block), also for the request and project caps.
	k = &APIKey{MonthlyCap: i(-5)}
	if capCheck(k, 0, 0, 1, false, 0, 0, false) == nil {
		t.Fatal("negative token cap allowed")
	}
	k = &APIKey{MonthlyRequests: i(-1)}
	if capCheck(k, 0, 0, 1, false, 0, 0, false) == nil {
		t.Fatal("negative request cap allowed")
	}
	k = &APIKey{ProjectTokens: i(-1), ProjectRequests: i(-1)}
	if capCheck(k, 0, 0, 0, false, 0, 0, true) == nil {
		t.Fatal("negative project cap allowed")
	}
	// Exactly at the ceiling is allowed; one over is not.
	k = &APIKey{MonthlyCap: i(100)}
	if capCheck(k, 90, 0, 10, false, 0, 0, false) != nil {
		t.Fatal("exact fit refused")
	}
	if capCheck(k, 90, 0, 11, false, 0, 0, false) == nil {
		t.Fatal("over fit allowed")
	}
	// skipTokens (credit holders) leaves only the request and project caps.
	if capCheck(k, 1000, 0, 1000, true, 0, 0, false) != nil {
		t.Fatal("skipTokens ignored")
	}
	// No caps at all: nothing is refused.
	if capCheck(&APIKey{}, math.MaxInt64, math.MaxInt64, math.MaxInt64, false, math.MaxInt64, math.MaxInt64, true) != nil {
		t.Fatal("no caps must allow")
	}
	// capSatAdd both directions.
	eq(t, capSatAdd(math.MaxInt64, 1), int64(math.MaxInt64), "sat up")
	eq(t, capSatAdd(math.MinInt64, -1), int64(math.MinInt64), "sat down")
	// promptEstimate ignores negative, NaN-like and absurd num_predict.
	c := &Canon{Messages: []Map{{"role": "user", "content": "abcdefgh"}}, Options: Map{"num_predict": -4.0}}
	// 2 (text) + 4 (one message) + 3 (reply prime) + 1 (minimum answer) = 10.
	eq(t, promptEstimate(c, 4096), int64(10), "negative num_predict ignored")
	c.Options = Map{"num_predict": math.NaN()}
	eq(t, promptEstimate(c, 4096), int64(10), "NaN ignored")
	c.Options = Map{"num_predict": 1e300}
	eq(t, promptEstimate(c, 4096), int64(10), "huge ignored")
	// Template overhead grows per message; num_predict replaces the 1-token minimum.
	// Text is "abcd abcd" (msgText joins with a space: 9 chars, 3 tokens) + 2*4 + 3 + 20.
	c = &Canon{Messages: []Map{{"role": "system", "content": "abcd"}, {"role": "user", "content": "abcd"}}, Options: Map{"num_predict": 20.0}}
	eq(t, promptEstimate(c, 4096), int64(3+8+3+20), "two messages + num_predict")
	eq(t, capSatMul(math.MaxInt64, 4), int64(math.MaxInt64), "mul saturates")
	// A negative token count never reduces project usage.
	ks := NewKeyStore("adm", 0, "")
	ks.recordProject("kx", "p", -50, -50)
	tok, req := ks.projectUsed("kx", "p")
	eq(t, tok, int64(0), "negative ignored")
	eq(t, req, int64(1), "request counted")
}

func TestProjectMonthRolloverAndSkew(t *testing.T) {
	defer func(f func() time.Time) { capNow = f }(capNow)
	ks := NewKeyStore("adm", 0, "")
	at := func(s string) { capNow = func() time.Time { v, _ := time.Parse(time.RFC3339, s); return v } }
	at("2026-01-31T23:59:59Z")
	ks.recordProject("kx", "p", 10, 5)
	tok, _ := ks.projectUsed("kx", "p")
	eq(t, tok, int64(15), "january")
	at("2026-02-01T00:00:00Z") // UTC midnight: new month, counters start at zero
	tok, req := ks.projectUsed("kx", "p")
	eq(t, tok+req, int64(0), "february starts at zero")
	ks.recordProject("kx", "p", 1, 1)
	eq(t, len(ks.usage[projUsageID("kx", "p")]), 1, "old month dropped")
	// A time zone offset in the timestamp does not matter: 23:30 at -05:00 on Jan 31 is already February in UTC.
	capNow = func() time.Time { return time.Date(2026, 1, 31, 23, 30, 0, 0, time.FixedZone("x", -5*3600)) }
	if capMonth() != "2026-02" {
		t.Fatal("month must be taken in UTC, got " + capMonth())
	}
	// Clock skew backwards: the older month's counters are not reset to zero for a month that has data
	// (February data is kept when the clock reads February again).
	at("2026-02-15T00:00:00Z")
	tok, _ = ks.projectUsed("kx", "p")
	eq(t, tok, int64(2), "same month, same counters")
}

func TestProjectBoundAndPersistence(t *testing.T) {
	file := filepath.Join(t.TempDir(), "state.json")
	ks := NewKeyStore("adm", 1000, file)
	for i := 0; i < maxCapProjectsPerKey; i++ {
		if !ks.recordProject("kx", "p"+strconv.Itoa(i), 1, 1) {
			t.Fatal("bound reached too early")
		}
	}
	if ks.recordProject("kx", "overflow", 1, 1) {
		t.Fatal("projects not bounded (CWE-770)")
	}
	if !ks.recordProject("kx", "p0", 1, 1) {
		t.Fatal("an existing project must keep counting")
	}
	if !ks.recordProject("other", "p0", 1, 1) {
		t.Fatal("the bound is per key")
	}
	ks.Save()
	ks2 := NewKeyStore("adm", 1000, file)
	tok, req := ks2.projectUsed("kx", "p0")
	eq(t, tok, int64(4), "persisted with the state file")
	eq(t, req, int64(2), "persisted requests")
}

// TestTinyCapRefusesOneWordRequest is the PC finding of 2026-12-12 (run 182647Z_gateway_72e270e): with a 5-token
// cap, a one-word chat ("again") must not fit, because template overhead and the answer alone exceed 5 tokens.
func TestTinyCapRefusesOneWordRequest(t *testing.T) {
	e := setup(t, nil)
	e.addNode("n1", 24, nil)
	k := e.userKey(5)
	mustStatus(t, e.call("POST", "/v1/chat/completions", k, chat("Say a long sentence about the sea.", nil)), 429, "first refused by estimate")
	mustStatus(t, e.call("POST", "/v1/chat/completions", k, chat("again", nil)), 429, "one word refused too")
}

// TestRequestAfterOvershootIsRefused: when a served request's measured count overshoots the cap (the estimate is
// only an estimate), the ledger is past the ceiling and the next request is refused before dispatch.
func TestRequestAfterOvershootIsRefused(t *testing.T) {
	e := setup(t, nil)
	e.addNode("n1", 24, nil)
	// The fake node reports 10 prompt + 5 completion = 15 tokens; a cap of 12 admits the estimate (1 + 4 + 3 + 1 = 9)
	// but the measured 15 overshoots it.
	k := e.userKey(12)
	mustStatus(t, e.call("POST", "/v1/chat/completions", k, chat("hi", nil)), 200, "estimate fits, served")
	mustStatus(t, e.call("POST", "/v1/chat/completions", k, chat("hi", nil)), 429, "after overshoot: refused")
	// Pure decision as well: used already above the cap refuses even a zero estimate.
	cap := int64(12)
	if capCheck(&APIKey{MonthlyCap: &cap}, 15, 0, 0, false, 0, 0, false) == nil {
		t.Fatal("used > cap must refuse")
	}
}
