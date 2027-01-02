// pay_units_test.go covers the prices of units (pay_units.go, DSV-80): the arithmetic, the signed quote and what it is
// bound to, one-time payment for one piece of work with its refund, and drawing piece by piece from a session.
package gateway

import (
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"testing"
)

// unitEnv is a paying gateway with prices for units.
func unitEnv(t *testing.T) (*env, string, *APIKey) {
	t.Helper()
	e, _, _ := paidEnv(t)
	e.gw.payQuotes.prices.Units = map[string]uint64{unitPage: 250, unitGiBDay: 1500}
	e.gw.payQuotes.prices.GatewayFeeMicroUSD = 10
	k := e.userKey(-1)
	return e, k, e.gw.Keys.Authenticate(k)
}

func TestPayUnitsPrice(t *testing.T) {
	got, err := payUnitsPrice([]UnitLine{{unitPage, 20_000, 250}, {unitGiBDay, 1, 1}, {unitGiBSent, 1500, 3}})
	if err != nil || got != 5000+1+5 { // each line is rounded up
		t.Fatalf("%d %v", got, err)
	}
	for _, l := range [][]UnitLine{{{unitPage, math.MaxUint64, math.MaxUint64}}, {{unitPage, math.MaxUint64, 1000}, {unitGiBDay, 1000, 1}}} {
		if _, err := payUnitsPrice(l); err == nil {
			t.Errorf("%v did not overflow", l) // CWE-190
		}
	}
	if validPayUnits(map[string]uint64{"horse": 1}) == nil || validPayUnits(map[string]uint64{unitPage: payUnitMaxPrice + 1}) == nil {
		t.Error("a wrong price list was accepted")
	}
	a := payUnitsHash("k1", "/x", []UnitLine{{unitPage, 1, 2}})
	for _, b := range []string{payUnitsHash("k2", "/x", []UnitLine{{unitPage, 1, 2}}), payUnitsHash("k1", "/y", []UnitLine{{unitPage, 1, 2}}),
		payUnitsHash("k1", "/x", []UnitLine{{unitPage, 2, 2}}), payUnitsHash("k1", "/x", []UnitLine{{unitPage, 1, 3}}), payUnitsHash("k1", "/x", []UnitLine{{unitGiBDay, 1, 2}})} {
		if a == b {
			t.Error("the hash does not cover everything")
		}
	}
}

func TestPayUnitQuotes(t *testing.T) {
	e, k, key := unitEnv(t)
	if r := e.call("GET", "/v1/p2p/pay/unit-prices", "", nil); r.status != 401 {
		t.Fatalf("no key: %d", r.status)
	}
	r := e.call("GET", "/v1/p2p/pay/unit-prices", k, nil)
	if r.status != 200 || len(r.json["data"].([]any)) != len(payUnitNames) {
		t.Fatal(r.text)
	}
	const p = "/v1/p2p/pay/unit-quotes"
	r = e.call("POST", p, k, Map{"units": []Map{{"unit": "page", "quantity_milli": 20000}, {"unit": "gib_day", "quantity_milli": 500}}})
	info, _ := json.Marshal(r.json["extensions"].(Map)[payQuoteExtension].(Map)["info"])
	var q PayQuote
	if json.Unmarshal(info, &q) != nil || q.PriceMicroUSD != 5750 || q.FeeMicroUSD != 10 || q.Model != payUnitsModel ||
		q.JobHash != payUnitsHash(key.ID, "", []UnitLine{{unitPage, 20000, 250}, {unitGiBDay, 500, 1500}}) {
		t.Fatalf("%+v", q)
	}
	for _, bad := range []Map{{}, {"units": []Map{}}, {"units": []Map{{"unit": "horse", "quantity_milli": 1}}}, {"units": []Map{{"unit": "page", "quantity_milli": 0}}},
		{"units": []Map{{"unit": "page", "quantity_milli": 1}, {"unit": "page", "quantity_milli": 1}}}, {"units": []Map{{"unit": "page", "quantity_milli": 1.5}}},
		{"units": []Map{{"unit": "page", "quantity_milli": -1}}}, {"units": []Map{{"unit": "page", "quantity_milli": 1, "price_micro_usd": 0}}}} {
		if r := e.call("POST", p, k, bad); r.status != 400 {
			t.Errorf("%v: %d", bad, r.status)
		}
	}
	if r := e.call("POST", p, k, Map{"units": []Map{{"unit": "page", "quantity_milli": 20000}}, "max_micro_usd": 100}); r.status != 402 || r.h.Get("PAYMENT-REQUIRED") != "" {
		t.Errorf("above the person's limit: %d %s", r.status, r.text)
	}
	if r := e.call("POST", p, k, Map{"units": []Map{{"unit": "gib_sent", "quantity_milli": 20000}}}); r.status != 200 || r.json["free"] != true {
		t.Errorf("free unit: %d %s", r.status, r.text)
	}
	// SECURITY: a quote for units pays no chat job (CWE-294).
	if r := e.call("POST", "/v1/chat/completions", k, chat("hello", Map{"max_tokens": 50}), "X-P2P-Pay", "paid", "PAYMENT-SIGNATURE", paymentHeader(q, 0)); r.status != 402 {
		t.Errorf("a unit quote paid a chat job: %d", r.status)
	}
}

// gate calls payUnitsGate like a route does.
func gate(e *env, k *APIKey, path string, pieces int, oneOff bool, hdr ...string) (*unitPayer, bool, *apiErr, *httptest.ResponseRecorder) {
	r := httptest.NewRequest(http.MethodPost, path, nil)
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	p, handled, err := e.gw.payUnitsGate(w, r, k, path, unitPage, pieces, oneOff)
	return p, handled, err, w
}

func TestPayUnitsGate(t *testing.T) {
	e, k, key := unitEnv(t)
	const path = "/v1/web/read"
	// Without the header nothing is charged.
	p, handled, err, _ := gate(e, key, path, 1, true)
	if handled || err != nil {
		t.Fatal(err)
	}
	if back, e := p.draw(); e != nil || back == nil {
		t.Fatal(e)
	}
	p.close(true)

	// One piece of work, paid at once; a quote for another path or amount does not fit.
	_, handled, _, w := gate(e, key, path, 1, true, payHeaderOptIn, "paid")
	q := challenge(t, resp{status: w.Code, h: w.Header(), text: w.Body.String()})
	if !handled || q.PriceMicroUSD != 250 {
		t.Fatalf("%v %+v", handled, q)
	}
	if _, handled, _, w = gate(e, key, "/v1/web/extract", 1, true, payHeaderOptIn, "paid", payHeaderSignature, paymentHeader(q, 0)); !handled || w.Code != 402 {
		t.Fatalf("a quote for another path was taken: %d", w.Code)
	}
	p, handled, err, w = gate(e, key, path, 1, true, payHeaderOptIn, "paid", payHeaderSignature, paymentHeader(q, 0))
	if handled || err != nil || p.settled == nil {
		t.Fatalf("%v %d %s", err, w.Code, w.Body)
	}
	p.close(false) // the page could not be read: the payment is owed back
	refund := false
	for _, x := range e.call("GET", "/v1/p2p/pay/receipts", k, nil).json["data"].([]any) {
		refund = refund || x.(Map)["status"] == "refund_due"
	}
	if !refund {
		t.Error("no refund for work that failed")
	}
	if _, handled, _, w = gate(e, key, path, 1, true, payHeaderOptIn, "paid", payHeaderSignature, paymentHeader(q, 0)); !handled || w.Code != 402 {
		t.Error("a quote was used twice")
	}

	// Longer work takes a session, checks the person's limit first and draws page by page.
	if _, _, err, _ = gate(e, key, path, 5, false, payHeaderOptIn, "paid"); err == nil || err.status != 400 {
		t.Errorf("long work paid at once: %v", err)
	}
	sid := openSession(t, e, k, 10_000)
	sh := []string{payHeaderOptIn, "session", payHeaderSession, sid}
	if _, _, err, _ = gate(e, key, path, 5, false, append(sh, payHeaderBudget, "max=1259")...); err == nil || err.code != "budget_exceeded" {
		t.Errorf("limit: %v", err)
	}
	if _, _, err, _ = gate(e, e.gw.Keys.Authenticate(e.userKey(-1)), path, 5, false, sh...); err == nil || err.status != 404 {
		t.Errorf("another key's session: %v", err) // CWE-639
	}
	p, handled, err, _ = gate(e, key, path, 5, false, append(sh, payHeaderBudget, "max=1260")...)
	if handled || err != nil {
		t.Fatal(err)
	}
	spent := func() float64 { return sessionOf(t, e, k, sid)["spent_micro_usd"].(float64) }
	back, err := p.draw()
	if err != nil || spent() != 260 {
		t.Fatalf("%v %v", err, spent())
	}
	back() // the page failed: price and fee come back, and the next page carries the fee
	if spent() != 0 {
		t.Fatalf("after giving back: %v", spent())
	}
	for range 3 {
		if _, err = p.draw(); err != nil {
			t.Fatal(err)
		}
	}
	if spent() != 760 {
		t.Fatalf("three pages: %v", spent())
	}
	if r := e.call("POST", paySessionsPath+"/"+sid+"/close", k, nil); r.status == 200 {
		t.Error("a session was closed under running work")
	}
	p.close(true)
	if r := e.call("POST", paySessionsPath+"/"+sid+"/close", k, nil); r.status != 200 {
		t.Errorf("close after the work: %d %s", r.status, r.text)
	}
}
