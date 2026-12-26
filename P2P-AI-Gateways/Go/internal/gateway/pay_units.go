package gateway

// pay_units.go -- DSV-80: prices for work that is not counted in tokens: a GiB kept for a day, a GiB sent, a minute of
// computing, a web page, a second of sound or video (docs/features/pay-quotes.md, "Units").
//
//	GET  /v1/p2p/pay/unit-prices    the operator's price of every unit
//	POST /v1/p2p/pay/unit-quotes    {"units":[{"unit":"page","quantity_milli":20000}],"max_micro_usd":5000}
//
// How it works: there is no second ledger and no second kind of quote. A unit quote is the same signed x402 v2 quote as for
// a chat job (NEXUS-PAY-QUOTE-v1, so every client and facilitator reads it), with the model name "nexus-units" and no
// tokens. Its job hash covers the key, every unit, every quantity and every price, so the signature covers them too; the
// answer lists the units, and a client computes the hash again (payUnitsHash). Work is paid in one of two ways:
//   - "X-P2P-Pay: paid": the whole price before one piece of work, given back as "refund_due" when it fails;
//   - "X-P2P-Pay: session": from a prepaid balance, piece by piece, as the pieces are done (pay_session.go).
//
// Inputs / trust boundaries: units and quantities come from the client (UNTRUSTED); prices come from the operator's file.
//
// Security controls:
//   - CWE-20: units from a fixed list, each once; quantities are whole thousandths with an upper bound.
//   - CWE-190: products are made with 128 bits and rounded up once per unit; sums are checked.
//   - CWE-294 / CWE-639: one-time quotes bound to the key and the exact units, as for chat jobs.
//   - The person's limit (max_micro_usd, or X-P2P-Budget) is checked before anything runs; without an opt-in header nothing
//     is ever charged.
//
// Dependencies: Go standard library only.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/bits"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	payUnitsModel    = "nexus-units"
	payUnitsPrefix   = "NEXUS-PAY-UNITS-v1\x00"
	payUnitMaxPrice  = uint64(1_000_000_000)     // 1000 USD for one unit: a typing mistake, not a price
	payUnitMaxMilli  = uint64(1_000_000_000_000) // a thousand million units
	unitPage         = "page"
	unitGiBDay       = "gib_day"
	unitGiBSent      = "gib_sent"
	unitComputeMin   = "compute_minute"
	unitOutputSecond = "output_second"
)

// payUnitNames is the fixed list, in the order of answers.
var payUnitNames = []string{unitGiBDay, unitGiBSent, unitComputeMin, unitPage, unitOutputSecond}

// UnitLine is one position of a quote: how much of a unit, in thousandths, at which price for one whole unit.
type UnitLine struct {
	Unit          string `json:"unit"`
	QuantityMilli uint64 `json:"quantity_milli"`
	PriceMicroUSD uint64 `json:"price_micro_usd"`
}

// validPayUnits checks the "units" part of the price list.
func validPayUnits(m map[string]uint64) error {
	for u, p := range m {
		if !slices.Contains(payUnitNames, u) {
			return fmt.Errorf("units: %q is not one of %s", u, strings.Join(payUnitNames, ", "))
		}
		if p > payUnitMaxPrice {
			return fmt.Errorf("units: the price of %s is above %d", u, payUnitMaxPrice)
		}
	}
	return nil
}

// payUnitsPrice adds up lines, each rounded up to a whole micro-USD.
func payUnitsPrice(lines []UnitLine) (uint64, error) {
	var sum uint64
	for _, l := range lines {
		hi, lo := bits.Mul64(l.QuantityMilli, l.PriceMicroUSD)
		lo, carry := bits.Add64(lo, 999, 0)
		if hi += carry; hi >= 1000 {
			return 0, errors.New("price overflow")
		}
		q, _ := bits.Div64(hi, lo, 1000)
		if sum, carry = bits.Add64(sum, q, 0); carry != 0 {
			return 0, errors.New("price overflow")
		}
	}
	return sum, nil
}

// payUnitsHash binds a quote to who asked, to every unit and to every price. what names the work (a path or empty), so a
// quote for one route pays nothing on another one.
func payUnitsHash(keyID, what string, lines []UnitLine) string {
	var b strings.Builder
	b.WriteString(payUnitsPrefix + keyID + "\n" + what)
	for _, l := range lines {
		fmt.Fprintf(&b, "\n%s|%d|%d", l.Unit, l.QuantityMilli, l.PriceMicroUSD)
	}
	h := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(h[:])
}

// unitJob is the quote request for work at path, priced with today's list.
func (pq *payQuoter) unitJob(path string, lines ...UnitLine) payQuoteRequest {
	for i := range lines {
		lines[i].PriceMicroUSD = pq.prices.Units[lines[i].Unit]
	}
	return payQuoteRequest{Model: payUnitsModel, units: lines, path: path}
}

// hash is what a quote for this job is bound to.
func (q payQuoteRequest) hash(keyID string) string {
	if q.units != nil {
		return payUnitsHash(keyID, q.path, q.units)
	}
	return payJobHash(keyID, q.Model, q.MaxPromptTokens, q.MaxCompletionTokens)
}

// resource is the address a payer comes back to.
func (q payQuoteRequest) resource() string {
	if q.path != "" {
		return q.path
	}
	return "/v1/chat/completions"
}

// payUnitsRoute serves the two routes. Off unless GATEWAY_PAY_QUOTES=on.
func (g *Gateway) payUnitsRoute(w http.ResponseWriter, r *http.Request, ip string) (bool, *apiErr) {
	p := r.URL.Path
	if p != "/v1/p2p/pay/unit-prices" && p != "/v1/p2p/pay/unit-quotes" {
		return false, nil
	}
	k, e := g.auth(ip, r, false) // SECURITY: a key first, then the state of the feature (CWE-200)
	if e != nil {
		return true, e
	}
	if g.payQuotes == nil {
		return true, newErr(404, "paid quotes are off on this gateway (GATEWAY_PAY_QUOTES)", "pay_quotes_off")
	}
	if want := map[bool]string{true: http.MethodGet, false: http.MethodPost}[p == "/v1/p2p/pay/unit-prices"]; r.Method != want {
		return true, newErr(405, "method not allowed", "method_not_allowed")
	}
	if p == "/v1/p2p/pay/unit-prices" {
		rows := []Map{}
		for _, u := range payUnitNames {
			rows = append(rows, Map{"unit": u, "price_micro_usd": g.payQuotes.prices.Units[u]})
		}
		return true, ok(w, Map{"object": "list", "data": rows, "gateway_fee_micro_usd": g.payQuotes.prices.GatewayFeeMicroUSD})
	}
	body, e := g.readBodyLimit(w, r, payQuoteRequestLimit)
	if e != nil {
		return true, e
	}
	raw, _ := json.Marshal(body)
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields() // SECURITY: strict body (CWE-20)
	var req struct {
		Units []struct {
			Unit          string `json:"unit"`
			QuantityMilli uint64 `json:"quantity_milli"`
		} `json:"units"`
		Max uint64 `json:"max_micro_usd"`
	}
	bad := func(msg string) (bool, *apiErr) { return true, newErr(400, msg, "bad_request") }
	if dec.Decode(&req) != nil || len(req.Units) == 0 || len(req.Units) > len(payUnitNames) {
		return bad(`expected {"units":[{"unit","quantity_milli"}],"max_micro_usd"} with one entry for each unit`)
	}
	var lines []UnitLine
	for _, u := range req.Units {
		switch {
		case !slices.Contains(payUnitNames, u.Unit) || slices.ContainsFunc(lines, func(l UnitLine) bool { return l.Unit == u.Unit }):
			return bad("unit must be one of " + strings.Join(payUnitNames, ", ") + ", each once")
		case u.QuantityMilli < 1 || u.QuantityMilli > payUnitMaxMilli:
			return bad("quantity_milli is the amount in thousandths, 1 to " + strconv.FormatUint(payUnitMaxMilli, 10))
		}
		lines = append(lines, UnitLine{Unit: u.Unit, QuantityMilli: u.QuantityMilli})
	}
	job := g.payQuotes.unitJob("", lines...)
	price, fee, err := g.payQuotes.priceOf(job)
	if err != nil {
		return bad("the amount is too large to be priced")
	}
	if price == 0 {
		return true, ok(w, Map{"x402Version": 2, "free": true, "units": job.units})
	}
	if req.Max > 0 && price+fee > req.Max {
		return true, newErr(402, fmt.Sprintf("this costs %d micro-USD, more than max_micro_usd", price+fee), "budget_exceeded")
	}
	q, err := g.payQuotes.quote(k.ID, job)
	if err != nil {
		return true, payQuoteErr(k.ID, err)
	}
	log.Printf("pay quote issued key=%s quote=%s units=%d price_micro_usd=%d fee_micro_usd=%d expires_at=%d", // NIST AU-2, AU-12
		k.ID, q.QuoteID, len(lines), q.PriceMicroUSD, q.FeeMicroUSD, q.ExpiresAt)
	return true, ok(w, withUnits(paymentRequired(q, p, "a quote for these units; the service that does the work asks for the payment"), job))
}

// withUnits adds the lines that the quote's job hash covers.
func withUnits(pr map[string]any, job payQuoteRequest) map[string]any {
	if ext, okM := pr["extensions"].(map[string]any)[payQuoteExtension].(map[string]any); okM && job.units != nil {
		ext["units"], ext["work"] = job.units, job.path
	}
	return pr
}

// payQuoteErr is the answer to a quote that could not be made.
func payQuoteErr(keyID string, err error) *apiErr {
	switch {
	case errors.Is(err, errPayQuoteFull):
		return newErr(503, "too many open quotes; try again shortly", "pay_quotes_busy")
	case errors.Is(err, errPayPriceUnavailable):
		return newErr(503, "no exchange price is available right now; try again shortly", "pay_price_unavailable")
	}
	log.Printf("pay quote failed key=%s: %v", keyID, err) // SECURITY: the reason goes to the log only (CWE-209)
	return newErr(500, "quote could not be made", "internal")
}

// unitPayer pays for the pieces of one request. The zero value charges nothing.
type unitPayer struct {
	g        *Gateway
	key      string
	session  string      // "" when the request is not paid from a session
	settled  *PayReceipt // set when the whole work was paid at once
	unit     UnitLine    // one piece
	feeTaken bool
	most     uint64 // the highest sum of the whole work, for the answer
}

// payUnitsGate decides how work of pieces times unit (one whole unit each) is paid. path names the work. oneOff allows
// "X-P2P-Pay: paid"; longer work takes a session, because only that can end in the middle without a refund. It returns
// handled when it answered the request itself.
//
// Security: without the opt-in header nothing is charged. The limit in X-P2P-Budget must hold the whole work, and it is
// checked before the first piece.
func (g *Gateway) payUnitsGate(w http.ResponseWriter, r *http.Request, k *APIKey, path, unit string, pieces int, oneOff bool) (*unitPayer, bool, *apiErr) {
	mode := r.Header.Values(payHeaderOptIn)
	if len(mode) == 0 {
		return &unitPayer{}, false, nil
	}
	how := strings.TrimSpace(mode[0])
	if len(mode) != 1 || (how != "paid" && how != "session") {
		return nil, true, newErr(400, `X-P2P-Pay must be "paid" or "session"`, "invalid_request")
	}
	if g.payQuotes == nil || g.pay == nil {
		return nil, true, newErr(404, "paid capacity is not offered by this gateway", "pay_off")
	}
	if how == "paid" && !oneOff {
		return nil, true, newErr(400, `this work is paid piece by piece: use "X-P2P-Pay: session"`, "invalid_request")
	}
	job := g.payQuotes.unitJob(path, UnitLine{Unit: unit, QuantityMilli: uint64(pieces) * 1000}) // #nosec G115 -- pieces is 1-1000
	price, fee, err := g.payQuotes.priceOf(job)
	if err != nil {
		return nil, true, payQuoteErr(k.ID, err)
	}
	if price == 0 {
		return &unitPayer{}, false, nil // free
	}
	maxMicro, okBudget := payBudgetMax(r.Header.Values(payHeaderBudget))
	switch {
	case !okBudget:
		return nil, true, newErr(400, payHeaderBudget+` must be "max=<micro_usd>"`, "invalid_request")
	case maxMicro == budgetFree || (maxMicro > 0 && price+fee > maxMicro):
		return nil, true, newErr(402, "this work can cost more than the "+payHeaderBudget+" limit; nothing was drawn", "budget_exceeded")
	}
	p := &unitPayer{g: g, key: k.ID, unit: UnitLine{unit, 1000, job.units[0].PriceMicroUSD}, most: price + fee}
	if how == "session" {
		ids := r.Header.Values(payHeaderSession)
		if len(ids) != 1 || !paySessionIDRe.MatchString(strings.TrimSpace(ids[0])) { // SECURITY: one allow-listed id (CWE-20)
			return nil, true, newErr(400, "X-P2P-Pay: session needs one "+payHeaderSession+" header with the session id", "invalid_request")
		}
		sid := strings.TrimSpace(ids[0])
		if e := g.sessionHold(sid, k.ID); e != nil {
			return nil, true, e
		}
		p.session = sid
		return p, false, nil
	}
	sigs := r.Header.Values(payHeaderSignature)
	if len(sigs) == 0 {
		return nil, true, g.payRefuse(w, k, job, payHeaderSignature+" header is required")
	}
	rec, handled, pe := g.paySettle(r.Context(), w, k, sigs, job.hash(k.ID), func(reason string) *apiErr { return g.payRefuse(w, k, job, reason) })
	if handled {
		return nil, true, pe
	}
	p.settled = &rec
	return p, false, nil
}

// sessionHold keeps a session of keyID open while longer work draws from it; close frees it.
func (g *Gateway) sessionHold(sid, keyID string) *apiErr {
	l := g.pay.ledger
	l.mu.Lock()
	defer l.mu.Unlock()
	s := l.sessions[sid]
	switch {
	case s == nil || s.keyID != keyID: // SECURITY: another key's session is unknown (CWE-639)
		return sessionErr(errSessionUnknown)
	case s.closed:
		return sessionErr(errSessionClosed)
	case time.Now().Unix() >= s.expiresAt:
		return sessionErr(errSessionExpired)
	}
	s.inflight++
	return nil
}

// sessionRelease ends one running job of a session.
func (g *Gateway) sessionRelease(sid string) {
	l := g.pay.ledger
	l.mu.Lock()
	defer l.mu.Unlock()
	if s := l.sessions[sid]; s != nil && s.inflight > 0 {
		s.inflight--
	}
}

// draw takes the price of one piece before the piece is done. back gives it back when the piece fails.
func (p *unitPayer) draw() (back func(), e *apiErr) {
	if p == nil || p.session == "" {
		return func() {}, nil
	}
	price, err := payUnitsPrice([]UnitLine{p.unit})
	if err != nil {
		return nil, payQuoteErr(p.key, err)
	}
	fee := uint64(0)
	if !p.feeTaken { // the gateway's fee once for the whole work
		fee = p.g.payQuotes.prices.GatewayFeeMicroUSD
	}
	rec, err := p.g.pay.ledger.appendSession(func(l *payLedger) (PaySessionRec, error) {
		d := newSessionRec(paySessDraw, p.session, p.key, time.Now())
		d.Model, d.MicroUSD, d.FeeMicroUSD = payUnitsModel+":"+p.unit.Unit, price, fee
		return d, nil // sessionCheck compares it with the balance under the same lock (CWE-362)
	}, p.g.signSession)
	if err != nil {
		return nil, sessionErr(err)
	}
	// appendSession counts the draw as a running job of its own; the hold of this work already keeps the session open.
	p.g.sessionRelease(p.session)
	p.feeTaken = true
	return func() {
		if fee > 0 {
			p.feeTaken = false
		}
		p.g.sessionGiveBack(rec)
	}, nil
}

// close ends the work. worked is false when nothing of it was delivered.
func (p *unitPayer) close(worked bool) {
	if p == nil || p.g == nil {
		return
	}
	if p.session != "" {
		p.g.sessionRelease(p.session)
	}
	if p.settled != nil && !worked {
		p.g.payRefundDue(*p.settled)
	}
}

// sessionGiveBack returns one draw to its session.
func (g *Gateway) sessionGiveBack(draw PaySessionRec) {
	if _, err := g.pay.ledger.appendSession(func(*payLedger) (PaySessionRec, error) {
		ret := newSessionRec(paySessReturn, draw.SessionID, draw.KeyID, time.Now())
		ret.DrawID, ret.MicroUSD = draw.RecordID, draw.MicroUSD+draw.FeeMicroUSD
		return ret, nil
	}, g.signSession); err != nil {
		log.Printf("pay session return FAILED session=%s draw=%s: %v", draw.SessionID, draw.RecordID, err)
	}
}

// payRefundDue records that a settled payment bought nothing, so the operator pays it back.
func (g *Gateway) payRefundDue(ref PayReceipt) {
	ref.Status, ref.At, ref.Signature = "refund_due", time.Now().Unix(), ""
	ref.ReceiptID = "r_" + hex.EncodeToString(mustRand16())
	ref.Signature = hex.EncodeToString(ed25519.Sign(g.payQuotes.priv, payReceiptCanonical(ref)))
	if err := g.pay.ledger.append(ref); err != nil {
		log.Printf("pay ledger write FAILED refund_due quote=%s tx=%s: %v", ref.QuoteID, ref.Transaction, err)
	}
	log.Printf("pay refund_due key=%s quote=%s tx=%s (job failed before answering)", ref.KeyID, ref.QuoteID, ref.Transaction)
}
