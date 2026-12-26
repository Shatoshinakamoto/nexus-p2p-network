package gateway

// pay_session.go -- prepaid pay sessions: one on-chain payment, many paid jobs, one refund at the end (NSR-33d,
// "session-end batch settlement" in the PAY plan).
//
// Purpose: pay_settle.go settles every paid job on chain before it runs. That is simple and safe, but each job
// costs a chain transaction (fees, seconds of latency). A session batches this:
//   1. POST /v1/p2p/pay/sessions {"deposit_micro_usd": N} answers 402 with a gateway-signed x402 quote for exactly
//      N micro-USD (model "nexus-session", no gateway fee on the deposit). The client pays it the usual x402 way
//      (PAYMENT-SIGNATURE); the facilitator verifies and settles it ONCE, the gateway signs the "settled" receipt and
//      a "session_open" record, and answers 201 with the session id.
//   2. Chat requests with "X-P2P-Pay: session" and "X-P2P-Pay-Session: <id>" are priced exactly like a paid job
//      (rate card + gateway fee) and drawn from the session balance: a signed "session_draw" record, no chain call.
//      The served record (pay_served.go) and the contributor payout split work the same as for paid jobs.
//      A job that fails before answering gets its draw back ("session_return").
//   3. POST /v1/p2p/pay/sessions/<id>/close (owner or admin), or the maintenance sweep once the session expired,
//      writes "session_close" with the unused balance and, when it is above zero, a signed "refund_due" receipt in
//      the deposit's own asset and network (the operator refunds it, as for a failed paid job).
//   - GET /v1/p2p/pay/sessions lists the asking key's sessions with balance and state (admins: all).
//
// Inputs / trust boundaries: the client (untrusted) chooses the deposit and sends the session id; the facilitator
// is trusted for verify/settle as in pay_settle.go; the ledger file is gateway-owned (0600, fsync per line).
//
// Security controls:
//   - CWE-639: a session is bound to the key that paid for it; another key's draw, list or close sees "unknown".
//   - CWE-841 / CWE-190 / CWE-362: every draw is checked against the balance and written under the ledger lock, so
//     concurrent jobs can never spend more than the deposit; sums are overflow-checked.
//   - CWE-294: deposit quotes are one-time and bound to key + amount; a draw can be returned once; a session closes
//     once; each record is replay-checked again when the ledger is loaded (fail closed, NIST AU-9).
//   - CWE-20: deposit bounded (payDepositMin..payDepositMax), session ids allow-listed (ps_ + 32 hex).
//   - NIST SP 800-57 key usage: own domain prefix "NEXUS-PAY-SESSION-v1\0" for session records.
//   - CWE-400: a key may hold at most paySessionsPerKey open sessions.
//   - NIST AU-2/AU-12: open, close and refund are logged (ids and amounts only; no payment payloads).
//
// Dependencies: Go standard library only (crypto/ed25519, math/big).

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"math/big"
	"math/bits"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	paySessionPrefix    = "NEXUS-PAY-SESSION-v1\x00"
	paySessionModel     = "nexus-session" // quote/receipt model of a session deposit
	paySessionsPath     = "/v1/p2p/pay/sessions"
	payHeaderSession    = "X-P2P-Pay-Session"
	payHeaderSessionBal = "X-P2P-Pay-Session-Balance"
	payHeaderBudget     = "X-P2P-Budget"     // NSR-30 client spending cap
	budgetFree          = ^uint64(0)         // payBudgetMax for "X-P2P-Budget: free": no paid draw is allowed
	payDepositMin       = uint64(10_000)     // 0.01 USD
	payDepositMax       = uint64(10_000_000) // 10 USD
	paySessionTTL       = 24 * time.Hour
	paySessionsPerKey   = 20
	paySessionListLimit = 200
	paySessionBodyLimit = 1024

	paySessOpen   = "session_open"
	paySessDraw   = "session_draw"
	paySessReturn = "session_return"
	paySessClose  = "session_close"
)

var (
	paySessionIDRe = regexp.MustCompile(`^ps_[0-9a-f]{32}$`)
	paySessRecIDRe = regexp.MustCompile(`^sr_[0-9a-f]{32}$`)
	paySessModelRe = regexp.MustCompile(`^[A-Za-z0-9._:/@+-]{1,200}$`)
)

var (
	errSessionUnknown   = errors.New("unknown pay session")
	errSessionClosed    = errors.New("pay session is closed")
	errSessionExpired   = errors.New("pay session has expired")
	errSessionExhausted = errors.New("pay session balance is too low for this job")
	errSessionBusy      = errors.New("pay session has jobs running")
	errSessionTooMany   = errors.New("too many open pay sessions for this key")
	errSessionRecord    = errors.New("pay session record does not fit the session")
)

// PaySessionRec is one signed session record. MicroUSD is the deposit (open), the job price (draw, with
// FeeMicroUSD), the amount given back (return) or the unused balance due back to the payer (close).
type PaySessionRec struct {
	Kind        string `json:"kind"`
	RecordID    string `json:"record_id"`
	SessionID   string `json:"session_id"`
	ReceiptID   string `json:"receipt_id,omitempty"` // open: the settled deposit receipt
	KeyID       string `json:"key_id"`
	Model       string `json:"model,omitempty"` // draw: the job's model
	MicroUSD    uint64 `json:"micro_usd"`
	FeeMicroUSD uint64 `json:"fee_micro_usd,omitempty"`
	DrawID      string `json:"draw_id,omitempty"`    // return: the draw it gives back
	ExpiresAt   int64  `json:"expires_at,omitempty"` // open
	At          int64  `json:"at"`
	Signature   string `json:"signature"`
}

// paySessionCanonical: prefix + every field but the signature, one per line, fixed order.
func paySessionCanonical(s PaySessionRec) []byte {
	return []byte(paySessionPrefix + strings.Join([]string{
		s.Kind, s.RecordID, s.SessionID, s.ReceiptID, s.KeyID, s.Model, strconv.FormatUint(s.MicroUSD, 10),
		strconv.FormatUint(s.FeeMicroUSD, 10), s.DrawID, strconv.FormatInt(s.ExpiresAt, 10), strconv.FormatInt(s.At, 10),
	}, "\n"))
}

// paySessionRecValid checks every field's format (CWE-20); no field can carry a newline into the signed string.
func paySessionRecValid(s PaySessionRec) bool {
	if !paySessRecIDRe.MatchString(s.RecordID) || !paySessionIDRe.MatchString(s.SessionID) ||
		!payPayoutKeyRe.MatchString(s.KeyID) || s.At <= 0 {
		return false
	}
	switch s.Kind {
	case paySessOpen:
		return strings.HasPrefix(s.ReceiptID, "r_") && len(s.ReceiptID) == 34 && s.MicroUSD >= payDepositMin &&
			s.MicroUSD <= payDepositMax && s.ExpiresAt > s.At && s.Model == "" && s.DrawID == "" && s.FeeMicroUSD == 0
	case paySessDraw:
		return paySessModelRe.MatchString(s.Model) && s.MicroUSD+s.FeeMicroUSD >= s.MicroUSD && s.ReceiptID == "" &&
			s.DrawID == "" && s.ExpiresAt == 0
	case paySessReturn:
		return paySessRecIDRe.MatchString(s.DrawID) && s.ReceiptID == "" && s.Model == "" && s.FeeMicroUSD == 0 && s.ExpiresAt == 0
	case paySessClose:
		return s.ReceiptID == "" && s.Model == "" && s.DrawID == "" && s.FeeMicroUSD == 0 && s.ExpiresAt == 0
	}
	return false
}

// verifyPaySessionRec checks format and gateway signature.
func verifyPaySessionRec(s PaySessionRec, pub ed25519.PublicKey) bool {
	if !paySessionRecValid(s) {
		return false
	}
	sig, err := hex.DecodeString(s.Signature)
	return err == nil && len(sig) == ed25519.SignatureSize && len(pub) == ed25519.PublicKeySize &&
		ed25519.Verify(pub, paySessionCanonical(s), sig)
}

// paySession is the state of one session, rebuilt from its records.
type paySession struct {
	id, keyID, receiptID string
	deposit, spent       uint64
	expiresAt, openedAt  int64
	closed               bool
	refund               uint64
	draws                map[string]uint64 // open draws (price + fee) that can still be returned
	inflight             int               // jobs running now (memory only)
}

// paySessionView is the JSON shape of a session in answers.
type paySessionView struct {
	SessionID   string `json:"session_id"`
	KeyID       string `json:"key_id"`
	ReceiptID   string `json:"receipt_id"`
	DepositUSD  uint64 `json:"deposit_micro_usd"`
	SpentUSD    uint64 `json:"spent_micro_usd"`
	BalanceUSD  uint64 `json:"balance_micro_usd"`
	RefundDue   uint64 `json:"refund_due_micro_usd"`
	State       string `json:"state"` // open | expired | closed
	OpenedAt    int64  `json:"opened_at"`
	ExpiresAt   int64  `json:"expires_at"`
	RunningJobs int    `json:"running_jobs"`
}

func (s *paySession) view(now int64) paySessionView {
	st := "open"
	switch {
	case s.closed:
		st = "closed"
	case now >= s.expiresAt:
		st = "expired"
	}
	return paySessionView{SessionID: s.id, KeyID: s.keyID, ReceiptID: s.receiptID, DepositUSD: s.deposit, SpentUSD: s.spent,
		BalanceUSD: s.deposit - s.spent, RefundDue: s.refund, State: st, OpenedAt: s.openedAt, ExpiresAt: s.expiresAt,
		RunningJobs: s.inflight}
}

// sessionCheck says whether rec fits the current state (caller holds l.mu or is loading). It changes nothing.
func (l *payLedger) sessionCheck(rec PaySessionRec) error {
	s := l.sessions[rec.SessionID]
	if rec.Kind == paySessOpen {
		if s != nil {
			return errSessionRecord
		}
		return nil
	}
	if s == nil || s.keyID != rec.KeyID {
		return errSessionUnknown
	}
	if s.closed {
		return errSessionClosed
	}
	switch rec.Kind {
	case paySessDraw:
		if rec.At >= s.expiresAt {
			return errSessionExpired
		}
		cost := rec.MicroUSD + rec.FeeMicroUSD // valid records cannot overflow (paySessionRecValid)
		if cost > s.deposit-s.spent {
			return errSessionExhausted
		}
	case paySessReturn:
		if amt, ok := s.draws[rec.DrawID]; !ok || amt != rec.MicroUSD {
			return errSessionRecord
		}
	case paySessClose:
		if rec.MicroUSD != s.deposit-s.spent {
			return errSessionRecord
		}
	}
	return nil
}

// sessionApply checks rec and changes the state (caller holds l.mu or is loading).
func (l *payLedger) sessionApply(rec PaySessionRec) error {
	if err := l.sessionCheck(rec); err != nil {
		return err
	}
	if l.sessions == nil {
		l.sessions = map[string]*paySession{}
	}
	switch rec.Kind {
	case paySessOpen:
		l.sessions[rec.SessionID] = &paySession{id: rec.SessionID, keyID: rec.KeyID, receiptID: rec.ReceiptID,
			deposit: rec.MicroUSD, expiresAt: rec.ExpiresAt, openedAt: rec.At, draws: map[string]uint64{}}
	case paySessDraw:
		s := l.sessions[rec.SessionID]
		s.spent += rec.MicroUSD + rec.FeeMicroUSD
		s.draws[rec.RecordID] = rec.MicroUSD + rec.FeeMicroUSD
	case paySessReturn:
		s := l.sessions[rec.SessionID]
		s.spent -= rec.MicroUSD
		delete(s.draws, rec.DrawID)
	case paySessClose:
		s := l.sessions[rec.SessionID]
		s.closed, s.refund, s.draws = true, rec.MicroUSD, nil
	}
	return nil
}

// appendSession builds a record from the current state with build (under the ledger lock, so the state cannot
// change in between), signs it, writes and syncs it, and applies it. build may refuse with an error.
func (l *payLedger) appendSession(build func(l *payLedger) (PaySessionRec, error), sign func(PaySessionRec) string) (PaySessionRec, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return PaySessionRec{}, errPayLedgerClosed
	}
	rec, err := build(l)
	if err != nil {
		return rec, err
	}
	// SECURITY: the same format rules the loader applies, so nothing is written that would stop the next start.
	if !paySessionRecValid(rec) {
		return rec, errSessionRecord
	}
	if err := l.sessionCheck(rec); err != nil {
		return rec, err
	}
	rec.Signature = sign(rec)
	line, err := json.Marshal(rec)
	if err != nil {
		return rec, err
	}
	if _, err := l.f.Write(append(line, '\n')); err != nil {
		return rec, err
	}
	if err := l.f.Sync(); err != nil {
		return rec, err
	}
	if err := l.sessionApply(rec); err != nil {
		return rec, err
	}
	// A draw's job is now running: counted under the same lock, so close and the sweep cannot slip in between.
	if rec.Kind == paySessDraw {
		l.sessions[rec.SessionID].inflight++
	}
	return rec, nil
}

// sessionViews lists sessions (only keyID's unless all), newest first.
func (l *payLedger) sessionViews(keyID string, all bool, now int64, limit int) []paySessionView {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := []paySessionView{}
	for _, s := range l.sessions {
		if all || s.keyID == keyID {
			out = append(out, s.view(now))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].OpenedAt != out[j].OpenedAt {
			return out[i].OpenedAt > out[j].OpenedAt
		}
		return out[i].SessionID < out[j].SessionID
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

// newSessionRec starts a record with a fresh random record id (CWE-338).
func newSessionRec(kind, sessionID, keyID string, now time.Time) PaySessionRec {
	return PaySessionRec{Kind: kind, RecordID: "sr_" + hex.EncodeToString(mustRand16()), SessionID: sessionID, KeyID: keyID, At: now.Unix()}
}

func (g *Gateway) signSession(r PaySessionRec) string {
	return hex.EncodeToString(ed25519.Sign(g.payQuotes.priv, paySessionCanonical(r)))
}

// sessionDepositJob is the quote request a deposit of n micro-USD is bound to (prompt 0 never occurs in a job).
func sessionDepositJob(n uint64) payQuoteRequest {
	return payQuoteRequest{Model: paySessionModel, MaxPromptTokens: 0, MaxCompletionTokens: n}
}

// paySessionsRoute serves the session routes (see the file header).
func (g *Gateway) paySessionsRoute(w http.ResponseWriter, r *http.Request, ip string) (bool, *apiErr) {
	p := r.URL.Path
	closeID := ""
	switch {
	case p == paySessionsPath:
	case strings.HasPrefix(p, paySessionsPath+"/") && strings.HasSuffix(p, "/close"):
		closeID = strings.TrimSuffix(strings.TrimPrefix(p, paySessionsPath+"/"), "/close")
	default:
		return false, nil
	}
	k, e := g.auth(ip, r, false)
	if e != nil {
		return true, e
	}
	if g.pay == nil || g.payQuotes == nil {
		return true, newErr(404, "paid capacity is not offered by this gateway", "pay_off")
	}
	now := time.Now()
	if closeID != "" {
		if r.Method != http.MethodPost {
			return true, newErr(405, "method not allowed", "method_not_allowed")
		}
		// SECURITY: allow-listed id; another key's session answers as unknown (CWE-20, CWE-639).
		if !paySessionIDRe.MatchString(closeID) {
			return true, newErr(404, errSessionUnknown.Error(), "session_unknown")
		}
		v, err := g.closePaySession(closeID, k, now)
		if err != nil {
			return true, sessionErr(err)
		}
		return true, ok(w, v)
	}
	switch r.Method {
	case http.MethodGet:
		// SECURITY: own sessions only; admins all (CWE-639, NIST AU-6).
		list := g.pay.ledger.sessionViews(k.ID, k.Role == "admin", now.Unix(), paySessionListLimit)
		return true, ok(w, map[string]any{"object": "list", "data": list})
	case http.MethodPost:
	default:
		return true, newErr(405, "method not allowed", "method_not_allowed")
	}
	var in struct {
		Deposit uint64 `json:"deposit_micro_usd"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, paySessionBodyLimit))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil || dec.More() || in.Deposit < payDepositMin || in.Deposit > payDepositMax {
		return true, newErr(400, "body must be {\"deposit_micro_usd\": N} with N from "+strconv.FormatUint(payDepositMin, 10)+
			" to "+strconv.FormatUint(payDepositMax, 10), "bad_request")
	}
	// CWE-400: bound open sessions per key before asking anyone to pay.
	if g.pay.ledger.openSessions(k.ID, now.Unix()) >= paySessionsPerKey {
		return true, sessionErr(errSessionTooMany)
	}
	job := sessionDepositJob(in.Deposit)
	quoteIt := func(reason string) *apiErr {
		q, err := g.payQuotes.signQuote(k.ID, job, in.Deposit, 0)
		switch {
		case errors.Is(err, errPayQuoteFull):
			return newErr(503, "too many open quotes; try again shortly", "pay_quotes_busy")
		case errors.Is(err, errPayPriceUnavailable):
			return newErr(503, "no exchange price is available right now; try again shortly", "pay_price_unavailable")
		case err != nil:
			log.Printf("pay session quote failed key=%s: %v", k.ID, err)
			return newErr(500, "quote could not be made", "internal")
		}
		writePaymentRequired(w, q, paySessionsPath, reason)
		return nil
	}
	sigs := r.Header.Values(payHeaderSignature)
	if len(sigs) == 0 {
		return true, quoteIt(payHeaderSignature + " header is required")
	}
	rec, handled, pe := g.paySettle(r.Context(), w, k, sigs,
		payJobHash(k.ID, job.Model, job.MaxPromptTokens, job.MaxCompletionTokens), quoteIt)
	if handled {
		return true, pe
	}
	// SECURITY: the settled quote's signed price must be the deposit (it is bound by job hash; checked again).
	if rec.PriceMicro != in.Deposit || rec.FeeMicro != 0 || rec.Model != paySessionModel {
		log.Printf("pay session deposit mismatch key=%s receipt=%s", k.ID, rec.ReceiptID)
		return true, newErr(500, "deposit does not match the receipt; receipt "+rec.ReceiptID+" is logged for the operator", "internal")
	}
	sid := "ps_" + hex.EncodeToString(mustRand16())
	open, err := g.pay.ledger.appendSession(func(*payLedger) (PaySessionRec, error) {
		o := newSessionRec(paySessOpen, sid, k.ID, now)
		o.ReceiptID, o.MicroUSD, o.ExpiresAt = rec.ReceiptID, in.Deposit, now.Add(paySessionTTL).Unix()
		return o, nil
	}, g.signSession)
	if err != nil {
		// SECURITY-WARNING: the deposit is paid but the session is not recorded; the receipt is refundable.
		log.Printf("pay ledger write FAILED session_open key=%s receipt=%s: %v", k.ID, rec.ReceiptID, err)
		return true, newErr(503, "session could not be recorded; receipt "+rec.ReceiptID+" is logged for a refund", "pay_ledger_unavailable")
	}
	log.Printf("pay session open key=%s session=%s receipt=%s deposit_micro_usd=%d", k.ID, sid, rec.ReceiptID, in.Deposit)
	send(w, http.StatusCreated, map[string]any{"session": g.pay.ledger.sessionView(sid, now.Unix()), "record": open, "receipt": rec}, nil)
	return true, nil
}

// sessionView returns one session's view (zero value when unknown).
func (l *payLedger) sessionView(id string, now int64) paySessionView {
	l.mu.Lock()
	defer l.mu.Unlock()
	if s := l.sessions[id]; s != nil {
		return s.view(now)
	}
	return paySessionView{}
}

// openSessions counts keyID's sessions that are neither closed nor expired.
func (l *payLedger) openSessions(keyID string, now int64) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, s := range l.sessions {
		if s.keyID == keyID && !s.closed && now < s.expiresAt {
			n++
		}
	}
	return n
}

// sessionErr maps session errors to API errors.
func sessionErr(err error) *apiErr {
	switch {
	case errors.Is(err, errSessionUnknown):
		return newErr(404, err.Error(), "session_unknown")
	case errors.Is(err, errSessionClosed):
		return newErr(409, err.Error(), "session_closed")
	case errors.Is(err, errSessionExpired):
		return newErr(409, err.Error(), "session_expired")
	case errors.Is(err, errSessionExhausted):
		return newErr(402, err.Error()+"; close it and open a new one", "session_exhausted")
	case errors.Is(err, errSessionBusy):
		return newErr(409, err.Error()+"; try again when they finish", "session_busy")
	case errors.Is(err, errSessionTooMany):
		return newErr(429, err.Error(), "session_limit")
	}
	log.Printf("pay session ledger error: %v", err)
	return newErr(503, "pay session could not be recorded; try again", "pay_ledger_unavailable")
}

// closePaySession closes a session of k's (admins: any) with no running jobs: a "session_close" record with the
// unused balance and, above zero, a signed "refund_due" receipt in the deposit's asset for the operator to pay back.
func (g *Gateway) closePaySession(id string, k *APIKey, now time.Time) (paySessionView, error) {
	l := g.pay.ledger
	cl, err := l.appendSession(func(l *payLedger) (PaySessionRec, error) {
		s := l.sessions[id]
		if s == nil || (s.keyID != k.ID && k.Role != "admin") {
			return PaySessionRec{}, errSessionUnknown
		}
		if s.closed {
			return PaySessionRec{}, errSessionClosed
		}
		if s.inflight > 0 {
			return PaySessionRec{}, errSessionBusy
		}
		c := newSessionRec(paySessClose, id, s.keyID, now)
		c.MicroUSD = s.deposit - s.spent
		return c, nil
	}, g.signSession)
	if err != nil {
		return paySessionView{}, err
	}
	g.sessionRefund(cl, now)
	log.Printf("pay session close session=%s key=%s by=%s refund_due_micro_usd=%d", id, cl.KeyID, k.ID, cl.MicroUSD)
	return l.sessionView(id, now.Unix()), nil
}

// sessionRefund writes the "refund_due" receipt for a closed session's unused balance: the deposit receipt with
// Amount scaled down to refund/deposit (rounded down, so never more than was paid; CWE-190 via math/big).
func (g *Gateway) sessionRefund(cl PaySessionRec, now time.Time) {
	if cl.MicroUSD == 0 {
		return
	}
	l := g.pay.ledger
	l.mu.Lock()
	s := l.sessions[cl.SessionID]
	dep, okDep := l.sessionReceipts[s.receiptID]
	l.mu.Unlock()
	if !okDep {
		log.Printf("pay session refund_due session=%s micro_usd=%d: deposit receipt not found, refund by hand", cl.SessionID, cl.MicroUSD)
		return
	}
	amt, okAmt := new(big.Int).SetString(dep.Amount, 10)
	if !okAmt || dep.PriceMicro == 0 {
		log.Printf("pay session refund_due session=%s: deposit amount unreadable, refund by hand", cl.SessionID)
		return
	}
	amt.Mul(amt, new(big.Int).SetUint64(cl.MicroUSD))
	amt.Quo(amt, new(big.Int).SetUint64(dep.PriceMicro))
	ref := dep
	ref.Status, ref.At, ref.Signature = "refund_due", now.Unix(), ""
	ref.ReceiptID = "r_" + hex.EncodeToString(mustRand16())
	ref.PriceMicro, ref.FeeMicro, ref.Amount = cl.MicroUSD, 0, amt.String()
	ref.Signature = hex.EncodeToString(ed25519.Sign(g.payQuotes.priv, payReceiptCanonical(ref)))
	if err := l.append(ref); err != nil {
		log.Printf("pay ledger write FAILED session refund_due session=%s tx=%s: %v", cl.SessionID, ref.Transaction, err)
		return
	}
	log.Printf("pay refund_due key=%s session=%s amount=%s network=%s tx=%s (session closed)", ref.KeyID, cl.SessionID,
		ref.Amount, ref.Network, ref.Transaction)
}

// payBudgetMax reads the X-P2P-Budget header (NSR-30): "max=<micro_usd>", optionally with "day=<micro_usd>" and
// "chains=<id,...>" items separated by ";" (day and chains are the client's own rules and are only shape-checked
// here). "free" alone means the client takes no paid draws at all (budgetFree). No header = no cap (0). Returns
// false on a malformed header.
//
// Security: one header, at most 256 bytes, known keys only, each once, whole positive numbers (CWE-20).
func payBudgetMax(vals []string) (uint64, bool) {
	if len(vals) == 0 {
		return 0, true
	}
	if len(vals) != 1 || len(vals[0]) > 256 {
		return 0, false
	}
	if strings.TrimSpace(vals[0]) == "free" {
		return budgetFree, true
	}
	var max uint64
	seen := map[string]bool{}
	for _, item := range strings.Split(vals[0], ";") {
		k, v, okKV := strings.Cut(strings.TrimSpace(item), "=")
		if !okKV || seen[k] || v == "" {
			return 0, false
		}
		seen[k] = true
		switch k {
		case "max", "day":
			n, err := strconv.ParseUint(v, 10, 64)
			if err != nil || n == 0 {
				return 0, false
			}
			if k == "max" {
				max = n
			}
		case "chains":
			for _, c := range strings.Split(v, ",") {
				if _, known := payChainNetworks[c]; !known {
					return 0, false
				}
			}
		default:
			return 0, false
		}
	}
	return max, true
}

// paySessionSweep closes expired sessions with no running jobs (maintenance tick).
func (g *Gateway) paySessionSweep(now time.Time) {
	if g.pay == nil || g.payQuotes == nil {
		return
	}
	l := g.pay.ledger
	l.mu.Lock()
	var due []string
	for id, s := range l.sessions {
		if !s.closed && s.inflight == 0 && now.Unix() >= s.expiresAt {
			due = append(due, id)
		}
	}
	l.mu.Unlock()
	sys := &APIKey{ID: "system", Role: "admin"}
	for _, id := range due {
		if _, err := g.closePaySession(id, sys, now); err != nil && !errors.Is(err, errSessionClosed) && !errors.Is(err, errSessionBusy) {
			log.Printf("pay session sweep session=%s: %v", id, err)
		}
	}
}

// paySessionGate runs a chat job against a prepaid session ("X-P2P-Pay: session"): it draws the job's price + fee
// from the balance (no chain call), pins the completion limit and returns the after-func that gives the draw back
// when the job fails. Same return shape as payGate.
func (g *Gateway) paySessionGate(w http.ResponseWriter, r *http.Request, k *APIKey, c *Canon) (bool, *apiErr, func(*apiErr)) {
	ids := r.Header.Values(payHeaderSession)
	// SECURITY: exactly one allow-listed session id (CWE-20).
	if len(ids) != 1 || !paySessionIDRe.MatchString(strings.TrimSpace(ids[0])) {
		return true, newErr(400, "X-P2P-Pay: session needs one "+payHeaderSession+" header with the session id", "invalid_request"), nil
	}
	sid := strings.TrimSpace(ids[0])
	job := g.payJobFor(c)
	price, fee, err := g.payQuotes.priceOf(job)
	if err != nil {
		log.Printf("pay session price failed key=%s: %v", k.ID, err)
		return true, newErr(500, "job could not be priced", "internal"), nil
	}
	if price+fee == 0 {
		return false, nil, nil // this job costs nothing: run it free
	}
	// NSR-30: the client's per-request cap ("X-P2P-Budget: max=<micro_usd>"); a draw never exceeds it.
	maxMicro, okBudget := payBudgetMax(r.Header.Values(payHeaderBudget))
	if !okBudget {
		return true, newErr(400, payHeaderBudget+` must be "max=<micro_usd>" (optionally with ";day=<micro_usd>;chains=<id,...>")`, "invalid_request"), nil
	}
	if maxMicro == budgetFree || (maxMicro > 0 && price+fee > maxMicro) {
		return true, newErr(402, "this job costs more than the "+payHeaderBudget+" limit; nothing was drawn", "budget_exceeded"), nil
	}
	now := time.Now()
	var receiptID string
	var balance uint64
	draw, err := g.pay.ledger.appendSession(func(l *payLedger) (PaySessionRec, error) {
		s := l.sessions[sid]
		if s == nil || s.keyID != k.ID {
			return PaySessionRec{}, errSessionUnknown // SECURITY: another key's session is "unknown" (CWE-639)
		}
		d := newSessionRec(paySessDraw, sid, k.ID, now)
		d.Model, d.MicroUSD, d.FeeMicroUSD = job.Model, price, fee
		if _, carry := bits.Add64(price, fee, 0); carry != 0 || !paySessModelRe.MatchString(job.Model) {
			return PaySessionRec{}, errSessionRecord
		}
		receiptID = s.receiptID
		return d, nil
	}, g.signSession)
	if err != nil {
		return true, sessionErr(err), nil
	}
	g.pay.ledger.mu.Lock()
	if s := g.pay.ledger.sessions[sid]; s != nil {
		balance = s.deposit - s.spent
	}
	g.pay.ledger.mu.Unlock()
	w.Header().Set(payHeaderSessionBal, strconv.FormatUint(balance, 10))
	// SECURITY: the job may not produce more than it was charged for (num_predict pinned, as for paid jobs).
	if c.Options == nil {
		c.Options = Map{}
	}
	c.Options["num_predict"] = float64(job.MaxCompletionTokens)
	// NSR-33b: the served record and payout split work as for a paid job; it names the deposit receipt.
	c.payAttest = g.pay.newPayNonce(PayReceipt{ReceiptID: receiptID, QuoteID: "", GatewayID: g.payQuotes.gatewayID,
		KeyID: k.ID, Model: job.Model, PriceMicro: price, FeeMicro: fee})
	after := func(jobErr *apiErr) {
		if c.payAttest != "" {
			defer g.pay.dropPayNonce(c.payAttest)
		}
		if jobErr != nil {
			_, rerr := g.pay.ledger.appendSession(func(*payLedger) (PaySessionRec, error) {
				ret := newSessionRec(paySessReturn, sid, k.ID, time.Now())
				ret.DrawID, ret.MicroUSD = draw.RecordID, draw.MicroUSD+draw.FeeMicroUSD
				return ret, nil
			}, g.signSession)
			if rerr != nil {
				log.Printf("pay session return FAILED session=%s draw=%s: %v", sid, draw.RecordID, rerr)
			}
		}
		g.pay.ledger.mu.Lock()
		if s := g.pay.ledger.sessions[sid]; s != nil && s.inflight > 0 {
			s.inflight--
		}
		g.pay.ledger.mu.Unlock()
	}
	return false, nil, after
}
