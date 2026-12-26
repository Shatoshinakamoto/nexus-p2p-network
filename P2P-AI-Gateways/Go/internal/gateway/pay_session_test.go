package gateway

// pay_session_test.go -- tests for prepaid pay sessions (pay_session.go, NSR-33d): deposit bounds and the 402
// deposit quote, one facilitator settle for many jobs, draws against the balance with the pinned completion
// limit, the draw given back when a job fails, another key's session is unknown, exhaustion answers 402, close
// writes the unused balance and a scaled "refund_due" receipt, the expiry sweep, ledger reload with sessions and
// refused tampering (overspend, a second close, a foreign signature).

import (
	"crypto/ed25519"
	"encoding/hex"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// openSession pays a deposit for key k and returns the session id.
func openSession(t *testing.T, e *env, k string, deposit uint64) string {
	t.Helper()
	body := Map{"deposit_micro_usd": deposit}
	q := challenge(t, e.call("POST", paySessionsPath, k, body))
	if q.Model != paySessionModel || q.PriceMicroUSD != deposit || q.FeeMicroUSD != 0 || q.MaxPromptTokens != 0 {
		t.Fatalf("deposit quote: %+v", q)
	}
	r := e.call("POST", paySessionsPath, k, body, "PAYMENT-SIGNATURE", paymentHeader(q, 0))
	if r.status != 201 {
		t.Fatalf("open session: %d %s", r.status, r.text)
	}
	s, _ := r.json["session"].(Map)
	id, _ := s["session_id"].(string)
	if !paySessionIDRe.MatchString(id) || s["balance_micro_usd"] != float64(deposit) || s["state"] != "open" {
		t.Fatalf("session: %s", r.text)
	}
	return id
}

func sessionOf(t *testing.T, e *env, k, id string) Map {
	t.Helper()
	r := e.call("GET", paySessionsPath, k, nil)
	for _, d := range r.json["data"].([]any) {
		if d.(Map)["session_id"] == id {
			return d.(Map)
		}
	}
	return nil
}

func TestPaySessionFlow(t *testing.T) {
	e, fac, ledger := paidEnv(t)
	n := e.addNode("n1", 24, nil)
	k := e.userKey(-1)
	other := e.userKey(-1)
	body := chat("hello", Map{"max_tokens": 50})

	// Deposit bounds and body shape.
	for _, bad := range []Map{{"deposit_micro_usd": payDepositMin - 1}, {"deposit_micro_usd": payDepositMax + 1}, {"deposit_micro_usd": 20000, "x": 1}} {
		if r := e.call("POST", paySessionsPath, k, bad); r.status != 400 {
			t.Fatalf("bad deposit %v: %d", bad, r.status)
		}
	}
	// A chat quote cannot open a session (job hash differs), and a deposit quote cannot pay a chat job.
	chatQ := challenge(t, e.call("POST", "/v1/chat/completions", k, body, "X-P2P-Pay", "paid"))
	if r := e.call("POST", paySessionsPath, k, Map{"deposit_micro_usd": 20000}, "PAYMENT-SIGNATURE", paymentHeader(chatQ, 0)); r.status != 402 || !strings.Contains(r.text, "quote_other_job") {
		t.Fatalf("chat quote opened a session: %d %s", r.status, r.text)
	}
	depQ := challenge(t, e.call("POST", paySessionsPath, k, Map{"deposit_micro_usd": 20000}))
	if r := e.call("POST", "/v1/chat/completions", k, body, "X-P2P-Pay", "paid", "PAYMENT-SIGNATURE", paymentHeader(depQ, 0)); r.status != 402 {
		t.Fatalf("deposit quote paid a chat job: %d %s", r.status, r.text)
	}
	fac.mu.Lock()
	fac.calls = nil
	fac.mu.Unlock()

	const deposit = 20000
	sid := openSession(t, e, k, deposit)
	// Price of this job from the same rate card the quotes use.
	price, fee, err := e.gw.payQuotes.priceOf(e.gw.payJobFor(&Canon{Model: "m", Messages: []Map{{"role": "user", "content": "hello"}}, Options: Map{"num_predict": float64(50)}}))
	if err != nil || price+fee == 0 {
		t.Fatalf("priceOf: %d %d %v", price, fee, err)
	}
	cost := price + fee
	sh := []string{"X-P2P-Pay", "session", payHeaderSession, sid}
	// Three jobs: one settle in total (the deposit), balance goes down by the job price each time.
	for i := 1; i <= 3; i++ {
		r := e.call("POST", "/v1/chat/completions", k, body, sh...)
		if r.status != 200 {
			t.Fatalf("session job %d: %d %s", i, r.status, r.text)
		}
		if got := r.h.Get(payHeaderSessionBal); got != strconv.FormatUint(deposit-uint64(i)*cost, 10) {
			t.Fatalf("balance header after job %d: %s (cost %d)", i, got, cost)
		}
	}
	fac.mu.Lock()
	calls := strings.Join(fac.calls, ",")
	fac.mu.Unlock()
	if calls != "/verify,/settle" {
		t.Fatalf("facilitator calls for one session: %s", calls)
	}
	if v := sessionOf(t, e, k, sid); v["spent_micro_usd"] != float64(3*cost) {
		t.Fatalf("session after 3 jobs: %v", v)
	}
	// The completion limit is pinned (the node saw num_predict 50).
	n.mu.Lock()
	last := n.lastBody
	n.mu.Unlock()
	if opts, _ := last["options"].(Map); opts != nil && opts["num_predict"] != nil && opts["num_predict"] != float64(50) {
		t.Fatalf("num_predict not pinned: %v", last["options"])
	}
	// SECURITY: another key's session is unknown, for jobs, listing and closing (CWE-639).
	if r := e.call("POST", "/v1/chat/completions", other, body, "X-P2P-Pay", "session", payHeaderSession, sid); r.status != 404 {
		t.Fatalf("other key used the session: %d", r.status)
	}
	if sessionOf(t, e, other, sid) != nil {
		t.Fatal("other key lists the session")
	}
	if r := e.call("POST", paySessionsPath+"/"+sid+"/close", other, nil); r.status != 404 {
		t.Fatalf("other key closed the session: %d", r.status)
	}
	// NSR-30 budget header: a cap below the job's cost refuses it and draws nothing; a bad header is a 400.
	for _, capHdr := range []string{"max=1", "free"} { // "free" = no paid draw at all
		if r := e.call("POST", "/v1/chat/completions", k, body, append(sh, "X-P2P-Budget", capHdr)...); r.status != 402 || !strings.Contains(r.text, "budget_exceeded") {
			t.Fatalf("budget cap %q: %d %s", capHdr, r.status, r.text)
		}
	}
	for _, bad := range []string{"max=-1", "max=1;max=2", "foo=1", "chains=dogecoin", "max=0", "free;max=5", "max=" + strings.Repeat("9", 300)} {
		if r := e.call("POST", "/v1/chat/completions", k, body, append(sh, "X-P2P-Budget", bad)...); r.status != 400 {
			t.Fatalf("budget %q: %d", bad, r.status)
		}
	}
	if r := e.call("POST", "/v1/chat/completions", k, body, append(sh, "X-P2P-Budget", "max=1000000;day=5000000;chains=base,solana")...); r.status != 200 {
		t.Fatalf("budget within cap: %d %s", r.status, r.text)
	}
	if v := sessionOf(t, e, k, sid); v["spent_micro_usd"] != float64(4*cost) {
		t.Fatalf("budget refusal drew from the session: %v", v)
	}
	// Bad headers.
	if r := e.call("POST", "/v1/chat/completions", k, body, "X-P2P-Pay", "session"); r.status != 400 {
		t.Fatalf("missing session header: %d", r.status)
	}
	if r := e.call("POST", "/v1/chat/completions", k, body, "X-P2P-Pay", "session", payHeaderSession, "ps_../x"); r.status != 400 {
		t.Fatalf("bad session id: %d", r.status)
	}
	// A failing job gives its draw back.
	n.mu.Lock()
	n.fail = true
	n.mu.Unlock()
	if r := e.call("POST", "/v1/chat/completions", k, body, sh...); r.status == 200 {
		t.Fatal("failing node answered 200")
	}
	n.mu.Lock()
	n.fail = false
	n.mu.Unlock()
	if v := sessionOf(t, e, k, sid); v["spent_micro_usd"] != float64(4*cost) || v["running_jobs"] != float64(0) {
		t.Fatalf("draw not returned: %v", v)
	}
	// Close: the unused balance and a refund_due receipt scaled to it, in the deposit's asset.
	cr := e.call("POST", paySessionsPath+"/"+sid+"/close", k, nil)
	if cr.status != 200 || cr.json["state"] != "closed" || cr.json["refund_due_micro_usd"] != float64(deposit-4*cost) {
		t.Fatalf("close: %d %s", cr.status, cr.text)
	}
	if r := e.call("POST", paySessionsPath+"/"+sid+"/close", k, nil); r.status != 409 {
		t.Fatalf("second close: %d", r.status)
	}
	if r := e.call("POST", "/v1/chat/completions", k, body, sh...); r.status != 409 {
		t.Fatalf("job on a closed session: %d", r.status)
	}
	list := e.gw.pay.ledger.list("", true, 20) // only key k paid in this test
	if len(list) < 2 || list[0].Status != "refund_due" || list[0].PriceMicro != deposit-4*cost ||
		list[0].Amount != strconv.FormatUint(deposit-4*cost, 10) || !verifyPayReceipt(list[0], e.gw.payQuotes.pub) {
		t.Fatalf("refund receipt: %+v", list[0])
	}
	// Reload keeps the session state; the ledger verifies end to end.
	e.gw.pay.ledger.f.Sync()
	l2, err := openPayLedger(ledger, e.gw.payQuotes.pub)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	defer l2.close()
	if v := l2.sessionView(sid, time.Now().Unix()); v.State != "closed" || v.SpentUSD != 4*cost || v.RefundDue != deposit-4*cost {
		t.Fatalf("after reload: %+v", v)
	}
}

func TestPaySessionSweepAndLimits(t *testing.T) {
	e, _, _ := paidEnv(t)
	e.addNode("n1", 24, nil)
	k := e.userKey(-1)
	sid := openSession(t, e, k, payDepositMin)
	// Exhaustion: with 1 micro-USD left a job answers 402 session_exhausted and spends nothing.
	e.gw.pay.ledger.mu.Lock()
	e.gw.pay.ledger.sessions[sid].spent = payDepositMin - 1
	e.gw.pay.ledger.mu.Unlock()
	if r := e.call("POST", "/v1/chat/completions", k, chat("hi", Map{"max_tokens": 5}), "X-P2P-Pay", "session", payHeaderSession, sid); r.status != 402 || !strings.Contains(r.text, "session_exhausted") {
		t.Fatalf("exhausted: %d %s", r.status, r.text)
	}
	e.gw.pay.ledger.mu.Lock()
	e.gw.pay.ledger.sessions[sid].spent = 0
	e.gw.pay.ledger.mu.Unlock()
	// Expired: draws are refused, the sweep closes it with the whole deposit due back.
	later := time.Now().Add(paySessionTTL + time.Minute)
	e.gw.pay.ledger.mu.Lock()
	e.gw.pay.ledger.sessions[sid].expiresAt = time.Now().Unix() - 1
	e.gw.pay.ledger.mu.Unlock()
	if r := e.call("POST", "/v1/chat/completions", k, chat("hi", Map{"max_tokens": 5}), "X-P2P-Pay", "session", payHeaderSession, sid); r.status != 409 || !strings.Contains(r.text, "session_expired") {
		t.Fatalf("expired draw: %d %s", r.status, r.text)
	}
	e.gw.paySessionSweep(later)
	if v := e.gw.pay.ledger.sessionView(sid, later.Unix()); v.State != "closed" || v.RefundDue != payDepositMin {
		t.Fatalf("after sweep: %+v", v)
	}
	// Per-key open session limit (CWE-400): checked before any quote.
	e.gw.pay.ledger.mu.Lock()
	kid := e.gw.pay.ledger.sessions[sid].keyID
	for i := 0; i < paySessionsPerKey; i++ {
		id := "ps_" + hex.EncodeToString(mustRand16())
		e.gw.pay.ledger.sessions[id] = &paySession{id: id, keyID: kid, deposit: payDepositMin, expiresAt: time.Now().Add(time.Hour).Unix(), draws: map[string]uint64{}}
	}
	e.gw.pay.ledger.mu.Unlock()
	if r := e.call("POST", paySessionsPath, k, Map{"deposit_micro_usd": payDepositMin}); r.status != 429 {
		t.Fatalf("session limit: %d %s", r.status, r.text)
	}
}

func TestPaySessionLedgerTamper(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	path := filepath.Join(t.TempDir(), "ledger.jsonl")
	l, err := openPayLedger(path, pub)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(r PaySessionRec) string { return hex.EncodeToString(ed25519.Sign(priv, paySessionCanonical(r))) }
	now := time.Now()
	sid := "ps_" + strings.Repeat("1", 32)
	if _, err := l.appendSession(func(*payLedger) (PaySessionRec, error) {
		o := newSessionRec(paySessOpen, sid, "k1", now)
		o.ReceiptID, o.MicroUSD, o.ExpiresAt = "r_"+strings.Repeat("2", 32), 10000, now.Add(time.Hour).Unix()
		return o, nil
	}, sign); err != nil {
		t.Fatal(err)
	}
	draw := func(amt uint64) error {
		_, err := l.appendSession(func(*payLedger) (PaySessionRec, error) {
			d := newSessionRec(paySessDraw, sid, "k1", now)
			d.Model, d.MicroUSD, d.FeeMicroUSD = "m", amt, 0
			return d, nil
		}, sign)
		return err
	}
	if err := draw(6000); err != nil {
		t.Fatal(err)
	}
	if err := draw(4001); err != errSessionExhausted {
		t.Fatalf("overspend: %v", err)
	}
	if err := draw(4000); err != nil {
		t.Fatal(err)
	}
	l.close()
	reloaded, err := openPayLedger(path, pub)
	if err != nil {
		t.Fatalf("clean reload: %v", err)
	}
	if err := reloaded.close(); err != nil {
		t.Fatalf("close clean reload: %v", err)
	}
	orig, _ := os.ReadFile(path)
	for name, edit := range map[string]func(string) string{
		"draw raised": func(s string) string { return strings.Replace(s, `"micro_usd":4000`, `"micro_usd":3000`, 1) },
		"line repeated (overspend)": func(s string) string {
			lines := strings.Split(strings.TrimSpace(s), "\n")
			return s + lines[len(lines)-1] + "\n"
		},
		"foreign key": func(s string) string { return strings.Replace(s, `"key_id":"k1"`, `"key_id":"k2"`, 1) },
	} {
		_ = os.WriteFile(path, []byte(edit(string(orig))), 0o600)
		if l3, err := openPayLedger(path, pub); err == nil {
			l3.close()
			t.Fatalf("%s: tampered ledger opened", name)
		}
	}
}
