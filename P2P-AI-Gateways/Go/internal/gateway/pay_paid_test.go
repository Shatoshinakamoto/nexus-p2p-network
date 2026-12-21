package gateway

// pay_paid_test.go -- tests for "payout_paid" records (pay_paid.go, NSR-33c): the signed record and its tampering,
// the ledger rules (nothing owed, overpaying, a repeated transaction, operator key), reload of a mixed ledger with
// payments, and end to end: after a co-signed paid job an admin marks part of the contributor's payout as paid,
// the totals show paid and outstanding, the contributor lists their own payment record, a user key cannot record
// or see payments, and bad bodies are refused.

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// testPaidLedger opens a ledger that owes "contrib" 600 and the operator 10 (one co-signed served record).
func testPaidLedger(t *testing.T) (*payLedger, string, ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(nil)
	path := filepath.Join(t.TempDir(), "ledger.jsonl")
	l, err := openPayLedger(path, pub)
	if err != nil {
		t.Fatal(err)
	}
	att, npriv := testAttest(t)
	sum := strings.Repeat("ab", 32)
	s := PayServed{Kind: payServedKind, ServedID: "s_1", ReceiptID: "r_1", QuoteID: "q_" + strings.Repeat("0", 32),
		GatewayID: "gw", KeyID: "k1", Model: "m", CoSigned: true, PeerID: att.peerID,
		NodePublicKey: hex.EncodeToString(att.pub), JobID: att.jobID, Nonce: att.nonce, ModelDigest: att.digest, Tokens: 5,
		ResultSHA256: sum, PayoutKey: "contrib", PayoutMicroUSD: 600, FeeMicroUSD: 10, At: 2,
		NodeSignature: hex.EncodeToString(ed25519.Sign(npriv, jobAttestCanonical(att.jobID, att.nonce, att.digest, 5, sum)))}
	s.Signature = hex.EncodeToString(ed25519.Sign(priv, payServedCanonical(s)))
	if err := l.appendServed(s); err != nil {
		t.Fatal(err)
	}
	return l, path, pub, priv
}

func testPaid(key string, micro uint64, tx string) PayPaid {
	return PayPaid{Kind: payPaidKind, PaidID: "pp_" + hex.EncodeToString(mustRand16()), GatewayID: "gw", PayoutKey: key,
		MicroUSD: micro, Network: "eip155:8453", Transaction: tx, AdminKeyID: "admin", At: 3}
}

func TestPayPaidLedgerRules(t *testing.T) {
	l, path, pub, priv := testPaidLedger(t)
	sign := func(p PayPaid) string { return hex.EncodeToString(ed25519.Sign(priv, payPaidCanonical(p))) }
	tx1 := "0x" + strings.Repeat("cd", 32)
	tx2 := "0x" + strings.Repeat("ef", 32)

	// Shape checks: the operator key, zero, an unknown network, a bad transaction are all invalid.
	for name, p := range map[string]PayPaid{
		"operator":  testPaid(payPayoutOperator, 1, tx1),
		"zero":      testPaid("contrib", 0, tx1),
		"too large": testPaid("contrib", payPaidMaxMicroUSD+1, tx1),
		"network":   func() PayPaid { p := testPaid("contrib", 1, tx1); p.Network = "eip155:999999"; return p }(),
		"tx":        testPaid("contrib", 1, "0xnot-hex\n"),
		"key":       testPaid("con trib", 1, tx1),
	} {
		if payPaidValid(p) {
			t.Fatalf("%s: invalid record accepted", name)
		}
	}
	if _, err := l.appendPaid(testPaid("nobody", 1, tx1), sign); err != errPaidUnknownKey {
		t.Fatalf("unknown key: %v", err)
	}
	if _, err := l.appendPaid(testPaid("contrib", 601, tx1), sign); err != errPaidTooMuch {
		t.Fatalf("overpay: %v", err)
	}
	p1, err := l.appendPaid(testPaid("contrib", 400, tx1), sign)
	if err != nil || !verifyPayPaid(p1, pub) {
		t.Fatalf("first payment: %v", err)
	}
	// Same transaction again (even upper-cased) is a repeat; 201 more would exceed the 200 still owed.
	if _, err := l.appendPaid(testPaid("contrib", 1, "0x"+strings.ToUpper(strings.Repeat("cd", 32))), sign); err != errPaidDuplicate {
		t.Fatalf("repeat: %v", err)
	}
	if _, err := l.appendPaid(testPaid("contrib", 201, tx2), sign); err != errPaidTooMuch {
		t.Fatalf("overpay after a payment: %v", err)
	}
	if _, err := l.appendPaid(testPaid("contrib", 200, tx2), sign); err != nil {
		t.Fatalf("pay the rest: %v", err)
	}
	tot := l.payoutTotals()
	if tot[0].PayoutKey != "contrib" || tot[0].PaidMicroUSD != 600 || tot[0].OutstandingMicroUSD != 0 || tot[0].Payments != 2 ||
		tot[1].OutstandingMicroUSD != 10 {
		t.Fatalf("totals: %+v", tot)
	}
	if got := l.listPaid("contrib", false, 10); len(got) != 2 || got[0].MicroUSD != 200 {
		t.Fatalf("list own: %+v", got)
	}
	if got := l.listPaid("other", false, 10); len(got) != 0 {
		t.Fatalf("another key sees payments: %+v", got)
	}
	l.f.Close()

	// Reload keeps the totals; tampering with a payment, or a payment above what is owed, stops the start.
	l2, err := openPayLedger(path, pub)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if tot := l2.payoutTotals(); tot[0].PaidMicroUSD != 600 || tot[0].Payments != 2 || len(l2.listPaid("", true, 10)) != 2 {
		t.Fatalf("totals after reload: %+v", tot)
	}
	l2.f.Close()
	orig, _ := os.ReadFile(path)
	for name, edit := range map[string]func(string) string{
		"amount raised": func(s string) string { return strings.Replace(s, `"micro_usd":400`, `"micro_usd":500`, 1) },
		"key changed": func(s string) string {
			return strings.Replace(s, `"payout_key":"contrib","micro_usd"`, `"payout_key":"other","micro_usd"`, 1)
		},
		"line repeated": func(s string) string {
			lines := strings.Split(strings.TrimSpace(s), "\n")
			return s + lines[len(lines)-1] + "\n"
		},
	} {
		_ = os.WriteFile(path, []byte(edit(string(orig))), 0o600)
		if l3, err := openPayLedger(path, pub); err == nil {
			l3.f.Close()
			t.Fatalf("%s: tampered ledger opened", name)
		}
	}
	// A record signed by another key does not verify.
	_, otherPriv, _ := ed25519.GenerateKey(nil)
	p1.Signature = hex.EncodeToString(ed25519.Sign(otherPriv, payPaidCanonical(p1)))
	if verifyPayPaid(p1, pub) {
		t.Fatal("foreign signature accepted")
	}
}

func TestPayoutMarkedPaidEndToEnd(t *testing.T) {
	ae, _ := paidAttachEnv(t)
	contrib := ae.call("POST", "/v1/admin/keys", adminKey, Map{"name": "contributor", "monthly_token_cap": 0})
	eq(t, contrib.status, 201, contrib.text)
	cid, ckey := contrib.json["id"].(string), contrib.json["key"].(string)

	f := newFakeNode(t, ae)
	f.extraCaps = Map{"features": []any{jobAttestFeature}}
	f.onRun = func(b Map) []Map {
		text := "hello"
		s := sha256.Sum256([]byte(text))
		sum := hex.EncodeToString(s[:])
		done := Map{"type": "completed", "tokens": 1, "result_sha256": sum}
		if nonce, _ := b["attest_nonce"].(string); nonce != "" {
			jobID, _ := b["job_id"].(string)
			digest, _ := b["model_digest"].(string)
			done[nodeAttestField] = hex.EncodeToString(ed25519.Sign(f.priv, jobAttestCanonical(jobID, nonce, digest, 1, sum)))
		}
		return []Map{{"type": "token", "token": text}, done}
	}
	f.attach(enroll)
	f.run()
	defer f.shutdown()
	eq(t, ae.call("POST", "/v1/admin/nodes/approve", adminKey, Map{"peer_id": f.peer, "trust": "public", "contributor_key": cid}).status, 200, "approve")
	user := ae.userKey(-1)
	payOnce(t, ae, user)

	owed := func(k string) Map {
		r := mustStatus(t, ae.call("GET", "/v1/p2p/pay/payouts", k, nil), 200, "payouts")
		for _, d := range r.json["data"].([]any) {
			if d.(Map)["payout_key"] == cid {
				return d.(Map)
			}
		}
		t.Fatalf("no total for the contributor: %s", r.text)
		return nil
	}
	total := uint64(owed(ckey)["micro_usd"].(float64))
	if total < 2 {
		t.Fatalf("owed %d", total)
	}
	tx := "0x" + strings.Repeat("12", 32)
	body := Map{"payout_key": cid, "micro_usd": total - 1, "network": "eip155:8453", "transaction": tx}

	// SECURITY: a user key (even the contributor's own) cannot record a payment (NIST AC-3).
	if r := ae.call("POST", payPaidPathName, ckey, body); r.status != 401 && r.status != 403 {
		t.Fatalf("contributor recorded a payment: %d %s", r.status, r.text)
	}
	eq(t, ae.call("POST", payPaidPathName, "", body).status, 401, "no key")
	for name, bad := range map[string]Map{
		"unknown field": {"payout_key": cid, "micro_usd": 1, "network": "eip155:8453", "transaction": tx, "x": 1},
		"network":       {"payout_key": cid, "micro_usd": 1, "network": "eip155:1337", "transaction": tx},
		"negative":      {"payout_key": cid, "micro_usd": -1, "network": "eip155:8453", "transaction": tx},
		"operator":      {"payout_key": payPayoutOperator, "micro_usd": 1, "network": "eip155:8453", "transaction": tx},
	} {
		eq(t, ae.call("POST", payPaidPathName, adminKey, bad).status, 400, name)
	}
	eq(t, ae.call("POST", payPaidPathName, adminKey, Map{"payout_key": "nobody", "micro_usd": 1, "network": "eip155:8453", "transaction": tx}).status, 404, "nothing owed")
	eq(t, ae.call("POST", payPaidPathName, adminKey, Map{"payout_key": cid, "micro_usd": total + 1, "network": "eip155:8453", "transaction": tx}).status, 409, "overpay")

	r := mustStatus(t, ae.call("POST", payPaidPathName, adminKey, body), 201, "mark paid")
	if r.json["kind"] != payPaidKind || r.json["admin_key_id"] == "" || r.json["signature"] == "" {
		t.Fatalf("payment record: %s", r.text)
	}
	eq(t, ae.call("POST", payPaidPathName, adminKey, body).status, 409, "same transaction again")
	got := owed(ckey)
	if got["paid_micro_usd"] != float64(total-1) || got["outstanding_micro_usd"] != float64(1) || got["payments"] != float64(1) {
		t.Fatalf("totals after payment: %+v", got)
	}
	// Listing: the contributor sees their record, another key nothing, the admin all; bad method 405.
	cl := mustStatus(t, ae.call("GET", payPaidPathName, ckey, nil), 200, "contributor list")
	if d := cl.json["data"].([]any); len(d) != 1 || d[0].(Map)["transaction"] != tx {
		t.Fatalf("contributor list: %s", cl.text)
	}
	if d := mustStatus(t, ae.call("GET", payPaidPathName, user, nil), 200, "user list").json["data"].([]any); len(d) != 0 {
		t.Fatalf("another key sees payments: %v", d)
	}
	if d := mustStatus(t, ae.call("GET", payPaidPathName, adminKey, nil), 200, "admin list").json["data"].([]any); len(d) != 1 {
		t.Fatalf("admin list: %v", d)
	}
	eq(t, ae.call("DELETE", payPaidPathName, adminKey, nil).status, 405, "DELETE")
}
