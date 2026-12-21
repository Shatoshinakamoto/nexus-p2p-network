package gateway

// pay_served_test.go -- tests for node co-signed served records and the payout split (pay_served.go, NSR-33b):
// the node/gateway shared attestation vector, verification (forged "verified" field, bad or tampered signature),
// the served record signature and ledger reload (mixed lines, tampering, unknown kinds), and end to end: a paid
// job on an attached job_attest_v1 node writes a co-signed record that pays the node's contributor, payouts are
// visible only to their own key (admins all), nothing internal reaches the answer, free jobs carry no nonce, and
// a node without the feature is recorded as not co-signed and pays the operator.

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestJobAttestSharedVector(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "job-attest-vector.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		PublicKeyHex string `json:"public_key_hex"`
		JobID        string `json:"job_id"`
		Nonce        string `json:"attest_nonce"`
		Digest       string `json:"model_digest"`
		Tokens       int    `json:"tokens"`
		ResultSHA256 string `json:"result_sha256"`
		CanonicalHex string `json:"canonical_hex"`
		SignatureHex string `json:"signature_hex"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	msg := jobAttestCanonical(v.JobID, v.Nonce, v.Digest, v.Tokens, v.ResultSHA256)
	if hex.EncodeToString(msg) != v.CanonicalHex {
		t.Fatal("gateway canonical string differs from the node's (P2P-AI-Nodes job_attest.go)")
	}
	pub, _ := hex.DecodeString(v.PublicKeyHex)
	ev := Map{"type": "completed", "tokens": float64(v.Tokens), "result_sha256": v.ResultSHA256, nodeAttestField: v.SignatureHex}
	checkNodeAttest(&jobAttest{nonce: v.Nonce, jobID: v.JobID, digest: v.Digest, peerID: strings.Repeat("a", 40), pub: pub}, ev)
	if _, ok := ev[nodeAttestOKField].(Map); !ok {
		t.Fatal("node's vector signature does not verify on the gateway")
	}
}

func testAttest(t *testing.T) (*jobAttest, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(nil)
	return &jobAttest{nonce: strings.Repeat("0f", 16), jobID: "job1", digest: "sha256:" + strings.Repeat("cd", 32),
		peerID: sha256Hex(pub)[:40], pub: pub}, priv
}

func signedEvent(att *jobAttest, priv ed25519.PrivateKey, tokens int, sum string) Map {
	sig := ed25519.Sign(priv, jobAttestCanonical(att.jobID, att.nonce, att.digest, tokens, sum))
	return Map{"type": "completed", "tokens": float64(tokens), "result_sha256": sum, nodeAttestField: hex.EncodeToString(sig)}
}

func TestCheckNodeAttest(t *testing.T) {
	att, priv := testAttest(t)
	sum := strings.Repeat("ab", 32)
	ev := signedEvent(att, priv, 5, sum)
	checkNodeAttest(att, ev)
	if _, ok := ev[nodeAttestOKField].(Map); !ok || ev[nodeAttestField] != nil {
		t.Fatalf("valid attestation: %v", ev)
	}
	// SECURITY: a node cannot send the gateway-internal verified field itself (CWE-345).
	forged := Map{"type": "completed", "tokens": 5.0, "result_sha256": sum, nodeAttestOKField: Map{"peer_id": "x"}}
	checkNodeAttest(att, forged)
	if forged[nodeAttestOKField] != nil {
		t.Fatal("forged verified field kept")
	}
	bad := map[string]func(Map){
		"tokens changed":   func(m Map) { m["tokens"] = 6.0 },
		"hash changed":     func(m Map) { m["result_sha256"] = strings.Repeat("cd", 32) },
		"fractional":       func(m Map) { m["tokens"] = 5.5 },
		"upper-case hash":  func(m Map) { m["result_sha256"] = strings.ToUpper(sum) },
		"short signature":  func(m Map) { m[nodeAttestField] = "abcd" },
		"not hex":          func(m Map) { m[nodeAttestField] = strings.Repeat("zz", 64) },
		"tokens as string": func(m Map) { m["tokens"] = "5" },
	}
	for name, mut := range bad {
		ev := signedEvent(att, priv, 5, sum)
		mut(ev)
		checkNodeAttest(att, ev)
		if ev[nodeAttestOKField] != nil {
			t.Fatalf("%s: accepted", name)
		}
	}
	// Another node's key, or no expectation (free job): nothing verified, and the node field is removed.
	other, _ := testAttest(t)
	other.nonce, other.jobID, other.digest = att.nonce, att.jobID, att.digest
	ev = signedEvent(att, priv, 5, sum)
	checkNodeAttest(other, ev)
	if ev[nodeAttestOKField] != nil {
		t.Fatal("signature of another key accepted")
	}
	ev = signedEvent(att, priv, 5, sum)
	checkNodeAttest(nil, ev)
	if ev[nodeAttestOKField] != nil || ev[nodeAttestField] != nil {
		t.Fatal("free job kept attestation fields")
	}
}

func TestPayServedLedgerReload(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	path := filepath.Join(t.TempDir(), "ledger.jsonl")
	l, err := openPayLedger(path, pub)
	if err != nil {
		t.Fatal(err)
	}
	rec := PayReceipt{ReceiptID: "r_1", Status: "settled", QuoteID: "q_" + strings.Repeat("0", 32), GatewayID: "gw", KeyID: "k1",
		Model: "m", PriceMicro: 600, FeeMicro: 10, Network: "eip155:8453", Asset: testEVMToken, Amount: "610", PayTo: testEVMPayTo,
		Payer: "0xabc", Transaction: strings.Repeat("ab", 32), At: 1}
	rec.Signature = hex.EncodeToString(ed25519.Sign(priv, payReceiptCanonical(rec)))
	if err := l.append(rec); err != nil {
		t.Fatal(err)
	}
	att, npriv := testAttest(t)
	sum := strings.Repeat("ab", 32)
	nsig := hex.EncodeToString(ed25519.Sign(npriv, jobAttestCanonical(att.jobID, att.nonce, att.digest, 5, sum)))
	s := PayServed{Kind: payServedKind, ServedID: "s_1", ReceiptID: "r_1", QuoteID: rec.QuoteID, GatewayID: "gw", KeyID: "k1",
		Model: "m", CoSigned: true, PeerID: att.peerID, NodePublicKey: hex.EncodeToString(att.pub), JobID: att.jobID,
		Nonce: att.nonce, ModelDigest: att.digest, Tokens: 5, ResultSHA256: sum, NodeSignature: nsig, PayoutKey: "contrib",
		PayoutMicroUSD: 600, FeeMicroUSD: 10, At: 2}
	s.Signature = hex.EncodeToString(ed25519.Sign(priv, payServedCanonical(s)))
	if !verifyPayServed(s, pub) {
		t.Fatal("served record does not verify")
	}
	if err := l.appendServed(s); err != nil {
		t.Fatal(err)
	}
	l.f.Close()
	l2, err := openPayLedger(path, pub)
	if err != nil {
		t.Fatalf("reload of mixed ledger: %v", err)
	}
	tot := l2.payoutTotals()
	if len(tot) != 2 || tot[0].PayoutKey != "contrib" || tot[0].MicroUSD != 600 || tot[0].CoSigned != 1 ||
		tot[1].PayoutKey != payPayoutOperator || tot[1].MicroUSD != 10 || len(l2.list("k1", false, 10)) != 1 {
		t.Fatalf("totals after reload: %+v", tot)
	}
	l2.f.Close()
	// Tampering: a changed payout, a broken node signature, an unknown kind -> the ledger refuses to open.
	orig, _ := os.ReadFile(path)
	for name, edit := range map[string]func(string) string{
		"payout raised": func(s string) string {
			return strings.Replace(s, `"payout_micro_usd":600`, `"payout_micro_usd":6000`, 1)
		},
		"node sig": func(s string) string {
			return strings.Replace(s, `"node_signature":"`+nsig[:4], `"node_signature":"`+"ffff", 1)
		},
		"unknown kind": func(s string) string { return strings.Replace(s, `"kind":"served"`, `"kind":"payout"`, 1) },
	} {
		_ = os.WriteFile(path, []byte(edit(string(orig))), 0o600)
		if l3, err := openPayLedger(path, pub); err == nil {
			l3.f.Close()
			t.Fatalf("%s: tampered ledger opened", name)
		}
	}
	// A served record whose node signature is fine but gateway signature is someone else's is refused too.
	_, otherPriv, _ := ed25519.GenerateKey(nil)
	s.Signature = hex.EncodeToString(ed25519.Sign(otherPriv, payServedCanonical(s)))
	if verifyPayServed(s, pub) {
		t.Fatal("foreign gateway signature accepted")
	}
}

// paidAttachEnv is an attach gateway with credits and paid jobs on (fake facilitator).
func paidAttachEnv(t *testing.T) (*attachEnv, string) {
	t.Helper()
	fac := newFakeFacilitator(t)
	dir := t.TempDir()
	prices := filepath.Join(dir, "prices.json")
	writeJSONFile(t, prices, testPriceList())
	tok := filepath.Join(dir, "fac.token")
	if err := os.WriteFile(tok, []byte("test-facilitator-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ledger := filepath.Join(dir, "pay-ledger.jsonl")
	ae := creditsEnv(t, func(c *Config) {
		c.PayQuotes, c.PayQuotesFile, c.PayQuoteKeyFile = true, prices, filepath.Join(dir, "quote.key")
		c.PayFacilitatorURL, c.PayFacilitatorTokenFile, c.PayLedgerFile = fac.srv.URL, tok, ledger
		c.KeyRateRPS, c.KeyRateBurst = 1000, 1000
	})
	return ae, ledger
}

// payOnce runs one paid /api/chat job for key k and returns the answer text.
func payOnce(t *testing.T, ae *attachEnv, k string) string {
	t.Helper()
	body := chat("hi", Map{"stream": false, "options": Map{"num_predict": 20}})
	q := challenge(t, ae.call("POST", "/api/chat", k, body, "X-P2P-Pay", "paid"))
	r := ae.call("POST", "/api/chat", k, body, "X-P2P-Pay", "paid", "PAYMENT-SIGNATURE", paymentHeader(q, 0))
	if r.status != 200 {
		t.Fatalf("paid chat: %d %s", r.status, r.text)
	}
	return r.text
}

func servedLines(t *testing.T, ledger string) []PayServed {
	t.Helper()
	raw, _ := os.ReadFile(ledger)
	var out []PayServed
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if strings.Contains(line, `"kind":"served"`) {
			var s PayServed
			if err := json.Unmarshal([]byte(line), &s); err != nil {
				t.Fatal(err)
			}
			out = append(out, s)
		}
	}
	return out
}

func TestPaidJobCoSignedByNodeAndPayout(t *testing.T) {
	ae, ledger := paidAttachEnv(t)
	contrib := ae.call("POST", "/v1/admin/keys", adminKey, Map{"name": "contributor", "monthly_token_cap": 0})
	eq(t, contrib.status, 201, contrib.text)
	cid, ckey := contrib.json["id"].(string), contrib.json["key"].(string)

	f := newFakeNode(t, ae)
	f.extraCaps = Map{"features": []any{jobAttestFeature}}
	var nonces []string
	f.onRun = func(b Map) []Map {
		text := "hello"
		s := sha256.Sum256([]byte(text))
		sum := hex.EncodeToString(s[:])
		done := Map{"type": "completed", "tokens": 1, "result_sha256": sum}
		nonce, _ := b["attest_nonce"].(string)
		f.mu.Lock()
		nonces = append(nonces, nonce)
		f.mu.Unlock()
		if nonce != "" {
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
	// Free job: no nonce goes to the node.
	eq(t, ae.call("POST", "/api/chat", user, chat("hi", Map{"stream": false})).status, 200, "free chat")
	text := payOnce(t, ae, user)
	// SECURITY: no attestation detail reaches the client (CWE-200).
	if strings.Contains(text, nodeAttestOKField) || strings.Contains(text, nodeAttestField) || strings.Contains(text, payAttestBodyKey) {
		t.Fatalf("internal field in the answer: %s", text)
	}
	f.mu.Lock()
	got := append([]string(nil), nonces...)
	f.mu.Unlock()
	if len(got) != 2 || got[0] != "" || !payAttestNonceRe.MatchString(got[1]) {
		t.Fatalf("nonces seen by the node: %q", got)
	}
	sv := servedLines(t, ledger)
	if len(sv) != 1 || !sv[0].CoSigned || sv[0].PeerID != f.peer || sv[0].PayoutKey != cid || sv[0].PayoutMicroUSD == 0 ||
		sv[0].Nonce != got[1] || sv[0].NodePublicKey != hex.EncodeToString(f.pub) {
		t.Fatalf("served record: %+v", sv)
	}
	if !verifyPayServed(sv[0], ae.gw.payQuotes.pub) {
		t.Fatal("served record in the ledger does not verify")
	}
	// Payouts: the contributor sees their own total, another key sees nothing, the admin sees all.
	cp := mustStatus(t, ae.call("GET", "/v1/p2p/pay/payouts", ckey, nil), 200, "contributor payouts")
	data, _ := cp.json["data"].([]any)
	if len(data) != 1 || data[0].(Map)["payout_key"] != cid || data[0].(Map)["micro_usd"] != float64(sv[0].PayoutMicroUSD) {
		t.Fatalf("contributor payouts: %s", cp.text)
	}
	up := mustStatus(t, ae.call("GET", "/v1/p2p/pay/payouts", user, nil), 200, "user payouts")
	if d, _ := up.json["data"].([]any); len(d) != 0 {
		t.Fatalf("another key sees payouts: %s", up.text)
	}
	ap := mustStatus(t, ae.call("GET", "/v1/p2p/pay/payouts", adminKey, nil), 200, "admin payouts")
	if d, _ := ap.json["data"].([]any); len(d) < 1 {
		t.Fatalf("admin payouts: %s", ap.text)
	}
	eq(t, ae.call("POST", "/v1/p2p/pay/payouts", adminKey, nil).status, 405, "POST payouts")
	eq(t, ae.call("GET", "/v1/p2p/pay/payouts", "", nil).status, 401, "no key")
	// The pending nonce is gone once the job ended.
	ae.gw.pay.mu.Lock()
	n := len(ae.gw.pay.pending)
	ae.gw.pay.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d pending paid jobs left", n)
	}
}

func TestPaidJobWithoutAttestingNodePaysOperator(t *testing.T) {
	ae, ledger := paidAttachEnv(t)
	f := newFakeNode(t, ae) // no job_attest_v1 feature
	f.attach(enroll)
	f.run()
	defer f.shutdown()
	eq(t, ae.call("POST", "/v1/admin/nodes/approve", adminKey, Map{"peer_id": f.peer, "trust": "public"}).status, 200, "approve")
	payOnce(t, ae, ae.userKey(-1))
	sv := servedLines(t, ledger)
	if len(sv) != 1 || sv[0].CoSigned || sv[0].PayoutKey != payPayoutOperator || sv[0].PayoutMicroUSD != 0 || sv[0].FeeMicroUSD == 0 {
		t.Fatalf("served record: %+v", sv)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range f.runs {
		if _, has := r["attest_nonce"]; has {
			t.Fatal("nonce sent to a node without job_attest_v1")
		}
	}
}

func TestMapWithout(t *testing.T) {
	m := Map{"a": 1, payAttestBodyKey: "x"}
	c := mapWithout(m, payAttestBodyKey)
	if _, has := c[payAttestBodyKey]; has || c["a"] != 1 || m[payAttestBodyKey] != "x" {
		t.Fatalf("mapWithout: %v %v", c, m)
	}
}
