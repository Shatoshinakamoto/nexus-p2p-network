package gateway

// pay_federation_test.go -- paid jobs co-signed by federation members (NSR-33f, pay_federation.go).
//
// Covers: the member signature round trip and every field it binds; the GATEWAY_PAY_FEDERATION_PAYOUT switch; a
// paid hub job answered by a member is owed to "fed-<member id>" only in member mode, only with a valid signature
// from the approved member's key, and only for members that advertised the feature; a real member gateway signs
// its answer end to end.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

func TestPayFedSignVerify(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	pub := priv.Public().(ed25519.PublicKey)
	mid := sha256Hex(pub)[:40]
	nonce := strings.Repeat("ab", 16)
	sig := payFedSign(priv, "job-1.abcd", nonce, "qwen2.5:7b", 12, "hello")
	att := payFedVerify(mid, hex.EncodeToString(pub), "job-1.abcd", nonce, "qwen2.5:7b", 12, "hello", sig)
	if att == nil || att["peer_id"] != mid || att["tokens"] != 12 || att["model_digest"] != payFedModelDigest("qwen2.5:7b") {
		t.Fatalf("valid attestation refused: %v", att)
	}
	// The record built from it verifies like a node's (pay_served.go).
	s, ok := payServedFromAttest(att, nonce)
	if !ok || !payAttestSignerOK(s, &Node{fedMember: mid}) || payAttestSignerOK(s, &Node{fedMember: strings.Repeat("0", 40)}) ||
		!payAttestSignerOK(s, &Node{fedMember: mid, attachPeer: strings.Repeat("0", 40)}) {
		t.Fatal("signer binding for federation members is wrong")
	}
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	for name, got := range map[string]Map{
		"other text":     payFedVerify(mid, hex.EncodeToString(pub), "job-1.abcd", nonce, "qwen2.5:7b", 12, "hellO", sig),
		"more tokens":    payFedVerify(mid, hex.EncodeToString(pub), "job-1.abcd", nonce, "qwen2.5:7b", 13, "hello", sig),
		"other model":    payFedVerify(mid, hex.EncodeToString(pub), "job-1.abcd", nonce, "llama3:8b", 12, "hello", sig),
		"other request":  payFedVerify(mid, hex.EncodeToString(pub), "job-2.abcd", nonce, "qwen2.5:7b", 12, "hello", sig),
		"other nonce":    payFedVerify(mid, hex.EncodeToString(pub), "job-1.abcd", strings.Repeat("cd", 16), "qwen2.5:7b", 12, "hello", sig),
		"other key":      payFedVerify(mid, hex.EncodeToString(pub), "job-1.abcd", nonce, "qwen2.5:7b", 12, "hello", payFedSign(other, "job-1.abcd", nonce, "qwen2.5:7b", 12, "hello")),
		"key not member": payFedVerify(strings.Repeat("1", 40), hex.EncodeToString(pub), "job-1.abcd", nonce, "qwen2.5:7b", 12, "hello", sig),
		"no signature":   payFedVerify(mid, hex.EncodeToString(pub), "job-1.abcd", nonce, "qwen2.5:7b", 12, "hello", ""),
		"bad nonce":      payFedVerify(mid, hex.EncodeToString(pub), "job-1.abcd", "XYZ", "qwen2.5:7b", 12, "hello", sig),
	} {
		if got != nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestPayFederationConfig(t *testing.T) {
	for _, tc := range []struct {
		mode, fac string
		ok        bool
	}{
		{"", "", true}, {"operator", "", true}, {"member", "https://fac.example", true},
		{"member", "", false}, {"members", "https://fac.example", false}, {"all", "", false},
	} {
		c := DefaultConfig()
		c.PayFederationPayout, c.PayFacilitatorURL = tc.mode, tc.fac
		if err := validPayFederationConfig(&c); (err == nil) != tc.ok {
			t.Errorf("%q/%q: err=%v", tc.mode, tc.fac, err)
		}
	}
}

// paidHub is a hub with paid jobs on, in the given federation payout mode.
func paidHub(t *testing.T, mode string) (*hubEnv, string) {
	t.Helper()
	payMod, ledger := payConfig(t)
	he := newHubEnv(t, func(c *Config) {
		payMod(c)
		c.PayFederationPayout = mode
	})
	return he, ledger
}

// paidChatAsync pays for one chat on the hub (quote, then the paid request in the background).
func paidChatAsync(t *testing.T, he *hubEnv, key string) <-chan resp {
	t.Helper()
	body := chat("hello fed", Map{"max_tokens": 20})
	q := challenge(t, he.call("POST", "/v1/chat/completions", key, body, "X-P2P-Pay", "paid"))
	ch := make(chan resp, 1)
	go func() {
		ch <- he.call("POST", "/v1/chat/completions", key, body, "X-P2P-Pay", "paid", "PAYMENT-SIGNATURE", paymentHeader(q, 0))
	}()
	return ch
}

// rawPaidJob runs one paid job answered by raw member rm, which advertises pay_attest when advertise is set and
// signs with sign (nil: no signature). It returns the command the member got and the served records.
func rawPaidJob(t *testing.T, mode string, advertise bool, sign func(rm *rawMember, cmd Map, content string) string) (*rawMember, Map, []PayServed, *hubEnv) {
	t.Helper()
	he, ledger := paidHub(t, mode)
	rm := he.joinedRaw(t, "trusted", Map{"trusted": 1})
	extra := Map{}
	if advertise {
		extra[payFedCapacityField] = true
	}
	rec := capRec(Map{"trusted": 1}, extra)
	if st, _ := rm.beat(rec); st != 200 {
		t.Fatalf("beat with pay_attest: %d", st)
	}
	ch := paidChatAsync(t, he, he.userKey(-1))
	cmd := rm.nextCommand(rec)
	res := okResult(cmd, "fed answer", 3, 2)
	if sign != nil {
		res["result"].(Map)[payFedResultField] = sign(rm, cmd, "fed answer")
	}
	if st := rm.result(res); st != 200 {
		t.Fatalf("result: %d", st)
	}
	select {
	case r := <-ch:
		if r.status != 200 {
			t.Fatalf("paid federated chat: %d %s", r.status, r.text)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no answer")
	}
	return rm, cmd, servedLines(t, ledger), he
}

// memberSig signs the command's request the way a member gateway does.
func memberSig(rm *rawMember, cmd Map, content string) string {
	b := cmd["fed_infer"].(Map)
	nonce, _ := b[payFedNonceField].(string)
	return payFedSign(rm.priv, b["request_id"].(string), nonce, b["model"].(string), 2, content)
}

func TestPaidFederatedJobCoSignedByMember(t *testing.T) {
	rm, cmd, sv, he := rawPaidJob(t, payFedPayoutOn, true, memberSig)
	if n, _ := cmd["fed_infer"].(Map)[payFedNonceField].(string); !payAttestNonceRe.MatchString(n) {
		t.Fatalf("member mode: no nonce in fed_infer: %v", cmd)
	}
	if len(sv) != 1 || !sv[0].CoSigned || sv[0].PeerID != rm.id || sv[0].PayoutKey != payFedPayoutPrefix+rm.id ||
		sv[0].PayoutMicroUSD == 0 || sv[0].Tokens != 2 || !verifyPayServed(sv[0], he.gw.payQuotes.pub) {
		t.Fatalf("served record: %+v", sv)
	}
	// The member operator's share shows in the payout totals (admins).
	r := he.call("GET", "/v1/p2p/pay/payouts", adminKey, nil)
	if r.status != 200 || !strings.Contains(r.text, payFedPayoutPrefix+rm.id) {
		t.Fatalf("payouts: %d %s", r.status, r.text)
	}
}

func TestPaidFederatedJobNotCoSigned(t *testing.T) {
	cases := []struct {
		name      string
		mode      string
		advertise bool
		sign      func(rm *rawMember, cmd Map, content string) string
		nonce     bool
	}{
		{"operator mode (default rule)", payFedPayoutOff, true, memberSig, false},
		{"member did not advertise", payFedPayoutOn, false, nil, false},
		{"no signature", payFedPayoutOn, true, nil, true},
		{"signature over other text", payFedPayoutOn, true, func(rm *rawMember, cmd Map, _ string) string { return memberSig(rm, cmd, "other") }, true},
		{"signed by another key", payFedPayoutOn, true, func(_ *rawMember, cmd Map, content string) string {
			_, k, _ := ed25519.GenerateKey(rand.Reader)
			return memberSig(&rawMember{priv: k}, cmd, content)
		}, true},
	}
	for _, tc := range cases {
		_, cmd, sv, _ := rawPaidJob(t, tc.mode, tc.advertise, tc.sign)
		_, has := cmd["fed_infer"].(Map)[payFedNonceField]
		if has != tc.nonce {
			t.Errorf("%s: nonce sent=%v", tc.name, has)
		}
		if len(sv) != 1 || sv[0].CoSigned || sv[0].PayoutKey != payPayoutOperator || sv[0].PayoutMicroUSD != 0 {
			t.Errorf("%s: served record %+v", tc.name, sv)
		}
	}
}

func TestPaidFederatedJobRealMemberSigns(t *testing.T) {
	he, ledger := paidHub(t, payFedPayoutOn)
	mg := he.realMember(t, he.token(t, "network A"))
	if err := mg.m.connect(context.Background()); err != nil {
		t.Fatalf("connect: %v", err)
	}
	if err := mg.m.heartbeat(context.Background()); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	he.approve(t, mg.m.memberID, "trusted")
	if err := mg.m.heartbeat(context.Background()); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	if !mg.m.hubPayAttest {
		t.Fatal("member did not see the hub's pay_attest_v1 feature")
	}
	r := mg.drive(t, paidChatAsync(t, he, he.userKey(-1)))
	if r.status != 200 {
		t.Fatalf("paid federated chat: %d %s", r.status, r.text)
	}
	sv := servedLines(t, ledger)
	if len(sv) != 1 || !sv[0].CoSigned || sv[0].PeerID != mg.m.memberID || sv[0].PayoutKey != payFedPayoutPrefix+mg.m.memberID ||
		!verifyPayServed(sv[0], he.gw.payQuotes.pub) {
		t.Fatalf("served record: %+v", sv)
	}
}

func TestParseFedInferAttestNonce(t *testing.T) {
	base := func(nonce any) Map {
		return Map{"request_id": "r1", "model": "m", "min_trust": "trusted", "messages": []any{Map{"role": "user", "content": "hi"}},
			payFedNonceField: nonce}
	}
	if r, code, _ := parseFedInfer(base(strings.Repeat("0a", 16)), 1<<20); code != "" || r.attestNonce != strings.Repeat("0a", 16) {
		t.Fatalf("valid nonce refused: %s", code)
	}
	for _, bad := range []any{"", "ABCDEF", strings.Repeat("0a", 17), 5, strings.Repeat("0A", 16)} {
		if _, code, _ := parseFedInfer(base(bad), 1<<20); code != "invalid_request" {
			t.Errorf("nonce %v accepted", bad)
		}
	}
}
