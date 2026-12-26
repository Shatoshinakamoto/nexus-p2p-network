package gateway

// pay_served.go -- node co-signed "served" records for paid jobs and the contributor payout split (NSR-33b).
//
// Purpose: pay_settle.go takes the money before a paid job runs and signs a "settled" receipt. That receipt is the
// gateway's word only. This file adds the second half the PAY plan asks for ("one co-signed receipt per paid job,
// both parties keep a copy; payouts split to contributors"):
//   1. For a paid job the gateway draws a 128-bit nonce and, for an attached node that lists the "job_attest_v1"
//      feature, puts it in the signed run_inference command (attest_nonce).
//   2. The node signs its completed event with its identity key (NODE-SPEC 3.3 "Job attestation"): job id, nonce,
//      model digest, generated tokens and the answer's SHA-256 under "NEXUS-JOB-ATTEST-v1\0".
//   3. The gateway verifies that signature with the public key the node proved at hello, and writes a "served"
//      record to the pay ledger, signed by the gateway under "NEXUS-PAY-SERVED-v1\0" with the node's signature
//      inside it. So the record carries both signatures.
//   4. Payout split: the quoted price (without the gateway fee) is owed to the contributor account bound to that
//      node (credits.go contributorOf / contributor_accounts.go); the fee stays with the operator. Price + fee is
//      the amount paid, so the split always adds up exactly. A job served without a valid node signature (an
//      HTTP-registered node, an old node, a bad signature) is recorded as not co-signed and pays the operator.
//   - GET /v1/p2p/pay/payouts: what is owed per payout key (admins: all; a contributor: their own). The gateway
//     holds no payer key, so the operator pays these out; the ledger is the record of what is owed.
//
// Inputs / trust boundaries: the node's completed event is untrusted until the signature verifies with the key
// from its authenticated session; the nonce is gateway-random and travels only inside gateway-signed commands;
// the ledger file is gateway-owned (0600, fsync per line).
//
// Security controls:
//   - CWE-347 / CWE-345: node signature checked against the session's proven key; any field the node sends under
//     the internal "verified" name is deleted first, so a node cannot claim a verified attestation.
//   - NIST SP 800-57 key usage: two separate domain prefixes ("NEXUS-JOB-ATTEST-v1\0" for nodes,
//     "NEXUS-PAY-SERVED-v1\0" for the gateway), distinct from quote and receipt prefixes.
//   - CWE-294: one nonce per paid job, removed when the job ends; a served record is written at most once per nonce.
//   - CWE-639: a contributor reads only their own payout total; admins read all (NIST AU-6).
//   - CWE-20: every field allow-listed before it enters the signed string (no newlines possible).
//   - NIST AU-2/AU-9/AU-12: served records are appended and fsync'd; failures are logged without payloads.
//
// Dependencies: Go standard library only (crypto/ed25519).

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"log"
	"math"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	jobAttestPrefix       = "NEXUS-JOB-ATTEST-v1\x00"
	payServedPrefix       = "NEXUS-PAY-SERVED-v1\x00"
	jobAttestFeature      = "job_attest_v1"      // capabilities feature of a node that signs paid jobs
	nodeAttestField       = "node_attest"        // node's signature on the completed event (NODE-SPEC 3.3)
	nodeAttestOKField     = "p2p_node_attest_ok" // gateway-internal: set only after the signature verified
	payAttestBodyKey      = "p2p_pay_attest"     // gateway-internal node body key carrying the nonce (Canon.nodeBody)
	payServedKind         = "served"
	payPayoutOperator     = "operator" // payout key when no co-signed contributor can be paid
	payPendingMax         = 10000      // paid jobs in flight at once (CWE-770)
	payPayoutListLimit    = 500
	payServedListPathName = "/v1/p2p/pay/payouts"
)

var (
	payAttestNonceRe  = regexp.MustCompile(`^[0-9a-f]{32}$`)
	payAttestJobIDRe  = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	payAttestDigestRe = regexp.MustCompile(`^[A-Za-z0-9:._-]{1,200}$`)
	payHex64Re        = regexp.MustCompile(`^[0-9a-f]{64}$`)
	payPeerIDRe       = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// jobAttestCanonical is the string a node signs; it must equal the node's JobAttestCanonical byte for byte
// (shared vector testdata/job-attest-vector.json, copied from P2P-AI-Nodes).
func jobAttestCanonical(jobID, nonce, digest string, tokens int, resultSHA256 string) []byte {
	return []byte(jobAttestPrefix + strings.Join([]string{
		jobID, nonce, digest, strconv.Itoa(tokens), strings.ToLower(resultSHA256),
	}, "\n"))
}

// jobAttest is what the gateway expects a node to sign for one paid job (set on attachJob by dispatchOrigin).
type jobAttest struct {
	nonce, jobID, digest, peerID string
	pub                          ed25519.PublicKey
}

// checkNodeAttest verifies the node's signature on a completed event. It always removes the gateway-internal
// verified field first (a node can't forge it), then sets it only when the signature verifies.
func checkNodeAttest(att *jobAttest, ev Map) {
	delete(ev, nodeAttestOKField)
	sigHex, _ := ev[nodeAttestField].(string)
	delete(ev, nodeAttestField)
	if att == nil || len(att.pub) != ed25519.PublicKeySize {
		return
	}
	sum, _ := ev["result_sha256"].(string)
	tf, okT := ev["tokens"].(float64)
	sig, err := hex.DecodeString(sigHex)
	// SECURITY: whole token count in range, lower-case hex hash, 64-byte signature (CWE-20).
	if !okT || tf < 0 || tf > 1e9 || tf != math.Trunc(tf) || !payHex64Re.MatchString(sum) || err != nil || len(sig) != ed25519.SignatureSize {
		return
	}
	tokens := int(tf)
	if !ed25519.Verify(att.pub, jobAttestCanonical(att.jobID, att.nonce, att.digest, tokens, sum), sig) {
		log.Printf("pay node attestation did not verify peer=%s job=%s", att.peerID, att.jobID)
		return
	}
	ev[nodeAttestOKField] = Map{"peer_id": att.peerID, "public_key": hex.EncodeToString(att.pub), "job_id": att.jobID,
		"nonce": att.nonce, "model_digest": att.digest, "tokens": tokens, "result_sha256": sum, "signature": sigHex}
}

// PayServed is the co-signed record of one paid job's answer and its payout split. Kind is always "served".
type PayServed struct {
	Kind           string `json:"kind"`
	ServedID       string `json:"served_id"`
	ReceiptID      string `json:"receipt_id"` // the "settled" PayReceipt this job was paid with
	QuoteID        string `json:"quote_id"`
	GatewayID      string `json:"gateway_id"`
	KeyID          string `json:"key_id"`
	Model          string `json:"model"`
	CoSigned       bool   `json:"co_signed"`
	PeerID         string `json:"peer_id"`
	NodePublicKey  string `json:"node_public_key"`
	JobID          string `json:"job_id"`
	Nonce          string `json:"attest_nonce"`
	ModelDigest    string `json:"model_digest"`
	Tokens         int    `json:"tokens"`
	ResultSHA256   string `json:"result_sha256"`
	NodeSignature  string `json:"node_signature"`
	PayoutKey      string `json:"payout_key"`
	PayoutMicroUSD uint64 `json:"payout_micro_usd"`
	FeeMicroUSD    uint64 `json:"fee_micro_usd"`
	At             int64  `json:"at"`
	Signature      string `json:"signature"`
}

// payServedCanonical: prefix + every field but the gateway signature, one per line, fixed order.
func payServedCanonical(s PayServed) []byte {
	return []byte(payServedPrefix + strings.Join([]string{
		s.Kind, s.ServedID, s.ReceiptID, s.QuoteID, s.GatewayID, s.KeyID, s.Model, strconv.FormatBool(s.CoSigned),
		s.PeerID, s.NodePublicKey, s.JobID, s.Nonce, s.ModelDigest, strconv.Itoa(s.Tokens), s.ResultSHA256,
		s.NodeSignature, s.PayoutKey, strconv.FormatUint(s.PayoutMicroUSD, 10), strconv.FormatUint(s.FeeMicroUSD, 10),
		strconv.FormatInt(s.At, 10),
	}, "\n"))
}

// verifyPayServed checks the gateway signature and, for a co-signed record, the node's signature inside it.
func verifyPayServed(s PayServed, gatewayPub ed25519.PublicKey) bool {
	if s.Kind != payServedKind {
		return false
	}
	sig, err := hex.DecodeString(s.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize || len(gatewayPub) != ed25519.PublicKeySize ||
		!ed25519.Verify(gatewayPub, payServedCanonical(s), sig) {
		return false
	}
	if !s.CoSigned {
		return true
	}
	np, err1 := hex.DecodeString(s.NodePublicKey)
	ns, err2 := hex.DecodeString(s.NodeSignature)
	return err1 == nil && err2 == nil && len(np) == ed25519.PublicKeySize && len(ns) == ed25519.SignatureSize &&
		ed25519.Verify(ed25519.PublicKey(np), jobAttestCanonical(s.JobID, s.Nonce, s.ModelDigest, s.Tokens, s.ResultSHA256), ns)
}

// payPending is one paid job between settlement and its answer.
type payPending struct {
	rec  PayReceipt
	done bool // a served record was written
}

// newPayNonce registers a paid job and returns its attestation nonce ("" when too many are in flight; the job
// then runs without a node co-signature and pays the operator).
func (p *payment) newPayNonce(rec PayReceipt) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.pending == nil {
		p.pending = map[string]*payPending{}
	}
	if len(p.pending) >= payPendingMax {
		return ""
	}
	nonce := hex.EncodeToString(mustRand16())
	p.pending[nonce] = &payPending{rec: rec}
	return nonce
}

// dropPayNonce forgets a paid job when it ends (served or failed).
func (p *payment) dropPayNonce(nonce string) {
	p.mu.Lock()
	delete(p.pending, nonce)
	p.mu.Unlock()
}

// payServed writes the served record of a paid job that a node answered. n is the serving node, body the request
// sent to it (carries the nonce), out the final chunk (carries the verified attestation, if any).
func (g *Gateway) payServed(n *Node, body, out Map) {
	if g.pay == nil || g.payQuotes == nil || body == nil {
		return
	}
	nonce, _ := body[payAttestBodyKey].(string)
	if !payAttestNonceRe.MatchString(nonce) {
		return
	}
	g.pay.mu.Lock()
	pend := g.pay.pending[nonce]
	if pend == nil || pend.done {
		g.pay.mu.Unlock()
		return // SECURITY: at most one served record per paid job (CWE-294)
	}
	pend.done = true
	rec := pend.rec
	g.pay.mu.Unlock()

	s := PayServed{Kind: payServedKind, ServedID: "s_" + hex.EncodeToString(mustRand16()), ReceiptID: rec.ReceiptID,
		QuoteID: rec.QuoteID, GatewayID: rec.GatewayID, KeyID: rec.KeyID, Model: rec.Model, PayoutKey: payPayoutOperator,
		FeeMicroUSD: rec.FeeMicro, At: time.Now().Unix()}
	att, _ := out[nodeAttestOKField].(Map)
	if att != nil {
		if a, ok := payServedFromAttest(att, nonce); ok && payAttestSignerOK(a, n) {
			s.CoSigned = true
			s.PeerID, s.NodePublicKey, s.JobID, s.Nonce = a.PeerID, a.NodePublicKey, a.JobID, a.Nonce
			s.ModelDigest, s.Tokens, s.ResultSHA256, s.NodeSignature = a.ModelDigest, a.Tokens, a.ResultSHA256, a.NodeSignature
		}
	}
	// Payout split: price to the co-signing node's contributor; fee (and everything not co-signed) to the operator.
	if s.CoSigned {
		if n.fedMember != "" {
			// NSR-33f: owed to the member operator (pay_federation.go); it pays its own contributors.
			if g.payFedMemberMode() {
				s.PayoutKey, s.PayoutMicroUSD = payFedPayoutPrefix+n.fedMember, rec.PriceMicro
			}
		} else if key := g.contributorOf(n); key != "" {
			s.PayoutKey, s.PayoutMicroUSD = key, rec.PriceMicro
		}
	}
	if s.PayoutKey == payPayoutOperator {
		s.PayoutMicroUSD, s.FeeMicroUSD = 0, rec.PriceMicro+rec.FeeMicro
	}
	s.Signature = hex.EncodeToString(ed25519.Sign(g.payQuotes.priv, payServedCanonical(s)))
	if err := g.pay.ledger.appendServed(s); err != nil {
		log.Printf("pay ledger write FAILED served receipt=%s quote=%s: %v", s.ReceiptID, s.QuoteID, err)
		return
	}
	log.Printf("pay served receipt=%s served=%s co_signed=%t peer=%s payout_key=%s payout_micro_usd=%d fee_micro_usd=%d",
		s.ReceiptID, s.ServedID, s.CoSigned, s.PeerID, s.PayoutKey, s.PayoutMicroUSD, s.FeeMicroUSD)
}

// payServedFromAttest turns the verified attestation map into record fields, re-checking every format (the map
// is gateway-built, but the strings came from the node). The nonce must be this job's.
func payServedFromAttest(att Map, nonce string) (PayServed, bool) {
	str := func(k string) string { s, _ := att[k].(string); return s }
	// The final chunk crosses a JSON pipe (node_attach.go writeLine), so numbers arrive as float64.
	var tokens int
	okT := false
	switch v := att["tokens"].(type) {
	case int:
		tokens, okT = v, v >= 0
	case float64:
		tokens, okT = int(v), v >= 0 && v <= 1e9 && v == math.Trunc(v)
	}
	s := PayServed{PeerID: str("peer_id"), NodePublicKey: str("public_key"), JobID: str("job_id"), Nonce: str("nonce"),
		ModelDigest: str("model_digest"), Tokens: tokens, ResultSHA256: str("result_sha256"), NodeSignature: str("signature")}
	ok := okT && s.Nonce == nonce && payPeerIDRe.MatchString(s.PeerID) && payHex64Re.MatchString(s.NodePublicKey) &&
		payAttestJobIDRe.MatchString(s.JobID) && payAttestDigestRe.MatchString(s.ModelDigest) &&
		payHex64Re.MatchString(s.ResultSHA256) && len(s.NodeSignature) == 2*ed25519.SignatureSize
	return s, ok
}

// payAttestSignerOK re-checks a co-signature where the served record is written (NSR-33e): the node signature
// verifies under the key it names, that key hashes to the peer id (as at hello), and the peer is the node this job
// was sent to. So a verified attestation that crossed the replica relay is checked again on the replica that took
// the payment, and a valid signature from another node cannot be credited to this one (CWE-345, CWE-347).
func payAttestSignerOK(a PayServed, n *Node) bool {
	pub, err1 := hex.DecodeString(a.NodePublicKey)
	sig, err2 := hex.DecodeString(a.NodeSignature)
	if err1 != nil || err2 != nil || len(pub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return false
	}
	if sha256Hex(pub)[:40] != a.PeerID || n == nil {
		return false
	}
	// The signer is the attached node the job ran on, or (NSR-33f) the federation member gateway it ran on.
	if n.fedMember != "" {
		if n.fedMember != a.PeerID {
			return false
		}
	} else if n.attachPeer != a.PeerID {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(pub), jobAttestCanonical(a.JobID, a.Nonce, a.ModelDigest, a.Tokens, a.ResultSHA256), sig)
}

// payoutTotal is what is owed to one payout key.
type payoutTotal struct {
	PayoutKey string `json:"payout_key"`
	MicroUSD  uint64 `json:"micro_usd"`
	Jobs      int    `json:"jobs"`
	CoSigned  int    `json:"co_signed_jobs"`
	// NSR-33c (pay_paid.go): what the operator recorded as paid out, and what is still owed.
	PaidMicroUSD        uint64 `json:"paid_micro_usd"`
	OutstandingMicroUSD uint64 `json:"outstanding_micro_usd"`
	Payments            int    `json:"payments"`
}

// payoutsRoute serves GET /v1/p2p/pay/payouts: owed totals per payout key (admins all; others their own key).
func (g *Gateway) payoutsRoute(w http.ResponseWriter, r *http.Request, ip string) (bool, *apiErr) {
	if r.URL.Path != payServedListPathName {
		return false, nil
	}
	k, e := g.auth(ip, r, false)
	if e != nil {
		return true, e
	}
	if g.pay == nil {
		return true, newErr(404, "paid capacity is not offered by this gateway", "pay_off")
	}
	if r.Method != http.MethodGet {
		return true, newErr(405, "method not allowed", "method_not_allowed")
	}
	// SECURITY: a contributor sees only their own total (CWE-639); admins see every key (NIST AU-6).
	all := g.pay.ledger.payoutTotals()
	out := []payoutTotal{}
	for _, t := range all {
		if k.Role == "admin" || t.PayoutKey == k.ID {
			out = append(out, t)
		}
	}
	if len(out) > payPayoutListLimit {
		out = out[:payPayoutListLimit]
	}
	return true, ok(w, map[string]any{"object": "list", "data": out, "gateway_pubkey": hex.EncodeToString(g.payQuotes.pub)})
}

// errLedgerKind marks a ledger line of an unknown kind.
var errLedgerKind = errors.New("is a record of an unknown kind")

// addPayout counts one served record into the totals (caller holds l.mu or is loading).
func (l *payLedger) addPayout(s PayServed) {
	if l.payouts == nil {
		l.payouts = map[string]*payoutTotal{}
	}
	add := func(key string, micro uint64, co bool) {
		t := l.payouts[key]
		if t == nil {
			t = &payoutTotal{PayoutKey: key}
			l.payouts[key] = t
		}
		if t.MicroUSD+micro >= t.MicroUSD { // SECURITY: saturating add, never wraps (CWE-190)
			t.MicroUSD += micro
		} else {
			t.MicroUSD = math.MaxUint64
		}
		t.Jobs++
		if co {
			t.CoSigned++
		}
	}
	if s.PayoutKey != payPayoutOperator && s.PayoutMicroUSD > 0 {
		add(s.PayoutKey, s.PayoutMicroUSD, s.CoSigned)
	}
	if s.PayoutKey == payPayoutOperator || s.FeeMicroUSD > 0 {
		add(payPayoutOperator, s.FeeMicroUSD, s.CoSigned)
	}
}

// payoutTotals returns the totals sorted by payout key.
func (l *payLedger) payoutTotals() []payoutTotal {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]payoutTotal, 0, len(l.payouts))
	for _, t := range l.payouts {
		c := *t
		if c.MicroUSD > c.PaidMicroUSD {
			c.OutstandingMicroUSD = c.MicroUSD - c.PaidMicroUSD
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PayoutKey < out[j].PayoutKey })
	return out
}

// mapWithout returns a shallow copy of m without key k (m itself is not changed: callers keep using it).
func mapWithout(m Map, k string) Map {
	out := make(Map, len(m))
	for key, v := range m {
		if key != k {
			out[key] = v
		}
	}
	return out
}
