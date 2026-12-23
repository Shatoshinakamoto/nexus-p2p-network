package gateway

// pay_paid.go -- "payout_paid" ledger records: the operator marks money owed to a contributor as paid (NSR-33c).
//
// Purpose: pay_served.go sums what each contributor is owed for paid jobs their nodes answered. The gateway holds
// no payer key (it never moves money by itself), so the operator pays contributors out of band, from their own
// wallet, and then tells the gateway: "I paid <payout_key> <micro_usd> on <network> in transaction <tx>". This
// file turns that into a gateway-signed "payout_paid" line in the same append-only pay ledger, so
//   - GET /v1/p2p/pay/payouts shows owed, paid and outstanding per payout key, and
//   - the contributor can read their own payment records with the transaction to look up on-chain.
//
// Routes:
//   - POST /v1/p2p/pay/payouts/paid (admin only) body {"payout_key","micro_usd","network","transaction"}.
//   - GET  /v1/p2p/pay/payouts/paid  newest payment records (admins: all; a contributor: their own).
//
// Inputs / trust boundaries: the POST body comes from an admin key but is still untrusted input (CWE-20); the
// transaction id is NOT checked on-chain here (the gateway has no chain client), it is the admin's statement,
// signed and kept so it can be audited later. The ledger file is gateway-owned (0600, fsync per line).
//
// Security controls:
//   - AC-3 / AC-6 (NIST SP 800-53): only a full admin key may record a payment (scoped and user keys get 403).
//   - CWE-639: a contributor lists only their own payment records; admins list all.
//   - CWE-20: payout key, amount, CAIP-2 network (allow-list from pay_quotes.go) and transaction format are checked
//     before anything is signed; no field can carry a newline into the signed string.
//   - CWE-841 / CWE-190: a payment can never exceed what is still outstanding for that key (checked under the
//     ledger lock, so two concurrent POSTs cannot both pass); sums saturate instead of wrapping.
//   - CWE-294: the same transaction for the same payout key is recorded once (409 on a repeat).
//   - NIST SP 800-57 key usage: own domain prefix "NEXUS-PAY-PAID-v1\0", distinct from quote, receipt and served.
//   - NIST AU-2 / AU-9 / AU-12: each record is appended and fsync'd, verified again on every start (a damaged or
//     foreign line stops the start), and the change is written to the admin audit trail.
//
// Dependencies: Go standard library only (crypto/ed25519, encoding/json).

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	payPaidPrefix      = "NEXUS-PAY-PAID-v1\x00"
	payPaidKind        = "payout_paid"
	payPaidPathName    = "/v1/p2p/pay/payouts/paid"
	payPaidInMemory    = 2000 // newest payment records kept for listing (all stay in the file)
	payPaidListLimit   = 500
	payPaidBodyLimit   = 4096
	payPaidMaxMicroUSD = uint64(1) << 53 // keeps every amount exact in JSON clients that use float64
)

var (
	// payPayoutKeyRe: API key ids as the admin API issues them (server.go keyIDRe uses [\w-]).
	payPayoutKeyRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	payPaidIDRe    = regexp.MustCompile(`^pp_[0-9a-f]{32}$`)
)

// Errors from appendPaid; the route maps each to a status.
var (
	errPaidUnknownKey = errors.New("nothing is owed to that payout key")
	errPaidTooMuch    = errors.New("amount is more than is outstanding for that payout key")
	errPaidDuplicate  = errors.New("that transaction is already recorded for that payout key")
)

// PayPaid is one gateway-signed record of a payout the operator made. Kind is always "payout_paid".
type PayPaid struct {
	Kind        string `json:"kind"`
	PaidID      string `json:"paid_id"`
	GatewayID   string `json:"gateway_id"`
	PayoutKey   string `json:"payout_key"`
	MicroUSD    uint64 `json:"micro_usd"`
	Network     string `json:"network"`     // CAIP-2, one of payChainNetworks
	Transaction string `json:"transaction"` // the operator's transfer, as given (0x-prefixed or not)
	AdminKeyID  string `json:"admin_key_id"`
	At          int64  `json:"at"`
	Signature   string `json:"signature"`
}

// payPaidCanonical: prefix + every field but the signature, one per line, fixed order.
func payPaidCanonical(p PayPaid) []byte {
	return []byte(payPaidPrefix + strings.Join([]string{
		p.Kind, p.PaidID, p.GatewayID, p.PayoutKey, strconv.FormatUint(p.MicroUSD, 10), p.Network, p.Transaction,
		p.AdminKeyID, strconv.FormatInt(p.At, 10),
	}, "\n"))
}

// payPaidValid checks every field's format (shared by the route and the ledger loader).
//
// Security: allow-lists only; a field that fails can never reach the signed string (CWE-20).
func payPaidValid(p PayPaid) bool {
	return p.Kind == payPaidKind && payPaidIDRe.MatchString(p.PaidID) && payPayoutKeyRe.MatchString(p.PayoutKey) &&
		p.PayoutKey != payPayoutOperator && p.MicroUSD > 0 && p.MicroUSD <= payPaidMaxMicroUSD &&
		payNetworkKnown(p.Network) && payTxRe.MatchString(strings.TrimPrefix(p.Transaction, "0x")) &&
		payPayoutKeyRe.MatchString(p.AdminKeyID) && p.At > 0 && len(p.GatewayID) <= 128 &&
		!strings.ContainsAny(p.GatewayID, "\n\r\x00")
}

// payNetworkKnown reports whether n is the CAIP-2 id of one of the supported chains.
func payNetworkKnown(n string) bool {
	for _, v := range payChainNetworks {
		if v == n {
			return true
		}
	}
	return false
}

// verifyPayPaid checks the format and the gateway signature of one record.
func verifyPayPaid(p PayPaid, gatewayPub ed25519.PublicKey) bool {
	if !payPaidValid(p) {
		return false
	}
	sig, err := hex.DecodeString(p.Signature)
	return err == nil && len(sig) == ed25519.SignatureSize && len(gatewayPub) == ed25519.PublicKeySize &&
		ed25519.Verify(gatewayPub, payPaidCanonical(p), sig)
}

// payPaidTxKey is the replay key: one transaction counts once per payout key (case-folded for 0x hex).
func payPaidTxKey(p PayPaid) string {
	tx := strings.TrimPrefix(p.Transaction, "0x")
	if strings.HasPrefix(p.Network, "eip155:") {
		tx = strings.ToLower(tx)
	}
	return p.PayoutKey + "|" + p.Network + "|" + tx
}

// addPaid counts one payment into the totals and the replay set (caller holds l.mu or is loading). It refuses a
// payment to a key that is owed nothing, a repeat, and one larger than what is outstanding.
func (l *payLedger) addPaid(p PayPaid) error {
	t := l.payouts[p.PayoutKey]
	if t == nil {
		return errPaidUnknownKey
	}
	if l.paidTx == nil {
		l.paidTx = map[string]bool{}
	}
	if l.paidTx[payPaidTxKey(p)] {
		return errPaidDuplicate
	}
	// SECURITY: never record more paid than owed (CWE-841); PaidMicroUSD <= MicroUSD always holds.
	if t.PaidMicroUSD > t.MicroUSD || p.MicroUSD > t.MicroUSD-t.PaidMicroUSD {
		return errPaidTooMuch
	}
	t.PaidMicroUSD += p.MicroUSD
	t.Payments++
	l.paidTx[payPaidTxKey(p)] = true
	l.paid = append(l.paid, p)
	if len(l.paid) > payPaidInMemory {
		l.paid = l.paid[len(l.paid)-payPaidInMemory:]
	}
	return nil
}

// appendPaid checks p against the totals, signs it with sign, writes and syncs it, and counts it, all under the
// ledger lock so concurrent payments cannot overspend.
func (l *payLedger) appendPaid(p PayPaid, sign func(PayPaid) string) (PayPaid, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return p, errPayLedgerClosed
	}
	t := l.payouts[p.PayoutKey]
	if t == nil {
		return p, errPaidUnknownKey
	}
	if l.paidTx[payPaidTxKey(p)] {
		return p, errPaidDuplicate
	}
	if t.PaidMicroUSD > t.MicroUSD || p.MicroUSD > t.MicroUSD-t.PaidMicroUSD {
		return p, errPaidTooMuch
	}
	p.Signature = sign(p)
	line, err := json.Marshal(p)
	if err != nil {
		return p, err
	}
	if _, err := l.f.Write(append(line, '\n')); err != nil {
		return p, err
	}
	if err := l.f.Sync(); err != nil {
		return p, err
	}
	return p, l.addPaid(p)
}

// listPaid returns up to limit newest payment records, only payoutKey's unless all is set.
func (l *payLedger) listPaid(payoutKey string, all bool, limit int) []PayPaid {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := []PayPaid{}
	for i := len(l.paid) - 1; i >= 0 && len(out) < limit; i-- {
		if all || l.paid[i].PayoutKey == payoutKey {
			out = append(out, l.paid[i])
		}
	}
	return out
}

// payPaidRoute serves POST (admin: record a payout) and GET (list payment records) on /v1/p2p/pay/payouts/paid.
func (g *Gateway) payPaidRoute(w http.ResponseWriter, r *http.Request, ip string) (bool, *apiErr) {
	if r.URL.Path != payPaidPathName {
		return false, nil
	}
	switch r.Method {
	case http.MethodGet:
		k, e := g.auth(ip, r, false)
		if e != nil {
			return true, e
		}
		if g.pay == nil {
			return true, newErr(404, "paid capacity is not offered by this gateway", "pay_off")
		}
		// SECURITY: a contributor sees only their own payment records (CWE-639); admins all (NIST AU-6).
		list := g.pay.ledger.listPaid(k.ID, k.Role == "admin", payPaidListLimit)
		return true, ok(w, map[string]any{"object": "list", "data": list, "gateway_pubkey": hex.EncodeToString(g.payQuotes.pub)})
	case http.MethodPost:
	default:
		return true, newErr(405, "method not allowed", "method_not_allowed")
	}
	// SECURITY: only a full admin key records a payment (NIST AC-3, AC-6).
	k, e := g.auth(ip, r, true)
	if e != nil {
		return true, e
	}
	if g.pay == nil {
		return true, newErr(404, "paid capacity is not offered by this gateway", "pay_off")
	}
	var in struct {
		PayoutKey   string `json:"payout_key"`
		MicroUSD    uint64 `json:"micro_usd"`
		Network     string `json:"network"`
		Transaction string `json:"transaction"`
	}
	// SECURITY: bounded body, unknown fields refused, one JSON value only (CWE-400, CWE-20).
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, payPaidBodyLimit))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil || dec.More() {
		return true, newErr(400, `body must be {"payout_key","micro_usd","network","transaction"}`, "bad_request")
	}
	p := PayPaid{Kind: payPaidKind, PaidID: "pp_" + hex.EncodeToString(mustRand16()), GatewayID: g.payQuotes.gatewayID,
		PayoutKey: in.PayoutKey, MicroUSD: in.MicroUSD, Network: in.Network, Transaction: in.Transaction,
		AdminKeyID: k.ID, At: time.Now().Unix()}
	if !payPaidValid(p) {
		return true, newErr(400, "payout_key, micro_usd (1..2^53), network (a supported CAIP-2 id) or transaction is not valid", "bad_request")
	}
	p, err := g.pay.ledger.appendPaid(p, func(x PayPaid) string {
		return hex.EncodeToString(ed25519.Sign(g.payQuotes.priv, payPaidCanonical(x)))
	})
	switch {
	case errors.Is(err, errPaidUnknownKey):
		return true, newErr(404, err.Error(), "payout_unknown")
	case errors.Is(err, errPaidDuplicate):
		return true, newErr(409, err.Error(), "payout_duplicate")
	case errors.Is(err, errPaidTooMuch):
		return true, newErr(409, err.Error(), "payout_exceeds_outstanding")
	case err != nil:
		log.Printf("pay ledger write FAILED payout_paid payout_key=%s: %v", p.PayoutKey, err)
		return true, newErr(503, "the payment could not be recorded; try again", "pay_ledger_unavailable")
	}
	// NIST AU-2/AU-12: record the change in the admin trail and the log (ids and amounts only, no secrets).
	g.auditAdd(auditEvent{At: p.At, Kind: "change", Method: "POST", Path: payPaidPathName, KeyID: k.ID, IP: ip, Status: 201})
	log.Printf("pay payout_paid paid=%s payout_key=%s micro_usd=%d network=%s tx=%s admin=%s",
		p.PaidID, p.PayoutKey, p.MicroUSD, p.Network, p.Transaction, k.ID)
	send(w, http.StatusCreated, p, nil)
	return true, nil
}
