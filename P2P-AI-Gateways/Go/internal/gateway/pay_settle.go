package gateway

// pay_settle.go -- paid chat jobs: x402 402 challenge, payment check and settlement through an x402
// facilitator, and gateway-signed payment receipts kept on disk (NSR-33).
//
// Purpose: NSR-31 (pay_quotes.go) prices a job. This file lets a client actually use paid capacity on
// POST /v1/chat/completions, /api/chat and /api/generate:
//   1. The client opts in with "X-P2P-Pay: paid". Without that header nothing here runs: free use is unchanged.
//   2. No "PAYMENT-SIGNATURE" header -> HTTP 402 with a signed quote for this exact job (model, estimated
//      prompt tokens, completion limit), in the x402 v2 PAYMENT-REQUIRED header and body.
//   3. With "PAYMENT-SIGNATURE" (base64 x402 v2 PaymentPayload) the gateway checks that the echoed quote is
//      its own signature, unexpired, for this key and this exact job, that the chosen payment option is one the
//      quote offered, and takes the quote once. It then asks the operator's x402 facilitator to /verify and
//      /settle the payment ("upfront" ordering: the money is committed before the job runs, which also works for
//      streamed answers whose headers go out before the end of the job).
//   4. On success it signs a payment receipt, appends it to the ledger file, returns it in the
//      "X-P2P-Pay-Receipt" header together with the x402 "PAYMENT-RESPONSE" header, and runs the job with the
//      completion limit pinned to the quoted value. A job that fails before answering gets a signed
//      "refund_due" ledger entry for the operator.
//   - GET /v1/p2p/pay/receipts lists the asking key's own receipts (9Router wallet history; admins see all).
//
// Off unless GATEWAY_PAY_QUOTES=on AND GATEWAY_PAY_FACILITATOR_URL is set. Chain work (signature checks,
// broadcasting, confirmations) is the facilitator's job (x402 v2 section 7); the gateway never holds a payer key.
//
// Trust boundaries: the client (untrusted) sends the payment header; the facilitator (operator-chosen, HTTPS) is
// trusted to report verify/settle truthfully; the ledger file is gateway-owned (0600).
//
// Security controls:
//   - CWE-347 / CWE-345: echoed quote must verify with the gateway's own quote key; receipts are signed with the
//     same payment key under a separate domain prefix ("NEXUS-PAY-RECEIPT-v1\0"), so a receipt can never be
//     presented as a quote or the reverse (the key signs only payment attestations; NIST SP 800-57 key usage).
//   - CWE-294 (replay): quote bound to key + job hash and taken once before the facilitator is called; EIP-3009 /
//     chain-level nonces are checked by the facilitator on settle.
//   - CWE-639: a key sees only its own receipts; the quote must name the asking key.
//   - CWE-20: payment header size limit (16 KiB), strict JSON, chosen option compared field by field with the
//     signed quote, facilitator answers size-limited and their reason codes allow-listed before echoing.
//   - CWE-918 (SSRF): the facilitator URL is fixed by the operator at start (https; plain http only to loopback,
//     DEV ONLY), redirects refused, 20 s timeout. Nothing from a request chooses where the gateway connects.
//   - CWE-532: the facilitator bearer token is read from an owner-only file and never logged; payment payloads
//     (signatures) are not logged; receipts hold addresses and amounts only.
//   - NIST AU-2/AU-9/AU-12: every settlement, failure and refund is logged and appended (fsync) to the ledger.
//
// Dependencies: Go standard library only (net/http, crypto/ed25519, encoding/base64).

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/filelock"
)

const (
	payReceiptPrefix    = "NEXUS-PAY-RECEIPT-v1\x00"
	payHeaderOptIn      = "X-P2P-Pay"
	payHeaderSignature  = "PAYMENT-SIGNATURE"
	payHeaderResponse   = "PAYMENT-RESPONSE"
	payHeaderReceipt    = "X-P2P-Pay-Receipt"
	payMaxSignatureB64  = 16 * 1024
	payFacilitatorLimit = 64 * 1024
	payFacilitatorTO    = 20 * time.Second
	payReceiptsInMemory = 5000
	payLedgerLineLimit  = 16 * 1024
	payLedgerRoom       = payLedgerLineLimit / 2 // room for one payment: several records of about 1 KiB; as one line it can be read
	payLedgerRoomMax    = 32                     // payments for which room is tested at most
	payLedgerWait       = 5 * time.Second        // for another gateway that writes to the ledger at the moment
	payTokenFileLimit   = 4096
	payPromptPerMsgTok  = 8 // fixed per-message overhead in the prompt estimate
	payReceiptListLimit = 200
)

var (
	payReasonRe = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)
	payTxRe     = regexp.MustCompile(`^[A-Za-z0-9]{16,128}$`)
	payPayerRe  = regexp.MustCompile(`^[A-Za-z0-9:]{1,128}$`)
)

// PayReceipt is the gateway's signed record of one paid job. Status is "settled" or "refund_due".
type PayReceipt struct {
	ReceiptID   string `json:"receipt_id"`
	Status      string `json:"status"`
	QuoteID     string `json:"quote_id"`
	GatewayID   string `json:"gateway_id"`
	KeyID       string `json:"key_id"`
	Model       string `json:"model"`
	PriceMicro  uint64 `json:"price_micro_usd"`
	FeeMicro    uint64 `json:"fee_micro_usd"`
	Network     string `json:"network"`
	Asset       string `json:"asset"`
	Amount      string `json:"amount"`
	PayTo       string `json:"pay_to"`
	Payer       string `json:"payer"`
	Transaction string `json:"transaction"`
	At          int64  `json:"at"`
	Signature   string `json:"signature"`
}

// payReceiptCanonical: prefix + fields one per line in this order. Values are allow-listed (no newlines).
func payReceiptCanonical(r PayReceipt) []byte {
	return []byte(payReceiptPrefix + strings.Join([]string{
		r.ReceiptID, r.Status, r.QuoteID, r.GatewayID, r.KeyID, r.Model,
		strconv.FormatUint(r.PriceMicro, 10), strconv.FormatUint(r.FeeMicro, 10),
		r.Network, r.Asset, r.Amount, r.PayTo, r.Payer, r.Transaction, strconv.FormatInt(r.At, 10),
	}, "\n"))
}

// verifyPayReceipt checks a receipt's signature (clients, auditors and the ledger loader use it).
func verifyPayReceipt(r PayReceipt, pub ed25519.PublicKey) bool {
	sig, err := hex.DecodeString(r.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize || len(pub) != ed25519.PublicKeySize {
		return false
	}
	return ed25519.Verify(pub, payReceiptCanonical(r), sig)
}

// payFacilitator is the operator's x402 facilitator (POST {base}/verify and {base}/settle).
type payFacilitator struct {
	base   string
	token  string // optional bearer token; never logged
	client *http.Client
}

// checkFacilitatorURL enforces https, or http to a loopback host (INSECURE - DEV ONLY); no userinfo, query or
// fragment (CWE-918, CWE-319).
func checkFacilitatorURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("GATEWAY_PAY_FACILITATOR_URL must be an absolute URL without credentials, query or fragment")
	}
	switch u.Scheme {
	case "https":
	case "http":
		// SECURITY-WARNING: plain http only to a facilitator on this machine (tests, local dev). DEV ONLY.
		ip := net.ParseIP(u.Hostname())
		if !(u.Hostname() == "localhost" || (ip != nil && ip.IsLoopback())) {
			return "", errors.New("GATEWAY_PAY_FACILITATOR_URL must use https (http only to loopback, dev only)")
		}
	default:
		return "", errors.New("GATEWAY_PAY_FACILITATOR_URL must use https")
	}
	return strings.TrimRight(u.String(), "/"), nil
}

func newPayFacilitator(cfg Config) (*payFacilitator, error) {
	base, err := checkFacilitatorURL(cfg.PayFacilitatorURL)
	if err != nil {
		return nil, err
	}
	f := &payFacilitator{base: base, client: &http.Client{
		Timeout: payFacilitatorTO,
		// SECURITY: never follow a redirect to another host (CWE-918, CWE-601).
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	if cfg.PayFacilitatorTokenFile != "" {
		tok, err := readOwnerOnlySmallFile(cfg.PayFacilitatorTokenFile, "GATEWAY_PAY_FACILITATOR_TOKEN_FILE")
		if err != nil {
			return nil, err
		}
		f.token = tok
	}
	return f, nil
}

// readOwnerOnlySmallFile reads a short secret from a regular, owner-only file (CWE-732).
func readOwnerOnlySmallFile(path, label string) (string, error) {
	fh, err := os.Open(path)
	if err != nil {
		return "", errors.New("cannot read " + label)
	}
	defer fh.Close()
	st, err := fh.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return "", errors.New(label + " must be a regular file")
	}
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
		return "", errors.New(label + " must not be readable by group or others (chmod 600)")
	}
	data, err := io.ReadAll(io.LimitReader(fh, payTokenFileLimit+1))
	if err != nil || len(data) > payTokenFileLimit {
		return "", errors.New(label + " is unreadable or too large")
	}
	tok := strings.TrimSpace(string(data))
	if tok == "" || strings.ContainsAny(tok, "\r\n\t ") {
		return "", errors.New(label + " must hold one token without spaces")
	}
	return tok, nil
}

// facilitatorAnswer is the union of VerifyResponse and SettleResponse fields the gateway reads.
type facilitatorAnswer struct {
	IsValid       bool   `json:"isValid"`
	InvalidReason string `json:"invalidReason"`
	Success       bool   `json:"success"`
	ErrorReason   string `json:"errorReason"`
	Payer         string `json:"payer"`
	Transaction   string `json:"transaction"`
	Network       string `json:"network"`
}

// call posts {x402Version, paymentPayload, paymentRequirements} to base+path.
func (f *payFacilitator) call(ctx context.Context, path string, payload json.RawMessage, req PayQuoteAccept) (*facilitatorAnswer, json.RawMessage, error) {
	body, _ := json.Marshal(map[string]any{"x402Version": 2, "paymentPayload": payload, "paymentRequirements": req})
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, f.base+path, bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}
	hr.Header.Set("Content-Type", "application/json")
	if f.token != "" {
		hr.Header.Set("Authorization", "Bearer "+f.token)
	}
	resp, err := f.client.Do(hr)
	if err != nil {
		return nil, nil, errors.New("facilitator unreachable")
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, payFacilitatorLimit+1))
	if err != nil || len(raw) > payFacilitatorLimit {
		return nil, nil, errors.New("facilitator answer unreadable or too large")
	}
	var a facilitatorAnswer
	if err := json.Unmarshal(raw, &a); err != nil {
		return nil, nil, fmt.Errorf("facilitator answer is not JSON (HTTP %d)", resp.StatusCode)
	}
	return &a, raw, nil
}

// safeReason echoes a facilitator reason code only when it is a plain code (CWE-117, CWE-79).
func safeReason(s string) string {
	if payReasonRe.MatchString(s) {
		return s
	}
	return "payment_refused"
}

// errPayLedgerClosed refuses records that come after the gateway has stopped.
var errPayLedgerClosed = errors.New("the payment ledger is closed: the gateway is stopping")

// errPayLedgerBusy says that another program has kept the lock of the ledger file for longer than any record takes.
var errPayLedgerBusy = errors.New("another program has locked the payment ledger")

// payLedger appends signed receipts to an owner-only JSONL file and keeps the latest in memory. The file is what counts:
// every record, also one that this gateway has just written, gets into the fields below by being read from it.
type payLedger struct {
	mu    sync.Mutex
	path  string
	pub   ed25519.PublicKey
	f     *os.File // stays set after close, so a late record is refused and not lost
	size  int64    // bytes of f that have been read; current reads what follows
	lines int      // lines in them, for messages
	down  error    // why no more records are taken: the file is not sound any more, or the gateway has stopped
	ring  []PayReceipt
	// patience is how long to wait for another gateway that writes to the file at the moment; a test shortens it.
	patience time.Duration
	// payouts is what is owed per payout key, summed over every served record in the file (pay_served.go).
	payouts map[string]*payoutTotal
	// paid holds the newest "payout_paid" records and paidTx the replay set over all of them (pay_paid.go).
	paid   []PayPaid
	paidTx map[string]bool
	// sessions is every prepaid pay session rebuilt from its records, and sessionReceipts the settled deposit
	// receipts they were opened with (pay_session.go).
	sessions        map[string]*paySession
	sessionReceipts map[string]PayReceipt
}

// openPayLedger opens (or creates, 0600) the ledger and loads it. Every existing line must parse and verify with
// pub; a damaged or foreign line stops the start (fail closed, NIST AU-9).
func openPayLedger(path string, pub ed25519.PublicKey) (*payLedger, error) {
	if st, err := os.Lstat(path); err == nil && (st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular()) {
		return nil, errors.New("GATEWAY_PAY_LEDGER_FILE must be a regular file, not a symlink")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return nil, errors.New("cannot open GATEWAY_PAY_LEDGER_FILE")
	}
	l := &payLedger{path: path, pub: pub, f: f, patience: payLedgerWait}
	if err := l.loadAll(); err != nil {
		f.Close()
		return nil, err
	}
	return l, nil
}

// loadAll reads the file at the start of the gateway.
func (l *payLedger) loadAll() error {
	unlock, ok := filelock.Lock(l.f, l.patience) // another gateway may still write its last records
	defer unlock()
	if !ok {
		return errors.New("GATEWAY_PAY_LEDGER_FILE is locked by another program")
	}
	st, err := l.f.Stat()
	if err != nil {
		return errors.New("GATEWAY_PAY_LEDGER_FILE is unreadable")
	}
	last, err := l.readOn(st.Size())
	if err != nil {
		return err
	}
	// A last line without a newline is complete when somebody has repaired the file in an editor. It gets its newline
	// only after it has been checked, so that a damaged file stays as it is.
	if len(bytes.TrimSpace(last)) > 0 {
		l.lines++
		if err := l.load(last); err != nil {
			return fmt.Errorf("GATEWAY_PAY_LEDGER_FILE line %d %w", l.lines, err)
		}
	}
	if l.size, err = endLines(l.f); err != nil {
		return errors.New("GATEWAY_PAY_LEDGER_FILE is not writable")
	}
	return nil
}

// readOn takes the records between l.size and end into the state and moves l.size behind the last complete line. It
// returns what follows there: nothing, or a line without its end.
func (l *payLedger) readOn(end int64) (rest []byte, err error) {
	r := bufio.NewReaderSize(io.NewSectionReader(l.f, l.size, end-l.size), payLedgerLineLimit)
	for {
		text, err := r.ReadSlice('\n')
		if err == io.EOF {
			return text, nil
		}
		if err != nil { // a line longer than any record, or the disk does not answer
			return nil, errors.New("GATEWAY_PAY_LEDGER_FILE is unreadable")
		}
		l.lines++
		if len(bytes.TrimSpace(text)) > 0 { // a gateway that is killed during its test for free space leaves blank lines
			if err := l.load(text); err != nil {
				return nil, fmt.Errorf("GATEWAY_PAY_LEDGER_FILE line %d %w", l.lines, err)
			}
		}
		l.size += int64(len(text))
	}
}

// load checks one line of the file and adds it to the state. Caller holds l.mu or is opening the ledger.
//
// SECURITY: a line must verify with this gateway's pay key and fit the lines above it (fail closed, NIST AU-9, AU-10).
func (l *payLedger) load(text []byte) error {
	// NSR-33b: "served" records (pay_served.go) carry kind; settled/refund receipts have none.
	var kind struct {
		Kind string `json:"kind"`
	}
	if err := json.Unmarshal(text, &kind); err != nil {
		return errors.New("does not parse")
	}
	switch kind.Kind {
	case "":
		var r PayReceipt
		if err := json.Unmarshal(text, &r); err != nil || !verifyPayReceipt(r, l.pub) {
			return errors.New("does not parse or verify with this gateway's pay key")
		}
		l.keep(r)
	case payServedKind:
		var s PayServed
		if err := json.Unmarshal(text, &s); err != nil || !verifyPayServed(s, l.pub) {
			return errors.New("(served) does not parse or verify")
		}
		l.addPayout(s)
	case payPaidKind:
		// NSR-33c: a payment must verify and fit what the lines above it owe.
		var p PayPaid
		if err := json.Unmarshal(text, &p); err != nil || !verifyPayPaid(p, l.pub) || l.addPaid(p) != nil {
			return errors.New("(payout_paid) does not parse, verify or fit the owed total")
		}
	case paySessOpen, paySessDraw, paySessReturn, paySessClose:
		// NSR-33d: session records must verify and fit the session state built from the lines above.
		var rec PaySessionRec
		if err := json.Unmarshal(text, &rec); err != nil || !verifyPaySessionRec(rec, l.pub) || l.sessionApply(rec) != nil {
			return fmt.Errorf("(%s) does not parse, verify or fit its session", kind.Kind)
		}
	default:
		return errLedgerKind
	}
	return nil
}

// begin starts one step with the ledger. Until the caller calls end, which it does after an error as well, nobody else
// changes the file or the state, neither in this program nor in another one, and the state is that of the whole file.
//
// SECURITY: two gateways can have the file open. The old one may still finish its last payments when the new one has
// started. They take turns, and each reads first what the other has added, so nobody is charged on an old balance and no
// record is refused because the file has grown (CWE-362).
func (l *payLedger) begin() (end func(), err error) {
	l.mu.Lock()
	unlock, ok := filelock.Lock(l.f, l.patience)
	if err = l.current(); err == nil && !ok {
		err = errPayLedgerBusy
	}
	return func() { unlock(); l.mu.Unlock() }, err
}

// current brings the state up to the end of the file: with the record that this gateway has just written, or with those
// of another one. Only for begin and write.
//
// SECURITY: a record that does not verify or fit, a line without its end, or a file that has become shorter stops the
// ledger, and with it every payment, until somebody has looked at the file (fail closed, CWE-636, NIST AU-9).
func (l *payLedger) current() error {
	if l.down != nil {
		return l.down
	}
	st, err := l.f.Stat()
	if err != nil {
		return err
	}
	rest, err := l.readOn(st.Size())
	if err == nil && (len(rest) > 0 || l.size != st.Size()) {
		err = errTornLine
	}
	if err != nil {
		return l.stop(err)
	}
	return nil
}

// stop takes no more records, because of err. Caller holds l.mu.
func (l *payLedger) stop(err error) error {
	l.down = err
	log.Printf("pay ledger stopped (%v): no payment is taken until every line of GATEWAY_PAY_LEDGER_FILE is complete and valid and this gateway is restarted", err)
	return err
}

// write adds one record to the file as one line, on the disk before it returns, and reads it back into the state. Only
// between begin and its end.
//
// Security: all or nothing (NIST AU-9, line_log.go). When the end of the file is not sound any more, or the gateway has
// stopped, every record is refused, and with it the payment step that needs the record (CWE-636).
func (l *payLedger) write(record []byte) error {
	if l.down != nil {
		return l.down
	}
	if err := l.sound(appendLine(l.f, l.size, append(record, '\n'))); err != nil {
		return err
	}
	return l.current()
}

// sound returns err, the result of a write to the file, after it has stopped the ledger if the file is damaged now.
func (l *payLedger) sound(err error) error {
	if errors.Is(err, errTornLine) {
		return l.stop(err)
	}
	return err
}

// add writes a record that is true whatever else is in the file: a receipt, or a served record.
func (l *payLedger) add(record any) error {
	line, err := json.Marshal(record)
	if err != nil {
		return err
	}
	end, err := l.begin()
	defer end()
	// SECURITY: somebody may have been charged for this already, so it is written even when another program does not give
	// the lock back (CWE-636, NIST AU-10).
	if err != nil && !errors.Is(err, errPayLedgerBusy) {
		return err
	}
	return l.write(line)
}

// ready returns why the ledger cannot take the records of n further payments, or nil. A payment asks this before
// anything is charged. With n = 0 it only says whether the file is sound.
//
// SECURITY: only a real write knows whether the disk has room, so test lines are written and removed each time. A
// record that did not fit used to be cut off cleanly, and everybody after that was charged without one (CWE-636, NIST
// AU-5).
func (l *payLedger) ready(n int) error {
	end, err := l.begin()
	defer end()
	if err != nil || n == 0 {
		return err
	}
	return l.sound(roomFor(l.f, l.size, min(n, payLedgerRoomMax), payLedgerRoom))
}

// close ends the ledger when the gateway stops (Gateway.Close); a second call does nothing. Every record was synced
// when it was written, so nothing is lost here, also when the system reports an error for the handle. On Windows the
// file can be moved or deleted only after this.
func (l *payLedger) close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.down == nil {
		l.down = errPayLedgerClosed
	}
	if err := l.f.Close(); !errors.Is(err, os.ErrClosed) {
		return err
	}
	return nil // it was closed before
}

func (l *payLedger) keep(r PayReceipt) {
	// NSR-33d: deposit receipts stay findable for the session's refund (pay_session.go), beyond the ring.
	if r.Status == "settled" && r.Model == paySessionModel {
		if l.sessionReceipts == nil {
			l.sessionReceipts = map[string]PayReceipt{}
		}
		l.sessionReceipts[r.ReceiptID] = r
	}
	l.ring = append(l.ring, r)
	if len(l.ring) > payReceiptsInMemory {
		l.ring = l.ring[len(l.ring)-payReceiptsInMemory:]
	}
}

// append writes one receipt, on the disk before it returns (NIST AU-9).
func (l *payLedger) append(r PayReceipt) error { return l.add(r) }

// appendServed writes one served record (pay_served.go), on the disk before it returns, and counts it into the payout
// totals.
func (l *payLedger) appendServed(s PayServed) error { return l.add(s) }

// list returns up to limit newest receipts, only keyID's unless all is set.
func (l *payLedger) list(keyID string, all bool, limit int) []PayReceipt {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := []PayReceipt{}
	for i := len(l.ring) - 1; i >= 0 && len(out) < limit; i-- {
		if all || l.ring[i].KeyID == keyID {
			out = append(out, l.ring[i])
		}
	}
	return out
}

// payment holds the facilitator and ledger; nil on the Gateway when paid jobs are off.
type payment struct {
	fac    *payFacilitator
	ledger *payLedger
	// pending maps a paid job's attestation nonce to its settled receipt until the job ends (pay_served.go).
	mu      sync.Mutex
	pending map[string]*payPending
}

// validPaySettleConfig checks the settlement settings (config.go chain).
func validPaySettleConfig(c *Config) error {
	if c.PayFacilitatorURL == "" {
		if c.PayLedgerFile != "" || c.PayFacilitatorTokenFile != "" {
			return errors.New("GATEWAY_PAY_LEDGER_FILE / GATEWAY_PAY_FACILITATOR_TOKEN_FILE need GATEWAY_PAY_FACILITATOR_URL")
		}
		return nil
	}
	if !c.PayQuotes {
		return errors.New("GATEWAY_PAY_FACILITATOR_URL needs GATEWAY_PAY_QUOTES=on")
	}
	if c.PayLedgerFile == "" {
		return errors.New("GATEWAY_PAY_FACILITATOR_URL needs GATEWAY_PAY_LEDGER_FILE (receipts must be kept)")
	}
	_, err := checkFacilitatorURL(c.PayFacilitatorURL)
	return err
}

// payJobFor derives the quote request for a parsed chat job: completion limit = the request's num_predict capped at
// GATEWAY_MAX_OUTPUT_TOKENS (the same value capOutput enforces), prompt = a fixed, deterministic estimate (about one
// token per 3 bytes of message text plus 8 per message), so the retry with payment yields the same job hash.
func (g *Gateway) payJobFor(c *Canon) payQuoteRequest {
	max := g.Cfg.MaxOutputTokens
	if max < 1 {
		max = 4096
	}
	completion := uint64(max)
	if f, okf := c.Options["num_predict"].(float64); okf && f >= 1 && f < float64(max) {
		completion = uint64(f)
	}
	var bytesN uint64
	for _, m := range c.Messages {
		raw, _ := json.Marshal(m["content"])
		bytesN += uint64(len(raw))
	}
	prompt := (bytesN+2)/3 + uint64(len(c.Messages))*payPromptPerMsgTok
	if prompt < 1 {
		prompt = 1
	}
	if prompt > payQuoteMaxTokens {
		prompt = payQuoteMaxTokens
	}
	if completion > payQuoteMaxTokens {
		completion = payQuoteMaxTokens
	}
	return payQuoteRequest{Model: c.Model, MaxPromptTokens: prompt, MaxCompletionTokens: completion}
}

// paymentPayload is the part of the x402 v2 PaymentPayload the gateway reads; payload stays opaque for the
// facilitator.
type paymentPayload struct {
	X402Version int                        `json:"x402Version"`
	Accepted    PayQuoteAccept             `json:"accepted"`
	Payload     json.RawMessage            `json:"payload"`
	Resource    json.RawMessage            `json:"resource,omitempty"`
	Extensions  map[string]json.RawMessage `json:"extensions,omitempty"`
}

// sameAccept compares the client's chosen option with one the signed quote offered (CWE-20).
func sameAccept(a, b PayQuoteAccept) bool {
	return a.Scheme == b.Scheme && a.Network == b.Network && a.Amount == b.Amount &&
		strings.EqualFold(a.Asset, b.Asset) && strings.EqualFold(a.PayTo, b.PayTo)
}

// payRefuse answers 402 with a fresh quote for the same job (so the client can pay again) and a reason code.
func (g *Gateway) payRefuse(w http.ResponseWriter, k *APIKey, job payQuoteRequest, reason string) *apiErr {
	q, err := g.payQuotes.quote(k.ID, job)
	if err != nil || q == nil {
		return newErr(402, "payment refused: "+reason, "payment_required")
	}
	writePaymentRequired(w, q, "/v1/chat/completions", reason)
	return nil
}

// payGate runs before a chat job. It returns (handled=true, err) when it answered the request itself (402 or an
// error); otherwise (false, nil, after) where after (may be nil) must be called with the job's result.
func (g *Gateway) payGate(w http.ResponseWriter, r *http.Request, k *APIKey, c *Canon) (bool, *apiErr, func(*apiErr)) {
	mode := r.Header.Values(payHeaderOptIn)
	if len(mode) == 0 {
		return false, nil, nil // free path, unchanged
	}
	if len(mode) != 1 || (strings.TrimSpace(mode[0]) != "paid" && strings.TrimSpace(mode[0]) != "session") {
		return true, newErr(400, `X-P2P-Pay must be "paid" or "session"`, "invalid_request"), nil
	}
	if g.payQuotes == nil || g.pay == nil {
		return true, newErr(404, "paid capacity is not offered by this gateway", "pay_off"), nil
	}
	if strings.TrimSpace(mode[0]) == "session" {
		return g.paySessionGate(w, r, k, c) // NSR-33d prepaid session (pay_session.go)
	}
	job := g.payJobFor(c)
	sigs := r.Header.Values(payHeaderSignature)
	if len(sigs) == 0 {
		q, err := g.payQuotes.quote(k.ID, job)
		switch {
		case errors.Is(err, errPayQuoteFull):
			return true, newErr(503, "too many open quotes; try again shortly", "pay_quotes_busy"), nil
		case errors.Is(err, errPayPriceUnavailable):
			return true, newErr(503, "no exchange price is available right now; try again shortly", "pay_price_unavailable"), nil
		case err != nil:
			log.Printf("pay quote failed key=%s: %v", k.ID, err)
			return true, newErr(500, "quote could not be made", "internal"), nil
		case q == nil:
			return false, nil, nil // this job costs nothing: run it free
		}
		writePaymentRequired(w, q, r.URL.Path, payHeaderSignature+" header is required")
		return true, nil, nil
	}
	rec, handled, pe := g.paySettle(r.Context(), w, k, sigs, payJobHash(k.ID, job.Model, job.MaxPromptTokens, job.MaxCompletionTokens),
		func(reason string) *apiErr { return g.payRefuse(w, k, job, reason) })
	if handled {
		return true, pe, nil
	}
	// SECURITY: the job may not produce more than it was paid for (num_predict pinned to the quoted limit).
	if c.Options == nil {
		c.Options = Map{}
	}
	c.Options["num_predict"] = float64(job.MaxCompletionTokens)
	// NSR-33b: a nonce for the serving node's co-signature; the served record is written when the answer arrives.
	c.payAttest = g.pay.newPayNonce(rec)
	c.paidMicro = rec.PriceMicro + rec.FeeMicro // shown on the answer as served.cost_micro_usd
	after := func(jobErr *apiErr) {
		if c.payAttest != "" {
			defer g.pay.dropPayNonce(c.payAttest)
		}
		if jobErr == nil {
			return
		}
		ref := rec
		ref.Status, ref.At, ref.Signature = "refund_due", time.Now().Unix(), ""
		ref.ReceiptID = "r_" + hex.EncodeToString(mustRand16())
		ref.Signature = hex.EncodeToString(ed25519.Sign(g.payQuotes.priv, payReceiptCanonical(ref)))
		if err := g.pay.ledger.append(ref); err != nil {
			log.Printf("pay ledger write FAILED refund_due quote=%s tx=%s: %v", ref.QuoteID, ref.Transaction, err)
		}
		log.Printf("pay refund_due key=%s quote=%s tx=%s (job failed before answering)", k.ID, ref.QuoteID, ref.Transaction)
	}
	return false, nil, after
}

// paySettle checks one x402 PAYMENT-SIGNATURE whose echoed quote must be bound to jobHash and this key, has the
// facilitator verify and settle it (upfront), signs and stores the "settled" receipt and sets the PAYMENT-RESPONSE
// and X-P2P-Pay-Receipt headers. refuse answers a refusal (402 with a fresh quote for the same thing). Used by paid
// chat jobs (payGate) and prepaid session deposits (pay_session.go).
func (g *Gateway) paySettle(parent context.Context, w http.ResponseWriter, k *APIKey, sigs []string, jobHash string,
	refuse func(reason string) *apiErr) (PayReceipt, bool, *apiErr) {
	// SECURITY: exactly one, bounded, strict payment header (CWE-20, CWE-400).
	if len(sigs) != 1 || len(sigs[0]) > payMaxSignatureB64 {
		return PayReceipt{}, true, newErr(400, "one PAYMENT-SIGNATURE header of at most 16 KiB", "invalid_request")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sigs[0]))
	if err != nil {
		return PayReceipt{}, true, newErr(400, "PAYMENT-SIGNATURE must be base64 JSON", "invalid_request")
	}
	var pp paymentPayload
	if err := json.Unmarshal(raw, &pp); err != nil || pp.X402Version != 2 || len(pp.Payload) == 0 {
		return PayReceipt{}, true, newErr(400, "PAYMENT-SIGNATURE is not an x402 v2 payment payload", "invalid_request")
	}
	var ext struct {
		Info PayQuote `json:"info"`
	}
	if err := json.Unmarshal(pp.Extensions[payQuoteExtension], &ext); err != nil {
		return PayReceipt{}, true, refuse("quote_missing")
	}
	q := ext.Info
	now := time.Now()
	// SECURITY: our own signature, unexpired, this key, this exact job, an option the quote offered (CWE-347/294/639).
	if msg := verifyPayQuote(q, g.payQuotes.pub, now); msg != "" {
		return PayReceipt{}, true, refuse("quote_invalid")
	}
	if q.KeyID != k.ID || q.JobHash != jobHash {
		return PayReceipt{}, true, refuse("quote_other_job")
	}
	var chosen *PayQuoteAccept
	for i := range q.Accepts {
		if sameAccept(pp.Accepted, q.Accepts[i]) {
			chosen = &q.Accepts[i]
			break
		}
	}
	if chosen == nil {
		return PayReceipt{}, true, refuse("option_not_offered")
	}
	// SECURITY: a payment that cannot be recorded is not taken (CWE-636, NIST AU-9). Asked before the quote is used and
	// before the facilitator is called, so nothing is charged and the same quote still works later.
	if err := g.pay.ledger.ready(0); err != nil {
		log.Printf("pay refused key=%s quote=%s: %v", k.ID, q.QuoteID, err)
		return PayReceipt{}, true, newErr(503, "payments cannot be recorded right now; nothing was charged", "pay_ledger_unavailable")
	}
	// SECURITY: take the quote before calling the facilitator so two parallel requests can't both use it (CWE-294).
	if !g.payQuotes.takeQuote(q.QuoteID, now) {
		return PayReceipt{}, true, refuse("quote_used_or_expired")
	}
	ctx, cancel := context.WithTimeout(parent, payFacilitatorTO)
	va, _, err := g.pay.fac.call(ctx, "/verify", raw, *chosen)
	cancel()
	if err != nil {
		log.Printf("pay verify failed key=%s quote=%s: %v", k.ID, q.QuoteID, err)
		g.payQuotes.giveBack(q)
		return PayReceipt{}, true, newErr(502, "payment check is unavailable; nothing was charged", "pay_facilitator")
	}
	if !va.IsValid {
		log.Printf("pay verify refused key=%s quote=%s reason=%s", k.ID, q.QuoteID, safeReason(va.InvalidReason))
		return PayReceipt{}, true, refuse(safeReason(va.InvalidReason))
	}
	// From here on money moves, and the receipt must follow it into the ledger. The stop waits for this part and begins
	// no new one, and the disk may have filled up during the check above.
	if !g.paying.enter() {
		log.Printf("pay refused key=%s quote=%s: %v", k.ID, q.QuoteID, errPayLedgerClosed)
		g.payQuotes.giveBack(q)
		return PayReceipt{}, true, newErr(503, "the gateway is stopping; nothing was charged", "pay_ledger_unavailable")
	}
	defer g.paying.leave()
	if err := g.pay.ledger.ready(g.paying.running()); err != nil { // room for everybody who is being charged now
		log.Printf("pay refused key=%s quote=%s: %v", k.ID, q.QuoteID, err)
		g.payQuotes.giveBack(q)
		return PayReceipt{}, true, newErr(503, "payments cannot be recorded right now; nothing was charged", "pay_ledger_unavailable")
	}
	log.Printf("pay settling key=%s quote=%s", k.ID, q.QuoteID) // NIST AU-10: known even if the program is killed now
	// SECURITY: neither a client that goes away nor the gateway's stop ends the charge. The facilitator may have carried
	// it out already, and then nobody would learn of it (CWE-636).
	ctx, cancel = context.WithTimeout(context.WithoutCancel(parent), payFacilitatorTO)
	defer cancel()
	sa, settleRaw, err := g.pay.fac.call(ctx, "/settle", raw, *chosen)
	if err != nil {
		// SECURITY-WARNING: the settle may or may not have reached the chain; the operator reconciles from the log.
		log.Printf("pay settle unknown key=%s quote=%s: %v", k.ID, q.QuoteID, err)
		return PayReceipt{}, true, newErr(502, "payment settlement state unknown; quote "+q.QuoteID+" is logged for the operator", "pay_settle_unknown")
	}
	if !sa.Success || !payTxRe.MatchString(strings.TrimPrefix(sa.Transaction, "0x")) {
		reason := safeReason(sa.ErrorReason)
		log.Printf("pay settle refused key=%s quote=%s reason=%s", k.ID, q.QuoteID, reason)
		if reason == "settlement_pending" {
			return PayReceipt{}, true, newErr(502, "payment pending on chain; quote "+q.QuoteID+" is logged for the operator", "pay_settle_pending")
		}
		return PayReceipt{}, true, refuse(reason)
	}
	payer := sa.Payer
	if !payPayerRe.MatchString(payer) {
		payer = "unknown"
	}
	var rid [16]byte
	copy(rid[:], mustRand16())
	rec := PayReceipt{
		ReceiptID: "r_" + hex.EncodeToString(rid[:]), Status: "settled", QuoteID: q.QuoteID, GatewayID: g.payQuotes.gatewayID,
		KeyID: k.ID, Model: q.Model, PriceMicro: q.PriceMicroUSD, FeeMicro: q.FeeMicroUSD, Network: chosen.Network,
		Asset: chosen.Asset, Amount: chosen.Amount, PayTo: chosen.PayTo, Payer: payer, Transaction: sa.Transaction, At: now.Unix(),
	}
	rec.Signature = hex.EncodeToString(ed25519.Sign(g.payQuotes.priv, payReceiptCanonical(rec)))
	if err := g.pay.ledger.append(rec); err != nil {
		// SECURITY-WARNING: the person has paid, so the job still runs; the receipt is in the log for the operator.
		log.Printf("pay ledger write FAILED receipt=%s quote=%s tx=%s: %v", rec.ReceiptID, rec.QuoteID, rec.Transaction, err)
	}
	log.Printf("pay settled key=%s quote=%s receipt=%s network=%s amount=%s tx=%s", k.ID, q.QuoteID, rec.ReceiptID,
		rec.Network, rec.Amount, rec.Transaction)
	recJSON, _ := json.Marshal(rec)
	w.Header().Set(payHeaderResponse, base64.StdEncoding.EncodeToString(settleRaw))
	w.Header().Set(payHeaderReceipt, base64.StdEncoding.EncodeToString(recJSON))
	return rec, false, nil
}

// mustRand16 returns 16 random bytes from crypto/rand; a failing random source stops the process (it would
// otherwise produce guessable ids, CWE-338).
func mustRand16() []byte {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand failed")
	}
	return b
}

// payReceiptsRoute serves GET /v1/p2p/pay/receipts (own receipts; admins all).
func (g *Gateway) payReceiptsRoute(w http.ResponseWriter, r *http.Request, ip string) (bool, *apiErr) {
	if r.URL.Path != "/v1/p2p/pay/receipts" {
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
	// SECURITY: a key sees only its own receipts (CWE-639); admins see all (NIST AU-6 review).
	list := g.pay.ledger.list(k.ID, k.Role == "admin", payReceiptListLimit)
	return true, ok(w, map[string]any{"object": "list", "data": list, "gateway_pubkey": hex.EncodeToString(g.payQuotes.pub)})
}
