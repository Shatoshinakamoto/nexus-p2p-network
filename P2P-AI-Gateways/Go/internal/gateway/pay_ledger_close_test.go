package gateway

// pay_ledger_close_test.go — tests for the end of the payment ledger (pay_settle.go write, ready and close, server.go
// Close): the file is released when the gateway stops, a late record is refused and not lost, and a payment that could
// not be recorded is refused before anything is charged (CWE-636, NIST AU-9). Close itself may be called more than once
// and at the same time.

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestPayLedgerEndsWithTheGateway(t *testing.T) {
	e, _, ledger := paidEnv(t)
	l := e.gw.pay.ledger
	if open := openHandles(t, filepath.Dir(ledger)); haveProc() && len(open) != 1 {
		t.Fatalf("open while the gateway runs: %v", open)
	}
	e.gw.Close()
	l.close() // again: nothing happens
	if err := l.append(PayReceipt{ReceiptID: "r_late"}); !errors.Is(err, errPayLedgerClosed) || !errors.Is(l.ready(0), errPayLedgerClosed) {
		t.Fatalf("a record after the stop: %v, ready: %v", err, l.ready(0))
	}
	if got := l.list("", true, 10); len(got) != 0 {
		t.Fatalf("a refused record is listed: %+v", got)
	}
	if st, err := os.Stat(ledger); err != nil || st.Size() != 0 {
		t.Fatalf("a refused record is in the file: %v %v", st, err)
	}
	if open := openHandles(t, filepath.Dir(ledger)); len(open) > 0 {
		t.Fatalf("still open after the stop: %v", open)
	}
}

func TestPaymentThatCannotBeRecordedIsNotCharged(t *testing.T) {
	e, fac, ledger := paidEnv(t)
	e.addNode("n1", 24, nil)
	k := e.userKey(-1)
	body := chat("hello there", Map{"max_tokens": 5})
	calls := func() int { fac.mu.Lock(); defer fac.mu.Unlock(); return len(fac.calls) }
	pay := func(q PayQuote) resp {
		return e.call("POST", "/v1/chat/completions", k, body, "X-P2P-Pay", "paid", "PAYMENT-SIGNATURE", paymentHeader(q, 0))
	}
	l := e.gw.pay.ledger
	set := func(err error) { l.mu.Lock(); l.down = err; l.mu.Unlock() }

	q := challenge(t, e.call("POST", "/v1/chat/completions", k, body, "X-P2P-Pay", "paid"))
	set(errTornLine)
	if r := pay(q); r.status != 503 || !strings.Contains(r.text, "nothing was charged") {
		t.Fatalf("payment with a ledger that takes no records: %d %s", r.status, r.text)
	}
	if calls() != 0 {
		t.Fatalf("the payment service was asked %d times", calls())
	}
	// The quote was not used up: once the ledger works again, the same one pays for the job.
	set(nil)
	if r := pay(q); r.status != 200 || calls() != 2 {
		t.Fatalf("after the repair: %d %s, %d calls", r.status, r.text, calls())
	}
	if got := l.list("", true, 10); len(got) != 1 || got[0].QuoteID != q.QuoteID {
		t.Fatalf("receipts: %+v", got)
	}

	// A line that cannot be written in full stops the ledger, and with it the next payment.
	ro, err := os.Open(ledger)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	good := readText(t, ledger)
	if err := os.WriteFile(ledger, []byte(good+strings.Repeat("x", 9000)), 0o600); err != nil {
		t.Fatal(err)
	}
	l.mu.Lock()
	own := l.f
	l.f = ro
	l.mu.Unlock()
	err = l.append(PayReceipt{ReceiptID: "r_torn"})
	l.mu.Lock()
	l.f = own
	l.mu.Unlock()
	if !errors.Is(err, errTornLine) || !errors.Is(l.ready(0), errTornLine) {
		t.Fatalf("torn write: %v, ready: %v", err, l.ready(0))
	}
	q = challenge(t, e.call("POST", "/v1/chat/completions", k, body, "X-P2P-Pay", "paid"))
	if r := pay(q); r.status != 503 || calls() != 2 {
		t.Fatalf("payment after a torn line: %d %s, %d calls", r.status, r.text, calls())
	}
}

func TestCloseMayBeCalledTwiceAtOnce(t *testing.T) {
	for range 20 {
		e := setup(t, nil)
		var wg sync.WaitGroup
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				e.gw.Close() // SECURITY: two stops at once used to be able to close one channel twice (CWE-362)
				select {
				case <-e.gw.stop:
				default:
					t.Error("Close returned before the stop")
				}
			}()
		}
		wg.Wait()
	}
}
