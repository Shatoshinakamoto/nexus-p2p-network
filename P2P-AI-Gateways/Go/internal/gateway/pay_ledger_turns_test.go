package gateway

// pay_ledger_turns_test.go — tests for two gateways on one payment ledger (pay_settle.go begin and current): the old one
// still finishes its last payments when the new one has started. Each reads what the other has added before it checks a
// balance, charges anybody or writes, so no record is lost, no balance is spent twice, and the next start accepts the
// file (CWE-362, NIST AU-9, AU-10). A file that somebody has damaged stops both (CWE-636).

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/filelock"
)

// ledgers opens the same file n times, as n gateways with the same pay key do.
func ledgers(t *testing.T, n int) (path string, priv ed25519.PrivateKey, open []*payLedger) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	path = filepath.Join(t.TempDir(), "pay-ledger.jsonl")
	for range n {
		l, err := openPayLedger(path, pub)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.close() })
		open = append(open, l)
	}
	return path, priv, open
}

// receiptOf returns a signed receipt with the given id.
func receiptOf(priv ed25519.PrivateKey, id string) PayReceipt {
	r := PayReceipt{ReceiptID: id, Status: "settled", QuoteID: "q_" + id, GatewayID: "gw", KeyID: "k", Model: "m",
		PriceMicro: 20000, Network: "eip155:8453", Asset: "usdc", Amount: "20000", PayTo: "to", Payer: "from",
		Transaction: "0x" + strings.Repeat("ab", 32), At: time.Now().Unix()}
	r.Signature = hex.EncodeToString(ed25519.Sign(priv, payReceiptCanonical(r)))
	return r
}

func TestTwoGatewaysShareOneLedger(t *testing.T) {
	path, priv, open := ledgers(t, 2)
	older, newer := open[0], open[1]
	sign := func(r PaySessionRec) string { return hex.EncodeToString(ed25519.Sign(priv, paySessionCanonical(r))) }
	step := func(l *payLedger, r PaySessionRec) (PaySessionRec, error) {
		return l.appendSession(func(*payLedger) (PaySessionRec, error) { return r, nil }, sign)
	}
	// The old gateway takes a deposit and two jobs of it after the new one has read the file.
	now := time.Now()
	deposit := receiptOf(priv, "r_"+strings.Repeat("de", 16))
	sid := "ps_" + strings.Repeat("ab", 16)
	opened := newSessionRec(paySessOpen, sid, "k", now)
	opened.ReceiptID, opened.MicroUSD, opened.ExpiresAt = deposit.ReceiptID, 20000, now.Add(time.Hour).Unix()
	draw := func(micro uint64) PaySessionRec {
		d := newSessionRec(paySessDraw, sid, "k", now)
		d.Model, d.MicroUSD = "m", micro
		return d
	}
	if err := older.append(deposit); err != nil {
		t.Fatal(err)
	}
	if _, err := step(older, opened); err != nil {
		t.Fatal(err)
	}
	first, err := step(older, draw(15000))
	if err != nil {
		t.Fatal(err)
	}
	// The new one can record payments although the file has grown, and it knows the balance.
	if err := newer.ready(1); err != nil {
		t.Fatalf("the new gateway takes no payments: %v", err)
	}
	if _, err := step(newer, draw(6000)); !errors.Is(err, errSessionExhausted) {
		t.Fatalf("6000 of the remaining 5000: %v", err)
	}
	if err := newer.append(receiptOf(priv, "r_newer")); err != nil {
		t.Fatal(err)
	}
	// The last job of the old one fails and gets its draw back, behind the record of the new one.
	back := newSessionRec(paySessReturn, sid, "k", now)
	back.DrawID, back.MicroUSD = first.RecordID, 15000
	if _, err := step(older, back); err != nil {
		t.Fatal(err)
	}
	older.close()
	// Closing the session pays back everything. With the old balance the next start would refuse the file.
	end := newSessionRec(paySessClose, sid, "k", now)
	end.MicroUSD = 20000
	if _, err := step(newer, end); err != nil {
		t.Fatalf("the whole deposit is left: %v", err)
	}
	again, err := openPayLedger(path, newer.pub)
	if err != nil {
		t.Fatalf("the next start: %v", err)
	}
	defer again.close()
	if got := again.list("", true, 10); len(got) != 2 || !again.sessions[sid].closed || again.sessions[sid].refund != 20000 {
		t.Fatalf("after the next start: %d receipts, session %+v", len(got), again.sessions[sid])
	}
}

// Both write, look for free space and read at the same time (run with -race): every record is in the file once, and
// both know all of them.
func TestGatewaysOnOneLedgerTakeTurns(t *testing.T) {
	path, priv, open := ledgers(t, 3)
	const each = 25
	var wg sync.WaitGroup
	for i, l := range open {
		// Three writers without a pause, far more than gateways do: the lock has no queue, so on a slow disk one of them
		// can lose the draw for longer than the usual 5 seconds (Windows CI, 2026-12-26). This test is about the records;
		// TestLedgerWithoutItsTurn checks the limit of the wait.
		l.patience = time.Minute
		wg.Go(func() {
			for n := range each {
				if err := l.ready(2); err != nil {
					t.Errorf("gateway %d, room: %v", i, err)
				}
				if err := l.append(receiptOf(priv, fmt.Sprintf("r_%d_%d", i, n))); err != nil {
					t.Errorf("gateway %d, record %d: %v", i, n, err)
				}
			}
		})
	}
	wg.Wait()
	again, err := openPayLedger(path, open[0].pub)
	if err != nil {
		t.Fatalf("the next start: %v", err)
	}
	defer again.close()
	for i, l := range append(open, again) {
		if err := l.ready(0); err != nil {
			t.Fatal(err)
		}
		ids := map[string]bool{}
		for _, r := range l.list("", true, 1000) {
			ids[r.ReceiptID] = true
		}
		if len(ids) != each*len(open) || len(l.ring) != len(ids) {
			t.Errorf("ledger %d knows %d records, %d of them different, want %d", i, len(l.ring), len(ids), each*len(open))
		}
	}
	if text := readText(t, path); strings.Contains(text, "  ") || strings.Contains(text, "\n\n") {
		t.Fatal("test lines for free space are still in the file")
	}
}

// TestLedgerStopsWhenTheFileIsNotSound: what somebody has added must verify like at the start.
func TestLedgerStopsWhenTheFileIsNotSound(t *testing.T) {
	_, foreign, _ := ed25519.GenerateKey(nil)
	for name, damage := range map[string]func(good string) string{
		"a record with another key": func(s string) string {
			line, _ := json.Marshal(receiptOf(foreign, "r_foreign"))
			return s + string(line) + "\n"
		},
		"no record at all":        func(s string) string { return s + "hello\n" },
		"a line without its end":  func(s string) string { return s + s[:20] },
		"a line that is too long": func(s string) string { return s + strings.Repeat(" ", payLedgerLineLimit) + "\n" },
		"a shorter file":          func(s string) string { return s[:20] },
	} {
		t.Run(name, func(t *testing.T) {
			path, priv, open := ledgers(t, 1)
			l := open[0]
			if err := l.append(receiptOf(priv, "r_1")); err != nil {
				t.Fatal(err)
			}
			good := readText(t, path)
			bad := damage(good)
			if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := l.ready(1); err == nil {
				t.Fatal("a payment would be taken")
			}
			if err := l.append(receiptOf(priv, "r_2")); err == nil {
				t.Fatal("a record was added")
			}
			if got := readText(t, path); got != bad {
				t.Fatalf("the damaged file was changed to %q", got)
			}
			if again, err := openPayLedger(path, l.pub); err == nil {
				again.close()
				t.Fatal("the next start accepts the file")
			}
		})
	}
}

// A gateway that is killed while it looks for free space leaves blank lines behind. Nobody has to repair the file.
func TestLedgerSkipsBlankLines(t *testing.T) {
	for _, rest := range []string{strings.Repeat(" ", payLedgerRoom-1) + "\n", strings.Repeat(" ", 100), "\n\n"} {
		path, priv, open := ledgers(t, 1)
		if err := open[0].append(receiptOf(priv, "r_1")); err != nil {
			t.Fatal(err)
		}
		open[0].close()
		if err := os.WriteFile(path, []byte(readText(t, path)+rest), 0o600); err != nil {
			t.Fatal(err)
		}
		l, err := openPayLedger(path, open[0].pub)
		if err != nil {
			t.Fatalf("%d bytes left behind: %v", len(rest), err)
		}
		if err := errors.Join(l.ready(1), l.append(receiptOf(priv, "r_2"))); err != nil {
			t.Fatalf("%d bytes left behind: %v", len(rest), err)
		}
		l.close()
		again, err := openPayLedger(path, l.pub)
		if err != nil || len(again.list("", true, 10)) != 2 {
			t.Fatalf("%d bytes left behind, the next start: %v", len(rest), err)
		}
		again.close()
	}
}

// Somebody who keeps the lock for ever stops new payments, but not the record of a charge that has been made.
func TestLedgerWithoutItsTurn(t *testing.T) {
	path, priv, open := ledgers(t, 1)
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, ok := filelock.Lock(f, 0); !ok {
		t.Fatal("no lock")
	}
	l := open[0]
	l.patience = 20 * time.Millisecond
	if err := l.ready(1); !errors.Is(err, errPayLedgerBusy) {
		t.Fatalf("a payment while the file is locked: %v", err)
	}
	if err := l.append(receiptOf(priv, "r_charged")); err != nil {
		t.Fatalf("the record of a charge while the file is locked: %v", err)
	}
	f.Close()
	if err := l.ready(1); err != nil {
		t.Fatalf("after that: %v", err)
	}
}
