package gateway

// pay_stop_test.go — tests for payments at an awkward moment (pay_settle.go paySettle and ready, server.go
// endRequests): the gateway stops, the client goes away, the job panics, or the disk is full while money moves. Whoever
// has been charged has a signed record in the ledger file, and whoever cannot get one is not charged (CWE-636, NIST
// AU-10).

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// payingEnv is a paidEnv with one node, whose requests arrive at the gateway's own server, because only for that one
// does the stop wait. The server of paidEnv answers as well, also while the gateway stops: late takes requests there.
type payingEnv struct {
	*env
	late   *env
	fac    *fakeFacilitator
	node   *mockNode
	key    string
	body   Map
	ledger string
}

func newPayingEnv(t *testing.T) *payingEnv {
	t.Helper()
	return startPayingEnv(t, "http", func(*Config) {})
}

// startPayingEnv is newPayingEnv with other settings; scheme is https when they have a certificate.
func startPayingEnv(t *testing.T, scheme string, set func(*Config)) *payingEnv {
	t.Helper()
	late, fac, ledger := paidEnv(t)
	late.gw.stopGrace = 50 * time.Millisecond
	set(&late.gw.Cfg) // before Serve, which reads them
	ln, _ := serveLocal(t, late.gw)
	own := *late
	own.srv = &httptest.Server{URL: scheme + "://" + ln.Addr().String()}
	return &payingEnv{env: &own, late: late, fac: fac, node: late.addNode("n1", 24, nil), key: late.userKey(-1),
		body: chat("hello there", Map{"max_tokens": 5}), ledger: ledger}
}

// quote asks for the price of the job.
func (p *payingEnv) quote(t *testing.T) PayQuote {
	t.Helper()
	return challenge(t, p.call("POST", "/v1/chat/completions", p.key, p.body, "X-P2P-Pay", "paid"))
}

// pay sends the job with the payment for q.
func (p *payingEnv) pay(q PayQuote) <-chan resp {
	return p.chatAsync(p.key, p.body, "X-P2P-Pay", "paid", "PAYMENT-SIGNATURE", paymentHeader(q, 0))
}

// payAndLeave is pay by a client that goes away as soon as gone is closed. It returns when the client has left.
func (p *payingEnv) payAndLeave(client *http.Client, q PayQuote, gone <-chan struct{}) {
	body, _ := json.Marshal(p.body)
	ctx, leave := context.WithCancel(context.Background())
	defer leave()
	req, _ := http.NewRequestWithContext(ctx, "POST", p.srv.URL+"/v1/chat/completions", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+p.key)
	req.Header.Set("X-P2P-Pay", "paid")
	req.Header.Set("PAYMENT-SIGNATURE", paymentHeader(q, 0))
	left := make(chan struct{})
	go func() {
		defer close(left)
		if r, err := client.Do(req); err == nil {
			r.Body.Close()
		}
	}()
	<-gone
	leave()
	<-left
}

func (p *payingEnv) called(path string) int {
	p.fac.mu.Lock()
	defer p.fac.mu.Unlock()
	n := 0
	for _, c := range p.fac.calls {
		if c == path {
			n++
		}
	}
	return n
}

// recorded reads the ledger file as the next start does and returns the states of the records about q, oldest first.
func (p *payingEnv) recorded(t *testing.T, q PayQuote) string {
	t.Helper()
	l, err := openPayLedger(p.ledger, p.gw.payQuotes.pub)
	if err != nil {
		t.Fatalf("the ledger file after the test: %v", err)
	}
	defer l.close()
	states := []string{}
	for _, r := range l.list("", true, 100) { // newest first
		if r.QuoteID == q.QuoteID {
			states = append([]string{r.Status}, states...)
		}
	}
	return strings.Join(states, " ")
}

// stopped runs the stop of the gateway in the background.
func (p *payingEnv) stopped() <-chan struct{} {
	done := make(chan struct{})
	go func() { p.gw.Close(); close(done) }()
	<-p.gw.stop
	return done
}

func TestStopWaitsForAPaymentInProgress(t *testing.T) {
	p := newPayingEnv(t)
	settling, answer := make(chan struct{}, 2), make(chan struct{})
	release := sync.OnceFunc(func() { close(answer) })
	defer release()
	p.fac.onSettle = func(context.Context) { settling <- struct{}{}; <-answer }
	q, q2 := p.quote(t), p.quote(t)
	first := p.pay(q)
	<-settling
	done := p.stopped()
	// Somebody who pays now is refused before the charge.
	r := p.late.call("POST", "/v1/chat/completions", p.key, p.body, "X-P2P-Pay", "paid", "PAYMENT-SIGNATURE", paymentHeader(q2, 0))
	if r.status != 503 || !strings.Contains(r.text, "nothing was charged") {
		t.Fatalf("a payment during the stop: %d %s", r.status, r.text)
	}
	select {
	case <-done:
		t.Fatal("the stop did not wait for a payment that had begun")
	case <-time.After(4 * p.gw.stopGrace):
	}
	release()
	if r := within(t, first, func() {}, "the answer to the last payment"); r.status != 200 {
		t.Fatalf("the last payment: %d %s", r.status, r.text)
	}
	<-done
	if got := p.recorded(t, q); got != "settled" {
		t.Fatalf("records of the last payment: %q", got)
	}
	if n := p.called("/settle"); n != 1 || p.recorded(t, q2) != "" {
		t.Fatalf("%d charges, records of the refused payment: %q", n, p.recorded(t, q2))
	}
}

func TestStopRecordsTheRefundOfACutOffJob(t *testing.T) {
	p := newPayingEnv(t)
	release := sync.OnceFunc(p.node.hold())
	defer release()
	q := p.quote(t)
	job := p.pay(q)
	<-p.node.arrived // paid, and running on a node that does not finish in time
	<-p.stopped()
	if r := within(t, job, release, "the end of the job"); r.status == 200 {
		t.Fatalf("the job was answered: %s", r.text)
	}
	if got := p.recorded(t, q); got != "settled refund_due" {
		t.Fatalf("records of a paid job that the stop cut off: %q", got)
	}
}

func TestClientThatLeavesDuringTheChargeHasAReceipt(t *testing.T) {
	p := newPayingEnv(t)
	settling, seen := make(chan struct{}), make(chan error, 1)
	p.fac.onSettle = func(ctx context.Context) {
		close(settling)
		select { // the charge must go on after the client has left; half a second is plenty to notice that it does not
		case <-ctx.Done():
			seen <- ctx.Err()
		case <-time.After(500 * time.Millisecond):
			seen <- nil
		}
	}
	q := p.quote(t)
	p.payAndLeave(http.DefaultClient, q, settling)
	if err := <-seen; err != nil {
		t.Fatalf("the charge was cancelled with the client: %v", err)
	}
	waitFor(t, func() bool { return p.gw.requests.running() == 0 }, "the end of the request")
	if got := p.recorded(t, q); !strings.HasPrefix(got, "settled") {
		t.Fatalf("records of a client that left: %q", got)
	}
}

// TestStopWaitsForAChargeWhoseHTTP2ClientHasLeft: over HTTP/2 a request does not count any more for the server when its
// client has left, although it still runs. The stop used to end at once then: charged, and nothing in the ledger.
func TestStopWaitsForAChargeWhoseHTTP2ClientHasLeft(t *testing.T) {
	p := startPayingEnv(t, "https", func(c *Config) { c.TLSCert, c.TLSKey = testCertFile, testKeyFile })
	pem, err := os.ReadFile(testCertFile)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(pem)
	h2 := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS12}, ForceAttemptHTTP2: true}
	defer h2.CloseIdleConnections()
	client := &http.Client{Transport: h2}
	if r, err := client.Get(p.srv.URL + "/health"); err != nil || r.ProtoMajor != 2 {
		t.Fatalf("this test needs HTTP/2: %+v %v", r, err)
	} else {
		r.Body.Close()
	}
	settling, answer := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(answer) })
	defer release()
	p.fac.onSettle = func(context.Context) { close(settling); <-answer }
	q := challenge(t, p.late.call("POST", "/v1/chat/completions", p.key, p.body, "X-P2P-Pay", "paid"))
	p.payAndLeave(client, q, settling)
	done := p.stopped()
	select {
	case <-done:
		t.Fatal("the stop did not wait for the charge")
	case <-time.After(10 * p.gw.stopGrace):
	}
	release()
	<-done
	if got := p.recorded(t, q); got != "settled refund_due" {
		t.Fatalf("records of a client that left before the stop: %q", got)
	}
}

// TestPanicAfterThePaymentIsRecorded: whatever goes wrong in the job, a paid one that ends without an answer has its
// refund in the ledger.
func TestPanicAfterThePaymentIsRecorded(t *testing.T) {
	p := newPayingEnv(t)
	var once sync.Once
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.gw.Handler().ServeHTTP(panicWriter{w, &once}, r)
	}))
	defer p.srv.Close()
	q := p.quote(t)
	if r := <-p.pay(q); !strings.Contains(r.text, "internal error") {
		t.Fatalf("the test did not disturb the answer: %d %s", r.status, r.text)
	}
	if got := p.recorded(t, q); got != "settled refund_due" {
		t.Fatalf("records of a job that panicked: %q", got)
	}
}

// panicWriter panics once, when the answer of a paid job begins.
type panicWriter struct {
	http.ResponseWriter
	once *sync.Once
}

func (w panicWriter) Write(b []byte) (int, error) {
	if w.Header().Get(payHeaderReceipt) != "" {
		w.once.Do(func() { panic("in the middle of the answer") })
	}
	return w.ResponseWriter.Write(b)
}

// TestFullDiskChargesNobody: only the write of a record used to show that the disk is full, and by then somebody had
// been charged. A handle that may not write plays the full disk.
func TestFullDiskChargesNobody(t *testing.T) {
	p := newPayingEnv(t)
	l := p.gw.pay.ledger
	full, err := os.Open(p.ledger)
	if err != nil {
		t.Fatal(err)
	}
	defer full.Close()
	disk := func(f *os.File) (old *os.File) {
		l.mu.Lock()
		defer l.mu.Unlock()
		old, l.f = l.f, f
		return old
	}
	if r := <-p.pay(p.quote(t)); r.status != 200 {
		t.Fatalf("with room: %d %s", r.status, r.text)
	}
	before := readText(t, p.ledger)

	good := disk(full)
	defer disk(good) // the stop closes the ledger's own file
	q := p.quote(t)
	for range 2 { // the quote is not used up either, so the same payment can be sent again
		if r := <-p.pay(q); r.status != 503 || !strings.Contains(r.text, "nothing was charged") {
			t.Fatalf("a payment on a full disk: %d %s", r.status, r.text)
		}
	}
	if n := p.called("/settle"); n != 1 {
		t.Fatalf("%d charges, one was before the disk was full", n)
	}
	disk(good)
	if got := readText(t, p.ledger); got != before {
		t.Fatalf("the file changed on the full disk: %q", got)
	}
	// With room again payments go on, without a restart, and the refused quote is still good.
	if r := <-p.pay(q); r.status != 200 || p.recorded(t, q) != "settled" {
		t.Fatalf("with room again: %d %s, records %q", r.status, r.text, p.recorded(t, q))
	}
	if got := readText(t, p.ledger); !strings.HasPrefix(got, before) || strings.Contains(got, " \n") || strings.Contains(got, "\n\n") {
		t.Fatalf("the test line for the free space is still in the file: %q", got)
	}
}

// A payment service that does not answer the check has charged nobody, so the same payment may be sent again.
func TestPaymentMayBeSentAgainWhenTheCheckFails(t *testing.T) {
	p := newPayingEnv(t)
	q := p.quote(t)
	url := p.gw.pay.fac.base
	p.gw.pay.fac.base = "http://127.0.0.1:1"
	if r := <-p.pay(q); r.status != 502 || !strings.Contains(r.text, "nothing was charged") {
		t.Fatalf("without the payment service: %d %s", r.status, r.text)
	}
	p.gw.pay.fac.base = url
	if r := <-p.pay(q); r.status != 200 || p.recorded(t, q) != "settled" {
		t.Fatalf("with the payment service: %d %s, records %q", r.status, r.text, p.recorded(t, q))
	}
	if r := <-p.pay(q); r.status != 402 || p.called("/settle") != 1 {
		t.Fatalf("the same payment after its job: %d %s, %d charges", r.status, r.text, p.called("/settle"))
	}
}
