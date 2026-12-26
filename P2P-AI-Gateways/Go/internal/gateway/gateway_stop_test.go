// gateway_stop_test.go -- what the gateway's stop waits for and leaves behind (Gateway.Close, server.go): every record
// that changed after the last maintenance tick is on disk, the last requests are answered, also by attached nodes, and
// a client that does not read or send holds up neither the stop nor the benchmark queue (CWE-400). Payments at a stop
// are in pay_ledger_close_test.go. How the program waits for the stop is tested in gatewayrun/run_test.go.
package gateway

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestCloseSavesCreditsAndReputation: the stop used to leave out these two files, so the work and the strikes of up to
// one maintenance interval were lost at every restart.
func TestCloseSavesCreditsAndReputation(t *testing.T) {
	dir := t.TempDir()
	credits, rep := filepath.Join(dir, "credits.json"), filepath.Join(dir, "reputation.json")
	ae := creditsEnv(t, func(c *Config) { c.CreditsFile, c.ReputationFile = credits, rep })
	publicNode(t, ae.gw.Reg, "worker")
	ae.gw.credits.served("contributor", "other-node", 10)
	if !ae.gw.Reg.Strike("worker", 1, "digest_mismatch", true) {
		t.Fatal("the strike was not applied")
	}
	ae.gw.Close()
	l, _ := ledgerAt(1, credits)
	if err := l.load(); err != nil || l.view("contributor")["earned"] != int64(10) {
		t.Fatalf("credits after the stop: %v %v", err, l.view("contributor"))
	}
	r, _ := repRegistry(t)
	r.repCfg.File = rep
	if err := r.LoadReputation(); err != nil {
		t.Fatal(err)
	}
	eq(t, r.State(publicNode(t, r, "worker")), StateQuarantined, "the strike after the stop")
}

// TestCloseSavesTheUseOfTheLastRequest: a request that ends during the stop is answered, and its tokens are in the
// state file that the next start reads.
func TestCloseSavesTheUseOfTheLastRequest(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state.json")
	e := setup(t, func(c *Config) { c.StateFile = state })
	node := e.addNode("n1", 24, nil)
	key := e.userKey(1000)
	release := node.hold()
	var once sync.Once
	unblock := func() { once.Do(release) }
	t.Cleanup(unblock)
	ln, served := serveLocal(t, e.gw)
	e.srv.URL = "http://" + ln.Addr().String() // the gateway's own server, whose requests the stop waits for

	last := e.chatAsync(key, chat("one more", nil))
	<-node.arrived
	closed := make(chan struct{})
	go func() { e.gw.Close(); close(closed) }()
	<-e.gw.stop
	unblock()
	eq(t, within(t, last, unblock, "the last request").status, 200, "the last request during the stop")
	<-closed
	if err := <-served; err != http.ErrServerClosed {
		t.Fatalf("serve: %v", err)
	}
	again := setup(t, func(c *Config) { c.StateFile = state })
	if u := again.call("GET", "/v1/usage", key, nil); u.status != 200 || u.json["prompt_tokens"] == 0.0 {
		t.Fatalf("the use after a restart: %d %s", u.status, u.text)
	}
}

// TestStopLetsAttachedNodesAnswer: the answer of a node behind NAT arrives over the node listener. That one used to
// close first, so the last requests to such nodes could only fail, and the stop waited for them in vain.
func TestStopLetsAttachedNodesAnswer(t *testing.T) {
	ae := setupAttach(t, nil)
	nodes, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = ae.gw.ServeNodeAttach(nodes) }()
	ln, _ := serveLocal(t, ae.gw)
	ae.srv.URL = "http://" + ln.Addr().String()

	arrived, release := make(chan struct{}), make(chan struct{})
	f := newFakeNode(t, ae)
	f.url = "http://" + nodes.Addr().String()
	f.onRun = func(Map) []Map {
		close(arrived)
		<-release
		return []Map{{"type": "token", "token": "in time"}, {"type": "completed", "tokens": 1}}
	}
	f.attach(enroll)
	f.run()
	t.Cleanup(f.shutdown)
	last := ae.chatAsync(ae.userKey(1000), chat("one more", nil))
	<-arrived
	closed := make(chan struct{})
	go func() { ae.gw.Close(); close(closed) }()
	<-ae.gw.stop
	for { // until the listener of the API is closed: from here on the stop only waits
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			break
		}
		_ = c.Close()
	}
	close(release)
	if r := within(t, last, func() {}, "the last answer"); r.status != 200 || !strings.Contains(r.text, "in time") {
		t.Fatalf("the last request during the stop: %d %s", r.status, r.text)
	}
	<-closed
}

// TestSlowClientsHoldNeitherTheQueueNorTheStop: one client asks for its jobs and reads nothing, others announce a body
// and send only the first byte. Each of them used to keep the lock of the benchmark queue for as long as it liked:
// nobody else got an answer, and the stop never ended.
func TestSlowClientsHoldNeitherTheQueueNorTheStop(t *testing.T) {
	for name, request := range map[string]string{
		"reads nothing":    "GET /v1/bench/jobs HTTP/1.1\r\nHost: gw\r\nAuthorization: Bearer %s\r\n\r\n",
		"claims for ever":  "POST /v1/bench/claim HTTP/1.1\r\nHost: gw\r\nAuthorization: Bearer %s\r\nContent-Length: 100\r\n\r\n{",
		"uploads for ever": "POST /v1/bench/leases/submit HTTP/1.1\r\nHost: gw\r\nAuthorization: Bearer %s\r\nContent-Length: 100\r\n\r\n{",
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t, func(c *Config) {
				benchOnCfg(c)
				c.KeyRateRPS, c.KeyRateBurst = 1000, 1000
			})
			ln, _ := serveLocal(t, e.gw)
			e.srv.URL = "http://" + ln.Addr().String()
			key := e.userKey(-1)
			for i := range 20 { // together an answer that is larger than the buffers of the server
				benchSubmit(t, e, key, fmt.Sprintf("suite-%d", i), 1)
			}

			// A pipe has no buffer: a write waits until the other side reads, on every system alike.
			slow, server := net.Pipe()
			defer slow.Close()
			only := make(oneConn, 1)
			only <- server
			close(only)
			e.gw.mu.Lock()
			srv := e.gw.srv
			e.gw.mu.Unlock()
			go func() { _ = srv.Serve(only) }()
			if _, err := fmt.Fprintf(slow, request, key); err != nil {
				t.Fatal(err)
			}
			waitFor(t, func() bool { return e.gw.requests.running() > 0 }, "the slow request has begun")
			if e.gw.requests.wait(100*time.Millisecond) == 0 {
				t.Fatal("the slow request has ended, so this test shows nothing")
			}

			other := make(chan resp, 1)
			go func() {
				req, _ := http.NewRequest("GET", e.srv.URL+"/v1/bench/queue", nil)
				req.Header.Set("Authorization", "Bearer "+key)
				r, err := http.DefaultClient.Do(req)
				if err != nil {
					other <- resp{status: -1, text: err.Error()}
					return
				}
				defer r.Body.Close()
				b, _ := io.ReadAll(r.Body)
				other <- resp{status: r.StatusCode, text: string(b)}
			}()
			if r := within(t, other, func() { slow.Close() }, "another client of the queue"); r.status != 200 {
				t.Fatalf("another client of the queue: %d %s", r.status, r.text)
			}

			e.gw.stopGrace = 50 * time.Millisecond
			closed := make(chan struct{})
			go func() { e.gw.Close(); close(closed) }()
			select {
			case <-closed:
			case <-time.After(15 * time.Second): // more than all limits of the stop together, without a payment
				slow.Close()
				t.Fatal("the stop waits for a client that does nothing")
			}
		})
	}
}

// oneConn is a listener that hands out the connections in the channel and then ends.
type oneConn chan net.Conn

func (l oneConn) Accept() (net.Conn, error) {
	if c, ok := <-l; ok {
		return c, nil
	}
	return nil, io.EOF
}
func (oneConn) Close() error   { return nil }
func (oneConn) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }

// TestServeAfterTheStop: a signal during the start finds no server to shut down yet. The gateway must not serve then.
func TestServeAfterTheStop(t *testing.T) {
	e := setup(t, nil)
	e.gw.Close()
	ln, served := serveLocal(t, e.gw)
	select {
	case err := <-served:
		if err != http.ErrServerClosed {
			t.Fatalf("serve: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a stopped gateway serves")
	}
	if c, err := net.Dial("tcp", ln.Addr().String()); err == nil {
		_ = c.Close()
		t.Fatal("the port is still open")
	}
}

// serveLocal serves gw on a free loopback port; the channel gets the error that Serve returns. The start has ended when it
// returns: Serve still completes the settings, so no request may arrive in another way before that.
func serveLocal(t *testing.T, gw *Gateway) (net.Listener, <-chan error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() { served <- gw.Serve(ln) }()
	waitFor(t, func() bool {
		gw.mu.Lock()
		defer gw.mu.Unlock()
		return gw.srv != nil || len(served) > 0
	}, "the start of the gateway")
	return ln, served
}
