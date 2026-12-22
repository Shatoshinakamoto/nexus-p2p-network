// gateway_stop_test.go -- what the gateway's stop leaves behind (Gateway.Close, server.go): every record that changed
// after the last maintenance tick is on disk. How the program waits for the stop is tested in gatewayrun/run_test.go.
package gateway

import (
	"net"
	"net/http"
	"path/filepath"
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

// serveLocal serves gw on a free loopback port; the channel gets the error that Serve returns.
func serveLocal(t *testing.T, gw *Gateway) (net.Listener, <-chan error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() { served <- gw.Serve(ln) }()
	return ln, served
}
