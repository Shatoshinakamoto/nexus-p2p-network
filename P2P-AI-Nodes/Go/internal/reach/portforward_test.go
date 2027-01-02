package reach

// portforward_test.go: the port-forward service (SHP-N15) end to end on loopback: a tiny HTTP server on the "remote"
// side fetched through a forward (directly, through a relay and through an allow-list relay), every refusal, the
// caps, listing and closing, revocation, the idle timer, the admin socket and hostile input.

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"
)

// pfEnv is one serving agent with its service listener, and what a device needs to reach it directly.
type pfEnv struct {
	srv    *PortForwardServer
	addr   string // the service's loopback listener
	key    ed25519.PrivateKey
	keys   *DialAllowList
	logs   *logSink
	cancel context.CancelFunc
}

// devServer starts the "remote dev server": an HTTP server on loopback that answers with a fixed body.
func devServer(t *testing.T) (port int, url string) {
	t.Helper()
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "hello from the dev server "+r.URL.Path)
	}))
	t.Cleanup(hs.Close)
	return hs.Listener.Addr().(*net.TCPAddr).Port, hs.URL
}

// newPF starts a port-forward server exposing ports to the devices in allowed.
func newPF(t *testing.T, ports []int, allowed []ed25519.PublicKey, mod func(*PortForwardConfig)) *pfEnv {
	t.Helper()
	key, _ := newAllowKey(t)
	keys, err := NewDialAllowList(allowed)
	if err != nil {
		t.Fatal(err)
	}
	logs := &logSink{}
	cfg := PortForwardConfig{Key: key, Ports: ports, Keys: keys, Logf: logs.logf}
	if mod != nil {
		mod(&cfg)
	}
	srv, err := NewPortForwardServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = srv.Serve(ctx, ln) }()
	return &pfEnv{srv: srv, addr: ln.Addr().String(), key: key, keys: keys, logs: logs, cancel: cancel}
}

// direct dials the service listener without a relay (the tunnel would do exactly this on the serving side).
func (e *pfEnv) direct(ctx context.Context) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, "tcp", e.addr)
}

func (e *pfEnv) client(dev ed25519.PrivateKey, port int) *PortForwardClient {
	return &PortForwardClient{Dial: e.direct, Key: dev, ServerKey: e.key.Public().(ed25519.PublicKey), RemotePort: port,
		Timeout: 5 * time.Second}
}

// runForward runs c on a new loopback listener and returns the local address, the forward id (empty when the open
// failed) and the channel with Run's result.
func runForward(t *testing.T, ctx context.Context, c *PortForwardClient) (string, string, chan error) {
	t.Helper()
	ln, err := ListenLoopback("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	opened := make(chan string, 1)
	c.OnOpen = func(id, kex string) {
		if kex != KeyExchangeHybrid && kex != KeyExchangeClassical { // SHP-N3: one of the two words, always
			t.Errorf("key exchange of an open forward: %q", kex)
		}
		opened <- id
	}
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx, ln) }()
	select {
	case id := <-opened:
		return ln.Addr().String(), id, done
	case err := <-done:
		done <- err
		return ln.Addr().String(), "", done
	case <-time.After(10 * time.Second):
		t.Fatal("forward did not open")
		return "", "", nil
	}
}

func httpGet(t *testing.T, addr, path string) (string, error) {
	t.Helper()
	cl := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	resp, err := cl.Get("http://" + addr + path)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return string(b), err
}

func wantRefused(t *testing.T, err error, code string) {
	t.Helper()
	var ref *ForwardRefused
	if !errors.As(err, &ref) || ref.Code != code {
		t.Fatalf("want refusal %q, got %v", code, err)
	}
	if ForwardRefusalText(code) == ForwardRefusalText("no such word") {
		t.Fatalf("no plain sentence for %q", code)
	}
}

// auditLine is the shape of every audit line: fixed words, hex ids, numbers. No address can match it.
var auditLine = regexp.MustCompile(`^reach portfwd kind=(open|conn|close|stream)( (outcome|reason)=[a-z_]+)+` +
	`( (forward|key)=[0-9a-f]+| (port|conns|bytes_in|bytes_out|bytes_up|bytes_down|s)=[0-9]+| by=device)*` +
	`( key_exchange="(post-quantum hybrid|classical)")?$`)

// waitAudit waits for an audit line containing want (a line is written just after the streams it reports are closed).
func waitAudit(t *testing.T, logs *logSink, want string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(logs.all(), want) {
		if time.Now().After(deadline) {
			t.Fatalf("audit log lacks %q:\n%s", want, logs.all())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func checkAudit(t *testing.T, logs *logSink) {
	t.Helper()
	for _, l := range strings.Split(logs.all(), "\n") {
		if l != "" && strings.HasPrefix(l, "reach portfwd") && !auditLine.MatchString(l) {
			t.Fatalf("audit line with free text: %q", l)
		}
	}
	if strings.Contains(logs.all(), "127.0.0.1") {
		t.Fatal("an address was logged")
	}
}

func TestPortForwardFetchListAndClose(t *testing.T) {
	port, _ := devServer(t)
	dev, devPub := newAllowKey(t)
	e := newPF(t, []int{port}, []ed25519.PublicKey{devPub}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	before := time.Now().Add(-time.Second)
	local, id, done := runForward(t, ctx, e.client(dev, port))
	if id == "" {
		t.Fatalf("open failed: %v", <-done)
	}
	body, err := httpGet(t, local, "/a")
	if err != nil || body != "hello from the dev server /a" {
		t.Fatalf("fetch through the forward: %q %v", body, err)
	}
	// Listed with who opened it and when.
	waitAllow(t, "byte counters", func() bool { l := e.srv.List(); return len(l) == 1 && l[0].BytesOut > 0 })
	l := e.srv.List()
	if l[0].ID != id || l[0].KeyID != GatewayIDOf(devPub) || l[0].Port != port || l[0].Opened.Before(before) ||
		l[0].Opened.After(time.Now()) || l[0].ConnsAll != 1 {
		t.Fatalf("listing: %+v", l)
	}
	// A long-lived connection is cut when the operator closes the forward, and the device's Run ends.
	c, err := net.Dial("tcp", local)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = io.WriteString(c, "GET /b HTTP/1.1\r\nHost: x\r\n\r\n")
	if _, err := bufio.NewReader(c).ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	if e.srv.Close("nothex") || e.srv.Close(strings.Repeat("0", 32)) {
		t.Fatal("closed a forward that does not exist")
	}
	if !e.srv.Close(id) {
		t.Fatal("close failed")
	}
	select {
	case err := <-done:
		if !errors.Is(err, ErrForwardClosed) {
			t.Fatalf("Run after operator close: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not end after the operator closed the forward")
	}
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.Copy(io.Discard, c); err != nil && !errors.Is(err, io.EOF) && !strings.Contains(err.Error(), "reset") {
		t.Fatalf("the live connection was not closed: %v", err)
	}
	if len(e.srv.List()) != 0 {
		t.Fatal("forward still listed")
	}
	if _, err := httpGet(t, local, "/c"); err == nil {
		t.Fatal("the local listener still accepts after the forward closed")
	}
	waitAudit(t, e.logs, "kind=open outcome=ok forward="+id+" key="+GatewayIDOf(devPub))
	waitAudit(t, e.logs, "kind=close reason=operator forward="+id)
	checkAudit(t, e.logs)
}

func TestPortForwardRefusals(t *testing.T) {
	port, _ := devServer(t)
	dev, devPub := newAllowKey(t)
	other, otherPub := newAllowKey(t)
	stranger, _ := newAllowKey(t)
	dead, _ := net.Listen("tcp", "127.0.0.1:0") // a port that is allowed but has no listener
	deadPort := dead.Addr().(*net.TCPAddr).Port
	_ = dead.Close()
	e := newPF(t, []int{port, deadPort}, []ed25519.PublicKey{devPub, otherPub}, func(c *PortForwardConfig) {
		c.MaxForwards, c.MaxConns = 2, 1
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Port not allowed (a real listener on this machine that the operator did not list).
	notListed, _ := devServer(t)
	_, id, done := runForward(t, ctx, e.client(dev, notListed))
	if id != "" {
		t.Fatal("opened a port that is not on the allow-list")
	}
	wantRefused(t, <-done, FwdPortNotAllowed)

	// Unknown key.
	_, id, done = runForward(t, ctx, e.client(stranger, port))
	if id != "" {
		t.Fatal("an unlisted key opened a forward")
	}
	wantRefused(t, <-done, FwdUnknownKey)

	// Wrong pinned server key: the device refuses before it sends anything.
	wrong := e.client(dev, port)
	_, wrongPub := newAllowKey(t)
	wrong.ServerKey = wrongPub
	_, id, done = runForward(t, ctx, wrong)
	if err := <-done; id != "" || err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("a wrong server key was accepted: %v", err)
	}

	// Too many forwards: the cap is 2.
	local1, id1, _ := runForward(t, ctx, e.client(dev, port))
	_, id2, _ := runForward(t, ctx, e.client(other, deadPort))
	if id1 == "" || id2 == "" {
		t.Fatal("the first two forwards must open")
	}
	_, id, done = runForward(t, ctx, e.client(dev, port))
	if id != "" {
		t.Fatal("opened a third forward over the cap")
	}
	wantRefused(t, <-done, FwdTooManyForwards)

	// Target down: allowed port, nothing listening.
	cfgOther, _ := e.client(other, deadPort).withDefaults().clientTLS()
	_, _, _, err := e.client(other, deadPort).withDefaults().stream(ctx, cfgOther, fwdMsg{T: "conn", Forward: id2})
	wantRefused(t, err, FwdTargetDown)

	// A forward belongs to the key that opened it: another listed key cannot use its id.
	_, _, _, err = e.client(other, port).withDefaults().stream(ctx, cfgOther, fwdMsg{T: "conn", Forward: id1})
	wantRefused(t, err, FwdUnknownForward)
	_, _, _, err = e.client(other, port).withDefaults().stream(ctx, cfgOther, fwdMsg{T: "conn", Forward: strings.Repeat("a", 32)})
	wantRefused(t, err, FwdUnknownForward)

	// Too many connections on one forward: the cap is 1.
	hold, err := net.Dial("tcp", local1)
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Close()
	_, _ = io.WriteString(hold, "GET /hold HTTP/1.1\r\nHost: x\r\n\r\n")
	if _, err := bufio.NewReader(hold).ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	cfgDev, _ := e.client(dev, port).withDefaults().clientTLS()
	_, _, _, err = e.client(dev, port).withDefaults().stream(ctx, cfgDev, fwdMsg{T: "conn", Forward: id1})
	wantRefused(t, err, FwdTooManyConns)

	// Requests of the wrong shape. There is no host field: naming one is a bad request, never a dial (CWE-918).
	for _, m := range []fwdMsg{{T: "open"}, {T: "open", Port: 70000}, {T: "open", Port: -1}, {T: "conn"},
		{T: "conn", Forward: "../../etc/passwd"}, {T: "open", Port: port, Forward: id1}, {T: "ping"}, {T: "ok"}, {}} {
		_, _, _, err = e.client(dev, port).withDefaults().stream(ctx, cfgDev, m)
		wantRefused(t, err, FwdBadRequest)
	}
	for _, raw := range []string{`{"t":"open","port":` + fmt.Sprint(port) + `,"host":"192.0.2.7"}`, `{"t":"open","port":"80"}`,
		`{"t":"open","port":1}{"t":"open"}`, `not json`, strings.Repeat("x", 4096)} {
		c, err := tls.Dial("tcp", e.addr, cfgDev)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = io.WriteString(c, raw+"\n")
		m, err := readFwdMsg(bufio.NewReader(c))
		_ = c.Close()
		if err != nil || m != (fwdMsg{T: "error", Code: FwdBadRequest}) {
			t.Fatalf("hostile request %q: %+v %v", raw[:min(len(raw), 40)], m, err)
		}
	}
	if n := len(e.srv.List()); n != 2 {
		t.Fatalf("refused requests changed the forwards: %d", n)
	}

	// No client certificate, a non-Ed25519 client certificate, the wrong ALPN, plain bytes: the handshake fails.
	p256, _ := testCert(t)
	for name, cfg := range map[string]*tls.Config{
		"no certificate": {InsecureSkipVerify: true, NextProtos: []string{PortForwardALPN}, MinVersion: tls.VersionTLS13},
		"p256":           {InsecureSkipVerify: true, NextProtos: []string{PortForwardALPN}, Certificates: []tls.Certificate{p256}},
		"alpn":           {InsecureSkipVerify: true, NextProtos: []string{"h2"}, Certificates: cfgDev.Certificates},
		"tls12":          {InsecureSkipVerify: true, NextProtos: []string{PortForwardALPN}, Certificates: cfgDev.Certificates, MaxVersion: tls.VersionTLS12},
	} {
		c, err := tls.Dial("tcp", e.addr, cfg)
		if err == nil {
			// TLS 1.3 reports a rejected client certificate on the first read.
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			_, _ = io.WriteString(c, `{"t":"open","port":`+fmt.Sprint(port)+"}\n")
			_, err = readFwdMsg(bufio.NewReader(c))
			_ = c.Close()
		}
		if err == nil {
			t.Fatalf("%s: the server accepted the stream", name)
		}
	}
	plain, err := net.Dial("tcp", e.addr)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(plain, "GET / HTTP/1.1\r\n\r\n")
	_ = plain.SetReadDeadline(time.Now().Add(5 * time.Second))
	if b, _ := io.ReadAll(plain); strings.Contains(string(b), "hello") {
		t.Fatal("plain bytes reached the dev server")
	}
	_ = plain.Close()

	for _, w := range []string{"reason=port_not_allowed", "reason=unknown_key", "reason=too_many_forwards", "reason=too_many_conns",
		"reason=target_down", "reason=unknown_forward", "reason=bad_request", "reason=handshake"} {
		waitAudit(t, e.logs, w)
	}
	checkAudit(t, e.logs)
}

// withDefaults fills the timeout the way Run does, for tests that call stream directly.
func (p *PortForwardClient) withDefaults() *PortForwardClient {
	if p.Timeout <= 0 {
		p.Timeout = 5 * time.Second
	}
	return p
}

func TestPortForwardLoopbackOnly(t *testing.T) {
	// The device side: only a literal loopback address is accepted.
	for _, bad := range []string{"0.0.0.0:0", "[::]:0", ":8080", "localhost:8080", "192.168.1.10:8080", "10.0.0.1:1",
		"example.org:80", "127.0.0.1", "", "127.0.0.1:99999", "[fe80::1%eth0]:80"} {
		if ln, err := ListenLoopback(bad); err == nil {
			_ = ln.Close()
			t.Fatalf("ListenLoopback(%q) was accepted", bad)
		}
	}
	for _, good := range []string{"127.0.0.1:0", "127.0.0.2:0"} {
		ln, err := ListenLoopback(good)
		if err != nil {
			t.Fatalf("ListenLoopback(%q): %v", good, err)
		}
		_ = ln.Close()
	}
	wild, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Skip("cannot bind the wildcard address here")
	}
	dev, devPub := newAllowKey(t)
	dialled := false
	c := &PortForwardClient{Dial: func(context.Context) (net.Conn, error) { dialled = true; return nil, errors.New("no") },
		Key: dev, ServerKey: devPub, RemotePort: 3000}
	if err := c.Run(context.Background(), wild); err == nil || !strings.Contains(err.Error(), "loopback") || dialled {
		t.Fatalf("a wildcard listener was accepted: %v (dialled %v)", err, dialled)
	}
	// The serving side: the service listener must be loopback too.
	wild2, _ := net.Listen("tcp", "0.0.0.0:0")
	keys, _ := NewDialAllowList(nil)
	srv, err := NewPortForwardServer(PortForwardConfig{Key: dev, Ports: []int{3000}, Keys: keys})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Serve(context.Background(), wild2); err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("the service accepted a wildcard listener: %v", err)
	}
}

func TestPortForwardConfigFailsClosed(t *testing.T) {
	key, _ := newAllowKey(t)
	keys, _ := NewDialAllowList(nil)
	for name, cfg := range map[string]PortForwardConfig{
		"no ports (default list is empty)": {Key: key, Keys: keys},
		"no key list":                      {Key: key, Ports: []int{3000}},
		"no key":                           {Keys: keys, Ports: []int{3000}},
		"port 0":                           {Key: key, Keys: keys, Ports: []int{0}},
		"port too big":                     {Key: key, Keys: keys, Ports: []int{65536}},
		"duplicate":                        {Key: key, Keys: keys, Ports: []int{80, 80}},
		"too many forwards":                {Key: key, Keys: keys, Ports: []int{80}, MaxForwards: 65},
		"more per device than in all":      {Key: key, Keys: keys, Ports: []int{80}, MaxForwards: 2, MaxPerDevice: 3},
		"negative conns":                   {Key: key, Keys: keys, Ports: []int{80}, MaxConns: -1},
		"too many conns":                   {Key: key, Keys: keys, Ports: []int{80}, MaxConns: 257},
		"negative idle":                    {Key: key, Keys: keys, Ports: []int{80}, IdleTimeout: -time.Second},
		"17 ports":                         {Key: key, Keys: keys, Ports: []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17}},
	} {
		if _, err := NewPortForwardServer(cfg); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
	for _, bad := range []string{"80,80", "0", "65536", "http", "127.0.0.1:80", "example.org:80", "080", "+80", "8 0x10", "-1",
		"1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17"} {
		if _, err := ParsePortList(bad); err == nil {
			t.Fatalf("ParsePortList(%q) accepted", bad)
		}
	}
	if p, err := ParsePortList(""); err != nil || len(p) != 0 {
		t.Fatal("an empty list must parse as nothing exposed")
	}
	if p, err := ParsePortList("3000, 5173"); err != nil || len(p) != 2 || p[0] != 3000 || p[1] != 5173 {
		t.Fatalf("ParsePortList: %v %v", p, err)
	}
	// An empty key list allows nobody.
	port, _ := devServer(t)
	dev, _ := newAllowKey(t)
	e := newPF(t, []int{port}, nil, nil)
	_, id, done := runForward(t, context.Background(), e.client(dev, port))
	if id != "" {
		t.Fatal("an empty key list let a device in")
	}
	wantRefused(t, <-done, FwdUnknownKey)
}

func TestPortForwardRevocationAndIdle(t *testing.T) {
	port, _ := devServer(t)
	dev, devPub := newAllowKey(t)
	keep, keepPub := newAllowKey(t)
	e := newPF(t, []int{port}, []ed25519.PublicKey{devPub, keepPub}, func(c *PortForwardConfig) { c.IdleTimeout = 400 * time.Millisecond })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	local, id, done := runForward(t, ctx, e.client(dev, port))
	localKeep, idKeep, doneKeep := runForward(t, ctx, e.client(keep, port))
	if id == "" || idKeep == "" {
		t.Fatal("open failed")
	}
	if _, err := httpGet(t, local, "/"); err != nil {
		t.Fatal(err)
	}
	// Removing the device's key closes its forward at once; the other device's forward stays.
	if err := e.keys.Set([]ed25519.PublicKey{keepPub}); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, ErrForwardClosed) {
			t.Fatalf("Run after revocation: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the revoked device kept its forward")
	}
	waitAudit(t, e.logs, "kind=close reason=revoked forward="+id)
	if _, err := httpGet(t, localKeep, "/"); err != nil {
		t.Fatalf("the other device's forward broke: %v", err)
	}
	// And the revoked key cannot open again.
	_, id, done = runForward(t, ctx, e.client(dev, port))
	if id != "" {
		t.Fatal("a revoked key opened a forward")
	}
	wantRefused(t, <-done, FwdUnknownKey)
	// The idle timer closes the forward that carries nothing.
	select {
	case err := <-doneKeep:
		if !errors.Is(err, ErrForwardClosed) {
			t.Fatalf("Run after idle close: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the idle forward was not closed")
	}
	waitAudit(t, e.logs, "kind=close reason=idle forward="+idKeep)
	checkAudit(t, e.logs)
}

func TestPortForwardDeviceStopAndServerShutdown(t *testing.T) {
	port, _ := devServer(t)
	dev, devPub := newAllowKey(t)
	e := newPF(t, []int{port}, []ed25519.PublicKey{devPub}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	_, id, done := runForward(t, ctx, e.client(dev, port))
	cancel() // the person stops the forward on the device
	if err := <-done; err != nil {
		t.Fatalf("Run after a local stop: %v", err)
	}
	waitAllow(t, "the client-close audit line", func() bool {
		return len(e.srv.List()) == 0 && strings.Contains(e.logs.all(), "kind=close reason=client forward="+id)
	})
	_, id, done = runForward(t, context.Background(), e.client(dev, port))
	e.cancel() // the serving agent stops
	select {
	case err := <-done:
		if !errors.Is(err, ErrForwardClosed) {
			t.Fatalf("Run after the agent stopped: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not end when the agent stopped")
	}
	waitAudit(t, e.logs, "kind=close reason=shutdown forward="+id)
}

// TestPortForwardThroughRelay runs the whole path: device -> relay -> serving agent's tunnel -> service -> dev
// server, once over the open relay protocol and once over an allow-list relay with one shared key list.
func TestPortForwardThroughRelay(t *testing.T) {
	for _, allow := range []bool{false, true} {
		t.Run(fmt.Sprintf("allow_list_relay=%v", allow), func(t *testing.T) {
			port, _ := devServer(t)
			dev, devPub := newAllowKey(t)
			stranger, _ := newAllowKey(t)
			var mod func(*RelayConfig)
			if allow {
				mod = allowMode
			}
			h := newHarness(t, mod, true)
			keys, _ := NewDialAllowList([]ed25519.PublicKey{devPub})
			logs := &logSink{}
			srv, err := NewPortForwardServer(PortForwardConfig{Key: h.key, Ports: []int{port}, Keys: keys, Logf: logs.logf})
			if err != nil {
				t.Fatal(err)
			}
			svc, _ := net.Listen("tcp", "127.0.0.1:0")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go func() { _ = srv.Serve(ctx, svc) }()
			reg := make(chan struct{}, 4)
			tc := TunnelConfig{RelayAddr: h.relayAddr, RelayName: testRelayName, RootCAs: h.pool, Key: h.key,
				Forward: map[int]string{DefaultPortForwardService: svc.Addr().String()}, Logf: h.logs.logf,
				OnRegistered: func() { reg <- struct{}{} }}
			if allow {
				tc.DialAllow = keys // one list: who may dial the agent and who may open forwards
			}
			go func() { _ = RunTunnel(ctx, tc) }()
			select {
			case <-reg:
			case <-time.After(5 * time.Second):
				t.Fatal("tunnel did not register")
			}
			pub := h.key.Public().(ed25519.PublicKey)
			dialAs := func(k ed25519.PrivateKey) func(context.Context) (net.Conn, error) {
				d := h.dialer()
				if allow {
					waitAllow(t, "allow list at the relay", func() bool { return h.relay.DialAllowMetrics().AllowUpdates >= 1 })
					d = h.deviceDialer(k)
					d.Target = pub
				}
				return func(ctx context.Context) (net.Conn, error) {
					return d.DialGateway(ctx, h.id, DefaultPortForwardService)
				}
			}
			local, id, done := runForward(t, ctx, &PortForwardClient{Dial: dialAs(dev), Key: dev, ServerKey: pub, RemotePort: port,
				Timeout: 5 * time.Second})
			if id == "" {
				t.Fatalf("open through the relay failed: %v", <-done)
			}
			for i := 0; i < 3; i++ {
				body, err := httpGet(t, local, fmt.Sprintf("/r%d", i))
				if err != nil || body != fmt.Sprintf("hello from the dev server /r%d", i) {
					t.Fatalf("fetch %d through the relay: %q %v", i, body, err)
				}
			}
			if l := srv.List(); len(l) != 1 || l[0].KeyID != GatewayIDOf(devPub) {
				t.Fatalf("listing: %+v", l)
			}
			// A stranger: the allow-list relay says "offline"; the open relay lets the stream through and the service
			// itself refuses the key.
			_, sid, sdone := runForward(t, ctx, &PortForwardClient{Dial: dialAs(stranger), Key: stranger, ServerKey: pub,
				RemotePort: port, Timeout: 5 * time.Second})
			serr := <-sdone
			if sid != "" {
				t.Fatal("a stranger opened a forward")
			}
			if allow {
				if !errors.Is(serr, ErrOffline) {
					t.Fatalf("stranger at an allow-list relay: %v", serr)
				}
			} else {
				wantRefused(t, serr, FwdUnknownKey)
			}
			// The relay saw ciphertext only: the body never appears in its logs, and no address in the audit log.
			if strings.Contains(h.logs.all(), "hello from the dev server") {
				t.Fatal("payload in the relay or tunnel logs")
			}
			checkAudit(t, logs)
		})
	}
}

func TestPortForwardAdminSocket(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file modes")
	}
	port, _ := devServer(t)
	dev, devPub := newAllowKey(t)
	e := newPF(t, []int{port}, []ed25519.PublicKey{devPub}, nil)
	dir, err := os.MkdirTemp("", "pfadm") // short path: a socket path is limited to about 100 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "fwd.sock")
	ln, err := ListenForwardAdmin(sock)
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(sock); st.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode %v", st.Mode().Perm())
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go ServeForwardAdmin(ctx, ln, e.srv)
	if l, err := ForwardAdminList(sock); err != nil || len(l) != 0 {
		t.Fatalf("empty list: %v %v", l, err)
	}
	_, id, done := runForward(t, ctx, e.client(dev, port))
	l, err := ForwardAdminList(sock)
	if err != nil || len(l) != 1 || l[0].ID != id || l[0].KeyID != GatewayIDOf(devPub) || l[0].Port != port || l[0].Opened.IsZero() {
		t.Fatalf("list: %+v %v", l, err)
	}
	// A second agent cannot take a live socket; hostile requests get {"ok":false} and change nothing.
	if _, err := ListenForwardAdmin(sock); err == nil {
		t.Fatal("a live admin socket was replaced")
	}
	for _, req := range []string{"", "list", "CLOSE", "CLOSE " + strings.ToUpper(id), "CLOSE " + id + " x", "CLOSE ../" + id[3:],
		"LIST " + id, strings.Repeat("A", 1000), "CLOSE " + id + "\x00"} {
		if _, err := forwardAdminCall(sock, req); err == nil {
			t.Fatalf("admin request %q was accepted", req)
		}
	}
	if _, err := ForwardAdminClose(sock, "xyz"); err == nil {
		t.Fatal("a bad id was sent")
	}
	if ok, err := ForwardAdminClose(sock, strings.Repeat("0", 32)); err != nil || ok {
		t.Fatalf("close of an unknown forward: %v %v", ok, err)
	}
	if len(e.srv.List()) != 1 {
		t.Fatal("a refused admin request closed the forward")
	}
	if ok, err := ForwardAdminClose(sock, id); err != nil || !ok {
		t.Fatalf("close: %v %v", ok, err)
	}
	if err := <-done; !errors.Is(err, ErrForwardClosed) {
		t.Fatalf("Run after the admin close: %v", err)
	}
	// The socket goes away with the agent; a stale one is replaced, a file or an open directory is refused.
	cancel()
	waitAllow(t, "the socket to be removed", func() bool { _, err := os.Lstat(sock); return err != nil })
	stale, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	stale.SetUnlinkOnClose(false)
	_ = stale.Close()
	ln2, err := ListenForwardAdmin(sock)
	if err != nil {
		t.Fatalf("a stale socket was not replaced: %v", err)
	}
	_ = ln2.Close()
	file := filepath.Join(dir, "file")
	_ = os.WriteFile(file, []byte("keep me"), 0o600)
	if _, err := ListenForwardAdmin(file); err == nil {
		t.Fatal("a regular file was replaced by the socket")
	}
	if b, _ := os.ReadFile(file); string(b) != "keep me" {
		t.Fatal("the file was changed")
	}
	link := filepath.Join(dir, "link")
	_ = os.Symlink(file, link)
	if _, err := ListenForwardAdmin(link); err == nil {
		t.Fatal("a symbolic link was followed")
	}
	_ = os.Chmod(dir, 0o755)
	if _, err := ListenForwardAdmin(filepath.Join(dir, "open.sock")); err == nil || !strings.Contains(err.Error(), "group or others") {
		t.Fatalf("a socket in a directory open to others was accepted: %v", err)
	}
	for _, bad := range []string{"", "relative.sock", filepath.Join(dir, "missing", "a.sock"), "/" + strings.Repeat("a", 120)} {
		if _, err := ListenForwardAdmin(bad); err == nil {
			t.Fatalf("admin socket path %q accepted", bad)
		}
	}
	if _, err := ForwardAdminList(filepath.Join(dir, "nobody.sock")); err == nil {
		t.Fatal("listing without an agent succeeded")
	}
}

// FuzzReadFwdMsg: no input may panic, and whatever parses is bounded and has no field beyond the four known ones.
func FuzzReadFwdMsg(f *testing.F) {
	for _, s := range []string{`{"t":"open","port":3000}`, `{"t":"conn","forward":"00"}`, `{"t":"open","host":"x"}`, `{`, "",
		`{"t":"open","port":1e99}`, `[]`, `null`, `{"t":"open"} {"t":"open"}`, strings.Repeat("{", 300)} {
		f.Add(s + "\n")
	}
	f.Fuzz(func(t *testing.T, in string) {
		m, err := readFwdMsg(bufio.NewReader(strings.NewReader(in)))
		if err == nil && len(m.T)+len(m.Forward)+len(m.Code) > maxFwdMsg {
			t.Fatalf("an oversized message parsed: %d bytes", len(in))
		}
	})
}

// TestPortForwardPerDevice: one allowed device cannot take every forward (MaxPerDevice, CWE-770).
func TestPortForwardPerDevice(t *testing.T) {
	port, _ := devServer(t)
	dev, devPub := newAllowKey(t)
	other, otherPub := newAllowKey(t)
	for name, c := range map[string]struct {
		keys      []ed25519.PublicKey
		set, want int
	}{
		"automatic, two devices": {[]ed25519.PublicKey{devPub, otherPub}, 0, 2}, // half of 3, rounded up
		"automatic, one device":  {[]ed25519.PublicKey{devPub}, 0, 3},
		"set":                    {[]ed25519.PublicKey{devPub, otherPub}, 1, 1},
	} {
		t.Run(name, func(t *testing.T) {
			e := newPF(t, []int{port}, c.keys, func(p *PortForwardConfig) { p.MaxForwards, p.MaxPerDevice = 3, c.set })
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			for i := 0; i < c.want; i++ {
				if _, id, _ := runForward(t, ctx, e.client(dev, port)); id == "" {
					t.Fatalf("forward %d of %d refused", i+1, c.want)
				}
			}
			_, id, done := runForward(t, ctx, e.client(dev, port))
			if id != "" {
				t.Fatal("over the limit per device")
			}
			wantRefused(t, <-done, FwdTooManyForwards)
			if len(c.keys) == 2 {
				if _, id, _ := runForward(t, ctx, e.client(other, port)); id == "" {
					t.Fatal("the other device found no free forward")
				}
			}
		})
	}
}
