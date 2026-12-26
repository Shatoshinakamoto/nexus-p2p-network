package reach

// relay_test.go: tests of the relay protocol (phase 1, ADR-026), all in process on loopback.
//
// A relay with a throwaway self-signed certificate, a tunnel holding a gateway key, an echo server as the local
// target, and dialers. Negative cases: forged and replayed registrations, a port the gateway did not allow, an
// unknown gateway, malformed lines, unknown DATA ids, the dial rate limit, the allow-list and strict messages.

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// dialRelay opens a connection to a test relay the way an agent does.
func dialRelay(ctx context.Context, addr, name, pin string, roots *x509.CertPool, timeout time.Duration) (*tls.Conn, error) {
	return dialEndpoint(ctx, RelayEndpoint{Addr: addr, Name: name, Pin: pin}, roots, timeout)
}

const testRelayName = "relay.test"

// testCert makes a throwaway P-256 certificate for testRelayName and a pool that trusts it.
func testCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	return testCertFor(t, testRelayName)
}

// testCertFor is testCert for any name.
func testCertFor(t *testing.T, name string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		DNSNames: []string{name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}, pool
}

// logSink collects log lines so tests can check that no address is logged.
type logSink struct {
	mu    sync.Mutex
	lines []string
}

func (l *logSink) logf(f string, a ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, strings.TrimSpace(sprintf(f, a...)))
}

func (l *logSink) all() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.lines, "\n")
}

type harness struct {
	relay     *Relay
	relayAddr string
	pool      *x509.CertPool
	key       ed25519.PrivateKey
	id        string
	echoPort  int
	logs      *logSink
	cancel    context.CancelFunc
	leaf      *x509.Certificate // the relay's test certificate (rendezvous tests trust it next to another CA)
}

func echoServer(t *testing.T, ctx context.Context) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { <-ctx.Done(); _ = ln.Close() }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	return ln.Addr().String()
}

// newHarness starts a relay and (unless noTunnel) a tunnel forwarding port 7443 to an echo server.
func newHarness(t *testing.T, mod func(*RelayConfig), noTunnel bool) *harness {
	t.Helper()
	return newHarnessOn(t, mod, noTunnel, nil)
}

// newHarnessOn is newHarness with the relay on ln (nil: a new loopback port).
func newHarnessOn(t *testing.T, mod func(*RelayConfig), noTunnel bool, ln net.Listener) *harness {
	t.Helper()
	cert, pool := testCert(t)
	logs := &logSink{}
	cfg := RelayConfig{Name: testRelayName, TLS: &tls.Config{Certificates: []tls.Certificate{cert}},
		ConnectTimeout: 700 * time.Millisecond, Logf: logs.logf}
	if mod != nil {
		mod(&cfg)
	}
	r, err := NewRelay(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if ln == nil {
		if ln, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = r.Serve(ctx, ln) }()
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	h := &harness{relay: r, relayAddr: ln.Addr().String(), pool: pool, key: key,
		id: GatewayIDOf(key.Public().(ed25519.PublicKey)), echoPort: 7443, logs: logs, cancel: cancel}
	h.leaf, _ = x509.ParseCertificate(cert.Certificate[0])
	if !noTunnel {
		h.startTunnel(t, ctx, key)
	}
	return h
}

func (h *harness) startTunnel(t *testing.T, ctx context.Context, key ed25519.PrivateKey) {
	t.Helper()
	target := echoServer(t, ctx)
	reg := make(chan struct{}, 4)
	go func() {
		_ = RunTunnel(ctx, TunnelConfig{RelayAddr: h.relayAddr, RelayName: testRelayName, RootCAs: h.pool, Key: key,
			Forward: map[int]string{h.echoPort: target}, Logf: h.logs.logf,
			OnRegistered: func() { reg <- struct{}{} }})
	}()
	select {
	case <-reg:
	case <-time.After(5 * time.Second):
		t.Fatal("tunnel did not register")
	}
}

func (h *harness) dialer() *Dialer {
	return &Dialer{Relays: []RelayEndpoint{{Addr: h.relayAddr, Name: testRelayName}}, RootCAs: h.pool,
		Timeout: 3 * time.Second}
}

func TestRelayEndToEnd(t *testing.T) {
	h := newHarness(t, nil, false)
	if !h.relay.Registered(h.id) {
		t.Fatal("gateway not registered")
	}
	c, err := h.dialer().DialContext(context.Background(), RelayName(h.id)+":7443")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	msg := strings.Repeat("ciphertext-", 10000) // larger than one buffer, both ways
	go func() { _, _ = io.WriteString(c, msg) }()
	got := make([]byte, len(msg))
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(c, got); err != nil || string(got) != msg {
		t.Fatalf("echo through relay failed: %v", err)
	}
	// Several dials at once all get their own stream.
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := h.dialer().DialGateway(context.Background(), h.id, 7443)
			if err != nil {
				errs <- err
				return
			}
			defer c.Close()
			want := sprintf("stream-%d", i)
			_, _ = io.WriteString(c, want)
			b := make([]byte, len(want))
			_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
			if _, err := io.ReadFull(c, b); err != nil || string(b) != want {
				errs <- errors.New("mixed or lost stream")
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	// SECURITY: logs carry no loopback address (CWE-532).
	if strings.Contains(h.logs.all(), "127.0.0.1") {
		t.Errorf("an address was logged:\n%s", h.logs.all())
	}
}

func TestRelayRefusals(t *testing.T) {
	h := newHarness(t, nil, false)
	d := h.dialer()
	ctx := context.Background()
	// A port the gateway did not allow: the gateway ignores the connect, the dialer times out (CWE-441).
	if _, err := d.DialGateway(ctx, h.id, 22); !errors.Is(err, ErrRelayRefused) || !strings.Contains(err.Error(), "timeout") {
		t.Errorf("disallowed port: %v", err)
	}
	// An unknown gateway.
	if _, err := d.DialGateway(ctx, strings.Repeat("ab", 20), 7443); !errors.Is(err, ErrRelayRefused) ||
		!strings.Contains(err.Error(), "no_gateway") {
		t.Errorf("unknown gateway: %v", err)
	}
	// Not a relay name.
	if _, err := d.DialContext(ctx, "example.org:443"); err == nil {
		t.Error("plain host accepted")
	}
	// Malformed first lines and DIAL arguments get no stream.
	for _, line := range []string{"DIAL " + h.id + " 07443", "DIAL " + h.id + " 0", "DIAL " + strings.ToUpper(h.id) + " 7443",
		"DIAL " + h.id, "TUNNEL x", "HELLO", "DATA " + strings.Repeat("0", 32), "DIAL " + strings.Repeat("a", 300)} {
		got := rawLine(t, h, line)
		if got == "OK" {
			t.Errorf("%q: relay answered OK", line)
		}
	}
	// A wrong certificate name fails closed (CWE-295).
	bad := &Dialer{Relays: []RelayEndpoint{{Addr: h.relayAddr, Name: "other.test"}}, RootCAs: h.pool, Timeout: time.Second}
	if _, err := bad.DialGateway(ctx, h.id, 7443); err == nil {
		t.Error("wrong relay name accepted")
	}
	// An untrusted certificate fails closed.
	untrusted := &Dialer{Relays: []RelayEndpoint{{Addr: h.relayAddr, Name: testRelayName}}, RootCAs: x509.NewCertPool(), Timeout: time.Second}
	if _, err := untrusted.DialGateway(ctx, h.id, 7443); err == nil {
		t.Error("untrusted relay accepted")
	}
}

// rawLine sends one first line over TLS and returns the relay's answer line ("" when it just closes).
func rawLine(t *testing.T, h *harness, line string) string {
	t.Helper()
	c, err := dialRelay(context.Background(), h.relayAddr, testRelayName, "", h.pool, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(c, line+"\n")
	s, _ := bufio.NewReader(c).ReadString('\n')
	return strings.TrimSpace(s)
}

func TestRegistrationForgeryAndReplay(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	nonce := strings.Repeat("1f", 32)
	m := signRegistration(key, nonce, testRelayName)
	if id, ok := verifyRegistration(m, nonce, testRelayName); !ok || id != GatewayIDOf(key.Public().(ed25519.PublicKey)) {
		t.Fatal("good registration refused")
	}
	// SECURITY: replay with another nonce or at another relay fails (CWE-294).
	if _, ok := verifyRegistration(m, strings.Repeat("2e", 32), testRelayName); ok {
		t.Error("replayed nonce accepted")
	}
	if _, ok := verifyRegistration(m, nonce, "evil.test"); ok {
		t.Error("registration replayed at another relay")
	}
	// SECURITY: claiming another key's id fails (CWE-290).
	f := m
	f.GatewayID = GatewayIDOf(other.Public().(ed25519.PublicKey))
	if _, ok := verifyRegistration(f, nonce, testRelayName); ok {
		t.Error("id of another key accepted")
	}
	// Another key's signature over our id.
	g := signRegistration(other, nonce, testRelayName)
	g.GatewayID = m.GatewayID
	if _, ok := verifyRegistration(g, nonce, testRelayName); ok {
		t.Error("foreign signature accepted")
	}
	// Non-canonical base64 of the key.
	n := m
	n.PublicKey = strings.TrimRight(m.PublicKey, "=")
	if _, ok := verifyRegistration(n, nonce, testRelayName); ok {
		t.Error("non-canonical key accepted")
	}
}

func TestRelayAllowListAndNewestWins(t *testing.T) {
	h := newHarness(t, func(c *RelayConfig) { c.AllowIDs = map[string]bool{strings.Repeat("cd", 20): true} }, true)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	err := tunnelOnce(ctx, mustTunnelCfg(t, h, h.key), make(chan struct{}, 1), nil)
	var refused *refusedError
	if !errors.As(err, &refused) || refused.code != "not_allowed" {
		t.Fatalf("allow-list: %v", err)
	}
	if h.relay.Registered(h.id) {
		t.Error("refused gateway registered")
	}

	// Newest wins: a second tunnel with the same key replaces the first and dials still work.
	h2 := newHarness(t, nil, false)
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	h2.startTunnel(t, ctx2, h2.key)
	c, err := h2.dialer().DialGateway(context.Background(), h2.id, 7443)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}

func mustTunnelCfg(t *testing.T, h *harness, key ed25519.PrivateKey) TunnelConfig {
	cfg, err := tunnelDefaults(TunnelConfig{RelayAddr: h.relayAddr, RelayName: testRelayName, RootCAs: h.pool, Key: key,
		Forward: map[int]string{7443: "127.0.0.1:1"}, Logf: h.logs.logf, DialTimeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestRelayDialRateLimit(t *testing.T) {
	h := newHarness(t, func(c *RelayConfig) { c.DialsPerMin = 2 }, true)
	d := h.dialer()
	var codes []string
	for range 3 {
		_, err := d.DialGateway(context.Background(), h.id, 7443)
		codes = append(codes, errText(err))
	}
	if !strings.Contains(codes[2], "rate_limited") || strings.Contains(codes[0], "rate_limited") {
		t.Errorf("rate limit: %v", codes)
	}
}

func TestStrictControlMessages(t *testing.T) {
	for _, in := range []string{`{"t":"ping","extra":1}`, `not json`, `{"t":"ping"} {"t":"ping"}`,
		strings.Repeat("x", maxMsg+1)} {
		if _, err := readMsg(bufio.NewReader(strings.NewReader(in + "\n"))); err == nil {
			t.Errorf("accepted %.40q", in)
		}
	}
	if _, err := readLine(bufio.NewReader(strings.NewReader(strings.Repeat("a", maxLine+1) + "\n"))); err == nil {
		t.Error("long line accepted")
	}
	if _, err := readLine(bufio.NewReader(strings.NewReader("DIAL\tx\n"))); err == nil {
		t.Error("control character accepted")
	}
}

func TestParseRelayURLAndNames(t *testing.T) {
	good := map[string]string{"https://relay.example.org/": "relay.example.org:443",
		"https://Relay.Example.org:8443": "relay.example.org:8443"}
	for in, want := range good {
		if e, err := ParseRelayURL(in, false); err != nil || e.Addr != want {
			t.Errorf("%s: %v %v", in, e, err)
		}
	}
	for _, in := range []string{"http://relay.example.org/", "https://u:p@relay.example.org/", "https://relay.example.org/x",
		"https://relay.example.org/?a=1", "https://127.0.0.1/", "https://10.0.0.1/", "https://[::1]/",
		"https://localhost/", "https://LOCALHOST.:8443/", "https://relay.localhost/",
		"https://" + strings.Repeat("ab", 20) + ReachSuffix + "/", "https://relay.example.org:0/", "https:///"} {
		if _, err := ParseRelayURL(in, false); err == nil {
			t.Errorf("accepted %s", in)
		}
	}
	if _, err := ParseRelayURL("https://127.0.0.1:9/", true); err != nil {
		t.Errorf("private allowed: %v", err)
	}
	if _, err := ParseRelayURL("https://localhost:9/", true); err != nil {
		t.Errorf("localhost allowed: %v", err)
	}
	id := strings.Repeat("0a", 20)
	if got, ok := ParseRelayName(strings.ToUpper(RelayName(id)) + "."); !ok || got != id {
		t.Error("relay name round trip")
	}
	for _, h := range []string{"x" + ReachSuffix, strings.Repeat("0a", 21) + ReachSuffix, "a." + id + ReachSuffix, id + ".example.org"} {
		if _, ok := ParseRelayName(h); ok {
			t.Errorf("accepted %s", h)
		}
	}
}

func TestTunnelConfigValidation(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	base := TunnelConfig{RelayAddr: "r:443", RelayName: "r", Key: key, Forward: map[int]string{1: "127.0.0.1:1"}}
	if _, err := tunnelDefaults(base); err != nil {
		t.Fatal(err)
	}
	for name, mod := range map[string]func(*TunnelConfig){
		"no key":     func(c *TunnelConfig) { c.Key = nil },
		"no forward": func(c *TunnelConfig) { c.Forward = nil },
		"bad port":   func(c *TunnelConfig) { c.Forward = map[int]string{70000: "127.0.0.1:1"} },
		"bad target": func(c *TunnelConfig) { c.Forward = map[int]string{1: "nohostport"} },
		"no relay":   func(c *TunnelConfig) { c.RelayAddr = "" },
	} {
		c := base
		mod(&c)
		if _, err := tunnelDefaults(c); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := NewRelay(RelayConfig{Name: "r"}); err == nil {
		t.Error("relay without certificate accepted")
	}
}

func sprintf(f string, a ...any) string { return fmt.Sprintf(f, a...) }

// TestRelayAnswersTimeoutCleanly: a gateway that never opens its data connection gets the dialer "ERR timeout", even
// when the wait is longer than the handshake deadline (regression: the write used to be cut mid-record).
func TestRelayAnswersTimeoutCleanly(t *testing.T) {
	h := newHarness(t, func(c *RelayConfig) {
		c.HandshakeWait = 300 * time.Millisecond
		c.ConnectTimeout = 900 * time.Millisecond
	}, true)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// A tunnel whose local target refuses: the agent never opens the data connection.
	go func() {
		_ = RunTunnel(ctx, TunnelConfig{RelayAddr: h.relayAddr, RelayName: testRelayName, RootCAs: h.pool, Key: h.key,
			Forward: map[int]string{7443: "127.0.0.1:1"}, Logf: h.logs.logf})
	}()
	for end := time.Now().Add(5 * time.Second); !h.relay.Registered(h.id) && time.Now().Before(end); {
		time.Sleep(20 * time.Millisecond)
	}
	_, err := h.dialer().DialGateway(ctx, h.id, 7443)
	if !errors.Is(err, ErrRelayRefused) || !strings.Contains(err.Error(), "timeout") {
		t.Fatalf("want the relay's timeout answer, got %v", err)
	}
}
