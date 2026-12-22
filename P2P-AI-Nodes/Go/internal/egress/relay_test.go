package egress

// relay_test.go: the gateway relay (relay.go) end to end, with the fake resolver of proxy_test.go and its own
// fake network, so the tests prove that a refused tunnel opened no connection, that an allowed one went to the
// judged address only, and that TLS passes through untouched (CWE-918, CWE-367, CWE-319).

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// relayNet maps "address:port" to a local server, records every dial and applies the relay's address rule.
type relayNet struct {
	mu           sync.Mutex
	routes       map[string]string
	dials        []string
	allowPrivate bool
}

func (f *relayNet) dial(ctx context.Context, network, address string) (net.Conn, error) {
	f.mu.Lock()
	f.dials = append(f.dials, address)
	to, ok := f.routes[address]
	f.mu.Unlock()
	ap, err := netip.ParseAddrPort(address)
	if err != nil || !RelayAddrOK(ap.Addr(), f.allowPrivate) {
		return nil, refuse(CodePrivate, 403) // the real Control hook would refuse it too
	}
	if !ok {
		return nil, errors.New("connection refused")
	}
	var d net.Dialer
	return d.DialContext(ctx, network, to)
}

func (f *relayNet) dialed() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.dials...)
}

type relayEnv struct {
	t    *testing.T
	dns  *fakeDNS
	net  *relayNet
	srv  *httptest.Server
	logs []string
	mu   sync.Mutex
}

func newRelayEnv(t *testing.T, targets string, allowPrivate bool, change func(*RelayConfig)) *relayEnv {
	t.Helper()
	e := &relayEnv{t: t, dns: &fakeDNS{answers: map[string][][]string{}},
		net: &relayNet{routes: map[string]string{}, allowPrivate: allowPrivate}}
	ts, err := ParseRelayTargets(targets)
	if err != nil {
		t.Fatal(err)
	}
	cfg := RelayConfig{Targets: ts, AllowPrivate: allowPrivate, Resolver: e.dns, Dial: e.net.dial,
		Logf: func(format string, args ...any) {
			e.mu.Lock()
			e.logs = append(e.logs, fmt.Sprintf(format, args...))
			e.mu.Unlock()
		}}
	if change != nil {
		change(&cfg)
	}
	r, err := NewRelay(cfg)
	if err != nil {
		t.Fatal(err)
	}
	e.srv = httptest.NewServer(r)
	t.Cleanup(e.srv.Close)
	return e
}

func (e *relayEnv) route(addr string, port int, upstream string) {
	e.net.routes[netip.AddrPortFrom(netip.MustParseAddr(addr), uint16(port)).String()] = upstream
}

// connect sends a raw CONNECT and returns the status and the refusal code.
func (e *relayEnv) connect(target string) (int, string) {
	e.t.Helper()
	conn, err := net.Dial("tcp", e.srv.Listener.Addr().String())
	if err != nil {
		e.t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil {
		e.t.Fatalf("CONNECT %s: %v", target, err)
	}
	return resp.StatusCode, resp.Header.Get(RefusedHeader)
}

func TestParseRelayTargets(t *testing.T) {
	ts, err := ParseRelayTargets("GW.Example.org:8090, 203.0.113.7:443 [2001:4860::8]:8090 gwbox.lan:8090 gw.example.org:8090")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, x := range ts {
		got = append(got, x.String())
	}
	want := "gw.example.org:8090 203.0.113.7:443 [2001:4860::8]:8090 gwbox.lan:8090"
	if strings.Join(got, " ") != want {
		t.Fatalf("targets = %v, want %s (lower case, duplicates once)", got, want)
	}
	for _, bad := range []string{"", "gw.example.org", "gw.example.org:0", "gw.example.org:65536", "gw.example.org:80x",
		"http://gw.example.org:8090", "gw_example.org:8090", "-gw.example.org:8090", "127.1:8090", "[fe80::1%eth0]:8090",
		"a:1 b:1 c:1 d:1 e:1 f:1 g:1 h:1 i:1"} {
		if _, err := ParseRelayTargets(bad); err == nil {
			t.Errorf("ParseRelayTargets(%q) accepted", bad)
		}
	}
}

func TestRelayAddrOK(t *testing.T) {
	for _, c := range []struct {
		addr         string
		public, priv bool // allowed without, and with, the private switch
	}{
		{"8.8.8.8", true, true},
		{"2001:4860:4860::8888", true, true},
		{"192.168.1.10", false, true},
		{"10.1.2.3", false, true},
		{"172.17.0.1", false, true},
		{"100.101.102.103", false, true}, // carrier-grade NAT, as VPNs use
		{"fd12:3456::1", false, true},    // IPv6 unique local
		{"::ffff:192.168.1.10", false, true},
		{"127.0.0.1", false, false},
		{"::1", false, false},
		{"169.254.169.254", false, false}, // cloud metadata
		{"100.100.100.200", false, false}, // Alibaba metadata inside 100.64.0.0/10
		{"fd00:ec2::254", false, false},   // AWS metadata inside unique local space
		{"fd20:ce::254", false, false},    // Google Cloud metadata inside unique local space
		{"168.63.129.16", false, false},   // Azure wire server
		{"fe80::1", false, false},
		{"0.0.0.0", false, false},
		{"224.0.0.1", false, false},
		{"255.255.255.255", false, false},
		{"192.0.2.1", false, false}, // documentation range: not private, not public
	} {
		a := netip.MustParseAddr(c.addr)
		if got := RelayAddrOK(a, false); got != c.public {
			t.Errorf("RelayAddrOK(%s, false) = %v", c.addr, got)
		}
		if got := RelayAddrOK(a, true); got != c.priv {
			t.Errorf("RelayAddrOK(%s, true) = %v", c.addr, got)
		}
	}
}

func TestNewRelayRefusesAPrivateIPTargetWithoutTheSwitch(t *testing.T) {
	ts, _ := ParseRelayTargets("192.168.1.10:8090")
	if _, err := NewRelay(RelayConfig{Targets: ts}); err == nil {
		t.Fatal("a private target was accepted without AllowPrivate")
	}
	if _, err := NewRelay(RelayConfig{Targets: ts, AllowPrivate: true}); err != nil {
		t.Fatalf("with AllowPrivate: %v", err)
	}
	ts, _ = ParseRelayTargets("127.0.0.1:8090")
	if _, err := NewRelay(RelayConfig{Targets: ts, AllowPrivate: true}); err == nil {
		t.Fatal("a loopback target was accepted")
	}
	if _, err := NewRelay(RelayConfig{}); err == nil {
		t.Fatal("no targets was accepted")
	}
}

// The node's TLS goes through the tunnel untouched: the client verifies the upstream's own certificate.
func TestRelayTunnelsTLSToTheConfiguredTarget(t *testing.T) {
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "gateway says hi")
	}))
	defer up.Close()
	e := newRelayEnv(t, "gw.example.org:8090", false, nil)
	e.dns.answers["gw.example.org"] = [][]string{{"8.8.4.4"}} // a public address, routed to the local server
	e.route("8.8.4.4", 8090, up.Listener.Addr().String())
	pool := x509.NewCertPool()
	pool.AddCert(up.Certificate())
	u, _ := url.Parse(e.srv.URL)
	c := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(u),
		TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "example.com"}}}
	resp, err := c.Get("https://gw.example.org:8090/")
	if err != nil {
		t.Fatalf("GET through the relay: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "gateway says hi" {
		t.Fatalf("body = %q", body)
	}
	if d := e.net.dialed(); len(d) != 1 || d[0] != "8.8.4.4:8090" {
		t.Fatalf("dials = %v, want only the judged address", d)
	}
	// The tunnel is logged when it ends: close the client's kept-alive connection and wait for the line.
	c.CloseIdleConnections()
	for end := time.Now().Add(3 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		e.mu.Lock()
		text := strings.Join(e.logs, "\n")
		e.mu.Unlock()
		if strings.Contains(text, "target=gw.example.org:8090 outcome=ok") {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("log = %q", text)
		}
	}
}

func TestRelayRefusesEverythingElse(t *testing.T) {
	e := newRelayEnv(t, "gw.example.org:8090", false, nil)
	e.dns.answers["gw.example.org"] = [][]string{{"192.168.1.10"}} // a public name that answers privately
	e.dns.answers["other.example.org"] = [][]string{{"8.8.8.8"}}
	for _, c := range []struct {
		target, code string
	}{
		{"other.example.org:8090", CodeHostNotListed},
		{"gw.example.org:443", CodeHostNotListed}, // the right host on another port
		{"gw.example.org:22", CodeHostNotListed},
		{"192.168.1.1:80", CodeHostNotListed},
		{"169.254.169.254:80", CodeHostNotListed},
		{"gw.example.org:8090", CodePrivate},  // listed, but its DNS answer is private
		{"gw.example.org", CodeInvalidTarget}, // no port
	} {
		if _, code := e.connect(c.target); code != c.code {
			t.Errorf("CONNECT %s: code %q, want %q", c.target, code, c.code)
		}
	}
	if d := e.net.dialed(); len(d) != 0 {
		t.Fatalf("a refused tunnel opened connections: %v", d)
	}
	// Plain HTTP through the relay is refused.
	u, _ := url.Parse(e.srv.URL)
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(u)}}
	resp, err := c.Get("http://gw.example.org:8090/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.Header.Get(RefusedHeader) != CodeMethod {
		t.Fatalf("plain HTTP: %d %q", resp.StatusCode, resp.Header.Get(RefusedHeader))
	}
	// Nothing in the log names a refused host.
	e.mu.Lock()
	defer e.mu.Unlock()
	if strings.Contains(strings.Join(e.logs, "\n"), "other.example.org") {
		t.Fatalf("a refused name reached the log: %v", e.logs)
	}
}

func TestRelayPrivateTargetNeedsTheSwitch(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer up.Close()
	e := newRelayEnv(t, "gwbox.lan:8090", true, nil)
	e.dns.answers["gwbox.lan"] = [][]string{{"192.168.1.10"}}
	e.route("192.168.1.10", 8090, up.Listener.Addr().String())
	if st, code := e.connect("gwbox.lan:8090"); st != 200 || code != "" {
		t.Fatalf("private target with the switch on: %d %q", st, code)
	}
	// With the switch on, metadata and loopback stay closed even when the name answers with them.
	e.dns.answers["gwbox.lan"] = [][]string{{"169.254.169.254"}}
	if _, code := e.connect("gwbox.lan:8090"); code != CodePrivate {
		t.Fatalf("metadata answer: code %q", code)
	}
	e.dns.answers["gwbox.lan"] = [][]string{{"192.168.1.10", "127.0.0.1"}}
	if _, code := e.connect("gwbox.lan:8090"); code != CodePrivate {
		t.Fatalf("mixed answer with loopback: code %q", code)
	}
}

func TestRelayIdleTunnelIsClosed(t *testing.T) {
	up, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	go func() {
		c, err := up.Accept()
		if err == nil {
			defer c.Close()
			_, _ = io.Copy(io.Discard, c) // never answers
		}
	}()
	e := newRelayEnv(t, "gw.example.org:8090", false, func(c *RelayConfig) { c.IdleTimeout = 300 * time.Millisecond })
	e.dns.answers["gw.example.org"] = [][]string{{"8.8.4.4"}}
	e.route("8.8.4.4", 8090, up.Addr().String())
	conn, err := net.Dial("tcp", e.srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "CONNECT gw.example.org:8090 HTTP/1.1\r\nHost: gw.example.org:8090\r\n\r\n")
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("CONNECT: %v %v", resp, err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	start := time.Now()
	if _, err := br.ReadByte(); err == nil {
		t.Fatal("read data from a silent upstream")
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("idle tunnel closed after %v, want about 300 ms", took)
	}
}

func TestRelayRateAndConnectionLimits(t *testing.T) {
	e := newRelayEnv(t, "gw.example.org:8090", false, func(c *RelayConfig) { c.RatePerMinute = 2 })
	e.dns.answers["gw.example.org"] = [][]string{{"8.8.4.4"}} // no route: each admitted tunnel fails to connect
	_, c1 := e.connect("gw.example.org:8090")
	_, c2 := e.connect("gw.example.org:8090")
	_, c3 := e.connect("gw.example.org:8090")
	if c1 != CodeConnect || c2 != CodeConnect || c3 != CodeRate {
		t.Fatalf("codes = %q %q %q, want connect_failed twice, then rate_limited", c1, c2, c3)
	}
}

func TestRelayHealthz(t *testing.T) {
	e := newRelayEnv(t, "gw.example.org:8090", false, nil)
	resp, err := http.Get(e.srv.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("healthz = %d", resp.StatusCode)
	}
}

// TestRelayReachesRelayNamesThroughTheAgent: a target named <gateway id>.reach.p2p-ai.invalid never goes to DNS;
// with ReachDial it is carried by the connectivity agent (ADR-026 phase 1), without it it fails closed.
func TestRelayReachesRelayNamesThroughTheAgent(t *testing.T) {
	const id = "0123456789abcdef0123456789abcdef01234567"
	target := id + ".reach.p2p-ai.invalid:8090"
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "relayed gateway")
	}))
	defer up.Close()
	var asked []string
	e := newRelayEnv(t, target, false, func(c *RelayConfig) {
		c.ReachDial = func(ctx context.Context, address string) (net.Conn, error) {
			asked = append(asked, address)
			return (&net.Dialer{}).DialContext(ctx, "tcp", up.Listener.Addr().String())
		}
	})
	pool := x509.NewCertPool()
	pool.AddCert(up.Certificate())
	u, _ := url.Parse(e.srv.URL)
	c := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(u),
		TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "example.com"}}}
	resp, err := c.Get("https://" + target + "/")
	if err != nil {
		t.Fatalf("GET through the agent: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "relayed gateway" || len(asked) != 1 || asked[0] != target {
		t.Fatalf("body %q, agent asked %v", body, asked)
	}
	if len(e.net.dialed()) != 0 {
		t.Fatalf("a relay name went to the ordinary dialer: %v", e.net.dialed())
	}
	// SECURITY: exact targets still apply to relay names (NIST AC-4).
	if code, _ := e.connect("fedcba9876543210fedcba9876543210fedcba98.reach.p2p-ai.invalid:8090"); code == 200 {
		t.Fatal("another relay name was tunnelled")
	}
	// Without the agent a relay name fails closed and is never resolved.
	e2 := newRelayEnv(t, target, false, nil)
	if code, ref := e2.connect(target); code == 200 || ref != CodeResolve {
		t.Fatalf("without ReachDial: %d %s", code, ref)
	}
}
