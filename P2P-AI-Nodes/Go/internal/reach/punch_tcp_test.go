package reach

// punch_tcp_test.go: tests of phase 4b (punch.go startTCP, dialDirect, tcpFirst): the TLS-over-TCP direct path to a
// gateway agent, in process on loopback. A dialer whose QUIC side is off (standing in for a network that blocks UDP)
// gets a "tcp" path from the same signed punch answer and forwards connections over it; a port outside the forward
// map is refused; a server with another key is refused (R1, CWE-295); a TLS client without the phase 4b ALPN is
// refused (no cross-protocol use); an agent without --punch-tcp leaves the dialer on QUIC; no address is logged
// (CWE-532).

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestPunchTCPPathWhenUDPBlocked(t *testing.T) {
	h, ctx := punchHarness(t, true, func(c *TunnelConfig) { c.PunchTCP = true })
	dl := &logSink{}
	d := h.dialer()
	d.Punch, d.AllowLoopback, d.Logf, d.noQUIC = true, true, dl.logf, true
	c, err := d.DialGateway(ctx, h.id, h.echoPort)
	if err != nil {
		t.Fatal(err)
	}
	echoOnce(t, c, "first, through the relay")
	deadline := time.Now().Add(10 * time.Second)
	for d.Path(h.id) != "tcp" && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if d.Path(h.id) != "tcp" {
		t.Fatalf("no TCP path; dialer log:\n%s\nagent and relay log:\n%s", dl.all(), h.logs.all())
	}
	for i := 0; i < 3; i++ {
		c, err = d.DialGateway(ctx, h.id, h.echoPort)
		if err != nil {
			t.Fatal(err)
		}
		if p, ok := c.(interface{ DirectPath() string }); !ok || p.DirectPath() != "tcp" {
			t.Fatalf("a connection after the upgrade should use the TCP path, got %T", c)
		}
		echoOnce(t, c, strings.Repeat("direct tcp ", 2000))
		// Phase 5b: the TCP path reports its connect time as the link's round trip (positive, under the deadline).
		if r, ok := c.(interface{ RTT() time.Duration }); !ok || r.RTT() <= 0 || r.RTT() > tcpHandshake {
			t.Fatalf("the TCP path reports no round trip: %T", c)
		}
	}
	// SECURITY: a port the gateway did not allow is closed without data (CWE-441).
	if s := d.directConn(ctx, h.id, 1); s != nil {
		_ = s.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = io.WriteString(s, "x")
		if n, _ := s.Read(make([]byte, 1)); n != 0 {
			t.Error("a disallowed port answered over TCP")
		}
		s.Close()
	}
	time.Sleep(200 * time.Millisecond)
	logs := h.logs.all() + "\n" + dl.all()
	for _, want := range []string{"reach tcp kind=listen outcome=ok", "path=tcp",
		"reach tcp kind=stream port=7443 outcome=ok", "reach tcp kind=stream port=1 outcome=refused:port"} {
		if !strings.Contains(logs, want) {
			t.Errorf("log lacks %q:\n%s", want, logs)
		}
	}
	if strings.Contains(logs, "127.0.0.1") { // SECURITY: no address in any log line (CWE-532)
		t.Errorf("an address was logged:\n%s", logs)
	}
}

func TestPunchTCPOffStaysQUIC(t *testing.T) {
	// An agent without PunchTCP (or an older agent): the dialer's TCP attempts fail and QUIC is the path.
	h, ctx := punchHarness(t, true)
	d := h.dialer()
	dl := &logSink{}
	d.Punch, d.AllowLoopback, d.Logf = true, true, dl.logf
	c, err := d.DialGateway(ctx, h.id, h.echoPort)
	if err != nil {
		t.Fatal(err)
	}
	echoOnce(t, c, "relay")
	deadline := time.Now().Add(10 * time.Second)
	for d.Path(h.id) == "relay" && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if d.Path(h.id) != "quic" {
		t.Fatalf("path %q; log:\n%s", d.Path(h.id), dl.all())
	}
	if c, err := d.DialGateway(ctx, h.id, h.echoPort); err != nil {
		t.Fatal(err)
	} else if p, ok := c.(interface{ DirectPath() string }); !ok || p.DirectPath() != "quic" {
		t.Fatalf("a QUIC connection does not name its path: %T", c)
	} else {
		echoOnce(t, c, "quic")
		// Phase 5b: after the echo the QUIC path has a smoothed round trip sample.
		if r, ok := c.(interface{ RTT() time.Duration }); !ok || r.RTT() <= 0 {
			t.Fatalf("the QUIC path reports no round trip: %T", c)
		}
	}
	// SECURITY: the punch's error and log lines name no address, also from the TCP side (CWE-532).
	if strings.Contains(dl.all(), "127.0.0.1") {
		t.Errorf("an address was logged:\n%s", dl.all())
	}
	if strings.Contains(h.logs.all(), "reach tcp kind=listen") {
		t.Error("a TCP listener was opened without PunchTCP")
	}
}

// tcpAgent starts a punch server with PunchTCP on loopback and returns it with its TCP address.
//
// The TCP listener must take the same port number as the OS-chosen UDP punch port. On Windows that number can fall
// in a TCP port range the system reserves (Hyper-V/WSL "excluded port ranges"), where bind fails with "access
// permissions" (WSAEACCES) although the UDP bind worked. The product treats that as "TCP path off" (logged, QUIC and
// relay unchanged), which TestPunchTCP* do not test; so the helper starts a fresh agent on a new UDP port, a few times
// at most. Any other listen failure, or no listener after all tries, still fails the test.
func tcpAgent(t *testing.T, key ed25519.PrivateKey, logs *logSink, router netip.AddrPort) (*punchServer, netip.AddrPort) {
	t.Helper()
	const tries = 8
	for i := 1; ; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		cfg, err := tunnelDefaults(TunnelConfig{RelayAddr: "127.0.0.1:1", RelayName: testRelayName, Key: key,
			Forward: map[int]string{1: "127.0.0.1:1"}, Logf: logs.logf, PunchBind: "127.0.0.1:0", Punch: true,
			PunchTCP: true, AllowLoopback: true, PortMap: router})
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		ps, err := startPunchServer(ctx, cfg, make(chan struct{}, 4))
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		if ps.tcpLn == nil {
			cancel() // stops this agent (UDP socket, mappings) before the next try
			if i < tries && reservedPortRefusal(logs.all()) {
				continue
			}
			t.Fatalf("no TCP listener after %d tries: %s", i, logs.all())
		}
		t.Cleanup(cancel)
		ap := ps.tcpLn.Addr().(*net.TCPAddr).AddrPort()
		if ap.Port() != uint16(ps.peer.conn.LocalAddr().(*net.UDPAddr).Port) {
			t.Fatalf("TCP port %d is not the punch port", ap.Port())
		}
		return ps, ap
	}
}

// reservedPortRefusal reports whether the last TCP listen failure in the log is the Windows "port is reserved"
// refusal (WSAEACCES), the only failure tcpAgent retries.
func reservedPortRefusal(log string) bool {
	i := strings.LastIndex(log, "reach tcp kind=listen outcome=failed")
	return i >= 0 && strings.Contains(log[i:], "forbidden by its access permissions")
}

func TestPunchTCPRefusesWrongKeyAndALPN(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	logs := &logSink{}
	ps, ap := tcpAgent(t, key, logs, netip.AddrPort{})
	pinned := func(der []byte) *tls.Config {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		pool := x509.NewCertPool()
		pool.AddCert(cert)
		return &tls.Config{RootCAs: pool, ServerName: RelayName(GatewayIDOf(key.Public().(ed25519.PublicKey))),
			NextProtos: []string{tcpALPN}, MinVersion: tls.VersionTLS13}
	}
	ctx := context.Background()
	// The right pin works.
	c, err := dialTCPPath(ctx, ap, pinned(ps.certDER))
	if err != nil {
		t.Fatalf("pinned dial: %v", err)
	}
	c.Close()
	// SECURITY: a certificate of another key is not the gateway (R1, CWE-295).
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	_, otherDER, err := selfCert(other)
	if err != nil {
		t.Fatal(err)
	}
	if c, err := dialTCPPath(ctx, ap, pinned(otherDER)); err == nil {
		c.Close()
		t.Fatal("a server with another key was accepted")
	}
	// SECURITY: the QUIC ALPN (or none) is refused on the TCP listener: no cross-protocol use.
	tc := pinned(ps.certDER)
	tc.NextProtos = []string{quicALPN}
	raw, err := net.Dial("tcp", ap.String())
	if err != nil {
		t.Fatal(err)
	}
	tl := tls.Client(raw, tc)
	_ = tl.SetDeadline(time.Now().Add(3 * time.Second))
	if err := tl.Handshake(); err == nil {
		if _, err := tl.Read(make([]byte, 1)); err == nil {
			t.Fatal("a client with the QUIC ALPN was served")
		}
	}
	tl.Close()
	// A silent TCP client is cut at the handshake deadline (CWE-400).
	raw, err = net.Dial("tcp", ap.String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_ = raw.SetReadDeadline(time.Now().Add(tcpHandshake + 3*time.Second))
	start := time.Now()
	if _, err := raw.Read(make([]byte, 1)); err == nil || time.Since(start) > tcpHandshake+2*time.Second {
		t.Fatalf("a silent client was not cut: %v after %v", err, time.Since(start))
	}
}

func TestPunchTCPConfigNeedsPunch(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := tunnelDefaults(TunnelConfig{RelayAddr: "127.0.0.1:1", RelayName: testRelayName, Key: key,
		Forward: map[int]string{1: "127.0.0.1:1"}, PunchTCP: true}); err == nil {
		t.Fatal("PunchTCP without Punch was accepted")
	}
}

// TestPunchTCPMappedCandidate: with router mapping on, the TCP listener is mapped too (PCP protocol 6) and its
// external address joins the signed candidates when the router gave it a port of its own (R9: only the agent's own
// port number is ever mapped).
func TestPunchTCPMappedCandidate(t *testing.T) {
	f := newFakeRouter(t, true)
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	logs := &logSink{}
	ps, ap := tcpAgent(t, key, logs, f.addr())
	if ps.tcpPM == nil || ps.tcpPM.internal != ap.Port() || !ps.tcpPM.tcp || ps.peer.pm.internal != ap.Port() {
		t.Fatal("the TCP mapping does not name the agent's own port")
	}
	waitExt(t, ps.tcpPM)
	waitExt(t, ps.peer.pm)
	a, ok := ps.answer(context.Background(), controlMsg{T: "punch", ID: strings.Repeat("ab", 16),
		Nonce: strings.Repeat("ab", 32), Cands: []string{"127.0.0.1:9"}}, nil)
	if !ok {
		t.Fatalf("no answer: %s", logs.all())
	}
	if len(a.Cands) < 2 || a.Cands[0] != "203.0.113.7:40000" || !slices.Contains(a.Cands, "203.0.113.7:40003") {
		t.Fatalf("candidates %v", a.Cands)
	}
	// The added candidate is covered by the signature like every other.
	if !ed25519.Verify(key.Public().(ed25519.PublicKey), punchPayload(strings.Repeat("ab", 32),
		GatewayIDOf(key.Public().(ed25519.PublicKey)), a.Peer, a.Cands, ps.certDER), mustB64(t, a.Sig)) {
		t.Fatal("the answer with the TCP candidate is not signed")
	}
}

func mustB64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestTCPFirstErrorNamesNoAddress: a failed TCP side returns a fixed text, because the punch error is logged (the
// first PC run found "dial tcp <address>: i/o timeout" in a symmetric-NAT log line; CWE-532).
func TestTCPFirstErrorNamesNoAddress(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ap := l.Addr().(*net.TCPAddr).AddrPort()
	l.Close() // nothing listens there now
	_, err = tcpFirst(context.Background(), []netip.AddrPort{ap}, &tls.Config{MinVersion: tls.VersionTLS13})
	if err == nil || strings.Contains(err.Error(), "127.0.0.1") {
		t.Fatalf("error %v", err)
	}
}
