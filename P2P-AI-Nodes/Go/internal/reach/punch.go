package reach

// punch.go: phase 2 of docs/features/nat-traversal-design.md (ADR-026): a direct QUIC path between a node's agent and
// a gateway's agent through both NATs (UDP hole punching), with the relay of phase 1 as the signaling channel and
// as the fallback.
//
//	dialer --TLS--> relay  "PUNCH <40 hex gateway id>\n"
//	    dialer -> {"t":"offer","nonce":<64 hex>,"cands":[<ip:port>...]}        its own UDP candidates (1-8)
//	    relay  -> gateway (control): {"t":"punch","id":<32 hex>,"nonce":...,"cands":[kept candidates]}
//	    gateway-> relay (control):   {"t":"punch_answer","id":...,"peer":[candidates it got],"cands":[its own],
//	                                  "cert":<b64 DER>,"public_key":<b64 Ed25519>,"sig":<b64>}
//	    relay  -> dialer: {"t":"answer", the same fields}   or {"t":"error","code":...}
//	both agents send small probe datagrams to the other's candidates; the dialer opens QUIC (TLS 1.3, ALPN
//	"p2preach/1") to the gateway's candidates; the first handshake that completes is the path. Each TCP connection
//	is one QUIC stream that starts with a 2-byte port, then carries the node's own TLS end to end.
//
// Phase 4b (--punch-tcp, opt-in): the gateway agent also accepts TLS 1.3 over TCP on the same port number (ALPN
// "p2preach-tcp/1", the same certificate, port header and forward map), and the dialer races TCP against QUIC to the
// same signed candidates, so a network that blocks UDP still gets a direct path. No message changes.
//
// One UDP socket per agent carries STUN, probes and QUIC (quic.Transport), so the mapping STUN reports is the one the
// peer punches through. The relay hosts answer STUN on their own TCP port number (UDP).
//
// Inputs / trust boundaries: the relay is semi-trusted (verified TLS, but it may lie); the dialer is untrusted; the
// gateway's answer is trusted only after its signature and certificate are checked against the gateway id the
// dialer was asked to reach (the id is the hash of the gateway's key, so it pins the key).
// Outputs: QUIC connections; streams spliced to the gateway agent's allowed local targets; log lines with ids, ports,
// paths and outcomes, never addresses (CWE-532).
//
// Security controls (design section 5.1):
//   - R1, CWE-290, CWE-345: the answer is signed by the gateway key over the dialer's nonce, the gateway id, both
//     candidate lists and the hash of the QUIC certificate; the dialer checks id = hash(key), the signature, and that
//     the certificate holds that same key. The QUIC handshake then proves the key again (TLS 1.3, CertificateVerify),
//     with the certificate as the only root and the relay name as the server name, so verification is never off
//     (CWE-295). Inside QUIC the node's own TLS, CA, pin and enrollment run unchanged (R2).
//   - R4, CWE-406, CWE-918 (punching as a reflection weapon): candidates are at most 8, canonical, never unspecified,
//     multicast, link-local (cloud metadata) or loopback; the relay keeps only the dialer's public candidates whose
//     address is the one the dialer's TLS connection came from; the gateway also requires one public address only;
//     private (LAN) candidates are used only when both sides' public addresses are equal (the same NAT). Probes are
//     1-byte datagrams, at most 12 per candidate over 3 s; punch requests are rate-limited at the relay (the dial
//     budget) and at the gateway (punchPerMin). QUIC's own anti-amplification limit applies to the handshake.
//   - R6, CWE-400, CWE-770: caps on punch sessions, QUIC connections and streams at once, handshake and idle
//     timeouts, a 2-byte stream header read with a deadline.
//   - The forwarded port of every stream is checked against the operator's forward map (CWE-441).
//   - FIPS note: TLS 1.3 inside QUIC; AES-GCM suites come first in Go; Ed25519 is allowed by FIPS 186-5.
//
// Dependencies: github.com/quic-go/quic-go v0.65.0 (RFC 9000/9001 QUIC, maintained, BSD-3; chosen in the design,
// section 4.5, instead of a home-made reliable UDP layer: "never roll your own crypto"); Go standard library.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/netguard"
)

const (
	punchSigPrefix = "P2PREACH-PUNCH-V1\n"
	quicALPN       = "p2preach/1"
	tcpALPN        = "p2preach-tcp/1" // phase 4b: TLS over TCP to the agent; a distinct ALPN so QUIC and TCP never mix
	maxCands       = 8
	probeRounds    = 12                     // probe datagrams per candidate
	probeEvery     = 250 * time.Millisecond // between probe rounds (3 s in all)
	punchPerMin    = 30                     // punch answers per minute at one gateway agent
	maxQUICConns   = 64                     // QUIC connections at once at one gateway agent
	stunWait       = 2 * time.Second        // for a STUN answer
	punchTimeout   = 8 * time.Second        // whole punch attempt at the dialer
	streamHdrWait  = 10 * time.Second       // for the 2-byte port at the start of a stream
	tcpHandshake   = 5 * time.Second        // TLS handshake on the phase 4b TCP listener
)

// quicConfig is the QUIC configuration of both sides.
//
// Security: no 0-RTT (replay, CWE-294); bounded streams (CWE-770); keepalive every 15 s keeps the NAT mappings open;
// a path silent for 60 s is dropped and the relay is used until a new punch succeeds (design 4.5).
func quicConfig() *quic.Config {
	return &quic.Config{HandshakeIdleTimeout: 5 * time.Second, MaxIdleTimeout: 60 * time.Second,
		KeepAlivePeriod: 15 * time.Second, MaxIncomingStreams: 64, MaxIncomingUniStreams: -1, Allow0RTT: false}
}

// candAllowed reports whether a candidate address may be offered, accepted or probed.
//
// Security: never an address of netguard's Never class (cloud metadata, link-local, unspecified, multicast, reserved),
// never loopback outside tests (CWE-918, CWE-406).
func candAllowed(a netip.Addr, allowLoopback bool) bool {
	return netguard.Classify(a) != netguard.Never && (allowLoopback || !a.Unmap().IsLoopback())
}

// isHostCand reports a private (LAN) address: used only between peers behind the same NAT.
func isHostCand(a netip.Addr) bool { return netguard.Classify(a) == netguard.Private }

// parseCands checks a candidate list: 1 to maxCands canonical "ip:port" texts, no duplicates, all allowed.
func parseCands(list []string, allowLoopback bool) ([]netip.AddrPort, error) {
	if len(list) == 0 || len(list) > maxCands {
		return nil, errors.New("reach: 1 to 8 candidates")
	}
	out := make([]netip.AddrPort, 0, len(list))
	for _, s := range list {
		ap, err := netip.ParseAddrPort(s)
		// SECURITY: canonical text only, so a signature has one meaning (CWE-347); port 0 is not a destination.
		if err != nil || ap.String() != s || ap.Port() == 0 || !candAllowed(ap.Addr(), allowLoopback) {
			return nil, errors.New("reach: bad candidate")
		}
		if slices.Contains(out, ap) {
			return nil, errors.New("reach: duplicate candidate")
		}
		out = append(out, ap)
	}
	return out, nil
}

// publicIPs returns the distinct public addresses of a candidate list.
func publicIPs(c []netip.AddrPort) []netip.Addr {
	var out []netip.Addr
	for _, ap := range c {
		a := ap.Addr().Unmap()
		if !isHostCand(a) && !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out
}

// punchTargets picks the peer candidates this side may probe and dial: every public one, and the private ones only
// when both sides have the same single public address (the same NAT) or in loopback tests.
//
// Security: a peer cannot make this side spray datagrams at someone's LAN unless both are behind one NAT (R4).
func punchTargets(peer, mine []netip.AddrPort, allowLoopback bool) []netip.AddrPort {
	// Only IPv4 has NAT: the same NAT means the same single public IPv4 address. IPv6 candidates are public.
	v4 := func(a []netip.Addr) []netip.Addr {
		return slices.DeleteFunc(a, func(x netip.Addr) bool { return !x.Is4() })
	}
	pp, mp := v4(publicIPs(peer)), v4(publicIPs(mine))
	// The peer may list one more public address: a phase 7 TURN relayed candidate (turn.go). The same NAT still means
	// this side's single public IPv4 address is one of the peer's.
	sameNAT := len(mp) == 1 && slices.Contains(pp, mp[0])
	var out []netip.AddrPort
	for _, ap := range peer {
		if !isHostCand(ap.Addr()) || sameNAT || allowLoopback {
			out = append(out, ap)
		}
	}
	return out
}

// punchPayload is the signed text of a punch answer.
func punchPayload(nonce, gatewayID string, peer, cands []string, certDER []byte) []byte {
	h := sha256.Sum256(certDER)
	return []byte(punchSigPrefix + nonce + "\n" + gatewayID + "\n" + strings.Join(peer, ",") + "\n" +
		strings.Join(cands, ",") + "\n" + hex.EncodeToString(h[:]))
}

// selfCert makes the QUIC certificate of a gateway agent: self-signed with the gateway's own Ed25519 key, for the
// relay name only, valid 30 days (a new one at every start).
func selfCert(key ed25519.PrivateKey) (tls.Certificate, []byte, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	name := RelayName(GatewayIDOf(key.Public().(ed25519.PublicKey)))
	now := time.Now()
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(30 * 24 * time.Hour), BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA: true, MaxPathLenZero: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, der, nil
}

// checkAnswer verifies a gateway's punch answer for gateway id and returns its candidates and the QUIC TLS
// configuration that pins its certificate.
//
// Security: see the file header (R1). Every field is checked before any address is used.
func checkAnswer(m controlMsg, id, nonce string, offered []string, allowLoopback bool) ([]netip.AddrPort, *tls.Config, error) {
	bad := errors.New("reach: bad punch answer")
	if m.T != "answer" {
		return nil, nil, bad
	}
	pub, err := base64.StdEncoding.DecodeString(m.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize || base64.StdEncoding.EncodeToString(pub) != m.PublicKey ||
		GatewayIDOf(pub) != id {
		return nil, nil, bad
	}
	sig, err := base64.StdEncoding.DecodeString(m.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, nil, bad
	}
	der, err := base64.StdEncoding.DecodeString(m.Cert)
	if err != nil || len(der) == 0 {
		return nil, nil, bad
	}
	payload := punchPayload(nonce, id, m.Peer, m.Cands, der)
	if m.Turn != nil {
		// Phase 7: lent TURN access is covered by the same signature (CWE-345), so no relay can swap the server.
		if _, err := lendExpiry(m.Turn, time.Now()); err != nil {
			return nil, nil, bad
		}
		payload = append(payload, lendPayload(m.Turn)...)
	}
	if !ed25519.Verify(pub, payload, sig) {
		return nil, nil, bad
	}
	// The gateway must have seen only candidates this dialer offered (the relay may drop some, never add).
	for _, p := range m.Peer {
		if !slices.Contains(offered, p) {
			return nil, nil, bad
		}
	}
	cands, err := parseCands(m.Cands, allowLoopback)
	if err != nil {
		return nil, nil, bad
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, bad
	}
	if k, ok := cert.PublicKey.(ed25519.PublicKey); !ok || !k.Equal(ed25519.PublicKey(pub)) {
		return nil, nil, bad
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	// SECURITY: full verification with the pinned certificate as the only root and the relay name as server name.
	tc := SessionTLS(&tls.Config{RootCAs: pool, ServerName: RelayName(id), NextProtos: []string{quicALPN}})
	return cands, tc, nil
}

// ---- the shared UDP socket: STUN, probes, QUIC -------------------------------------------------------------------

// udpPeer is one agent's UDP socket with its QUIC transport and a STUN client on the same socket.
type udpPeer struct {
	conn *net.UDPConn
	tr   *quic.Transport
	mu   sync.Mutex
	wait map[TransactionID]chan netip.AddrPort
	pm   *portMapper // phase 4 router mapping of this socket's port; nil = off
}

// newUDPPeer opens the socket on bind (":0" for any port) and starts reading non-QUIC datagrams (STUN answers;
// probes are dropped).
func newUDPPeer(ctx context.Context, bind string) (*udpPeer, error) {
	ua, err := net.ResolveUDPAddr("udp", bind)
	if err != nil {
		return nil, err
	}
	c, err := net.ListenUDP("udp", ua)
	if err != nil {
		return nil, err
	}
	p := &udpPeer{conn: c, tr: &quic.Transport{Conn: c}, wait: map[TransactionID]chan netip.AddrPort{}}
	go p.readLoop(ctx)
	return p, nil
}

func (p *udpPeer) close() { _ = p.tr.Close(); _ = p.conn.Close() }

// readLoop hands STUN answers to the request that waits for them; everything else that is not QUIC is dropped.
func (p *udpPeer) readLoop(ctx context.Context) {
	buf := make([]byte, 1500)
	for {
		n, from, err := p.tr.ReadNonQUICPacket(ctx, buf)
		if err != nil {
			return
		}
		if n < 20 {
			continue // a probe, or junk
		}
		var id TransactionID
		copy(id[:], buf[8:20])
		p.mu.Lock()
		ch := p.wait[id]
		p.mu.Unlock()
		if ch == nil {
			continue // SECURITY: only answers to our own transactions (CWE-345)
		}
		ap, err := ParseBindingResponse(buf[:n], id)
		if _, ok := from.(*net.UDPAddr); err != nil || !ok {
			continue
		}
		select {
		case ch <- ap:
		default:
		}
	}
}

// stunList is the STUN servers to ask, and whether they must be at public addresses (Dialer.PublicOnly).
type stunList struct {
	servers    []string
	publicOnly bool
}

// mapped asks the STUN servers (UDP) for this socket's public address and returns the first answer.
//
// Security: a server name that resolves to an address that AddrAllowed refuses gets no datagram (CWE-918).
func (p *udpPeer) mapped(ctx context.Context, list stunList) (netip.AddrPort, error) {
	ch := make(chan netip.AddrPort, len(list.servers))
	var ids []TransactionID
	defer func() {
		p.mu.Lock()
		for _, id := range ids {
			delete(p.wait, id)
		}
		p.mu.Unlock()
	}()
	for _, s := range list.servers {
		ua, err := net.ResolveUDPAddr("udp", s)
		if err != nil || !AddrAllowed(ua.AddrPort().Addr(), !list.publicOnly) {
			continue
		}
		id, err := NewTransactionID()
		if err != nil {
			return netip.AddrPort{}, err
		}
		p.mu.Lock()
		p.wait[id] = ch
		p.mu.Unlock()
		ids = append(ids, id)
		_, _ = p.tr.WriteTo(BuildBindingRequest(id), ua)
	}
	if len(ids) == 0 {
		return netip.AddrPort{}, errors.New("reach: no STUN server resolved")
	}
	t := time.NewTimer(stunWait)
	defer t.Stop()
	select {
	case ap := <-ch:
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), nil
	case <-t.C:
		return netip.AddrPort{}, errors.New("reach: no STUN answer")
	case <-ctx.Done():
		return netip.AddrPort{}, ctx.Err()
	}
}

// candidates returns this socket's candidates: the router-mapped and STUN-mapped addresses, then the host's own
// global IPv6 and private IPv4 addresses with the socket's port (interfaceCands). allowLoopback adds 127.0.0.1
// (tests).
func (p *udpPeer) candidates(ctx context.Context, stun stunList, allowLoopback bool) []netip.AddrPort {
	var out []netip.AddrPort
	// The router-mapped address first: it is endpoint-independent, so it also works for a dialer behind a symmetric
	// NAT (phase 4, portmap.go). It already passed the candidate rules in checkExt.
	if ap, ok := p.pm.external(); ok {
		out = append(out, ap)
	}
	if ap, err := p.mapped(ctx, stun); err == nil && candAllowed(ap.Addr(), allowLoopback) && !slices.Contains(out, ap) {
		out = append(out, ap)
	}
	la := p.conn.LocalAddr().(*net.UDPAddr)
	if addrs, err := net.InterfaceAddrs(); err == nil {
		var pfx []netip.Prefix
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				pfx = append(pfx, p)
			}
		}
		for _, ap := range interfaceCands(pfx, uint16(la.Port), socketTakesIPv6(la)) {
			if !slices.Contains(out, ap) && len(out) < maxCands {
				out = append(out, ap)
			}
		}
	}
	if allowLoopback {
		ap := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(la.Port))
		if !slices.Contains(out, ap) && len(out) < maxCands {
			out = append(out, ap)
		}
	}
	return out
}

// interfaceCands picks this host's own addresses as candidates with the socket's port: up to 2 global IPv6
// addresses first (the IPv6 direct path: no NAT, but usually a stateful firewall that the probes open), then up to 3
// private IPv4 addresses (for peers behind the same NAT). v6 false (an IPv4-only socket) leaves IPv6 out.
//
// Security: only global unicast IPv6 (never link-local, unique-local, multicast, loopback or anything else
// candAllowed refuses) and only private IPv4; at most 5 in all, well under maxCands (R4, CWE-918). An IPv6
// address of this host is a public candidate: like the STUN address it goes only into the signed answer or the offer,
// never into adverts or logs (R8, CWE-200, CWE-532).
func interfaceCands(addrs []netip.Prefix, port uint16, v6 bool) []netip.AddrPort {
	var six, four []netip.AddrPort
	for _, p := range addrs {
		ip := p.Addr().Unmap()
		if !candAllowed(ip, false) || ip.IsLoopback() {
			continue
		}
		switch {
		case v6 && ip.Is6() && ip.IsGlobalUnicast() && !isHostCand(ip) && len(six) < 2:
			ap := netip.AddrPortFrom(ip, port)
			if !slices.Contains(six, ap) {
				six = append(six, ap)
			}
		case ip.Is4() && isHostCand(ip) && len(four) < 3:
			ap := netip.AddrPortFrom(ip, port)
			if !slices.Contains(four, ap) {
				four = append(four, ap)
			}
		}
	}
	return append(six, four...)
}

// socketTakesIPv6 reports whether a UDP socket bound to la can send to IPv6 peers: a wildcard bind ("[::]", Go's
// dual-stack default for ":0") or an IPv6 address; an IPv4 bind (such as "0.0.0.0:0" or "127.0.0.1:0") cannot.
func socketTakesIPv6(la *net.UDPAddr) bool {
	if la == nil {
		return false
	}
	a, ok := netip.AddrFromSlice(la.IP)
	if !ok {
		return len(la.IP) == 0 // an empty IP is the wildcard
	}
	return a.Is6() && !a.Is4In6()
}

// publicPerFamily counts the distinct public addresses of a candidate list per family (IPv4, IPv6).
func publicPerFamily(c []netip.AddrPort) (v4, v6 int) {
	for _, a := range publicIPs(c) {
		if a.Is4() {
			v4++
		} else {
			v6++
		}
	}
	return v4, v6
}

// probe sends 1-byte datagrams to each target, probeRounds times, so this side's NAT lets the peer's packets in.
//
// Security: bounded count and rate (CWE-406); the first byte 0 is not QUIC, so the peer drops it.
func (p *udpPeer) probe(ctx context.Context, targets []netip.AddrPort) {
	for i := 0; i < probeRounds && ctx.Err() == nil; i++ {
		for _, t := range targets {
			_, _ = p.tr.WriteTo([]byte{0}, net.UDPAddrFromAddrPort(t))
		}
		select {
		case <-ctx.Done():
		case <-time.After(probeEvery):
		}
	}
}

// candText returns the canonical texts of candidates.
func candText(c []netip.AddrPort) []string {
	out := make([]string, len(c))
	for i, ap := range c {
		out[i] = ap.String()
	}
	return out
}

// ---- streams as net.Conn ------------------------------------------------------------------------------------------

// streamConn is a QUIC stream with its connection's addresses, usable as a net.Conn.
type streamConn struct {
	*quic.Stream
	c   *quic.Conn
	via string // phase 7: "turn" when the QUIC path runs from a TURN allocation; "" = "quic"
}

// DirectPath names the path of a connection DialGateway returned: "quic" here, "tcp" for tcpPathConn; a relayed
// connection has no such method.
func (s *streamConn) DirectPath() string {
	if s.via != "" {
		return s.via // phase 7: "turn"
	}
	return "quic"
}

// RTT is the QUIC connection's smoothed round trip (phase 5b per-link stats); 0 before the first sample.
func (s *streamConn) RTT() time.Duration { return s.c.ConnectionStats().SmoothedRTT }

// tcpPathConn is a phase 4b connection to a gateway agent: TLS over TCP, verified against the gateway key.
type tcpPathConn struct {
	net.Conn
	// connect is how long the TCP connect took: about one round trip (phase 5b), measured without a platform call.
	connect time.Duration
}

// DirectPath names the path: "tcp".
func (c *tcpPathConn) DirectPath() string { return "tcp" }

// RTT is the TCP connect time of this connection, about one round trip.
func (c *tcpPathConn) RTT() time.Duration { return c.connect }

// KeyExchange names the key exchange of this connection's TLS session (SHP-N3, keyexchange.go).
func (c *tcpPathConn) KeyExchange() string { return tlsConnKeyExchange(c.Conn) }

// KeyExchange names the key exchange of the QUIC connection this stream belongs to (SHP-N3, keyexchange.go).
func (s *streamConn) KeyExchange() string { return KeyExchange(s.c.ConnectionState().TLS) }

// tlsConnKeyExchange is KeyExchange for a net.Conn that is a *tls.Conn; "unknown" for any other.
func tlsConnKeyExchange(c net.Conn) string {
	if t, ok := c.(*tls.Conn); ok {
		return KeyExchange(t.ConnectionState())
	}
	return KeyExchangeUnknown
}

// quicNoPostQuantum is the application error a QUIC connection is closed with when one end requires a post-quantum key
// exchange and the session has none (SHP-N3). The other end reads the code, so both logs name the reason; an older
// agent or the Python node shows the text.
const (
	quicNoPostQuantum     quic.ApplicationErrorCode = 2
	quicNoPostQuantumText                           = "post-quantum key exchange required"
)

// closedForPostQuantum reports whether err is the other end's close for that reason.
func closedForPostQuantum(err error) bool {
	var ae *quic.ApplicationError
	return errors.As(err, &ae) && ae.Remote && ae.ErrorCode == quicNoPostQuantum
}

func (s *streamConn) LocalAddr() net.Addr  { return s.c.LocalAddr() }
func (s *streamConn) RemoteAddr() net.Addr { return s.c.RemoteAddr() }

// Close ends both directions: the write side with FIN, the read side with a stop request.
func (s *streamConn) Close() error {
	s.Stream.CancelRead(0)
	return s.Stream.Close()
}

// ---- the gateway side ---------------------------------------------------------------------------------------------

// punchServer is the gateway agent's QUIC side: it answers punch requests that arrive over the relay control channel
// and serves streams to the forward map.
type punchServer struct {
	cfg      TunnelConfig
	peer     *udpPeer
	ln       *quic.Listener
	certDER  []byte
	sem      chan struct{} // forwarded streams at once, shared with the relay path
	conns    chan struct{}
	tcpLn    net.Listener  // phase 4b TLS-over-TCP listener on the punch port number; nil = off
	tcpConns chan struct{} // phase 4b TCP connections at once (handshake, header and forwarding)
	tcpPM    *portMapper   // phase 4b router mapping of tcpLn's port; nil = off
	turn     *turnGateway  // phase 7 TURN allocations with their own QUIC listeners; nil = off
	mu       sync.Mutex
	count    int
	countT   time.Time
}

// startPunchServer opens the UDP socket and the QUIC listener. stunAddr is the relay's host:port.
func startPunchServer(ctx context.Context, cfg TunnelConfig, sem chan struct{}) (*punchServer, error) {
	cert, der, err := selfCert(cfg.Key)
	if err != nil {
		return nil, err
	}
	p, err := newUDPPeer(ctx, cfg.PunchBind)
	if err != nil {
		return nil, err
	}
	tc := sessionTLSWith(&tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{quicALPN}}, cfg.groups)
	ln, err := p.tr.Listen(tc, quicConfig())
	if err != nil {
		p.close()
		return nil, err
	}
	port := uint16(p.conn.LocalAddr().(*net.UDPAddr).Port)
	if cfg.PortMap.IsValid() {
		// SECURITY: only this UDP socket's own port is mapped, with a short lease deleted on stop (risk R9).
		p.pm = startPortMap(ctx, cfg.PortMap, port, false, cfg.AllowLoopback, cfg.Logf)
	}
	s := &punchServer{cfg: cfg, peer: p, ln: ln, certDER: der, sem: sem, conns: make(chan struct{}, maxQUICConns),
		tcpConns: make(chan struct{}, maxQUICConns), countT: time.Now()}
	if cfg.PunchTCP {
		s.startTCP(ctx, cert, port)
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
		p.close()
		if s.tcpLn != nil {
			_ = s.tcpLn.Close()
		}
	}()
	go s.acceptOn(ctx, ln, "quic")
	if cfg.TURN != nil {
		// SECURITY: the TURN listeners use the same pinned certificate and ALPN as the punch socket (R1), and the
		// same connection cap (s.conns) and forward map (CWE-441, CWE-770).
		s.turn = startTURNGateway(ctx, *cfg.TURN, tc, cfg.AllowLoopback, cfg.Logf,
			func(ctx context.Context, ln *quic.Listener) {
				go func() { <-ctx.Done(); _ = ln.Close() }()
				s.acceptOn(ctx, ln, "turn")
			})
	}
	return s, nil
}

// startTCP opens the phase 4b listener: TLS 1.3 over TCP on the punch socket's port number, with the same
// self-signed certificate as QUIC, then the same 2-byte port header and forward map as a QUIC stream. With PortMap
// set, the listener's port is also mapped on the router (TCP), so a dialer whose network blocks UDP still gets a
// direct path. A port that cannot be bound turns the TCP path off (logged); QUIC and the relay are unchanged.
//
// Security: nothing new is exposed beyond the QUIC listener: the same key-pinned TLS 1.3 server (the dialer checks
// the certificate against the signed answer, R1, CWE-295), a distinct ALPN (no cross-protocol use), a handshake
// deadline and a cap of maxQUICConns TCP connections at once (CWE-400, CWE-770), only the operator's forward ports
// (CWE-441), and, when mapped, only this listener's own port with a short lease deleted on stop (R9, NIST SC-7).
func (s *punchServer) startTCP(ctx context.Context, cert tls.Certificate, port uint16) {
	host, _, err := net.SplitHostPort(s.cfg.PunchBind)
	if err != nil {
		host = ""
	}
	raw, err := net.Listen("tcp", net.JoinHostPort(host, fmt.Sprint(port)))
	if err != nil {
		s.cfg.Logf("reach tcp kind=listen outcome=failed err=%q (QUIC and relay only)", err.Error())
		return
	}
	tc := sessionTLSWith(&tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{tcpALPN}}, s.cfg.groups)
	s.tcpLn = raw
	if s.cfg.PortMap.IsValid() {
		// SECURITY: the TCP mapping names this listener's own port, nothing else (R9).
		s.tcpPM = startPortMap(ctx, s.cfg.PortMap, port, true, s.cfg.AllowLoopback, s.cfg.Logf)
	}
	s.cfg.Logf("reach tcp kind=listen outcome=ok port=%d mapped=%t", port, s.tcpPM != nil)
	go func() {
		for {
			c, err := raw.Accept()
			if err != nil {
				return
			}
			select {
			case s.tcpConns <- struct{}{}:
			default:
				_ = c.Close() // SECURITY: cap on TCP connections at once (CWE-770)
				continue
			}
			go func() {
				// SECURITY: SHP-N3: with RequirePostQuantum a classical dialer is refused at its hello, with an alert it
				// understands, so it never takes this for a working path (watchconn.go, CWE-757).
				w := newWatchedConn(c, true, s.cfg.RequirePostQuantum)
				tlsc := tls.Server(w, tc)
				_ = c.SetDeadline(time.Now().Add(tcpHandshake)) // SECURITY: no slow handshake (CWE-400)
				hctx, cancel := context.WithTimeout(ctx, tcpHandshake)
				err := tlsc.HandshakeContext(hctx)
				cancel()
				defer func() { <-s.tcpConns }() // the cap covers the whole connection, like maxQUICConns
				if w.keyExchangeRefusal() != nil {
					s.cfg.Logf("reach tcp kind=conn outcome=%s key_exchange=%q", w.outcome(), w.KeyExchange())
					_ = w.Close()
					return
				}
				if err != nil || tlsc.ConnectionState().NegotiatedProtocol != tcpALPN {
					_ = w.Close()
					return
				}
				// SECURITY: the TLS stack has the last word, not the reading of the hellos (defence in depth).
				if kex := KeyExchange(tlsc.ConnectionState()); CheckKeyExchange(s.cfg.RequirePostQuantum, kex) != nil {
					s.cfg.Logf("reach tcp kind=conn outcome=%s key_exchange=%q", refusedPostQuantum, kex)
					_ = tlsc.Close()
					return
				}
				_ = c.SetDeadline(time.Time{})
				s.serveStream(ctx, &tcpPathConn{Conn: tlsc}, "tcp")
			}()
		}
	}()
}

// wait blocks until the router leases of this agent are deleted after ctx ended (bounded by portMapDelWait each).
func (s *punchServer) wait() {
	s.peer.pm.wait()
	s.tcpPM.wait()
}

// acceptOn serves QUIC connections from ln (the punch socket's listener, or a phase 7 TURN allocation's) until it
// closes. via names the path in log lines.
func (s *punchServer) acceptOn(ctx context.Context, ln *quic.Listener, via string) {
	for {
		c, err := ln.Accept(ctx)
		if err != nil {
			return
		}
		select {
		case s.conns <- struct{}{}:
		default:
			_ = c.CloseWithError(1, "busy") // SECURITY: connection cap (CWE-770)
			continue
		}
		go func() {
			defer func() { <-s.conns }()
			kex := KeyExchange(c.ConnectionState().TLS)
			// SECURITY: SHP-N3: a classical session is refused before any stream of it is served (CWE-757). The dialer
			// gets the reason as the connection's close code.
			if CheckKeyExchange(s.cfg.RequirePostQuantum, kex) != nil {
				s.cfg.Logf("reach quic kind=conn via=%s outcome=%s key_exchange=%q", via, refusedPostQuantum, kex)
				_ = c.CloseWithError(quicNoPostQuantum, quicNoPostQuantumText)
				return
			}
			s.cfg.Logf("reach quic kind=conn via=%s outcome=ok key_exchange=%q", via, kex)
			for {
				st, err := c.AcceptStream(ctx)
				if err != nil {
					if closedForPostQuantum(err) {
						s.cfg.Logf("reach quic kind=conn via=%s outcome=%s by=dialer key_exchange=%q", via, refusedPostQuantum, kex)
					}
					return
				}
				go s.serveStream(ctx, &streamConn{Stream: st, c: c}, "quic")
			}
		}()
	}
}

// serveStream reads the 2-byte port and splices the stream (a QUIC stream, or a phase 4b TLS connection) to that
// port's local target. kind is "quic" or "tcp" for the log lines.
func (s *punchServer) serveStream(ctx context.Context, st net.Conn, kind string) {
	start := time.Now()
	defer st.Close()
	_ = st.SetReadDeadline(time.Now().Add(streamHdrWait)) // SECURITY: no slow header (CWE-400)
	var hdr [2]byte
	if _, err := io.ReadFull(st, hdr[:]); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(hdr[:]))
	target, ok := s.cfg.Forward[port]
	if !ok { // SECURITY: only the operator's ports (CWE-441)
		s.cfg.Logf("reach %s kind=stream port=%d outcome=refused:port", kind, port)
		return
	}
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	default:
		s.cfg.Logf("reach %s kind=stream port=%d outcome=refused:busy", kind, port)
		return
	}
	local, err := (&net.Dialer{Timeout: s.cfg.DialTimeout}).DialContext(ctx, "tcp", target)
	if err != nil {
		s.cfg.Logf("reach %s kind=stream port=%d outcome=failed:local", kind, port)
		return
	}
	defer local.Close()
	_ = st.SetReadDeadline(time.Time{})
	kex, _ := ConnKeyExchange(st) // SHP-N3: read before the splice closes st
	up, down := splice(st, st, local, s.cfg.IdleTimeout)
	s.cfg.Logf("reach %s kind=stream port=%d outcome=ok bytes_in=%d bytes_out=%d ms=%d key_exchange=%q", kind, port, up,
		down, time.Since(start).Milliseconds(), kex)
}

// allow applies the punch budget of this agent.
func (s *punchServer) allow() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if time.Since(s.countT) >= time.Minute {
		s.countT, s.count = time.Now(), 0
	}
	if s.count >= punchPerMin {
		return false
	}
	s.count++
	return true
}

// answer handles one punch request from the relay. It returns the answer to send, and starts the probes.
func (s *punchServer) answer(ctx context.Context, m controlMsg, stunServers []string) (controlMsg, bool) {
	// SECURITY: the relay is semi-trusted: id, nonce and candidates are checked here too (CWE-20).
	if !connIDRe.MatchString(m.ID) || !nonceRe.MatchString(m.Nonce) {
		return controlMsg{}, false
	}
	peer, err := parseCands(m.Cands, s.cfg.AllowLoopback)
	// SECURITY: one public address per family only (R4, CWE-406): the relay or rendezvous passes on only the one the
	// dialer's connection came from, so a second one of the same family means a lying relay or a crafted request.
	if v4, v6 := publicPerFamily(peer); err != nil || v4 > 1 || v6 > 1 {
		s.cfg.Logf("reach punch kind=answer outcome=refused:candidates")
		return controlMsg{}, false
	}
	if !s.allow() {
		s.cfg.Logf("reach punch kind=answer outcome=refused:rate")
		return controlMsg{}, false
	}
	actx, cancel := context.WithTimeout(ctx, stunWait+time.Second)
	mine := s.peer.candidates(actx, stunList{servers: stunServers, publicOnly: s.cfg.relayPublicOnly}, s.cfg.AllowLoopback)
	cancel()
	// Phase 4b: the router-mapped TCP address joins the signed candidates when the router gave it a port number of
	// its own (the dialer tries TCP to every candidate, so an equal ip:port is already covered). It passed checkExt.
	if ap, ok := s.tcpPM.external(); ok && len(mine) > 0 && len(mine) < maxCands && !slices.Contains(mine, ap) {
		mine = append(mine, ap)
	}
	if s.cfg.turnOnly {
		mine = nil // tests only: offer nothing but the TURN relayed candidates
	}
	// Phase 7 (turn.go): the dialer's own TURN relayed candidates, checked against the operator's allow-list.
	// They are used only when this agent runs TURN itself or the operator accepts them (TURNPeers): deny by default.
	var turnPeer []netip.AddrPort
	if s.cfg.TURN != nil || s.cfg.TURNPeers {
		var ok bool
		if turnPeer, ok = keepTurnCands(m.TurnCands, s.cfg.TURNPeerAllow, s.cfg.AllowLoopback); !ok {
			s.cfg.Logf("reach punch kind=answer outcome=refused:turn_candidates")
			return controlMsg{}, false
		}
	}
	// The probe targets come from the punch socket's own candidates only, before any TURN candidate joins, so a TURN
	// server's address never counts as "the same NAT" (R4).
	targets := punchTargets(peer, mine, s.cfg.AllowLoopback)
	allocs := s.turn.allocs()
	for _, a := range allocs {
		if len(mine) < maxCands && !slices.Contains(mine, a.relayed) {
			mine = append(mine, a.relayed) // signed below like every candidate (R1)
		}
	}
	if len(mine) == 0 {
		s.cfg.Logf("reach punch kind=answer outcome=failed:no_candidates")
		return controlMsg{}, false
	}
	var lend *turnLend
	if m.TurnLend {
		lend = s.turn.lend(publicIPs(peer))
	}
	gid := GatewayIDOf(s.cfg.Key.Public().(ed25519.PublicKey))
	peerText, mineText := candText(peer), candText(mine)
	peerText = append(peerText, candText(turnPeer)...) // echoed so the dialer sees what the gateway accepted
	payload := punchPayload(m.Nonce, gid, peerText, mineText, s.certDER)
	if lend != nil {
		payload = append(payload, lendPayload(lend)...)
	}
	sig := ed25519.Sign(s.cfg.Key, payload)
	all := append(slices.Clone(targets), publicTargets(turnPeer, s.cfg.AllowLoopback)...)
	pctx, pcancel := context.WithTimeout(ctx, time.Duration(probeRounds)*probeEvery+time.Second)
	go func() { defer pcancel(); s.peer.probe(pctx, all) }()
	for _, a := range allocs {
		// SECURITY: the allocation sends only to the dialer's public candidates (turnTargetOK, CWE-918); the probes
		// also install its TURN permissions for them, so their datagrams reach the relayed candidate.
		go a.probe(pctx, append(publicTargets(peer, s.cfg.AllowLoopback), turnPeer...), s.cfg.AllowLoopback)
	}
	s.cfg.Logf("reach punch kind=answer outcome=ok cands=%d targets=%d turn=%d turn_peer=%d lend=%t", len(mine),
		len(all), len(allocs), len(turnPeer), lend != nil)
	return controlMsg{T: "punch_answer", ID: m.ID, Peer: peerText, Cands: mineText,
		Cert:      base64.StdEncoding.EncodeToString(s.certDER),
		PublicKey: base64.StdEncoding.EncodeToString(s.cfg.Key.Public().(ed25519.PublicKey)),
		Sig:       base64.StdEncoding.EncodeToString(sig), Turn: lend}, true
}

// ---- the dialer side ----------------------------------------------------------------------------------------------

// quicPath is an established direct path to one gateway: a QUIC connection (c set), or, phase 4b, a TLS-over-TCP
// address of the gateway agent (tcp set) where each new connection is a new verified TLS session.
type quicPath struct {
	c   *quic.Conn
	tcp netip.AddrPort
	tc  *tls.Config // for tcp: the pinned certificate as the only root, ALPN tcpALPN
	// Phase 7: via "turn" = QUIC from this dialer's TURN allocation (own or borrowed); borrowed is closed with it.
	via      string
	borrowed *turnAlloc
	// tcpKex (SHP-N3) is the key exchange of the first TLS session to tcp; every later one is checked by itself.
	tcpKex string
}

// keyExchange names the key exchange of the path's session (SHP-N3).
func (p *quicPath) keyExchange() string {
	if p.c != nil {
		return KeyExchange(p.c.ConnectionState().TLS)
	}
	return p.tcpKex
}

// check refuses the path when this dialer requires a post-quantum key exchange and the path's session has none: it
// closes the path, telling the agent why, and returns ErrPostQuantumRequired.
func (p *quicPath) check(require bool) error {
	err := CheckKeyExchange(require, p.keyExchange())
	if err != nil {
		if p.c != nil {
			_ = p.c.CloseWithError(quicNoPostQuantum, quicNoPostQuantumText)
		}
		p.close("")
	}
	return err
}

// goneReason is the log word for why a QUIC path ended.
func (p *quicPath) goneReason() string {
	if p.c != nil && closedForPostQuantum(context.Cause(p.c.Context())) {
		return "post_quantum_required"
	}
	return "quic_closed"
}

// kind names the path for Path and the log lines: "quic", "turn" or "tcp".
func (p *quicPath) kind() string {
	if p.via != "" {
		return p.via
	}
	if p.c != nil {
		return "quic"
	}
	return "tcp"
}

// closed is done when a QUIC path's connection ends; a TCP path has no connection of its own, so it never closes
// by itself (it is dropped when a dial on it fails).
func (p *quicPath) closed() <-chan struct{} {
	if p.c != nil {
		return p.c.Context().Done()
	}
	return nil
}

// close ends a QUIC path's connection (a TCP path holds none).
func (p *quicPath) close(reason string) {
	if p.c != nil {
		_ = p.c.CloseWithError(0, reason)
	}
	if p.borrowed != nil {
		p.borrowed.close() // a borrowed TURN allocation lives only as long as its path
	}
}

// punchState is the dialer's punching state (in Dialer).
type punchState struct {
	mu      sync.Mutex
	peer    *udpPeer
	paths   map[string]*quicPath
	running map[string]bool
	last    map[string]time.Time
}

// retryAfter is how long the dialer waits after a failed punch before it tries that gateway again.
const retryAfter = 2 * time.Minute

// directConn opens a stream to port on an established path, or returns nil.
func (d *Dialer) directConn(ctx context.Context, id string, port int) net.Conn {
	d.ps.mu.Lock()
	p := d.ps.paths[id]
	d.ps.mu.Unlock()
	if p == nil {
		return nil
	}
	if p.c == nil {
		c, err := dialTCPPath(ctx, p.tcp, p.tc, d.RequirePostQuantum) // SHP-N3: each connection is a session of its own
		if err == nil {
			err = writePortHdr(c, port)
		}
		if err != nil {
			if c != nil {
				_ = c.Close()
			}
			d.dropPath(id, p)
			d.logf("reach dial kind=path gateway=%s path=relay reason=tcp_failed", id)
			return nil
		}
		return c
	}
	sctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	st, err := p.c.OpenStreamSync(sctx)
	if err != nil {
		d.dropPath(id, p)
		return nil
	}
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(port))
	if _, err := st.Write(hdr[:]); err != nil {
		st.CancelRead(0)
		_ = st.Close()
		d.dropPath(id, p)
		return nil
	}
	return &streamConn{Stream: st, c: p.c, via: p.via}
}

func (d *Dialer) dropPath(id string, p *quicPath) {
	d.ps.mu.Lock()
	if d.ps.paths[id] == p {
		delete(d.ps.paths, id)
	}
	d.ps.mu.Unlock()
	p.close("")
}

// Path reports the path new connections to gateway id use now: "quic", "tcp" (phase 4b) or "relay" (status view,
// tests).
func (d *Dialer) Path(id string) string {
	d.ps.mu.Lock()
	defer d.ps.mu.Unlock()
	if p := d.ps.paths[id]; p != nil {
		return p.kind()
	}
	return "relay"
}

// maybePunch starts one background punch attempt to gateway id, unless one runs or one failed recently.
func (d *Dialer) maybePunch(id string) {
	d.ps.mu.Lock()
	if d.ps.paths == nil {
		d.ps.paths, d.ps.running, d.ps.last = map[string]*quicPath{}, map[string]bool{}, map[string]time.Time{}
	}
	if d.ps.paths[id] != nil || d.ps.running[id] || time.Since(d.ps.last[id]) < retryAfter {
		d.ps.mu.Unlock()
		return
	}
	d.ps.running[id] = true
	d.ps.last[id] = time.Now()
	d.ps.mu.Unlock()
	go func() {
		start := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), punchTimeout)
		defer cancel()
		p, err := d.punch(ctx, id)
		d.ps.mu.Lock()
		d.ps.running[id] = false
		if err == nil {
			d.ps.paths[id] = p
			d.ps.mu.Unlock()
			d.logPunched(id, p, start)
			if done := p.closed(); done != nil {
				go func() {
					<-done
					d.dropPath(id, p)
					d.logf("reach dial kind=path gateway=%s path=relay reason=%s", id, p.goneReason())
				}()
			}
			return
		}
		d.ps.mu.Unlock()
		d.logf("reach dial kind=punch gateway=%s outcome=failed err=%q", id, err.Error())
	}()
}

func (d *Dialer) logf(format string, args ...any) {
	if d.Logf != nil {
		d.Logf(format, args...)
	}
}

// logPunched writes the line of a new direct path. net= is PRC-B-38 (netscope.go), key_exchange= SHP-N3
// (keyexchange.go); both are fixed words (CWE-117).
func (d *Dialer) logPunched(id string, p *quicPath, start time.Time) {
	d.logf("reach dial kind=punch gateway=%s outcome=ok path=%s ms=%d net=%s key_exchange=%q", id, p.kind(),
		time.Since(start).Milliseconds(), p.scope(), p.keyExchange())
}

// udp returns the dialer's shared UDP socket, opened on first use.
func (d *Dialer) udp() (*udpPeer, error) {
	d.ps.mu.Lock()
	defer d.ps.mu.Unlock()
	if d.ps.peer != nil {
		return d.ps.peer, nil
	}
	p, err := newUDPPeer(context.Background(), ":0")
	if err != nil {
		return nil, err
	}
	d.ps.peer = p
	return p, nil
}

// punch runs the signaling through the first relay that answers, then probes and dials QUIC and, phase 4b, TLS over
// TCP to the same signed candidates; the first verified handshake is the path. Phase 7: QUIC from the dialer's own
// TURN allocation and from a borrowed one (lent by the gateway) races the same handshake.
func (d *Dialer) punch(ctx context.Context, id string) (*quicPath, error) {
	p, err := d.udp()
	if err != nil {
		return nil, err
	}
	var addrs []string // a relay answers STUN on its own host and port, over UDP
	for _, r := range d.Relays {
		addrs = append(addrs, r.Addr)
	}
	mine := p.candidates(ctx, stunList{servers: append(addrs, d.STUN...), publicOnly: d.PublicOnly}, d.AllowLoopback)
	if len(mine) == 0 {
		return nil, errors.New("reach: no UDP candidates (UDP blocked?)")
	}
	nb := make([]byte, 32)
	if _, err := rand.Read(nb); err != nil {
		return nil, err
	}
	nonce := hex.EncodeToString(nb)
	offer := controlMsg{T: "offer", Nonce: nonce, Cands: candText(mine), TurnLend: d.TURNBorrow}
	own := d.ownTURN(ctx)
	if own != nil {
		offer.TurnCands = []string{own.relayed.String()}
	}
	// Every candidate this dialer offered: the gateway may echo any of them in its signed "peer" list.
	offered := append(slices.Clone(offer.Cands), offer.TurnCands...)
	var last error = errors.New("reach: no relay or rendezvous")
	// Signaling: every relay first, then every rendezvous (phase 3b): two independent paths, either may fail.
	signals := make([]func() (controlMsg, error), 0, len(d.Relays)+len(d.Rendezvous))
	for _, r := range d.Relays {
		signals = append(signals, func() (controlMsg, error) { return d.signal(ctx, r, id, offer) })
	}
	for _, ep := range d.Rendezvous {
		signals = append(signals, func() (controlMsg, error) { return d.signalRendezvous(ctx, ep, id, offer) })
	}
	for _, sig := range signals {
		if ctx.Err() != nil {
			break
		}
		ans, err := sig()
		if err != nil {
			last = err
			continue
		}
		cands, tc, err := checkAnswer(ans, id, nonce, offered, d.AllowLoopback)
		if err != nil {
			return nil, err
		}
		sessionTLSWith(tc, d.groups)
		targets := punchTargets(cands, mine, d.AllowLoopback)
		if len(targets) == 0 {
			return nil, errors.New("reach: no usable gateway candidate")
		}
		pctx, pcancel := context.WithCancel(ctx)
		go p.probe(pctx, targets)
		path, err := d.dialAll(pctx, p, targets, cands, tc, own, ans.Turn)
		pcancel()
		if err == nil {
			// SECURITY: SHP-N3: every direct path ends at the same agent with the same TLS, so one check of the winner
			// decides; a classical path is never used while the switch is on (CWE-757).
			if err = path.check(d.RequirePostQuantum); err != nil {
				return nil, err
			}
		}
		return path, err
	}
	return nil, last
}

// dialAll races the direct dial (dialDirect: QUIC and TCP from the punch socket) against QUIC through this dialer's
// own TURN allocation and through one borrowed with the gateway's lent credentials; the first verified handshake
// wins, every other path is closed.
//
// Security: TURN paths dial only the gateway's signed public candidates (publicTargets, CWE-918) and verify the same
// pinned certificate (R1, CWE-295); a borrowed allocation is closed with its path, or at once when it loses.
func (d *Dialer) dialAll(ctx context.Context, p *udpPeer, targets, cands []netip.AddrPort, tc *tls.Config,
	own *turnAlloc, lend *turnLend) (*quicPath, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type res struct {
		p   *quicPath
		err error
	}
	ch := make(chan res, 3)
	n := 0
	if !d.noDirectUDP {
		n++
		go func() {
			pth, err := dialDirect(ctx, p.tr, targets, tc, !d.noQUIC, d.RequirePostQuantum)
			ch <- res{pth, err}
		}()
	}
	pub := publicTargets(cands, d.AllowLoopback)
	viaTURN := func(a *turnAlloc, borrowed bool) {
		go a.probe(ctx, pub, d.AllowLoopback) // installs this allocation's permissions for the gateway's candidates
		c, err := dialFirst(ctx, a.tr, pub, tc)
		if err != nil {
			if borrowed {
				a.close()
			}
			ch <- res{nil, err}
			return
		}
		pth := &quicPath{c: c, via: "turn"}
		if borrowed {
			pth.borrowed = a
		}
		ch <- res{pth, nil}
	}
	if own != nil && len(pub) > 0 {
		n++
		go viaTURN(own, false)
	}
	if lend != nil && d.TURNBorrow && len(pub) > 0 {
		n++
		go func() {
			a := d.borrowTURN(ctx, lend)
			if a == nil {
				ch <- res{nil, errors.New("reach: no lent TURN server worked")}
				return
			}
			viaTURN(a, true)
		}()
	}
	if n == 0 {
		return nil, errors.New("reach: no direct path to try")
	}
	var won *quicPath
	var errs []error
	for range n {
		r := <-ch
		if r.err != nil {
			errs = append(errs, r.err)
			continue
		}
		if won == nil {
			won = r.p
			cancel() // stop the others
			continue
		}
		r.p.close("duplicate")
	}
	if won == nil {
		return nil, errors.Join(errs...)
	}
	return won, nil
}

// punchedConn is DialGateway without any relay: use the direct path, punching one first when there is none.
func (d *Dialer) punchedConn(ctx context.Context, id string, port int) (net.Conn, error) {
	if c := d.directConn(ctx, id, port); c != nil {
		return c, nil
	}
	start := time.Now()
	pctx, cancel := context.WithTimeout(ctx, punchTimeout)
	p, err := d.punch(pctx, id)
	cancel()
	if err != nil {
		d.logf("reach dial kind=punch gateway=%s outcome=failed err=%q", id, err.Error())
		return nil, err
	}
	d.ps.mu.Lock()
	if d.ps.paths == nil {
		d.ps.paths, d.ps.running, d.ps.last = map[string]*quicPath{}, map[string]bool{}, map[string]time.Time{}
	}
	if old := d.ps.paths[id]; old != nil {
		d.ps.mu.Unlock()
		p.close("") // another dial won the race; use its path
	} else {
		d.ps.paths[id] = p
		d.ps.mu.Unlock()
		d.logPunched(id, p, start)
		if done := p.closed(); done != nil {
			go func() { <-done; d.dropPath(id, p) }()
		}
	}
	if conn := d.directConn(ctx, id, port); conn != nil {
		return conn, nil
	}
	return nil, errors.New("reach: the direct path closed")
}

// signal sends the offer through relay r and reads the gateway's answer.
func (d *Dialer) signal(ctx context.Context, r RelayEndpoint, id string, offer controlMsg) (controlMsg, error) {
	timeout := d.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	c, err := dialEndpoint(ctx, d.guarded(r), d.RootCAs, timeout)
	if err != nil {
		return controlMsg{}, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(punchTimeout))
	if _, err := io.WriteString(c, "PUNCH "+id+"\n"); err != nil {
		return controlMsg{}, err
	}
	if err := writeMsg(c, offer); err != nil {
		return controlMsg{}, err
	}
	m, err := readMsg(newLineReader(c))
	if err != nil {
		return controlMsg{}, err
	}
	if m.T == "error" {
		code := m.Code
		if !regexpCode.MatchString(code) {
			code = "unknown"
		}
		return controlMsg{}, fmt.Errorf("%w: %s", ErrRelayRefused, code)
	}
	return m, nil
}

// dialDirect races QUIC (dialFirst) and phase 4b TLS over TCP (tcpFirst) to the same signed targets and returns the
// first verified path; the loser is closed. The TCP side finds a gateway whose agent runs --punch-tcp (router-mapped,
// forwarded or public) even when this network blocks UDP; against an older agent it simply fails.
//
// Security: both sides dial only the candidates the gateway signed (checkAnswer) and filtered by punchTargets (R4),
// and both verify the gateway's pinned certificate with full TLS 1.3 verification (R1, CWE-295) before any byte of
// the node's own connection is sent.
// quicOn false skips QUIC (tests only, Dialer.noQUIC). require is Dialer.RequirePostQuantum: the TCP side checks it in the
// handshake; the caller checks the winner of either kind (quicPath.check).
func dialDirect(ctx context.Context, tr *quic.Transport, targets []netip.AddrPort, tc *tls.Config, quicOn, require bool) (*quicPath, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type res struct {
		p   *quicPath
		err error
	}
	ch := make(chan res, 2)
	go func() {
		if !quicOn {
			ch <- res{nil, errors.New("reach: QUIC off")}
			return
		}
		c, err := dialFirst(ctx, tr, targets, tc)
		if err != nil {
			ch <- res{nil, err}
			return
		}
		ch <- res{&quicPath{c: c}, nil}
	}()
	ttc := tc.Clone()
	ttc.NextProtos = []string{tcpALPN}
	go func() {
		ap, kex, err := tcpFirst(ctx, targets, ttc, require)
		if err != nil {
			ch <- res{nil, err}
			return
		}
		ch <- res{&quicPath{tcp: ap, tc: ttc, tcpKex: kex}, nil}
	}()
	var won *quicPath
	var errs []error
	for range 2 {
		r := <-ch
		if r.err != nil {
			errs = append(errs, r.err)
			continue
		}
		if won == nil {
			won = r.p
			cancel() // stop the other side
			continue
		}
		r.p.close("duplicate")
	}
	if won == nil {
		return nil, errors.Join(errs...)
	}
	return won, nil
}

// tcpFirst opens TLS over TCP to every target at once and returns the address of the first verified handshake and its
// key exchange (that connection is closed again; each forwarded connection opens its own, see directConn).
func tcpFirst(ctx context.Context, targets []netip.AddrPort, tc *tls.Config, require bool) (netip.AddrPort, string, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type res struct {
		ap  netip.AddrPort
		kex string
		err error
	}
	ch := make(chan res, len(targets))
	for _, t := range targets {
		go func(t netip.AddrPort) {
			c, err := dialTCPPath(ctx, t, tc, require)
			kex := ""
			if c != nil {
				kex = c.KeyExchange()
				_ = c.Close()
			}
			ch <- res{t, kex, err}
		}(t)
	}
	// SECURITY: a fixed text: the dial errors name the candidate address, and this error is logged (CWE-532). The two
	// refusals of SHP-N3 are fixed texts too, and they say why.
	last := errors.New("reach: no TCP direct path")
	for range targets {
		r := <-ch
		if r.err == nil {
			return r.ap, r.kex, nil
		}
		for _, known := range []error{ErrPostQuantumRequired, ErrPeerRequiresPostQuantum} {
			if errors.Is(r.err, known) {
				last = known
			}
		}
	}
	return netip.AddrPort{}, "", last
}

// dialTCPPath opens one verified TLS 1.3 connection over TCP to a gateway agent (phase 4b).
//
// Security: tc pins the certificate from the signed answer as the only root, with the relay name as server name and
// ALPN tcpALPN; a server that does not prove the gateway key, or does not speak tcpALPN, is refused (R1, CWE-295).
//
// require is Dialer.RequirePostQuantum; a refusal by either end comes back as one of the two errors of keyexchange.go.
func dialTCPPath(ctx context.Context, ap netip.AddrPort, tc *tls.Config, require bool) (*tcpPathConn, error) {
	dctx, cancel := context.WithTimeout(ctx, tcpHandshake)
	defer cancel()
	start := time.Now()
	raw, err := (&net.Dialer{}).DialContext(dctx, "tcp", ap.String())
	if err != nil {
		return nil, err
	}
	// A connect faster than the clock's tick (Windows reads a coarse clock; loopback in tests) measures 0, which
	// would read as "no sample". The connect did succeed, so the floor is 1 microsecond (found by the PC run r8d).
	connect := max(time.Since(start), time.Microsecond)
	w := newWatchedConn(raw, false, require) // SHP-N3: the same check as on a relayed stream (watchconn.go)
	c := tls.Client(w, tc.Clone())
	if err := c.HandshakeContext(dctx); err != nil {
		if refused := w.keyExchangeRefusal(); refused != nil {
			err = refused
		}
		_ = w.Close()
		return nil, err
	}
	// SECURITY: the TLS stack has the last word, not the reading of the hellos (defence in depth, CWE-757).
	if err := CheckKeyExchange(require, KeyExchange(c.ConnectionState())); err != nil {
		_ = c.Close()
		return nil, err
	}
	if c.ConnectionState().NegotiatedProtocol != tcpALPN {
		_ = c.Close()
		return nil, errors.New("reach: the TCP direct path did not agree on its protocol")
	}
	return &tcpPathConn{Conn: c, connect: connect}, nil
}

// writePortHdr sends the 2-byte port that starts every direct stream (QUIC stream or phase 4b TCP connection).
func writePortHdr(c net.Conn, port int) error {
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(port))
	_, err := c.Write(hdr[:])
	return err
}

// dialFirst opens QUIC to every target at once and keeps the first handshake that completes.
func dialFirst(ctx context.Context, tr *quic.Transport, targets []netip.AddrPort, tc *tls.Config) (*quic.Conn, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type res struct {
		c   *quic.Conn
		err error
	}
	ch := make(chan res, len(targets))
	for _, t := range targets {
		go func(t netip.AddrPort) {
			c, err := tr.Dial(ctx, net.UDPAddrFromAddrPort(t), tc.Clone(), quicConfig())
			ch <- res{c, err}
		}(t)
	}
	var won *quic.Conn
	var last error = errors.New("reach: punch timed out")
	for range targets {
		r := <-ch
		if r.err != nil {
			last = r.err
			continue
		}
		if won == nil {
			won = r.c
			cancel() // stop the other attempts
			continue
		}
		_ = r.c.CloseWithError(0, "duplicate")
	}
	if won == nil {
		return nil, last
	}
	return won, nil
}
