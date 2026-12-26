package reach

// portforward.go: forward a listening port of a remote machine's dev server to this machine over the reach tunnel
// (plan row SHP-N15, docs/features/reach-port-forward.md; concept from Sheprd, Apache-2.0, ideas only, no code
// copied, credited in CREDITS.md).
//
// It is a small service on top of the existing reach paths, not a second tunnel. The serving agent (`p2preach serve
// --port-forward-ports ...`) puts one more entry in its forward map (the "service port"), which points at a loopback
// listener of PortForwardServer. A device reaches that service port with the ordinary Dialer (relay, allow-list
// relay, relay list, punch), so every path, cap and pin of reach applies unchanged. Inside each such stream the two
// sides run TLS 1.3 with both sides' Ed25519 keys, then one JSON line:
//
//	device -> {"t":"open","port":<1-65535>}           open a forward to a loopback port of the serving machine
//	server -> {"t":"ok","forward":<32 hex>}           or {"t":"error","code":<fixed word>} and close
//	device -> {"t":"ping"} every 20 s; server -> {"t":"pong"}   (this stream is the forward: closing it ends it)
//	device -> {"t":"conn","forward":<32 hex>}         on a new stream: one TCP connection of that forward
//	server -> {"t":"ok"} then raw bytes               or {"t":"error","code":<fixed word>} and close
//
// Inputs / trust boundaries: every byte on the service listener is untrusted (a relay, any device that can dial the
// agent, and any local process, since the listener is on loopback). A device is trusted for nothing until its TLS
// handshake proved an Ed25519 key that is on the operator's key list. The relay is semi-trusted: it carries
// ciphertext only and cannot read or change the forwarded bytes. On the device side the local listener's clients are
// local processes of the same person.
// Outputs: TCP connections to 127.0.0.1 or ::1 on the serving machine, on ports the operator listed, and nothing
// else; a loopback listener on the device; audit lines of fixed words, key ids, forward ids and ports (never
// addresses, payload or key material, CWE-532, CWE-117).
//
// Security controls:
//   - CWE-918 (SSRF), CWE-441: the device names a port number only. The target address is built here from a fixed
//     loopback literal and that number, and only when the number is on the operator's allow-list, which is empty by
//     default (deny by default, NIST AC-3, CM-7). There is no host field in the protocol at all.
//   - CWE-306, CWE-287, CWE-295: mutual TLS 1.3. The device pins the serving agent's public key; the server takes the
//     device's key from its certificate (TLS proves the private key) and checks it against the key list. An unlisted
//     key gets a clear refusal and no forward.
//   - CWE-668: the device-side listener must be a loopback TCP address; anything else is refused before any dial.
//   - NIST AU-2, AU-3, AC-2(3), CWE-613: every forward is listed with the key id that opened it and the time, can be
//     closed by the operator, ends when its key leaves the list, and is closed after an idle time.
//   - CWE-400, CWE-770: caps on forwards, connections per forward, pending handshakes, message size, handshake time
//     and idle time.
//   - CWE-20: strict JSON (unknown fields refused), canonical ids, fixed refusal words.
//   - CWE-757, NIST SC-8 (SHP-N3, keyexchange.go): the session prefers the post-quantum hybrid key exchange, says which
//     one it got (list, audit lines), and with RequirePostQuantum either side refuses a classical one with a word.
//
// Dependencies: Go standard library only (crypto/tls, crypto/ed25519).

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// PortForwardALPN is the TLS protocol name of the port-forward service.
	PortForwardALPN = "p2preach-fwd/1"
	// DefaultPortForwardService is the tunnel port the service uses unless the operator picks another.
	DefaultPortForwardService = 4700
	// MaxPortForwardPorts is the most ports one agent may expose (CWE-770).
	MaxPortForwardPorts = 16
	maxFwdMsg           = 256 // one port-forward message line (CWE-400)
	fwdHandshakeWait    = 10 * time.Second
	fwdPingEvery        = 20 * time.Second
	fwdSilence          = 60 * time.Second // a forward whose device stops pinging is closed
)

// Refusal words of the port-forward service. They are the whole vocabulary: a device never sees free text.
const (
	FwdUnknownKey      = "unknown_key"       // the device's key is not on the serving side's key list
	FwdPortNotAllowed  = "port_not_allowed"  // the port is not on the serving side's port allow-list
	FwdTooManyForwards = "too_many_forwards" // the cap on open forwards, for one device or for all, is reached
	FwdTooManyConns    = "too_many_conns"    // the forward's cap on connections at once is reached
	FwdUnknownForward  = "unknown_forward"   // no such forward for this key (closed, idle, or never opened)
	FwdTargetDown      = "target_down"       // nothing listens on the loopback port right now
	FwdBadRequest      = "bad_request"       // a message of the wrong shape
	// FwdPostQuantum: one side requires a post-quantum key exchange and the session has none (SHP-N3). It is the only
	// word the device may send too, before it closes, so that the serving side's audit line says why.
	FwdPostQuantum = "post_quantum_required"
)

var fwdWords = map[string]bool{FwdUnknownKey: true, FwdPortNotAllowed: true, FwdTooManyForwards: true,
	FwdTooManyConns: true, FwdUnknownForward: true, FwdTargetDown: true, FwdBadRequest: true, FwdPostQuantum: true}

// fwdMsg is every port-forward message; unused fields stay empty.
type fwdMsg struct {
	T       string `json:"t"`
	Port    int    `json:"port,omitempty"`
	Forward string `json:"forward,omitempty"`
	Code    string `json:"code,omitempty"`
}

// readFwdMsg reads one strict JSON line of at most maxFwdMsg bytes.
//
// Security: bounded before parsing (CWE-400); unknown fields and trailing data are refused (CWE-20).
func readFwdMsg(r *bufio.Reader) (fwdMsg, error) {
	var m fwdMsg
	var b []byte
	for {
		c, err := r.ReadByte()
		if err != nil {
			return m, err
		}
		if c == '\n' {
			break
		}
		if len(b) >= maxFwdMsg {
			return m, errors.New("reach: port-forward message too long")
		}
		b = append(b, c)
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields() // SECURITY: strict messages (CWE-20)
	if err := dec.Decode(&m); err != nil {
		return m, errors.New("reach: bad port-forward message")
	}
	if _, err := dec.Token(); err != io.EOF {
		return m, errors.New("reach: trailing data in port-forward message")
	}
	return m, nil
}

func writeFwdMsg(w io.Writer, m fwdMsg) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	_, err = w.Write(append(b, '\n'))
	return err
}

// ParsePortList reads the operator's port allow-list: "3000,5173" (commas or spaces), at most MaxPortForwardPorts
// canonical port numbers, no duplicates. An empty text is an empty list (nothing exposed).
//
// Security: numbers only, so the list can never name a host (CWE-918); any other text is an error (CWE-20).
func ParsePortList(text string) ([]int, error) {
	var out []int
	seen := map[int]bool{}
	for _, e := range strings.FieldsFunc(text, func(r rune) bool { return r == ',' || r == ' ' }) {
		p, err := strconv.Atoi(e)
		if err != nil || p < 1 || p > 65535 || strconv.Itoa(p) != e {
			return nil, fmt.Errorf("bad port %q", e)
		}
		if seen[p] {
			return nil, fmt.Errorf("port %d listed twice", p)
		}
		seen[p] = true
		out = append(out, p)
	}
	if len(out) > MaxPortForwardPorts {
		return nil, fmt.Errorf("at most %d ports", MaxPortForwardPorts)
	}
	return out, nil
}

// has reports whether pub is on the list now.
func (a *DialAllowList) has(pub ed25519.PublicKey) bool {
	s := base64.StdEncoding.EncodeToString(pub)
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, k := range a.keys {
		if k == s {
			return true
		}
	}
	return false
}

// PortForwardConfig sets up the serving side.
type PortForwardConfig struct {
	// Key is the serving agent's Ed25519 key (the same key as its tunnel); devices pin its public half.
	Key ed25519.PrivateKey
	// Ports is the allow-list of loopback ports devices may open. Empty is an error: an agent with nothing to
	// expose does not start the service at all.
	Ports []int
	// Keys is the list of device keys allowed to open forwards (the type the dial allow-list uses, so one list can
	// serve both). A key removed from it loses its forwards at once. Required; an empty list allows nobody.
	Keys *DialAllowList
	// MaxForwards is the most forwards open at once (default 8, at most 64).
	MaxForwards int
	// MaxPerDevice is the most forwards one device key may have open at once, 1 to MaxForwards. 0 = automatic: all of
	// them while one device is allowed, otherwise half of MaxForwards, rounded up.
	MaxPerDevice int
	// MaxConns is the most TCP connections of one forward at once (default 16, at most 256).
	MaxConns int
	// IdleTimeout closes a forward that carried no connection for this long, and a connection silent this long
	// (default 10 min).
	IdleTimeout time.Duration
	// DialTimeout is the limit for connecting to the loopback target (default 5 s).
	DialTimeout time.Duration
	// RequirePostQuantum refuses a device whose session has no post-quantum key exchange (SHP-N3). Off by default.
	RequirePostQuantum bool
	Logf               func(format string, args ...any)
}

// PortForwardInfo is one open forward as the operator sees it.
type PortForwardInfo struct {
	ID       string    `json:"id"`        // 32 hex, random
	KeyID    string    `json:"key_id"`    // who opened it: the 40-hex id of the device's public key (GatewayIDOf)
	Port     int       `json:"port"`      // the loopback port on the serving machine
	Opened   time.Time `json:"opened"`    // when it was opened (UTC)
	Conns    int       `json:"conns"`     // TCP connections open now
	ConnsAll uint64    `json:"conns_all"` // TCP connections carried since it was opened
	BytesIn  uint64    `json:"bytes_in"`  // device -> dev server
	BytesOut uint64    `json:"bytes_out"` // dev server -> device
	// KeyExchange is "post-quantum hybrid" or "classical" (keyexchange.go): the weakest of this forward's sessions.
	KeyExchange string `json:"key_exchange"`
}

// pfForward is one open forward.
type pfForward struct {
	id, keyID string
	pub       ed25519.PublicKey
	port      int
	opened    time.Time
	ctl       net.Conn // the control stream; closing it ends the forward
	mu        sync.Mutex
	conns     map[net.Conn]struct{}
	lastUsed  time.Time
	closed    bool
	kex       string // key exchange word: of the control stream, or of a weaker data stream (under mu)
	connsAll  atomic.Uint64
	in, out   atomic.Uint64
}

// PortForwardServer is the serving side. Create it with NewPortForwardServer and give Serve a loopback listener
// whose address is the tunnel's forward target for the service port.
type PortForwardServer struct {
	cfg      PortForwardConfig
	tls      *tls.Config
	ports    map[int]bool
	mu       sync.Mutex
	forwards map[string]*pfForward
	pending  chan struct{} // streams in handshake or carrying data (CWE-770)
}

// NewPortForwardServer checks cfg and returns the server.
//
// Security: fails closed on every missing or out-of-range value (NIST CM-6); the port allow-list must not be empty
// and holds numbers only (CWE-918).
func NewPortForwardServer(cfg PortForwardConfig) (*PortForwardServer, error) {
	if len(cfg.Key) != ed25519.PrivateKeySize {
		return nil, errors.New("reach: port forwarding needs the agent's Ed25519 key")
	}
	if cfg.Keys == nil {
		return nil, errors.New("reach: port forwarding needs the list of device keys allowed to open forwards")
	}
	if len(cfg.Ports) == 0 || len(cfg.Ports) > MaxPortForwardPorts {
		return nil, fmt.Errorf("reach: port forwarding needs 1 to %d allowed ports", MaxPortForwardPorts)
	}
	ports := map[int]bool{}
	for _, p := range cfg.Ports {
		if p < 1 || p > 65535 || ports[p] {
			return nil, fmt.Errorf("reach: allowed port %d out of range or listed twice", p)
		}
		ports[p] = true
	}
	if cfg.MaxForwards == 0 {
		cfg.MaxForwards = 8
	}
	if cfg.MaxConns == 0 {
		cfg.MaxConns = 16
	}
	if cfg.MaxForwards < 1 || cfg.MaxForwards > 64 || cfg.MaxConns < 1 || cfg.MaxConns > 256 {
		return nil, errors.New("reach: port forwarding allows 1-64 forwards and 1-256 connections per forward")
	}
	if cfg.MaxPerDevice < 0 || cfg.MaxPerDevice > cfg.MaxForwards {
		return nil, errors.New("reach: the forwards per device must be 0 (automatic) or 1 to the most forwards")
	}
	if cfg.IdleTimeout == 0 {
		cfg.IdleTimeout = 10 * time.Minute
	}
	if cfg.IdleTimeout < 0 {
		return nil, errors.New("reach: port-forward idle time must be positive")
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 5 * time.Second
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	cert, _, err := selfCert(cfg.Key)
	if err != nil {
		return nil, err
	}
	s := &PortForwardServer{cfg: cfg, ports: ports, forwards: map[string]*pfForward{},
		// Every forward's control stream and connections, plus room for handshakes that will be refused.
		pending: make(chan struct{}, cfg.MaxForwards*(cfg.MaxConns+1)+16)}
	s.tls = SessionTLS(&tls.Config{Certificates: []tls.Certificate{cert},
		NextProtos: []string{PortForwardALPN}, SessionTicketsDisabled: true,
		// SECURITY: a client certificate is required. There is no CA: the certificate only carries the device's
		// Ed25519 key, whose private half the TLS 1.3 handshake proves (CertificateVerify); the key itself is then
		// checked against the operator's list in handle (CWE-287, CWE-306).
		ClientAuth: tls.RequireAnyClientCert,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if cs.NegotiatedProtocol != PortForwardALPN {
				return errors.New("reach: not a port-forward stream")
			}
			if _, ok := peerEd25519(cs); !ok {
				return errors.New("reach: the device certificate must carry an Ed25519 key")
			}
			return nil
		}})
	return s, nil
}

// peerEd25519 is the Ed25519 public key of the peer's leaf certificate.
func peerEd25519(cs tls.ConnectionState) (ed25519.PublicKey, bool) {
	if len(cs.PeerCertificates) == 0 {
		return nil, false
	}
	pub, ok := cs.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
	return pub, ok && len(pub) == ed25519.PublicKeySize
}

// loopbackOnly reports whether a is a TCP address on a loopback IP.
func loopbackOnly(a net.Addr) bool {
	ta, ok := a.(*net.TCPAddr)
	return ok && ta.IP.IsLoopback()
}

// Serve accepts port-forward streams on ln until ctx ends. ln must be a loopback TCP listener: the tunnel's forward
// map points the service port at it. Serve closes ln and every forward when it returns.
//
// Security: a listener on any other address is refused, so the service is reachable through the tunnel (and local
// processes) only (CWE-668).
func (s *PortForwardServer) Serve(ctx context.Context, ln net.Listener) error {
	defer ln.Close()
	if !loopbackOnly(ln.Addr()) {
		return errors.New("reach: the port-forward service listens on loopback only")
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() { <-ctx.Done(); _ = ln.Close() }()
	go s.janitor(ctx)
	defer s.closeAll("shutdown")
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case s.pending <- struct{}{}:
		default:
			// SECURITY: over the stream cap: drop before any handshake work (CWE-400, CWE-770).
			s.cfg.Logf("reach portfwd kind=stream outcome=refused reason=busy")
			_ = c.Close()
			continue
		}
		go func() {
			defer func() { <-s.pending }()
			s.handle(ctx, c)
		}()
	}
}

// janitor closes forwards that sat idle, and forwards whose key left the list.
func (s *PortForwardServer) janitor(ctx context.Context) {
	tick := min(max(s.cfg.IdleTimeout/4, 20*time.Millisecond), 15*time.Second)
	t := time.NewTicker(tick)
	defer t.Stop()
	_, changed := s.cfg.Keys.message()
	for {
		select {
		case <-ctx.Done():
			return
		case <-changed:
			_, changed = s.cfg.Keys.message()
			// SECURITY: a removed device loses its open forwards at once (CWE-613, NIST AC-2(3)).
			for _, f := range s.snapshot() {
				if !s.cfg.Keys.has(f.pub) {
					s.closeForward(f, "revoked")
				}
			}
		case <-t.C:
			now := time.Now()
			for _, f := range s.snapshot() {
				f.mu.Lock()
				idle := len(f.conns) == 0 && now.Sub(f.lastUsed) >= s.cfg.IdleTimeout
				f.mu.Unlock()
				if idle {
					s.closeForward(f, "idle")
				}
			}
		}
	}
}

func (s *PortForwardServer) snapshot() []*pfForward {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*pfForward, 0, len(s.forwards))
	for _, f := range s.forwards {
		out = append(out, f)
	}
	return out
}

// List returns the open forwards, oldest first.
func (s *PortForwardServer) List() []PortForwardInfo {
	fs := s.snapshot()
	out := make([]PortForwardInfo, 0, len(fs))
	for _, f := range fs {
		f.mu.Lock()
		n, kex := len(f.conns), f.kex
		f.mu.Unlock()
		out = append(out, PortForwardInfo{ID: f.id, KeyID: f.keyID, Port: f.port, Opened: f.opened.UTC(), Conns: n,
			ConnsAll: f.connsAll.Load(), BytesIn: f.in.Load(), BytesOut: f.out.Load(), KeyExchange: kex})
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Opened.Equal(out[j].Opened) {
			return out[i].Opened.Before(out[j].Opened)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// Close ends the forward id (the operator's "close"): its control stream and every connection. It reports whether
// such a forward was open.
func (s *PortForwardServer) Close(id string) bool {
	if !connIDRe.MatchString(id) { // SECURITY: ids of the exact shape only (CWE-20)
		return false
	}
	s.mu.Lock()
	f := s.forwards[id]
	s.mu.Unlock()
	if f == nil {
		return false
	}
	return s.closeForward(f, "operator")
}

func (s *PortForwardServer) closeAll(reason string) {
	for _, f := range s.snapshot() {
		s.closeForward(f, reason)
	}
}

// closeForward removes f, closes its streams and writes the audit line once. reason is a fixed word.
func (s *PortForwardServer) closeForward(f *pfForward, reason string) bool {
	s.mu.Lock()
	if s.forwards[f.id] != f {
		s.mu.Unlock()
		return false
	}
	delete(s.forwards, f.id)
	s.mu.Unlock()
	f.mu.Lock()
	f.closed = true
	conns := make([]net.Conn, 0, len(f.conns))
	for c := range f.conns {
		conns = append(conns, c)
	}
	f.mu.Unlock()
	_ = f.ctl.Close()
	for _, c := range conns {
		_ = c.Close()
	}
	// SECURITY: audit line of fixed words and validated values only (NIST AU-3, CWE-117).
	s.cfg.Logf("reach portfwd kind=close reason=%s forward=%s key=%s port=%d conns=%d bytes_in=%d bytes_out=%d s=%d",
		reason, f.id, f.keyID, f.port, f.connsAll.Load(), f.in.Load(), f.out.Load(), int(time.Since(f.opened).Seconds()))
	return true
}

// refuse answers with a fixed word, writes the audit line and lets the caller close the stream.
func (s *PortForwardServer) refuse(c net.Conn, kind, code, keyID string, port int) {
	_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_ = writeFwdMsg(c, fwdMsg{T: "error", Code: code})
	s.cfg.Logf("reach portfwd kind=%s outcome=refused reason=%s key=%s port=%d", kind, code, keyID, port)
}

// handle runs one stream: the TLS handshake, the key check and one request.
func (s *PortForwardServer) handle(ctx context.Context, raw net.Conn) {
	defer raw.Close()
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()
	// SECURITY: one deadline for the handshake and the request (slow-peer protection, CWE-400).
	_ = raw.SetDeadline(time.Now().Add(fwdHandshakeWait))
	c := tls.Server(raw, s.tls)
	if err := c.HandshakeContext(ctx); err != nil {
		s.cfg.Logf("reach portfwd kind=stream outcome=refused reason=handshake")
		return
	}
	cs := c.ConnectionState()
	pub, ok := peerEd25519(cs)
	if !ok {
		return // VerifyConnection already refused this
	}
	kex := KeyExchange(cs)
	keyID := GatewayIDOf(pub) // a hash of a public key: safe to log and to show (CWE-532 does not apply)
	br := bufio.NewReaderSize(c, 512)
	m, err := readFwdMsg(br)
	if err != nil {
		s.refuse(c, "stream", FwdBadRequest, keyID, 0)
		return
	}
	// SECURITY: the key list decides before anything else is looked at; an empty list allows nobody (NIST AC-3).
	if !s.cfg.Keys.has(pub) {
		s.refuse(c, "open", FwdUnknownKey, keyID, 0)
		return
	}
	if m == (fwdMsg{T: "error", Code: FwdPostQuantum}) {
		// The device refused this session itself; its word is one of ours, so it can go into the audit line (CWE-117).
		s.cfg.Logf("reach portfwd kind=stream outcome=refused reason=%s by=device key=%s port=0 key_exchange=%q", FwdPostQuantum, keyID, kex)
		return
	}
	// SECURITY: SHP-N3: every stream is a TLS session of its own, so each one is checked (CWE-757).
	if CheckKeyExchange(s.cfg.RequirePostQuantum, kex) != nil {
		s.refuse(c, "stream", FwdPostQuantum, keyID, 0)
		return
	}
	switch {
	case m == fwdMsg{T: "open", Port: m.Port}:
		s.open(ctx, c, br, pub, keyID, m.Port, kex)
	case m == fwdMsg{T: "conn", Forward: m.Forward}:
		s.conn(ctx, c, br, pub, keyID, m.Forward, kex)
	default:
		s.refuse(c, "stream", FwdBadRequest, keyID, 0)
	}
}

// perDevice is the number of forwards one device may have open now. The automatic value follows the key list, which can
// be reloaded while the service runs.
func (s *PortForwardServer) perDevice() int {
	switch {
	case s.cfg.MaxPerDevice > 0:
		return s.cfg.MaxPerDevice
	case s.cfg.Keys.Len() <= 1:
		return s.cfg.MaxForwards
	}
	return (s.cfg.MaxForwards + 1) / 2
}

// open registers a forward and serves its control stream until the device, the operator or a cap ends it.
// kex is the key exchange word of its session.
func (s *PortForwardServer) open(ctx context.Context, c net.Conn, br *bufio.Reader, pub ed25519.PublicKey, keyID string, port int, kex string) {
	if port < 1 || port > 65535 {
		s.refuse(c, "open", FwdBadRequest, keyID, 0)
		return
	}
	// SECURITY: opt-in per port on the serving side; the default list is empty (CWE-918, NIST CM-7).
	if !s.ports[port] {
		s.refuse(c, "open", FwdPortNotAllowed, keyID, port)
		return
	}
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil { // SECURITY: crypto/rand forward ids (CWE-330); fail closed
		return
	}
	now := time.Now()
	f := &pfForward{id: hex.EncodeToString(b), keyID: keyID, pub: pub, port: port, opened: now, ctl: c,
		conns: map[net.Conn]struct{}{}, lastUsed: now, kex: kex}
	s.mu.Lock()
	if len(s.forwards) >= s.cfg.MaxForwards { // SECURITY: cap on open forwards (CWE-770)
		s.mu.Unlock()
		s.refuse(c, "open", FwdTooManyForwards, keyID, port)
		return
	}
	// SECURITY: one allowed device may not take every forward and lock the others out (CWE-770). Counted by key, under
	// the same lock as the insert, so parallel opens cannot pass it together (CWE-367).
	mine := 0
	for _, o := range s.forwards {
		if o.keyID == keyID {
			mine++
		}
	}
	if mine >= s.perDevice() {
		s.mu.Unlock()
		s.refuse(c, "open", FwdTooManyForwards, keyID, port)
		return
	}
	s.forwards[f.id] = f
	s.mu.Unlock()
	// SECURITY: the key may have left the list between the check and the insert; the janitor only sees forwards
	// that are in the map, so check once more now that this one is (CWE-367).
	if !s.cfg.Keys.has(pub) {
		s.closeForward(f, "revoked")
		return
	}
	s.cfg.Logf("reach portfwd kind=open outcome=ok forward=%s key=%s port=%d key_exchange=%q", f.id, keyID, port, kex)
	_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if err := writeFwdMsg(c, fwdMsg{T: "ok", Forward: f.id}); err != nil {
		s.closeForward(f, "client")
		return
	}
	for {
		// SECURITY: a device that stops pinging loses the forward (CWE-400, CWE-613).
		_ = c.SetReadDeadline(time.Now().Add(fwdSilence))
		m, err := readFwdMsg(br)
		if err != nil || m != (fwdMsg{T: "ping"}) {
			break
		}
		_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if writeFwdMsg(c, fwdMsg{T: "pong"}) != nil {
			break
		}
	}
	if ctx.Err() != nil {
		s.closeForward(f, "shutdown") // the agent is stopping: that, not the device, ended the stream
		return
	}
	s.closeForward(f, "client") // no-op when the operator, the idle timer or a revocation closed it first
}

// conn carries one TCP connection of an open forward to the loopback port. kex is the key exchange word of its session.
func (s *PortForwardServer) conn(ctx context.Context, c net.Conn, br *bufio.Reader, pub ed25519.PublicKey, keyID, id, kex string) {
	if !connIDRe.MatchString(id) {
		s.refuse(c, "conn", FwdBadRequest, keyID, 0)
		return
	}
	s.mu.Lock()
	f := s.forwards[id]
	s.mu.Unlock()
	// SECURITY: a forward can be used only by the key that opened it; another listed key hears the same word as
	// for an id that does not exist (CWE-639, CWE-203).
	if f == nil || !f.pub.Equal(pub) {
		s.refuse(c, "conn", FwdUnknownForward, keyID, 0)
		return
	}
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		s.refuse(c, "conn", FwdUnknownForward, keyID, 0)
		return
	}
	if len(f.conns) >= s.cfg.MaxConns { // SECURITY: cap on connections per forward (CWE-770)
		f.mu.Unlock()
		s.refuse(c, "conn", FwdTooManyConns, keyID, f.port)
		return
	}
	f.conns[c] = struct{}{}
	f.lastUsed = time.Now()
	if kex != KeyExchangeHybrid {
		f.kex = kex // one classical stream is enough to call the forward classical: the list must not promise more
	}
	f.mu.Unlock()
	defer func() {
		f.mu.Lock()
		delete(f.conns, c)
		f.lastUsed = time.Now()
		f.mu.Unlock()
	}()
	local := s.dialLoopback(ctx, f.port)
	if local == nil {
		s.refuse(c, "conn", FwdTargetDown, keyID, f.port)
		return
	}
	defer local.Close()
	_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if writeFwdMsg(c, fwdMsg{T: "ok"}) != nil {
		return
	}
	_ = c.SetDeadline(time.Time{})
	f.connsAll.Add(1)
	in, out := splice(c, br, local, s.cfg.IdleTimeout)
	f.in.Add(byteCount(in))
	f.out.Add(byteCount(out))
}

// byteCount converts a byte count from splice to the counter's type; a negative value (never returned by splice)
// counts as 0 instead of wrapping to a huge number (CWE-190).
func byteCount(n int64) uint64 {
	if n < 0 {
		return 0
	}
	return uint64(n)
}

// dialLoopback connects to port on this machine's loopback, IPv4 first, then IPv6 (dev servers bind either).
//
// Security: the address is a fixed loopback literal plus an allow-listed number. No name is resolved and nothing
// from the device reaches the address, so a forward cannot be pointed at another host (CWE-918). The result is
// checked again to be loopback before use (defence in depth).
func (s *PortForwardServer) dialLoopback(ctx context.Context, port int) net.Conn {
	if !s.ports[port] {
		return nil
	}
	for _, host := range []string{"127.0.0.1", "::1"} {
		d := net.Dialer{Timeout: s.cfg.DialTimeout}
		c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
		if err != nil {
			continue
		}
		if !loopbackOnly(c.RemoteAddr()) {
			_ = c.Close()
			return nil
		}
		return c
	}
	return nil
}

// ErrForwardClosed is returned by PortForwardClient.Run when the serving side ended the forward (operator close,
// idle time, key removed, agent stopped) or the path to it broke.
var ErrForwardClosed = errors.New("reach: the forward was closed by the serving side")

// ForwardRefused is the serving side's refusal; Code is one of the Fwd* words ("unknown" for anything else).
type ForwardRefused struct{ Code string }

func (e *ForwardRefused) Error() string { return "reach: forward refused: " + e.Code }

// ForwardRefusalText is one plain sentence per refusal word, for people.
func ForwardRefusalText(code string) string {
	switch code {
	case FwdUnknownKey:
		return "this device's key is not on the serving machine's port-forward key list"
	case FwdPortNotAllowed:
		return "the serving machine does not expose this port (its --port-forward-ports list)"
	case FwdTooManyForwards:
		return "no more forwards are free: this device has its share open, or the serving machine has reached its cap for all devices"
	case FwdTooManyConns:
		return "this forward has reached its cap on connections at once"
	case FwdUnknownForward:
		return "the forward is no longer open on the serving machine"
	case FwdTargetDown:
		return "nothing is listening on that port of the serving machine right now"
	case FwdBadRequest:
		return "the serving machine did not understand the request (version mismatch?)"
	case FwdPostQuantum:
		return "the serving machine requires a post-quantum key exchange and this session has none; update p2preach on this device"
	default:
		return "the serving machine refused for a reason this version does not know"
	}
}

// PortForwardClient is the device side: a loopback listener whose every connection is carried to one loopback port
// of the serving machine.
type PortForwardClient struct {
	// Dial opens a new stream to the serving agent's service port (usually Dialer.DialGateway or DialDevice).
	Dial func(ctx context.Context) (net.Conn, error)
	// Key is this device's Ed25519 key; its public half must be on the serving side's key list.
	Key ed25519.PrivateKey
	// ServerKey is the serving agent's public key; the TLS session inside the stream is pinned to it.
	ServerKey ed25519.PublicKey
	// RemotePort is the loopback port on the serving machine.
	RemotePort int
	// MaxConns is the most local connections at once (default 16; the serving side has its own cap).
	MaxConns int
	// IdleTimeout closes a connection silent this long (default 10 min).
	IdleTimeout time.Duration
	// Timeout covers each stream's dial, handshake and answer (default 20 s).
	Timeout time.Duration
	// RequirePostQuantum refuses a serving side whose session has no post-quantum key exchange, before anything is asked
	// of it (SHP-N3); Run then returns ErrPostQuantumRequired. Off by default.
	RequirePostQuantum bool
	// groups (tests only) replaces the key exchange groups, standing in for a device without the hybrid.
	groups []tls.CurveID
	Logf   func(format string, args ...any)
	// OnOpen, when set, is called once after the serving side accepted the forward, with the forward id and the key
	// exchange word of the session (keyexchange.go).
	OnOpen func(forwardID, keyExchange string)
}

// ListenLoopback opens the device-side listener.
//
// Security: addr must be a literal loopback IP and port ("127.0.0.1:3000", "[::1]:3000"); 0.0.0.0, a LAN address or
// a host name is refused, so the forwarded dev server is never offered to the network (CWE-668, CWE-441).
func ListenLoopback(addr string) (net.Listener, error) {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil || !ap.Addr().IsLoopback() {
		return nil, errors.New("reach: a forward listens on a loopback address and port only (127.0.0.1:PORT or [::1]:PORT)")
	}
	return net.Listen("tcp", ap.String())
}

// clientTLS is the device's TLS configuration: its own key as the certificate, the server pinned by key.
func (p *PortForwardClient) clientTLS() (*tls.Config, error) {
	cfg, err := pinnedDeviceTLS(p.Key, PortForwardALPN, p.ServerKey, "reach: the serving agent's key does not match")
	if err != nil {
		return nil, err
	}
	return sessionTLSWith(cfg, p.groups), nil
}

// pinnedDeviceTLS is the calling side of a session between two devices: key as the certificate, the other device pinned
// by its key want. mismatch is the error text for any other key.
func pinnedDeviceTLS(key ed25519.PrivateKey, alpn string, want ed25519.PublicKey, mismatch string) (*tls.Config, error) {
	cert, _, err := selfCert(key)
	if err != nil {
		return nil, err
	}
	// SECURITY: the serving device is trusted by its own Ed25519 key alone (CWE-295). relayTLS (tunnel.go) is the
	// package's one pinned-TLS configuration: with an "spki:" pin it replaces the CA chain check by a constant-time
	// comparison of the SHA-256 of the presented public key, on every handshake, and fails closed. The pin here is
	// computed from the key the person gave, so a relay in the middle cannot present a matching certificate.
	spki, err := x509.MarshalPKIXPublicKey(want)
	if err != nil {
		return nil, errors.New("reach: the serving agent's key cannot be encoded")
	}
	sum := sha256.Sum256(spki)
	cfg := relayTLS(RelayName(GatewayIDOf(want)), spkiPinPrefix+hex.EncodeToString(sum[:]), nil)
	pinned := cfg.VerifyConnection
	cfg.Certificates, cfg.NextProtos = []tls.Certificate{cert}, []string{alpn}
	SessionTLS(cfg)
	// SECURITY: after the pin, compare the raw key once more and require this protocol's ALPN, so a stream to
	// another TLS service of the same key is not taken for this one (CWE-295, CWE-441).
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		got, ok := peerEd25519(cs)
		if pinned(cs) != nil || !ok || subtle.ConstantTimeCompare(got, want) != 1 || cs.NegotiatedProtocol != alpn {
			return errors.New(mismatch)
		}
		return nil
	}
	return cfg, nil
}

// stream opens one authenticated stream, sends req and returns the answer.
func (p *PortForwardClient) stream(ctx context.Context, cfg *tls.Config, req fwdMsg) (*tls.Conn, *bufio.Reader, fwdMsg, error) {
	ctx, cancel := context.WithTimeout(ctx, p.Timeout)
	defer cancel()
	raw, err := p.Dial(ctx)
	if err != nil {
		return nil, nil, fwdMsg{}, err
	}
	_ = raw.SetDeadline(time.Now().Add(p.Timeout))
	c := tls.Client(raw, cfg)
	fail := func(err error) (*tls.Conn, *bufio.Reader, fwdMsg, error) {
		_ = c.Close()
		return nil, nil, fwdMsg{}, err
	}
	if err := c.HandshakeContext(ctx); err != nil {
		return fail(err)
	}
	// SECURITY: SHP-N3: refuse before the first request is sent; the serving side hears the reason as a fixed word, over
	// the session both ends have just authenticated (CWE-757).
	if err := CheckKeyExchange(p.RequirePostQuantum, KeyExchange(c.ConnectionState())); err != nil {
		_ = writeFwdMsg(c, fwdMsg{T: "error", Code: FwdPostQuantum})
		return fail(err)
	}
	if err := writeFwdMsg(c, req); err != nil {
		return fail(err)
	}
	br := bufio.NewReaderSize(c, 512)
	m, err := readFwdMsg(br)
	if err != nil {
		return fail(err)
	}
	if m.T == "error" {
		code := m.Code
		if !fwdWords[code] { // SECURITY: the peer's text is never echoed (CWE-117)
			code = "unknown"
		}
		return fail(&ForwardRefused{Code: code})
	}
	if m.T != "ok" {
		return fail(errors.New("reach: unexpected port-forward answer"))
	}
	_ = c.SetDeadline(time.Time{})
	return c, br, m, nil
}

// Run opens the forward and serves ln until ctx ends (nil), the serving side refuses (*ForwardRefused) or closes
// the forward (ErrForwardClosed). It closes ln when it returns.
//
// Security: ln must be a loopback TCP listener; any other is refused before anything is dialled (CWE-668).
func (p *PortForwardClient) Run(ctx context.Context, ln net.Listener) error {
	defer ln.Close()
	if !loopbackOnly(ln.Addr()) {
		return errors.New("reach: a forward listens on loopback only")
	}
	if p.Dial == nil || len(p.Key) != ed25519.PrivateKeySize || len(p.ServerKey) != ed25519.PublicKeySize ||
		p.RemotePort < 1 || p.RemotePort > 65535 {
		return errors.New("reach: a forward needs a dial function, the device key, the serving agent's key and a port")
	}
	if p.MaxConns <= 0 {
		p.MaxConns = 16
	}
	if p.IdleTimeout <= 0 {
		p.IdleTimeout = 10 * time.Minute
	}
	if p.Timeout <= 0 {
		p.Timeout = 20 * time.Second
	}
	logf := p.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
	cfg, err := p.clientTLS()
	if err != nil {
		return err
	}
	ctl, br, ok, err := p.stream(ctx, cfg, fwdMsg{T: "open", Port: p.RemotePort})
	if err != nil {
		return err
	}
	defer ctl.Close()
	if !connIDRe.MatchString(ok.Forward) {
		return errors.New("reach: unexpected port-forward answer")
	}
	id, kex := ok.Forward, KeyExchange(ctl.ConnectionState())
	logf("reach portfwd kind=open outcome=ok forward=%s port=%d key_exchange=%q", id, p.RemotePort, kex)
	if p.OnOpen != nil {
		p.OnOpen(id, kex)
	}
	parent := ctx
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() { <-ctx.Done(); _ = ln.Close(); _ = ctl.Close() }()
	// The control stream: ping so the serving side keeps the forward, and notice when it ends it.
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		defer cancel()
		go func() {
			t := time.NewTicker(fwdPingEvery)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					_ = ctl.SetWriteDeadline(time.Now().Add(10 * time.Second))
					if writeFwdMsg(ctl, fwdMsg{T: "ping"}) != nil {
						_ = ctl.Close()
						return
					}
				}
			}
		}()
		for {
			_ = ctl.SetReadDeadline(time.Now().Add(fwdSilence))
			if m, err := readFwdMsg(br); err != nil || m != (fwdMsg{T: "pong"}) {
				return
			}
		}
	}()
	sem := make(chan struct{}, p.MaxConns) // SECURITY: local connections at once (CWE-770)
	var wg sync.WaitGroup
	for {
		c, err := ln.Accept()
		if err != nil {
			break
		}
		select {
		case sem <- struct{}{}:
		default:
			_ = c.Close()
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			defer c.Close()
			rc, rbr, _, err := p.stream(ctx, cfg, fwdMsg{T: "conn", Forward: id})
			if err != nil {
				var ref *ForwardRefused
				code := "path"
				if errors.As(err, &ref) {
					code = ref.Code
				} else if errors.Is(err, ErrPostQuantumRequired) {
					code = FwdPostQuantum
				}
				logf("reach portfwd kind=conn outcome=failed reason=%s forward=%s", code, id)
				return
			}
			defer rc.Close()
			stop := context.AfterFunc(ctx, func() { _ = rc.Close(); _ = c.Close() })
			defer stop()
			down, up := splice(rc, rbr, c, p.IdleTimeout)
			logf("reach portfwd kind=conn outcome=ok forward=%s bytes_up=%d bytes_down=%d", id, up, down)
		}()
	}
	cancel()
	wg.Wait()
	<-ended
	if parent.Err() != nil { // the caller stopped the forward; anything else means the serving side or the path did
		logf("reach portfwd kind=close reason=local forward=%s", id)
		return nil
	}
	logf("reach portfwd kind=close reason=remote forward=%s", id)
	return ErrForwardClosed
}
