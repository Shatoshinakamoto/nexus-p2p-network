package reach

// relayserver.go: the relay (`p2preach relay`), an opt-in role of a public gateway or hub (decision Q5,
// 2026-11-16). It forwards connections from node agents to gateways that hold an outbound tunnel to it, so a gateway
// behind NAT needs no open port. Protocol: relayproto.go.
//
// Inputs / trust boundaries: every connection is from the internet and untrusted until it proves something: a
// gateway proves its key (registration), a gateway data connection proves a connection id it learned over its
// authenticated control channel, a dialer proves nothing and can only reach a registered gateway's allowed ports.
// Outputs: spliced byte streams; one log line per registration and per dial (gateway id, outcome, bytes, time,
// never addresses or content).
//
// Security controls: see relayproto.go, plus
//   - CWE-400, CWE-770, NIST SC-5: caps on registered gateways, connections per gateway, all connections, dials per
//     minute per source /24 or /56, pending dials, and idle and handshake timeouts.
//   - CWE-532, NIST AU-3: logs carry gateway ids and outcomes only; addresses are not logged.
//   - TLS 1.2 minimum with the operator's certificate (NIST SC-8, SC-13).
//   - SHP-N2 (relayallow.go, opt-in DialAllowList): registered routes are reachable only by device keys the gateway
//     listed; in that mode the anonymous DIAL and PUNCH verbs answer as if no gateway were registered (fail closed).
//
// Dependencies: Go standard library only.

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

// RelayConfig sets up a Relay. Zero limits take the defaults.
type RelayConfig struct {
	Name        string      // the relay's host name as gateways reach it; part of the signed registration
	TLS         *tls.Config // server certificate; MinVersion is raised to TLS 1.2
	MaxGateways int         // registered gateways at once (default 256)
	MaxPerGW    int         // dials in flight or spliced per gateway (default 32)
	MaxConns    int         // all connections at once (default 2048)
	DialsPerMin int         // dials per minute per source /24 or /56 (default 120)
	IdleTimeout time.Duration
	// ConnectTimeout is how long a dialer waits for the gateway's data connection (default 10 s).
	ConnectTimeout time.Duration
	// AllowIDs, when not empty, lists the only gateway ids that may register (an operator allow-list).
	AllowIDs map[string]bool
	// AllowLoopback lets loopback punch candidates through (tests only).
	AllowLoopback bool
	// HandshakeWait bounds the TLS handshake and the first line (default 10 s).
	HandshakeWait time.Duration
	Logf          func(format string, args ...any)
	// DialAllowList (SHP-N2, relayallow.go) turns on the dial allow-list mode: a registered gateway is reachable only
	// by the device keys it lists ("DIALK"), every other dialer hears "offline", and the anonymous DIAL and PUNCH
	// verbs are refused as if no gateway were registered. Off by default (NIST CM-7).
	DialAllowList bool
	// MaxPerSource caps live allow-listed sessions per source /24 or /56 (default 16; allow-list mode).
	MaxPerSource int
	// RouteBytesPerSec caps the bytes per second of all streams of one route, both directions (default 8 MiB/s,
	// at least 64 KiB/s; allow-list mode).
	RouteBytesPerSec int64
}

// Relay is the relay server.
type Relay struct {
	cfg   RelayConfig
	mu    sync.Mutex
	gws   map[string]*gwSession
	pend  map[string]chan net.Conn // connection id -> waiting dialer
	conns chan struct{}            // semaphore over all connections
	rate  map[netip.Prefix]int
	rateT time.Time
	// punches maps a punch id to the dialer waiting for that gateway's answer (phase 2).
	punches map[string]punchWait
	// SHP-N2 allow-list mode, memory only: routes by full SHA-256 of the gateway key, live sessions per route, live
	// sessions per source prefix, and counters.
	routes     map[string]*gwSession
	routeDials map[string]map[*allowedDial]struct{}
	srcActive  map[netip.Prefix]int
	allowM     allowCounters
}

type punchWait struct {
	gateway string
	ch      chan controlMsg
}

type gwSession struct {
	id     string
	out    chan controlMsg // to the gateway's control channel
	active int
	punch  int // punch requests waiting for an answer
	done   chan struct{}
	// Allow-list mode (SHP-N2): the route id, the device keys allowed to dial (empty = nobody), the route's bandwidth
	// budget. Carried over when the same key registers again (a restarted agent), then replaced by its next list.
	route  string
	allow  map[dialKey]bool
	budget *byteBudget
}

// NewRelay checks cfg and returns a relay.
func NewRelay(cfg RelayConfig) (*Relay, error) {
	if cfg.TLS == nil || len(cfg.TLS.Certificates) == 0 && cfg.TLS.GetCertificate == nil {
		return nil, errors.New("reach: the relay needs a TLS certificate")
	}
	if cfg.Name == "" || len(cfg.Name) > 253 {
		return nil, errors.New("reach: the relay needs its public host name")
	}
	t := cfg.TLS.Clone()
	if t.MinVersion < tls.VersionTLS12 {
		t.MinVersion = tls.VersionTLS12 // SECURITY: NIST SP 800-52r2
	}
	cfg.TLS = t
	def := func(v *int, d int) {
		if *v <= 0 {
			*v = d
		}
	}
	def(&cfg.MaxGateways, 256)
	def(&cfg.MaxPerGW, 32)
	def(&cfg.MaxConns, 2048)
	def(&cfg.DialsPerMin, 120)
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = 5 * time.Minute
	}
	if cfg.ConnectTimeout <= 0 {
		cfg.ConnectTimeout = 10 * time.Second
	}
	if cfg.HandshakeWait <= 0 {
		cfg.HandshakeWait = 10 * time.Second
	}
	def(&cfg.MaxPerSource, 16)
	if cfg.RouteBytesPerSec <= 0 {
		cfg.RouteBytesPerSec = 8 << 20
	}
	cfg.RouteBytesPerSec = max(cfg.RouteBytesPerSec, minRouteBytesPerSec)
	if cfg.Logf == nil {
		cfg.Logf = log.Printf
	}
	return &Relay{cfg: cfg, gws: map[string]*gwSession{}, pend: map[string]chan net.Conn{},
		conns: make(chan struct{}, cfg.MaxConns), rate: map[netip.Prefix]int{}, rateT: time.Now(),
		punches: map[string]punchWait{}, routes: map[string]*gwSession{}, routeDials: map[string]map[*allowedDial]struct{}{},
		srcActive: map[netip.Prefix]int{}}, nil
}

// Registered reports whether a gateway id holds a tunnel now (for tests and the status view).
func (r *Relay) Registered(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.gws[id] != nil
}

// Serve accepts connections on ln (plain TCP; the relay adds TLS) until ctx ends.
func (r *Relay) Serve(ctx context.Context, ln net.Listener) error {
	go func() { <-ctx.Done(); _ = ln.Close() }()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		select {
		case r.conns <- struct{}{}:
		default:
			_ = c.Close() // SECURITY: connection cap (CWE-770)
			continue
		}
		go func() {
			defer func() { <-r.conns }()
			r.handle(ctx, c)
		}()
	}
}

func (r *Relay) handle(ctx context.Context, raw net.Conn) {
	c := tls.Server(raw, r.cfg.TLS)
	defer c.Close()
	// SECURITY: the handshake and the first line must arrive quickly (CWE-400, slow-loris).
	_ = c.SetDeadline(time.Now().Add(r.cfg.HandshakeWait))
	if err := c.HandshakeContext(ctx); err != nil {
		return
	}
	br := bufio.NewReaderSize(c, 4096)
	line, err := readLine(br)
	if err != nil {
		return
	}
	verb, rest, _ := strings.Cut(line, " ")
	switch verb {
	case "TUNNEL":
		if rest == "" {
			r.serveTunnel(c, br)
		}
	case "DATA":
		r.serveData(c, br, rest)
	case "DIAL":
		r.serveDial(c, br, rest, raw.RemoteAddr())
	case "PUNCH":
		r.servePunch(c, br, rest, raw.RemoteAddr())
	case "DIALK":
		if r.cfg.DialAllowList {
			r.serveDialKey(c, br, rest, raw.RemoteAddr())
		}
	}
}

// serveTunnel runs one gateway's control channel.
func (r *Relay) serveTunnel(c *tls.Conn, br *bufio.Reader) {
	nonceB := make([]byte, 32)
	if _, err := rand.Read(nonceB); err != nil {
		return
	}
	nonce := hex.EncodeToString(nonceB)
	// SHP-N2: the challenge says whether this relay enforces dial allow-lists, so a gateway that needs one never
	// registers at a relay that would let anyone dial it (fail closed on the gateway side).
	if writeMsg(c, controlMsg{T: "challenge", Nonce: nonce, Relay: r.cfg.Name, DialAllow: r.cfg.DialAllowList}) != nil {
		return
	}
	m, err := readMsg(br)
	if err != nil {
		return
	}
	id, ok := verifyRegistration(m, nonce, r.cfg.Name)
	if !ok {
		_ = writeMsg(c, controlMsg{T: "error", Code: "bad_registration"})
		r.cfg.Logf("reach relay kind=register outcome=refused:signature")
		return
	}
	if len(r.cfg.AllowIDs) > 0 && !r.cfg.AllowIDs[id] {
		_ = writeMsg(c, controlMsg{T: "error", Code: "not_allowed"})
		r.cfg.Logf("reach relay kind=register gateway=%s outcome=refused:not_allowed", id)
		return
	}
	s := &gwSession{id: id, out: make(chan controlMsg, 64), done: make(chan struct{})}
	if pub, ok := decodeKey(m.PublicKey); ok { // already checked by verifyRegistration
		s.route = RouteIDOf(pub)
	}
	r.mu.Lock()
	old := r.gws[id]
	if old == nil && len(r.gws) >= r.cfg.MaxGateways {
		r.mu.Unlock()
		_ = writeMsg(c, controlMsg{T: "error", Code: "relay_full"})
		r.cfg.Logf("reach relay kind=register gateway=%s outcome=refused:full", id)
		return
	}
	if old != nil {
		s.active = old.active
		s.allow, s.budget = old.allow, old.budget // same key, same route: the newest list it sends replaces this
		close(old.done)                           // the newest registration of a key wins (a restarted agent)
	}
	if s.allow == nil {
		s.allow = map[dialKey]bool{} // SECURITY: deny by default until the gateway sends its list (NIST AC-3)
	}
	if s.budget == nil {
		s.budget = newByteBudget(r.cfg.RouteBytesPerSec)
	}
	r.gws[id] = s
	if r.cfg.DialAllowList {
		r.routes[s.route] = s
	}
	r.mu.Unlock()
	r.cfg.Logf("reach relay kind=register gateway=%s outcome=ok", id)
	defer func() {
		r.mu.Lock()
		if r.gws[id] == s {
			delete(r.gws, id)
		}
		r.mu.Unlock()
		if r.cfg.DialAllowList {
			r.dropRoute(s) // SECURITY: the list and its live sessions go with the control channel (memory only)
		}
		r.cfg.Logf("reach relay kind=unregister gateway=%s", id)
	}()
	if writeMsg(c, controlMsg{T: "ok"}) != nil {
		return
	}
	_ = c.SetDeadline(time.Time{})
	readErr := make(chan struct{})
	limit := maxMsg
	if r.cfg.DialAllowList {
		limit = maxAllowMsg // the allow message is the one longer message, and only in this mode
	}
	go func() {
		defer close(readErr)
		for {
			// SECURITY: a silent control channel is dropped (CWE-400).
			_ = c.SetReadDeadline(time.Now().Add(controlSilenceS * time.Second))
			m, err := readMsgN(br, limit)
			if err != nil {
				return
			}
			switch m.T {
			case "allow":
				allow, ok := parseAllowMsg(m)
				if !r.cfg.DialAllowList || !ok {
					return // SECURITY: a bad list ends the registration, closing its sessions (fail closed)
				}
				r.setAllow(s, allow)
			case "ping":
				select {
				case s.out <- controlMsg{T: "pong"}:
				default:
				}
			case "punch_answer":
				r.deliverAnswer(id, m)
			default:
				return
			}
		}
	}()
	for {
		select {
		case m := <-s.out:
			_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if writeMsg(c, m) != nil {
				return
			}
		case <-readErr:
			return
		case <-s.done:
			return
		}
	}
}

// serveDial forwards one dialer to a registered gateway.
func (r *Relay) serveDial(c *tls.Conn, br *bufio.Reader, rest string, from net.Addr) {
	start := time.Now()
	id, portText, _ := strings.Cut(rest, " ")
	port, err := strconv.Atoi(portText)
	if !gatewayIDRe.MatchString(id) || err != nil || port < 1 || port > 65535 || strconv.Itoa(port) != portText {
		_, _ = io.WriteString(c, "ERR bad_request\n")
		return
	}
	// The handshake deadline must not cut the wait for the gateway: a write cut by a deadline leaves half a TLS
	// record, which the dialer reads as "bad record MAC" instead of the relay's answer (found in the two-NAT test).
	_ = c.SetDeadline(time.Now().Add(r.cfg.ConnectTimeout + 5*time.Second))
	if !r.allowDial(from) {
		_, _ = io.WriteString(c, "ERR rate_limited\n")
		r.cfg.Logf("reach relay kind=dial gateway=%s outcome=refused:rate", id)
		return
	}
	if r.cfg.DialAllowList {
		// SECURITY: in allow-list mode an anonymous dial gets the same answer as a dial to an absent gateway
		// (CWE-203); only DIALK with a listed key reaches a gateway.
		_, _ = io.WriteString(c, "ERR no_gateway\n")
		return
	}
	connID, ch, s, ok := r.openPending(id)
	if !ok {
		_, _ = io.WriteString(c, "ERR no_gateway\n")
		r.cfg.Logf("reach relay kind=dial gateway=%s outcome=refused:no_gateway_or_busy", id)
		return
	}
	defer r.closePending(id, connID)
	select {
	case s.out <- controlMsg{T: "connect", ID: connID, Port: port}:
	default:
		_, _ = io.WriteString(c, "ERR busy\n")
		return
	}
	var data net.Conn
	select {
	case data = <-ch:
	case <-time.After(r.cfg.ConnectTimeout):
		_, _ = io.WriteString(c, "ERR timeout\n")
		r.cfg.Logf("reach relay kind=dial gateway=%s outcome=failed:timeout", id)
		return
	case <-s.done:
		_, _ = io.WriteString(c, "ERR no_gateway\n")
		return
	}
	defer data.Close()
	if _, err := io.WriteString(c, "OK\n"); err != nil {
		return
	}
	_ = c.SetDeadline(time.Time{})
	up, down := splice(c, br, data, r.cfg.IdleTimeout)
	r.cfg.Logf("reach relay kind=dial gateway=%s outcome=ok bytes_up=%d bytes_down=%d ms=%d", id, up, down, time.Since(start).Milliseconds())
}

// serveData hands a gateway's data connection to the dialer waiting for its id.
func (r *Relay) serveData(c *tls.Conn, br *bufio.Reader, id string) {
	if !connIDRe.MatchString(id) {
		return
	}
	r.mu.Lock()
	ch := r.pend[id]
	delete(r.pend, id) // SECURITY: an id is good for one connection only (CWE-294)
	r.mu.Unlock()
	if ch == nil {
		return
	}
	_ = c.SetDeadline(time.Time{})
	done := make(chan struct{})
	conn := &dataConn{Conn: c, r: br, done: done}
	// The channel is unbuffered: the hand-over succeeds only while the dialer is still waiting, so a late data
	// connection is closed here instead of leaking (CWE-772).
	select {
	case ch <- conn:
		<-done // keep this goroutine (and its connection slot) until the splice ends
	case <-time.After(2 * time.Second):
	}
}

// dataConn reads through the buffered reader that already holds bytes after the DATA line.
type dataConn struct {
	net.Conn
	r    *bufio.Reader
	done chan struct{}
	once sync.Once
}

func (d *dataConn) Read(p []byte) (int, error) { return d.r.Read(p) }
func (d *dataConn) Close() error {
	d.once.Do(func() { close(d.done) })
	return d.Conn.Close()
}

// openPending reserves a connection id for a dial to gateway id, within the per-gateway cap.
// It returns the gateway's session read under the same lock, so a gateway that leaves meanwhile cannot leave the
// caller with a nil session.
func (r *Relay) openPending(id string) (string, chan net.Conn, *gwSession, bool) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil { // SECURITY: crypto/rand connection ids (CWE-330)
		return "", nil, nil, false
	}
	connID := hex.EncodeToString(b)
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.gws[id]
	if s == nil || s.active >= r.cfg.MaxPerGW { // SECURITY: per-gateway cap (CWE-770)
		return "", nil, nil, false
	}
	s.active++
	ch := make(chan net.Conn)
	r.pend[connID] = ch
	return connID, ch, s, true
}

func (r *Relay) closePending(id, connID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.pend, connID)
	if s := r.gws[id]; s != nil && s.active > 0 {
		s.active--
	}
}

// allowDial applies the per-source dial budget (per minute, keyed by /24 or /56).
func (r *Relay) allowDial(from net.Addr) bool {
	ap, err := netip.ParseAddrPort(from.String())
	if err != nil {
		return false
	}
	key := sourceKey(ap.Addr())
	r.mu.Lock()
	defer r.mu.Unlock()
	if time.Since(r.rateT) >= time.Minute {
		r.rateT = time.Now()
		clear(r.rate)
	}
	if r.rate[key] >= r.cfg.DialsPerMin || (r.rate[key] == 0 && len(r.rate) >= 65536) {
		return false
	}
	r.rate[key]++
	return true
}

// Splice copies both ways between a and b until either ends or the stream is idle for idle (the dial forwarder).
func Splice(a, b net.Conn, idle time.Duration) (int64, int64) { return splice(a, a, b, idle) }

// splice copies both ways until either side ends or the stream is idle; a is read through ar (which may hold
// bytes already buffered). It returns the bytes a->b and b->a.
func splice(a net.Conn, ar io.Reader, b net.Conn, idle time.Duration) (int64, int64) {
	return spliceLimited(a, ar, b, idle, nil)
}

// spliceLimited is splice with both directions drawing on one bandwidth budget (nil = unlimited; SHP-N2, CWE-770).
//
// SHP-N3: when b is a Dialer's connection that refused a's TLS session for its key exchange, a hears that as a TLS alert
// before it is closed (TellRefused, watchconn.go; nothing is sent in any other case).
func spliceLimited(a net.Conn, ar io.Reader, b net.Conn, idle time.Duration, budget *byteBudget) (int64, int64) {
	var ab int64
	done := make(chan struct{})
	go func() {
		ab = idleCopyLimited(b, ar, a, idle, budget)
		TellRefused(a, b)
		_ = a.Close()
		_ = b.Close()
		close(done)
	}()
	ba := idleCopyLimited(a, b, b, idle, budget)
	TellRefused(a, b)
	_ = a.Close()
	_ = b.Close()
	<-done
	return ab, ba
}

// idleCopyLimited copies src to dst until either side ends or srcConn is silent for idle (CWE-400); a busy stream is
// never cut.
//
// budget, when not nil, is spent for every chunk first (SHP-N2 per-route bandwidth cap).
func idleCopyLimited(dst io.Writer, src io.Reader, srcConn net.Conn, idle time.Duration, budget *byteBudget) int64 {
	buf := make([]byte, 32<<10)
	var total int64
	for {
		_ = srcConn.SetReadDeadline(time.Now().Add(idle))
		n, err := src.Read(buf)
		if n > 0 {
			budget.take(n) // SECURITY: per-route bandwidth cap (CWE-770); no-op when nil
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return total
			}
			total += int64(n)
		}
		if err != nil {
			return total
		}
	}
}

// String describes the relay for logs.
func (r *Relay) String() string { return fmt.Sprintf("relay %s", r.cfg.Name) }

// maxPunchPerGW caps the punch requests waiting at one gateway (CWE-770).
const maxPunchPerGW = 8

// servePunch carries one punch offer to a registered gateway and its signed answer back (phase 2, punch.go).
//
// Security: the dial budget per source applies; only the dialer's public candidates whose address is the one this
// TLS connection came from are passed on, plus private ones (used by the gateway only behind the same NAT), so a
// dialer cannot make a gateway punch at a third party (R4, CWE-406). The relay does not need to trust the answer:
// the dialer checks the gateway's signature.
func (r *Relay) servePunch(c *tls.Conn, br *bufio.Reader, id string, from net.Addr) {
	fail := func(code string) { _ = writeMsg(c, controlMsg{T: "error", Code: code}) }
	_ = c.SetDeadline(time.Now().Add(r.cfg.HandshakeWait + 10*time.Second)) // offer, answer wait (5 s), write
	if !gatewayIDRe.MatchString(id) {
		fail("bad_request")
		return
	}
	if !r.allowDial(from) {
		fail("rate_limited")
		r.cfg.Logf("reach relay kind=punch gateway=%s outcome=refused:rate", id)
		return
	}
	if r.cfg.DialAllowList {
		// SECURITY: punch signaling would let an unlisted dialer learn a gateway's addresses; in allow-list mode it
		// answers as for an absent gateway (CWE-203, CWE-200).
		fail("no_gateway")
		return
	}
	m, err := readMsg(br)
	if err != nil || m.T != "offer" || !nonceRe.MatchString(m.Nonce) {
		fail("bad_request")
		return
	}
	cands, err := parseCands(m.Cands, r.cfg.AllowLoopback)
	src, perr := netip.ParseAddrPort(from.String())
	if err != nil || perr != nil {
		fail("bad_request")
		return
	}
	var kept []string
	for _, ap := range cands {
		if ap.Addr().Unmap() == src.Addr().Unmap() || isHostCand(ap.Addr()) && !ap.Addr().IsLoopback() {
			kept = append(kept, ap.String())
		}
	}
	if len(kept) == 0 {
		fail("bad_request")
		r.cfg.Logf("reach relay kind=punch gateway=%s outcome=refused:candidates", id)
		return
	}
	// Phase 7: the dialer's TURN relayed candidates are not its source address, so they pass only the TURN rules
	// (at most 2, canonical, public: R4, CWE-406); the gateway applies its own allow-list on top.
	if _, ok := keepTurnCands(m.TurnCands, nil, r.cfg.AllowLoopback); !ok {
		fail("bad_request")
		r.cfg.Logf("reach relay kind=punch gateway=%s outcome=refused:turn_candidates", id)
		return
	}
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		fail("busy")
		return
	}
	pid := hex.EncodeToString(b)
	ch := make(chan controlMsg, 1)
	r.mu.Lock()
	s := r.gws[id]
	if s == nil || s.punch >= maxPunchPerGW {
		r.mu.Unlock()
		fail("no_gateway")
		r.cfg.Logf("reach relay kind=punch gateway=%s outcome=refused:no_gateway_or_busy", id)
		return
	}
	s.punch++
	r.punches[pid] = punchWait{gateway: id, ch: ch}
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.punches, pid)
		if s.punch > 0 {
			s.punch--
		}
		r.mu.Unlock()
	}()
	select {
	case s.out <- controlMsg{T: "punch", ID: pid, Nonce: m.Nonce, Cands: kept, TurnCands: m.TurnCands, TurnLend: m.TurnLend}:
	default:
		fail("busy")
		return
	}
	select {
	case a := <-ch:
		a.T, a.ID = "answer", ""
		_ = writeMsg(c, a)
		r.cfg.Logf("reach relay kind=punch gateway=%s outcome=ok", id)
	case <-time.After(5 * time.Second):
		fail("timeout")
		r.cfg.Logf("reach relay kind=punch gateway=%s outcome=failed:timeout", id)
	case <-s.done:
		fail("no_gateway")
	}
}

// deliverAnswer hands a gateway's punch answer to the dialer waiting for it; an answer from another gateway, or for
// an id nobody waits for, is dropped (CWE-345).
func (r *Relay) deliverAnswer(gateway string, m controlMsg) {
	r.mu.Lock()
	w, ok := r.punches[m.ID]
	if ok && w.gateway == gateway {
		delete(r.punches, m.ID)
	}
	r.mu.Unlock()
	if !ok || w.gateway != gateway {
		return
	}
	select {
	case w.ch <- m:
	default:
	}
}
