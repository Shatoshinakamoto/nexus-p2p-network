package egress

// relay.go: the gateway relay, mode "gateway" of p2pegress (docs/features/egress-proxy.md, "Gateway relay").
//
// Purpose: a node of the all-in-one volunteer stack that attaches to a gateway on another machine (remote
// mode, deploy/volunteer/compose.remote-gateway.yml) used to sit on an ordinary Docker bridge. From there it
// could reach the volunteer's LAN, the router and cloud metadata addresses (comparison runs, 2026-11-12). With
// the relay the node sits on internal networks only, and its one way out is a CONNECT tunnel through this
// relay to the exact gateway address the volunteer configured. Nothing else is reachable.
//
// Inputs / trust boundaries: the CONNECT request comes from the node container (its code is ours, but a job
// runs model-steered tools next to it, so the request is treated as untrusted). DNS answers are untrusted.
// The target list and the private-address switch come from the volunteer (operator configuration, trusted
// after validation).
// Outputs: the tunnel, or a refusal with a fixed code in the X-Egress-Refused header. One log line per tunnel:
// the configured target, the outcome, bytes and time.
//
// Security controls:
//   - Exact targets: a CONNECT must name one configured host:port; any other host or port is refused
//     (deny by default, NIST AC-4, CM-7). No plain HTTP is relayed.
//   - Addresses: resolve once, judge every answer, connect to exactly a judged address; the dialer's Control
//     hook judges it again right before connect(2) (CWE-918, CWE-367 DNS rebinding, NIST SC-7). Public
//     addresses only, unless the volunteer turns on AllowPrivate for a gateway on the LAN or on this host;
//     even then only RFC 1918, carrier-grade NAT and IPv6 unique-local addresses pass, never loopback,
//     link-local, multicast, "this network" or a cloud metadata address.
//   - TLS stays end to end: the relay carries the node's TLS bytes and never sees the session token or the
//     traffic (CWE-319); the node still verifies the gateway's certificate and pin.
//   - Limits: tunnels per minute, tunnels at once, and an idle timeout per tunnel (CWE-400, CWE-770).
//   - Clients must come from a private or loopback address, so a port published by mistake is not an open
//     relay for the internet.
//   - A relay-name target (ADR-026) is a session between two machines: its key exchange is in the log line, and with
//     ReachDial's own switch a classical one is refused (SHP-N3, docs/features/reach-post-quantum.md, CWE-757).
//   - Logs name only the configured target or "-" (CWE-117, CWE-532).
//
// Dependencies: Go standard library (net/http, net/netip), and this module's internal/reach (relay names) and netguard
// (the shared address rule).

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/reach"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/netguard"
)

// ModeGateway is the p2pegress mode that runs the gateway relay instead of the web proxy.
const ModeGateway Mode = "gateway"

const (
	maxRelayTargets  = 8               // a node attaches to one gateway; a few spares for a fail-over list
	relayIdleDefault = 5 * time.Minute // a held heartbeat lasts at most 10 s, so a live tunnel is never idle that long
)

// RelayTarget is one host:port the node may reach. Host is a lower-case DNS name or an IP address in its
// canonical text form.
type RelayTarget struct {
	Host string
	Port int
	ip   netip.Addr // valid when Host is an IP literal
}

// String returns host:port, with brackets around an IPv6 address.
func (t RelayTarget) String() string { return net.JoinHostPort(t.Host, strconv.Itoa(t.Port)) }

// normalizeRelayHost returns the canonical form of a target host: an IP literal, or a DNS name of letters,
// digits and hyphens.
//
// Security: a looser grammar than NormalizeHost, because the volunteer names the target (a LAN gateway may
// have a single-label or .lan name); the address rule below still judges where it leads. A last label that is
// all digits is refused, so `127.1` and `2130706433` cannot slip in as names (CWE-20).
func normalizeRelayHost(h string) (string, netip.Addr, bool) {
	h = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
	if a, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")); err == nil {
		if a.Zone() != "" {
			return "", netip.Addr{}, false // SECURITY: a zone ties the address to one interface
		}
		a = a.Unmap()
		return a.String(), a, true
	}
	if h == "" || len(h) > 253 || strings.ContainsAny(h, "[]:") {
		return "", netip.Addr{}, false
	}
	labels := strings.Split(h, ".")
	for _, l := range labels {
		if len(l) < 1 || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return "", netip.Addr{}, false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", netip.Addr{}, false
			}
		}
	}
	if c := labels[len(labels)-1][0]; c >= '0' && c <= '9' {
		return "", netip.Addr{}, false
	}
	return h, netip.Addr{}, true
}

// parseRelayHostPort splits and checks "host:port" (IPv6 in brackets).
func parseRelayHostPort(s string) (RelayTarget, bool) {
	host, portText, err := net.SplitHostPort(strings.TrimSpace(s))
	if err != nil || portText == "" || len(portText) > 5 {
		return RelayTarget{}, false
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return RelayTarget{}, false
	}
	h, ip, ok := normalizeRelayHost(host)
	if !ok {
		return RelayTarget{}, false
	}
	return RelayTarget{Host: h, Port: port, ip: ip}, true
}

// ParseRelayTargets reads a comma- or white-space-separated list of host:port entries.
//
// Security: fails closed: an entry that does not parse, an empty list or more than maxRelayTargets entries is
// a configuration error, never a skipped line (NIST CM-6).
func ParseRelayTargets(text string) ([]RelayTarget, error) {
	var out []RelayTarget
	seen := map[string]bool{}
	for i, e := range strings.FieldsFunc(text, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' || r == '\r' }) {
		t, ok := parseRelayHostPort(e)
		if !ok {
			return nil, fmt.Errorf("gateway target %d is not host:port with a valid host and a port from 1 to 65535", i+1)
		}
		if !seen[t.String()] {
			seen[t.String()] = true
			out = append(out, t)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("at least one gateway target (host:port) is required")
	}
	if len(out) > maxRelayTargets {
		return nil, fmt.Errorf("at most %d gateway targets", maxRelayTargets)
	}
	return out, nil
}

// SECURITY: the private ranges a volunteer may open with AllowPrivate (a gateway on the LAN, on a VPN such as
// a carrier-grade NAT range, or on this host's Docker bridge). The metadata addresses inside them stay closed
// (netguard.Never).
var relayPrivate = prefixes("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")

// RelayAddrOK reports whether the relay may connect to a: a public address, or, with allowPrivate, a private
// one from relayPrivate that is not a cloud metadata address.
//
// Security: loopback, link-local (169.254.0.0/16 and fe80::/10, which hold most cloud metadata services), the
// metadata addresses in private and unique local space, multicast, unspecified and every other special range stay
// closed whatever the setting (CWE-918, NIST SC-7).
func RelayAddrOK(a netip.Addr, allowPrivate bool) bool {
	switch netguard.Classify(a) {
	case netguard.Public:
		return true
	case netguard.Never:
		return false
	}
	if !allowPrivate {
		return false
	}
	a = a.Unmap()
	for _, p := range relayPrivate {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// RelayConfig is everything the relay needs. Zero limits take the defaults of NewRelay.
type RelayConfig struct {
	Targets       []RelayTarget
	AllowPrivate  bool          // the volunteer's opt-in for a gateway on a private address
	RatePerMinute int           // new tunnels per minute; default 120
	MaxConns      int           // tunnels at the same time; default 16
	IdleTimeout   time.Duration // a tunnel with no bytes either way for this long is closed; default 5 min
	Resolver      Resolver      // default: the Go resolver
	Dial          DialFunc      // default: a dialer guarded by the relay's Control hook
	// ReachDial, when set, carries a target whose host is a relay name (<gateway id>.reach.p2p-ai.invalid,
	// ADR-026) through the connectivity agent's relays instead of DNS. Without it such a target fails with
	// resolve_failed. The target must still be one of Targets (exact targets, NIST AC-4).
	ReachDial func(ctx context.Context, address string) (net.Conn, error)
	Logf      func(format string, args ...any)
	Now       func() time.Time
}

// Relay is an http.Handler that carries CONNECT tunnels to the configured targets only.
type Relay struct {
	cfg     RelayConfig
	targets map[string]RelayTarget // key: RelayTarget.String()
	sem     chan struct{}

	mu          sync.Mutex
	windowStart time.Time
	windowCount int
}

// NewRelay checks the configuration and returns the relay.
func NewRelay(cfg RelayConfig) (*Relay, error) {
	if len(cfg.Targets) == 0 || len(cfg.Targets) > maxRelayTargets {
		return nil, fmt.Errorf("egress: gateway mode needs 1 to %d targets", maxRelayTargets)
	}
	if cfg.RatePerMinute == 0 {
		cfg.RatePerMinute = 120
	}
	if cfg.MaxConns == 0 {
		cfg.MaxConns = 16
	}
	if cfg.IdleTimeout == 0 {
		cfg.IdleTimeout = relayIdleDefault
	}
	if cfg.RatePerMinute < 0 || cfg.MaxConns < 0 || cfg.IdleTimeout < 0 {
		return nil, errors.New("egress: limits must be positive")
	}
	r := &Relay{cfg: cfg, targets: map[string]RelayTarget{}, sem: make(chan struct{}, cfg.MaxConns)}
	ports := map[uint16]bool{}
	for _, t := range cfg.Targets {
		// SECURITY: an IP target is judged now, so a target the address rule refuses stops the start
		// instead of failing at the first tunnel (fail closed, NIST CM-6).
		if t.ip.IsValid() && !RelayAddrOK(t.ip, cfg.AllowPrivate) {
			return nil, fmt.Errorf("egress: gateway target %s is not a public address (turn on the private-address switch for a gateway on the LAN)", t.String())
		}
		r.targets[t.String()] = t
		ports[uint16(t.Port)] = true
	}
	if r.cfg.Resolver == nil {
		r.cfg.Resolver = &net.Resolver{PreferGo: true}
	}
	if r.cfg.Dial == nil {
		allowPrivate := cfg.AllowPrivate
		// SECURITY: judged once more right before connect(2): the address and a configured port (defence in depth).
		control := func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return refuse(CodeInvalidTarget, 400)
			}
			if !RelayAddrOK(ap.Addr(), allowPrivate) {
				return refuse(CodePrivate, 403)
			}
			if !ports[ap.Port()] {
				return refuse(CodePort, 403)
			}
			return nil
		}
		d := &net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second, Control: control}
		r.cfg.Dial = d.DialContext
	}
	if r.cfg.Logf == nil {
		r.cfg.Logf = log.Printf
	}
	if r.cfg.Now == nil {
		r.cfg.Now = time.Now
	}
	return r, nil
}

// admit applies the tunnel rate and takes a slot; the caller must call release() when it returned nil.
func (r *Relay) admit() *Refusal {
	now := r.cfg.Now()
	r.mu.Lock()
	if now.Sub(r.windowStart) >= time.Minute {
		r.windowStart, r.windowCount = now, 0
	}
	if r.windowCount >= r.cfg.RatePerMinute {
		r.mu.Unlock()
		return refuse(CodeRate, 429)
	}
	r.windowCount++
	r.mu.Unlock()
	select {
	case r.sem <- struct{}{}:
		return nil
	default:
		return refuse(CodeBusy, 503)
	}
}

func (r *Relay) release() { <-r.sem }

// dial resolves the target (unless it is an IP literal), judges every answer and connects to a judged address.
//
// Security: one answer the address rule refuses refuses the whole name, and the connection goes to the judged
// literal, never to the name, so a second DNS answer cannot differ (CWE-918, CWE-367).
func (r *Relay) dial(ctx context.Context, t RelayTarget) (net.Conn, *Refusal) {
	// A relay name never goes to DNS (".invalid" never resolves, RFC 6761). The relay hop is verified TLS to a
	// relay the volunteer configured, and the node's own TLS to the gateway runs inside it (CWE-918, CWE-319).
	if _, isReach := reach.ParseRelayName(t.Host); isReach {
		if r.cfg.ReachDial == nil {
			return nil, refuse(CodeResolve, 502)
		}
		conn, err := r.cfg.ReachDial(ctx, t.String())
		if reach.HandshakeRefusal(err) != nil {
			return nil, refuse(CodePostQuantum, 502) // SHP-N3: the only path was refused for its key exchange
		}
		if err != nil {
			return nil, refuse(CodeConnect, 502)
		}
		return conn, nil
	}
	addrs := []netip.Addr{t.ip}
	if !t.ip.IsValid() {
		rctx, cancel := context.WithTimeout(ctx, resolveTimeout)
		var err error
		addrs, err = r.cfg.Resolver.LookupNetIP(rctx, "ip", t.Host)
		cancel()
		if err != nil || len(addrs) == 0 {
			return nil, refuse(CodeResolve, 502)
		}
	}
	for _, a := range addrs {
		if !RelayAddrOK(a, r.cfg.AllowPrivate) {
			return nil, refuse(CodePrivate, 403)
		}
	}
	if len(addrs) > maxDialAddrs {
		addrs = addrs[:maxDialAddrs]
	}
	for _, a := range addrs {
		conn, err := r.cfg.Dial(ctx, "tcp", netip.AddrPortFrom(a.Unmap(), uint16(t.Port)).String())
		if err == nil {
			return conn, nil
		}
		var ref *Refusal
		if errors.As(err, &ref) {
			return nil, ref
		}
	}
	return nil, refuse(CodeConnect, 502)
}

// ServeHTTP answers the health check and CONNECT to a configured target; everything else is refused.
func (r *Relay) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	start := r.cfg.Now()
	if !clientAllowed(req.RemoteAddr) {
		r.deny(w, "-", refuse(CodeClient, 403), start)
		return
	}
	switch {
	case req.Method == http.MethodConnect:
		r.serveConnect(w, req, start)
	case req.Method == http.MethodGet && !req.URL.IsAbs() && req.URL.Path == "/healthz":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, "ok\n")
	default:
		// SECURITY: no plain HTTP through the relay: the node's gateway connection is always TLS (CWE-319).
		r.deny(w, "-", refuse(CodeMethod, 405), start)
	}
}

func (r *Relay) deny(w http.ResponseWriter, target string, ref *Refusal, start time.Time) {
	w.Header().Set(RefusedHeader, ref.Code)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Connection", "close")
	w.WriteHeader(ref.Status)
	_, _ = io.WriteString(w, "gateway relay refused this request: "+ref.Code+"\n")
	r.logLine(target, "refused:"+ref.Code, 0, 0, start)
}

// logLine writes one line per tunnel. SECURITY: target is a configured target or "-" (CWE-117, CWE-532).
func (r *Relay) logLine(target, outcome string, up, down int64, start time.Time) {
	r.logTunnel(target, outcome, up, down, start, "")
}

// logTunnel is logLine with a last field; more is empty or begins with a space.
func (r *Relay) logTunnel(target, outcome string, up, down int64, start time.Time, more string) {
	r.cfg.Logf("egress kind=relay target=%s outcome=%s bytes_up=%d bytes_down=%d ms=%d%s",
		target, outcome, up, down, r.cfg.Now().Sub(start).Milliseconds(), more)
}

// tunnelOutcome is the outcome of a finished tunnel over up, and the key exchange field of a relay-name target
// (SHP-N3): which one the node's session with its gateway had, or that a side refused it. Fixed words only (CWE-117).
func tunnelOutcome(up net.Conn) (outcome, more string) {
	word, isReach := reach.ConnKeyExchange(up)
	if !isReach {
		return "ok", ""
	}
	more = fmt.Sprintf(" key_exchange=%q", word)
	switch reach.ConnRefusal(up) {
	case nil:
		return "ok", more
	case reach.ErrPostQuantumRequired:
		return "refused:" + CodePostQuantum, more
	}
	return "refused:" + CodePostQuantum + " by=gateway", more
}

func (r *Relay) serveConnect(w http.ResponseWriter, req *http.Request, start time.Time) {
	want, ok := parseRelayHostPort(req.Host)
	if !ok {
		r.deny(w, "-", refuse(CodeInvalidTarget, 400), start)
		return
	}
	t, listed := r.targets[want.String()]
	if !listed {
		// SECURITY: deny by default; the refused name is not logged, only that it was refused (CWE-117).
		r.deny(w, "-", refuse(CodeHostNotListed, 403), start)
		return
	}
	name := t.String()
	if ref := r.admit(); ref != nil {
		r.deny(w, name, ref, start)
		return
	}
	defer r.release()
	up, ref := r.dial(req.Context(), t)
	if ref != nil {
		r.deny(w, name, ref, start)
		return
	}
	defer up.Close()
	hj, ok := w.(http.Hijacker)
	if !ok {
		r.deny(w, name, refuse(CodeConnect, 502), start)
		return
	}
	client, rw, err := hj.Hijack()
	if err != nil {
		r.logLine(name, "failed:hijack", 0, 0, start)
		return
	}
	defer client.Close()
	_ = client.SetDeadline(time.Time{}) // the server's header deadline must not end the tunnel
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		r.logLine(name, "failed:client", 0, 0, start)
		return
	}
	var sent int64
	done := make(chan struct{})
	end := func() {
		// SHP-N3: when this side refused the session for its key exchange, the node gets the standard TLS alert first and
		// can say why, instead of a connection that just ended.
		reach.TellRefused(client, up)
		_ = client.Close()
		_ = up.Close()
	}
	go func() {
		// rw.Reader may already hold bytes the node sent right after its CONNECT line.
		sent = idleCopy(up, rw.Reader, client, r.cfg.IdleTimeout)
		end()
		close(done)
	}()
	received := idleCopy(client, up, up, r.cfg.IdleTimeout)
	end()
	<-done
	outcome, more := tunnelOutcome(up)
	r.logTunnel(name, outcome, sent, received, start, more)
}

// idleCopy copies src to dst until either side ends or src is silent for idle. srcConn is the connection that
// src reads from, whose read deadline is moved forward before every read.
//
// Security: a tunnel cannot stay open for ever once nothing flows (CWE-400), but a busy one is never cut,
// so a long job's token events are not lost to a fixed tunnel lifetime.
func idleCopy(dst io.Writer, src io.Reader, srcConn net.Conn, idle time.Duration) int64 {
	buf := make([]byte, 32<<10)
	var total int64
	for {
		_ = srcConn.SetReadDeadline(time.Now().Add(idle))
		n, err := src.Read(buf)
		if n > 0 {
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
