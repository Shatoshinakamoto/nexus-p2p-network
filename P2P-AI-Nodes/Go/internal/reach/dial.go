package reach

// dial.go: the node side of the relay (`p2preach dial`, and the p2pegress hook). Dialer turns a connection to a
// relay name (<gateway id>.reach.p2p-ai.invalid:<port>) into a byte stream through one of the gateway's relays. The
// caller then runs its own TLS over the returned connection with the relay name as the server name, so the CA,
// host name and pin checks are exactly those of a direct connection (design R2, R7).
//
// Inputs / trust boundaries: relay URLs come from a signed advertisement (or the operator); the relay is
// semi-trusted and sees only ciphertext and the gateway id. Answers from the relay are bounded lines.
// Outputs: a net.Conn carrying raw bytes to the gateway.
//
// Security controls:
//   - CWE-295, NIST SC-8: TLS 1.2 minimum to the relay with full verification (relayTLS).
//   - CWE-918, CWE-367: relay URLs must be https with a host name or a public address; userinfo, paths beyond "/",
//     queries and fragments are refused, and with PublicOnly the address each name resolves to is judged on every
//     connection, so an advertisement cannot point the agent at an internal service.
//   - CWE-400: a deadline covers the TLS handshake and the relay's answer.
//
// Dependencies: Go standard library only.

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// RelayEndpoint is one relay: where to dial and the TLS name to verify.
type RelayEndpoint struct {
	Addr string // host:port
	Name string // TLS server name
	// Pin, when set, is the SHA-256 (64 lowercase hex) of the relay's TLS leaf certificate: the relay is trusted by
	// that pin alone instead of a CA chain. Volunteer relays (2026-12-07, docs/features/volunteer-relay.md) use a
	// self-signed certificate and publish their URL as https://host:port/pin/<sha256>. A relay of a signed list
	// (SHP-N4, relaylist.go) has "spki:" and the SHA-256 of the certificate's public key instead.
	Pin string
	// PublicOnly refuses to connect when the host resolves to a non-public address (relays of a signed list, CWE-918).
	PublicOnly bool
}

// relayPinPath is the path a pinned relay URL carries: /pin/<64 lowercase hex>.
var relayPinPath = regexp.MustCompile(`^/pin/([0-9a-f]{64})/?$`)

// ParseRelayURL turns an advertised relay URL ("https://relay.example.org/" or with a port) into an endpoint.
//
// A volunteer relay with a self-signed certificate names its pin in the path: https://host:port/pin/<sha256 hex>.
//
// Security: https only, no userinfo, query, fragment, and no path other than the exact pin form; a literal address
// must be public unless allowPrivate (tests, LAN relays) (CWE-918). A pin is a full SHA-256 in lower case (CWE-20).
func ParseRelayURL(raw string, allowPrivate bool) (RelayEndpoint, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Hostname() == "" ||
		u.Opaque != "" || u.RawPath != "" || len(raw) > 512 {
		return RelayEndpoint{}, fmt.Errorf("reach: bad relay URL")
	}
	pin := ""
	if u.Path != "" && u.Path != "/" {
		m := relayPinPath.FindStringSubmatch(u.Path)
		if m == nil {
			return RelayEndpoint{}, fmt.Errorf("reach: bad relay URL")
		}
		pin = m[1]
	}
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port == "" {
		port = "443"
	}
	if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
		return RelayEndpoint{}, fmt.Errorf("reach: bad relay port")
	}
	if strings.HasSuffix(host, ReachSuffix) {
		return RelayEndpoint{}, fmt.Errorf("reach: a relay cannot be a relay name")
	}
	if a, err := netip.ParseAddr(host); err == nil && !AddrAllowed(a, allowPrivate) {
		return RelayEndpoint{}, fmt.Errorf("reach: relay address not allowed")
	}
	// SECURITY: "localhost" is this computer by definition (RFC 6761), so it falls under the same rule as 127.0.0.1
	// (CWE-918). Other names are judged by the address they resolve to when an advert supplied them (PublicOnly).
	if name := strings.TrimSuffix(host, "."); !allowPrivate && (name == "localhost" || strings.HasSuffix(name, ".localhost")) {
		return RelayEndpoint{}, fmt.Errorf("reach: relay address not allowed")
	}
	return RelayEndpoint{Addr: net.JoinHostPort(host, port), Name: host, Pin: pin}, nil
}

// Dialer reaches gateways through relays.
type Dialer struct {
	Relays  []RelayEndpoint // tried in order until one connects
	RootCAs *x509.CertPool  // nil = system roots
	Timeout time.Duration   // per relay, handshake plus answer (default 15 s)
	// Punch tries a direct QUIC path in the background after a relayed connection (phase 2, punch.go); new
	// connections use it once it is up. The relay stays the fallback.
	Punch bool
	// AllowLoopback lets loopback addresses be candidates (tests only).
	AllowLoopback bool
	Logf          func(format string, args ...any) // path changes; nil = quiet
	// Rendezvous (phase 3b, rendezvous.go): HTTPS rendezvous services tried for the punch signaling after every relay
	// failed to carry it. Without any relay, DialGateway punches first and the direct path is the only one.
	Rendezvous []RendezvousEndpoint
	// STUN lists extra STUN servers (host:port, UDP); the relays are always STUN servers too.
	STUN []string
	// PublicOnly refuses relays, rendezvous services and STUN servers at an address that is not public, judged after the
	// name lookup of every connection. Set it unless the operator allowed private ones: these lists usually come from an
	// advert that somebody else signed (CWE-918).
	PublicOnly bool
	// TURN (phase 7, turn.go) is this node operator's own TURN setup: the dialer allocates there and offers the
	// relayed address (turn_cands) with every punch. nil = off.
	TURN *TURNConfig
	// TURNBorrow asks the gateway for lent, short-lived TURN credentials with every punch and, when it lends them,
	// allocates on the gateway's TURN server (TCP or TLS works where UDP is blocked). Off by default.
	TURNBorrow  bool
	TURNRootCAs *x509.CertPool // for lent "turns:" servers; nil = system roots
	// DialerKey (SHP-N2) is this device's Ed25519 key, used by DialDevice to prove itself to allow-list relays.
	DialerKey ed25519.PrivateKey
	// Target, when set with DialerKey, makes DialContext and DialGateway prove the device key to allow-list relays
	// (DialDevice) for this one node, so any program with a dialer can use them. Every other gateway id is refused.
	Target ed25519.PublicKey
	// RelaySource (SHP-N4), when set, gives the relays for each dial instead of Relays (a RelayBook's Relays). Such a
	// dialer uses the relays only (no punch), and tries the one that worked last first.
	RelaySource func() ([]RelayEndpoint, error)
	// RequirePostQuantum (SHP-N3, keyexchange.go) refuses sessions without a post-quantum key exchange: a direct path is
	// not used, and on a relayed connection, where the TLS session is the caller's, nothing is forwarded until its
	// handshake showed one. Off (the default) such sessions work and are named (KeyExchange).
	RequirePostQuantum bool
	// OwnTLS says that the caller ends the TLS session inside every connection itself, checks its key exchange there and
	// tells the other end in its own protocol (the port-forward client), so a relayed connection is watched but never
	// refused here. The direct path is checked all the same.
	OwnTLS    bool
	lastRelay atomic.Pointer[RelayEndpoint]
	td        turnDialer
	ps        punchState
	// groups (tests only) replaces the key exchange groups of the direct paths, standing in for a peer without the hybrid.
	groups []tls.CurveID
	// noDirectUDP (tests only) skips QUIC from the punch socket, so a TURN path is what a punch finds.
	noDirectUDP bool
	// noQUIC (tests only) skips the QUIC side of the direct dial, standing in for a network that blocks UDP, so the
	// phase 4b TCP path is what a punch finds.
	noQUIC bool
}

// ErrRelayRefused wraps the relay's error code (no_gateway, rate_limited, busy, timeout, bad_request).
var ErrRelayRefused = errors.New("reach: relay refused the dial")

// DialContext connects to addr, which must be "<relay name>:<port>".
func (d *Dialer) DialContext(ctx context.Context, addr string) (net.Conn, error) {
	host, portText, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	id, ok := ParseRelayName(host)
	port, perr := strconv.Atoi(portText)
	if !ok || perr != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("reach: %q is not a relay name and port", addr)
	}
	return d.DialGateway(ctx, id, port)
}

// DialGateway connects to port on gateway id through the first relay that answers.
func (d *Dialer) DialGateway(ctx context.Context, id string, port int) (net.Conn, error) {
	if !gatewayIDRe.MatchString(id) || port < 1 || port > 65535 {
		return nil, errors.New("reach: bad gateway id or port")
	}
	if d.Target != nil {
		// SECURITY: only the node this dialer was set up for, and never an anonymous dial instead (CWE-441, CWE-636).
		if GatewayIDOf(d.Target) != id {
			return nil, errors.New("reach: this dialer's device key is for another gateway")
		}
		return d.DialDevice(ctx, d.Target, port)
	}
	if len(d.Relays) == 0 && d.RelaySource == nil {
		if !d.Punch || len(d.Rendezvous) == 0 {
			return nil, errors.New("reach: no relay configured")
		}
		// Rendezvous only: a direct path or nothing (no relay to fall back on).
		return d.punchedConn(ctx, id, port)
	}
	if d.Punch && d.RelaySource == nil {
		if c := d.directConn(ctx, id, port); c != nil {
			return c, nil
		}
		defer d.maybePunch(id) // after the relayed connection: relay first, upgrade in the background (design 4.4)
	}
	timeout := d.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	return d.tryRelays(ctx, func(r RelayEndpoint) (net.Conn, error) {
		return dialVia(ctx, r, d.RootCAs, timeout, id, port)
	})
}

// tryRelays calls dial for each of the target's relays in turn until one connects. An error of one relay (down, wrong
// pin, target not there) only moves on to the next; the last error is returned.
func (d *Dialer) tryRelays(ctx context.Context, dial func(RelayEndpoint) (net.Conn, error)) (net.Conn, error) {
	relays := d.Relays
	if d.RelaySource != nil {
		var err error
		if relays, err = d.RelaySource(); err != nil {
			return nil, err // SECURITY: an expired list means no relay, not the old ones (CWE-636)
		}
		if last := d.lastRelay.Load(); last != nil {
			if i := slices.Index(relays, *last); i > 0 {
				relays = append([]RelayEndpoint{*last}, slices.Delete(slices.Clone(relays), i, i+1)...)
			}
		}
	}
	last := errors.New("reach: no relay configured")
	for _, r := range relays {
		c, err := dial(d.guarded(r))
		if err == nil {
			d.lastRelay.Store(&r)
			// SHP-N3: the relay forwards the caller's own TLS session; read its key exchange, and hold the session back
			// when it must be post-quantum (watchconn.go).
			return newWatchedConn(c, false, d.RequirePostQuantum && !d.OwnTLS), nil
		}
		last = err
		if ctx.Err() != nil {
			break
		}
	}
	return nil, last
}

// guarded returns r with this dialer's address rule added to its own.
func (d *Dialer) guarded(r RelayEndpoint) RelayEndpoint {
	r.PublicOnly = r.PublicOnly || d.PublicOnly
	return r
}

func dialVia(ctx context.Context, r RelayEndpoint, roots *x509.CertPool, timeout time.Duration, id string, port int) (net.Conn, error) {
	c, err := dialEndpoint(ctx, r, roots, timeout)
	if err != nil {
		return nil, err
	}
	// SECURITY: the answer must arrive within the deadline; the gateway gets up to the relay's connect timeout.
	_ = c.SetDeadline(time.Now().Add(timeout))
	if _, err := io.WriteString(c, "DIAL "+id+" "+strconv.Itoa(port)+"\n"); err != nil {
		_ = c.Close()
		return nil, err
	}
	br := bufio.NewReaderSize(c, 4096)
	line, err := readLine(br)
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	if line != "OK" {
		_ = c.Close()
		code, _ := strings.CutPrefix(line, "ERR ")
		if !regexpCode.MatchString(code) {
			code = "unknown"
		}
		return nil, fmt.Errorf("%w: %s", ErrRelayRefused, code)
	}
	_ = c.SetDeadline(time.Time{})
	return &bufConn{Conn: c, r: br}, nil
}

// bufConn reads through the buffered reader that may already hold the first bytes after "OK".
type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufConn) Read(p []byte) (int, error) { return b.r.Read(p) }
