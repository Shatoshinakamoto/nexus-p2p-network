package reach

// tunnel.go: the gateway side of the relay (`p2preach serve`). The agent holds one outbound TLS control channel to a
// relay and, for every dialer the relay announces, opens a data connection to the relay and splices it to a local
// port the operator allowed. The gateway itself is unchanged: it sees an ordinary TCP connection from the agent and
// runs its own TLS with the node (design R2). Protocol: relayproto.go.
//
// Inputs / trust boundaries: the relay is semi-trusted. Its certificate is verified (system roots or the operator's
// CA), but a relay may still send any connect message, so the port in each message is checked against the
// operator's forward map and nothing else can be reached (CWE-441, CWE-918). Bytes spliced from the relay are the
// node's TLS, checked by the gateway.
// Outputs: TCP connections to the allowed local targets; one log line per session and per forwarded connection
// (port, outcome, bytes, never addresses or content, CWE-532).
//
// Security controls:
//   - CWE-295, NIST SC-8: TLS 1.2 minimum to the relay with full certificate and host name verification. There is no
//     option to skip verification.
//   - CWE-290, CWE-294: the registration signs the relay's nonce and the host name this agent verified, so a
//     relay cannot replay it at another relay.
//   - CWE-400, CWE-770: a cap on forwarded connections at once, dial timeouts, and capped reconnect backoff with
//     jitter (no reconnect storm against a relay that is down).
//
// Dependencies: Go standard library only.

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// TunnelConfig sets up the gateway side of a relay.
type TunnelConfig struct {
	RelayAddr string // relay host:port to dial
	RelayName string // the relay's TLS host name; also the name the registration signs
	// RelayPin (2026-12-07): SHA-256 hex of a volunteer relay's self-signed leaf; set = trust that leaf only.
	// A "spki:" prefix means the SHA-256 of the leaf's public key instead (relay lists, SHP-N4, relaylist.go).
	RelayPin string
	RootCAs  *x509.CertPool // nil = system roots
	Key      ed25519.PrivateKey
	// Forward maps each port that dialers may ask for to the local host:port it reaches. Any other port is refused.
	Forward map[int]string
	// Targets (fleetway), when set, is asked for every connection instead of Forward: the local host:port that a port
	// reaches right now, or false for a port that is not offered. It must return addresses the operator chose, never
	// something made of the port number alone (CWE-441).
	Targets     func(port int) (target string, ok bool)
	MaxConns    int           // forwarded connections at once (default 64)
	DialTimeout time.Duration // to the relay and to local targets (default 10 s)
	IdleTimeout time.Duration // a forwarded stream silent this long is closed (default 5 min)
	Logf        func(format string, args ...any)
	// OnRegistered, when set, is called after each successful registration (tests, status view).
	OnRegistered func()
	// Punch turns on the direct QUIC path (phase 2, punch.go); PunchBind is its UDP socket (default ":0").
	Punch     bool
	PunchBind string
	// AllowLoopback lets loopback addresses be candidates (tests only; never set from a command line).
	AllowLoopback bool
	// Rendezvous (phase 3b, rendezvous.go): HTTPS rendezvous services where the agent also registers, so dialers can
	// signal a punch there when no relay can. They need Punch. With no relay at all the agent is reachable by punch
	// only (no fallback path), which the command warns about.
	Rendezvous []RendezvousEndpoint
	// STUN lists extra STUN servers (host:port, UDP) for the punch candidates; the relay is always one when set.
	STUN []string
	// PortMap (phase 4, portmap.go) is the LAN router's PCP/NAT-PMP address (from ParsePortMap); the zero value is
	// off. When set, the punch socket's UDP port is mapped on the router and offered as the first candidate. Needs Punch.
	PortMap netip.AddrPort
	// PunchTCP (phase 4b, punch.go startTCP) also opens a TLS-over-TCP listener on the punch socket's port number,
	// with the same pinned certificate and forward map as QUIC, for dialers whose network blocks UDP. With PortMap
	// it is mapped on the router too (TCP). Needs Punch. Off by default (one more listener, NIST CM-7).
	PunchTCP bool
	// TURN (phase 7, turn.go): the operator's TURN servers; the agent keeps an allocation on each, serves QUIC on it
	// and offers its relayed address as a signed punch candidate; with TURN.Lend it lends short-lived credentials to
	// dialers that ask. Needs Punch. nil = off.
	TURN *TURNConfig
	// TURNPeers accepts dialers' own TURN relayed candidates (turn_cands) without running TURN here (always on when
	// TURN is set); TURNPeerAllow narrows them to these prefixes (empty = any public address). Off by default.
	TURNPeers     bool
	TURNPeerAllow []netip.Prefix
	// turnOnly (tests only) answers with the TURN relayed candidates alone, so a test proves that path.
	turnOnly bool
	// DialAllow (SHP-N2, relayallow.go), when set, registers only at relays that enforce dial allow-lists and sends
	// them this list of device keys; every later Set is sent at once, so a removed device's sessions end at once.
	// A relay that does not enforce allow-lists is refused (fail closed). nil = the open relay protocol.
	DialAllow *DialAllowList
	// RequirePostQuantum (SHP-N3, keyexchange.go) refuses dialers' sessions without a post-quantum key exchange, on the
	// direct path and inside relayed streams (where nothing reaches the local target until the TLS handshake showed
	// one). A forwarded port whose target does not speak TLS 1.3 is then unreachable through a relay. Off by default:
	// such sessions work and the log names them.
	RequirePostQuantum bool
	// OwnTLS lists forwarded ports whose target is a service of this program that ends the devices' TLS itself and
	// applies the same rule there, with the device's key id in its refusal (the port-forward service). Their relayed
	// streams are watched, not refused, here.
	OwnTLS map[int]bool
	// groups (tests only) replaces the key exchange groups of the direct paths, standing in for a peer without the hybrid.
	groups []tls.CurveID
	// Set by RunTunnels (SHP-N4, relaymulti.go) only: connect to public addresses only; one stream budget shared by the
	// tunnels to all relays; and a context whose end also closes this relay's live streams.
	relayPublicOnly bool
	sem             chan struct{}
	streams         context.Context
}

// endpoint is the relay of cfg.
func (cfg TunnelConfig) endpoint() RelayEndpoint {
	return RelayEndpoint{Addr: cfg.RelayAddr, Name: cfg.RelayName, Pin: cfg.RelayPin, PublicOnly: cfg.relayPublicOnly}
}

// tunnelDefaults checks cfg and fills in defaults.
func tunnelDefaults(cfg TunnelConfig) (TunnelConfig, error) {
	if (cfg.RelayAddr == "") != (cfg.RelayName == "") {
		return cfg, errors.New("reach: tunnel needs the relay address and host name together")
	}
	if cfg.RelayAddr == "" && len(cfg.Rendezvous) == 0 {
		return cfg, errors.New("reach: tunnel needs a relay or a rendezvous")
	}
	if cfg.PortMap.IsValid() && !cfg.Punch {
		return cfg, errors.New("reach: router port mapping maps the punch socket, so it needs Punch")
	}
	if cfg.PunchTCP && !cfg.Punch {
		return cfg, errors.New("reach: the TCP direct path shares the punch socket's port and answer, so it needs Punch")
	}
	if (cfg.TURN != nil || cfg.TURNPeers) && !cfg.Punch {
		return cfg, errors.New("reach: TURN adds punch candidates, so it needs Punch")
	}
	if cfg.TURN != nil {
		t, err := cfg.TURN.check()
		if err != nil {
			return cfg, err
		}
		cfg.TURN = &t
	}
	if len(cfg.Rendezvous) > 0 && !cfg.Punch {
		return cfg, errors.New("reach: a rendezvous carries punch signaling only, so it needs Punch")
	}
	// SECURITY: only an allow-list relay checks dialers' keys; a punch or rendezvous path would let any dialer reach
	// this agent around the list, so a dial allow-list needs the relay path alone (SHP-N2, fail closed, NIST AC-3).
	if cfg.DialAllow != nil && (cfg.Punch || len(cfg.Rendezvous) > 0 || cfg.RelayAddr == "") {
		return cfg, errors.New("reach: a dial allow-list needs a relay and no punch or rendezvous path")
	}
	if cfg.RelayAddr == "" && len(cfg.STUN) == 0 {
		return cfg, errors.New("reach: without a relay the agent needs at least one STUN server")
	}
	if len(cfg.Key) != ed25519.PrivateKeySize {
		return cfg, errors.New("reach: tunnel needs the gateway's Ed25519 key")
	}
	if len(cfg.Forward) == 0 && cfg.Targets == nil {
		return cfg, errors.New("reach: tunnel needs at least one forwarded port")
	}
	if cfg.Targets != nil && (len(cfg.Forward) > 0 || cfg.Punch) { // the direct path knows Forward only
		return cfg, errors.New("reach: changing targets are used alone, and with relays only")
	}
	for p, t := range cfg.Forward {
		if p < 1 || p > 65535 {
			return cfg, fmt.Errorf("reach: forwarded port %d out of range", p)
		}
		if _, _, err := net.SplitHostPort(t); err != nil {
			return cfg, fmt.Errorf("reach: forward target for port %d: %v", p, err)
		}
	}
	if cfg.MaxConns <= 0 {
		cfg.MaxConns = 64
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 10 * time.Second
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = 5 * time.Minute
	}
	if cfg.Logf == nil {
		cfg.Logf = log.Printf
	}
	if cfg.PunchBind == "" {
		cfg.PunchBind = ":0"
	}
	return cfg, nil
}

// relayTLS is the client TLS configuration for a relay. With pin set (a volunteer relay's self-signed certificate,
// from its URL's /pin/<sha256> path) the relay is trusted by that leaf alone; with a "spki:" pin (a signed relay list,
// SHP-N4) by the leaf's public key alone, so a renewed certificate with the same key still matches; otherwise by the
// CA chain for name.
//
// Security: verification is always on (CWE-295): with a pin, Go's chain check is replaced by VerifyConnection,
// which compares the SHA-256 of the presented leaf (or of its public key, whose private half the TLS handshake proves)
// with the pin in constant time and fails closed on any mismatch, malformed pin or missing certificate (the same pin-only rule as the node's tls.pin_only, ADR-037 P4). TLS 1.2 minimum (NIST SP
// 800-52r2).
func relayTLS(name, pin string, roots *x509.CertPool) *tls.Config {
	if pin == "" {
		return &tls.Config{ServerName: name, RootCAs: roots, MinVersion: tls.VersionTLS12}
	}
	hexPin, spki := strings.CutPrefix(pin, spkiPinPrefix)
	want, err := hex.DecodeString(hexPin)
	return &tls.Config{ServerName: name, MinVersion: tls.VersionTLS12,
		// SECURITY: InsecureSkipVerify only turns off the CA chain; VerifyConnection below still checks the pinned
		// leaf on every handshake, so this is pinning, not "no verification" (CWE-295).
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if err != nil || len(want) != sha256.Size || len(cs.PeerCertificates) == 0 {
				return errors.New("reach: relay certificate does not match its pin")
			}
			pinned := cs.PeerCertificates[0].Raw
			if spki {
				pinned = cs.PeerCertificates[0].RawSubjectPublicKeyInfo
			}
			sum := sha256.Sum256(pinned)
			if subtle.ConstantTimeCompare(sum[:], want) != 1 {
				return errors.New("reach: relay certificate does not match its pin")
			}
			return nil
		}}
}

// listedConnectTimeout is the most time spent connecting to one relay of a list, so one that swallows packets holds up
// a dialer only briefly before the next relay is tried.
const listedConnectTimeout = 5 * time.Second

// dialEndpoint opens a verified TLS connection to a relay (pinned when the endpoint has a pin), with the extra rules of
// relay lists.
//
// Security: every resolved address is checked right before connect(2) (serverControl), so a host name that resolves (or
// rebinds) to a metadata address, or with PublicOnly to any private one, is not contacted (CWE-918, CWE-367).
func dialEndpoint(ctx context.Context, ep RelayEndpoint, roots *x509.CertPool, timeout time.Duration) (*tls.Conn, error) {
	if strings.HasPrefix(ep.Pin, spkiPinPrefix) {
		timeout = min(timeout, listedConnectTimeout)
	}
	nd := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second, Control: serverControl(ep.PublicOnly)}
	d := tls.Dialer{NetDialer: nd, Config: relayTLS(ep.Name, ep.Pin, roots)}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	c, err := d.DialContext(ctx, "tcp", ep.Addr)
	if err != nil {
		return nil, err
	}
	return c.(*tls.Conn), nil
}

// RunTunnel keeps a tunnel to the relay until ctx ends, reconnecting with capped exponential backoff and jitter.
// It returns nil when ctx ends, or an error for a configuration problem.
func RunTunnel(ctx context.Context, cfg TunnelConfig) error {
	cfg, err := tunnelDefaults(cfg)
	if err != nil {
		return err
	}
	sem := cfg.sem
	if sem == nil {
		sem = make(chan struct{}, cfg.MaxConns)
	}
	var ps *punchServer
	if cfg.Punch {
		// The QUIC side lives as long as the agent, across relay sessions, so a path survives a relay reconnect.
		if ps, err = startPunchServer(ctx, cfg, sem); err != nil {
			cfg.Logf("reach punch kind=start outcome=failed err=%q (relay only)", err.Error())
			ps = nil
		} else {
			// The router lease is deleted after ctx ends; wait for that (bounded) so no mapping outlives a clean stop.
			defer ps.wait()
		}
	}
	if len(cfg.Rendezvous) > 0 {
		if ps == nil {
			return errors.New("reach: the rendezvous needs the QUIC side, which did not start")
		}
		for i, ep := range cfg.Rendezvous {
			go runRendezvous(ctx, cfg, i+1, ep, ps)
		}
	}
	if cfg.RelayAddr == "" {
		<-ctx.Done() // rendezvous only: the punch server and the rendezvous loops do the work
		return nil
	}
	backoff := time.Second
	for ctx.Err() == nil {
		start := time.Now()
		err := tunnelOnce(ctx, cfg, sem, ps)
		if ctx.Err() != nil {
			return nil
		}
		var refused *refusedError
		if errors.As(err, &refused) && (refused.code == "not_allowed" || refused.code == "dial_allow_unsupported") {
			backoff = time.Minute // an allow-list refusal does not change quickly
		} else if time.Since(start) > time.Minute {
			backoff = time.Second // a session that held is not a failure streak
		}
		cfg.Logf("reach tunnel kind=session outcome=ended err=%q retry_s=%d", errText(err), int(backoff/time.Second))
		// SECURITY: jitter of up to a quarter keeps many gateways from reconnecting in step (CWE-400).
		j, _ := rand.Int(rand.Reader, big.NewInt(int64(backoff/4)+1))
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(backoff + time.Duration(j.Int64())):
		}
		backoff = min(backoff*2, time.Minute)
	}
	return nil
}

type refusedError struct{ code string }

func (e *refusedError) Error() string { return "reach: relay refused registration: " + e.code }

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// tunnelOnce runs one control session: register, then serve connect messages until the channel fails.
func tunnelOnce(ctx context.Context, cfg TunnelConfig, sem chan struct{}, ps *punchServer) error {
	c, err := dialEndpoint(ctx, cfg.endpoint(), cfg.RootCAs, cfg.DialTimeout)
	if err != nil {
		return err
	}
	defer c.Close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() { <-ctx.Done(); _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(cfg.DialTimeout))
	if _, err := io.WriteString(c, "TUNNEL\n"); err != nil {
		return err
	}
	br := bufio.NewReaderSize(c, 4096)
	ch, err := readMsg(br)
	if err != nil {
		return err
	}
	// SECURITY: the relay must name itself as the host this agent verified; the signature covers that name
	// (CWE-290, CWE-294).
	if ch.T != "challenge" || !nonceRe.MatchString(ch.Nonce) || ch.Relay != cfg.RelayName {
		return errors.New("reach: bad challenge from relay")
	}
	// SECURITY: a gateway with a dial allow-list never registers at a relay that would let any dialer through
	// (SHP-N2, fail closed, NIST AC-3).
	if cfg.DialAllow != nil && !ch.DialAllow {
		return &refusedError{code: "dial_allow_unsupported"}
	}
	if err := writeMsg(c, signRegistration(cfg.Key, ch.Nonce, cfg.RelayName)); err != nil {
		return err
	}
	ok, err := readMsg(br)
	if err != nil {
		return err
	}
	if ok.T == "error" {
		return &refusedError{code: ok.Code}
	}
	if ok.T != "ok" {
		return errors.New("reach: unexpected relay answer")
	}
	_ = c.SetDeadline(time.Time{})
	cfg.Logf("reach tunnel kind=register outcome=ok gateway=%s", GatewayIDOf(cfg.Key.Public().(ed25519.PublicKey)))
	if cfg.OnRegistered != nil {
		cfg.OnRegistered()
	}
	// Pings keep NAT mappings and the relay's silence timer alive. Pings and punch answers are written from
	// different goroutines, so every write holds wmu (a tls.Conn is not safe for concurrent writes).
	var wmu sync.Mutex
	write := func(m controlMsg) error {
		wmu.Lock()
		defer wmu.Unlock()
		_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
		return writeMsg(c, m)
	}
	pingErr := make(chan error, 1)
	if ch.DialAllow && cfg.DialAllow == nil {
		// The relay enforces allow-lists and this agent sends none: nobody can dial it there (deny by default).
		cfg.Logf("reach tunnel kind=register note=relay_dial_allow_list_empty")
		cfg.Logf("WARNING: nobody can reach this computer through this relay: it only lets listed devices dial, and no list was given (p2preach serve --dial-allow or --dial-allow-fleet)")
	}
	if cfg.DialAllow != nil {
		// SHP-N2: send the list now, then every change at once (a removal closes that device's sessions).
		m, changed := cfg.DialAllow.message()
		if err := write(m); err != nil {
			return err
		}
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case <-changed:
					m, changed = cfg.DialAllow.message()
					if err := write(m); err != nil {
						select {
						case pingErr <- err:
						default:
						}
						_ = c.Close()
						return
					}
				}
			}
		}()
	}
	go func() {
		t := time.NewTicker(pingEvery * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if err := write(controlMsg{T: "ping"}); err != nil {
					pingErr <- err
					return
				}
			}
		}
	}()
	for {
		// SECURITY: a relay that stops answering pings is dropped and redialled (CWE-400).
		_ = c.SetReadDeadline(time.Now().Add(controlSilenceS * time.Second))
		m, err := readMsg(br)
		if err != nil {
			select {
			case perr := <-pingErr:
				return perr
			default:
			}
			return err
		}
		switch m.T {
		case "pong":
		case "connect":
			target, allowed := cfg.Forward[m.Port]
			if cfg.Targets != nil {
				target, allowed = cfg.Targets(m.Port)
			}
			// SECURITY: only an id of the right shape and a port the operator allowed (CWE-441, CWE-20).
			if !connIDRe.MatchString(m.ID) || !allowed {
				cfg.Logf("reach tunnel kind=connect port=%d outcome=refused:port", m.Port)
				continue
			}
			select {
			case sem <- struct{}{}:
			default:
				cfg.Logf("reach tunnel kind=connect port=%d outcome=refused:busy", m.Port)
				continue
			}
			go func(id string, port int) {
				defer func() { <-sem }()
				forwardOne(ctx, cfg, id, port, target)
			}(m.ID, m.Port)
		case "punch":
			if ps == nil {
				continue // punching is off here: the dialer times out and keeps the relay path
			}
			go func(m controlMsg) {
				if a, ok := ps.answer(ctx, m, append([]string{cfg.RelayAddr}, cfg.STUN...)); ok {
					_ = write(a)
				}
			}(m)
		default:
			return errors.New("reach: unexpected control message")
		}
	}
}

// forwardOne opens the data connection for connection id and splices it to the local target.
func forwardOne(ctx context.Context, cfg TunnelConfig, id string, port int, target string) {
	start := time.Now()
	local, err := (&net.Dialer{Timeout: cfg.DialTimeout}).DialContext(ctx, "tcp", target)
	if err != nil {
		cfg.Logf("reach tunnel kind=connect port=%d outcome=failed:local", port)
		return
	}
	defer local.Close()
	data, err := dialEndpoint(ctx, cfg.endpoint(), cfg.RootCAs, cfg.DialTimeout)
	if err != nil {
		cfg.Logf("reach tunnel kind=connect port=%d outcome=failed:relay", port)
		return
	}
	defer data.Close()
	if cfg.streams != nil {
		// SECURITY: a relay that left the list (or an expired list) loses its live streams too (CWE-613).
		defer context.AfterFunc(cfg.streams, func() { _ = data.Close(); _ = local.Close() })()
	}
	if _, err := io.WriteString(data, "DATA "+id+"\n"); err != nil {
		return
	}
	// SHP-N3: the dialer's TLS session with the local target passes here; read its key exchange, and hold the session
	// back when it must be post-quantum (watchconn.go). key_exchange= is one of three fixed words (CWE-117).
	w := newWatchedConn(data, true, cfg.RequirePostQuantum && !cfg.OwnTLS[port])
	up, down := splice(w, w, local, cfg.IdleTimeout)
	cfg.Logf("reach tunnel kind=connect port=%d outcome=%s bytes_in=%d bytes_out=%d ms=%d key_exchange=%q", port, w.outcome(),
		up, down, time.Since(start).Milliseconds(), w.KeyExchange())
}
