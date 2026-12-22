package egress

// bridge.go: the socket bridge, mode "socket" of p2pegress (docs/features/egress-proxy.md, "Socket bridge").
//
// Purpose: the all-in-one volunteer stack's "with Windows" release runs the Windows sandbox runner inside a VM on
// the internal network win_internal (deploy/volunteer/compose.windows.yml). The node that sends it jobs must not
// join that network: the VM is untrusted once jobs run in it, and a node on win_internal would be reachable from
// the guest. The bridge is the one container on win_internal that the node can use: it listens on a Unix socket
// in a volume shared with the node (the same way the node reaches the Linux runner) and forwards every connection
// to one fixed host:port, the runner in the VM (windows:7400). The VM cannot reach the bridge at all, because the
// bridge listens on no network address.
//
// Inputs / trust boundaries: connections on the Unix socket come from the node container (its group may connect;
// a job runs model-steered tools next to it, so the bytes are treated as untrusted and only carried). The target
// comes from the volunteer's configuration (trusted after validation). DNS answers come from Docker's resolver on
// an internal network and are still judged. Bytes coming back from the VM are carried unchanged; the node bounds
// and re-validates the runner's answers (internal/node/sandbox_client.go) and the gateway validates them again.
// Outputs: the carried connection. One log line per connection: the configured target, the outcome, bytes and time.
//
// Security controls:
//   - One target: every connection goes to the configured host:port and nowhere else; the client cannot choose
//     (deny by default, NIST AC-4, CM-7).
//   - Addresses: the target must resolve to private addresses only (RFC 1918, carrier-grade NAT, IPv6
//     unique-local), never public, loopback, link-local, multicast, unspecified or a cloud metadata address; every
//     answer is judged and the connection goes to a judged literal; the dialer's Control hook judges the address
//     and the port once more right before connect(2) (CWE-918, CWE-367, NIST SC-7). The bridge therefore cannot be
//     turned into a way to the internet, the host or another network even by a wrong setting.
//   - Limits: connections per minute, connections at once, and an idle timeout per connection that is longer than
//     the runner's longest job (CWE-400, CWE-770).
//   - Logs name only the configured target (CWE-117, CWE-532); no byte of the traffic is logged.
//
// Dependencies: Go standard library only (net, net/netip).

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"
)

// ModeSocket is the p2pegress mode that runs the socket bridge instead of the web proxy.
const ModeSocket Mode = "socket"

const (
	// bridgeIdleDefault is longer than the runner's longest job (P2P_SANDBOX_MAX_WALL_S at most 3600 s): the node
	// sends a run request and the runner answers only at the end, so the connection is silent for the whole job.
	bridgeIdleDefault = 65 * time.Minute
)

// BridgeAddrOK reports whether the bridge may connect to a: a private address from the relay's private ranges
// that is not a metadata address. Public addresses are refused too, unlike the relay's rule: the bridge's target is
// always on an internal Docker network.
//
// Security: loopback, link-local (most cloud metadata services), multicast, unspecified and public addresses stay
// closed whatever the configuration (CWE-918, NIST SC-7).
func BridgeAddrOK(a netip.Addr) bool {
	return a.IsValid() && !IsPublic(a) && RelayAddrOK(a, true)
}

// ParseBridgeTarget reads the bridge's one target, host:port (IPv6 in brackets).
//
// Security: the same host grammar as the relay (a last label of digits is refused, so `127.1` cannot pass as a
// name); an IP literal must pass BridgeAddrOK at once, so a wrong setting stops the start (fail closed, NIST CM-6).
func ParseBridgeTarget(text string) (RelayTarget, error) {
	t, ok := parseRelayHostPort(text)
	if !ok {
		return RelayTarget{}, errors.New("socket target must be host:port with a valid host and a port from 1 to 65535")
	}
	if t.ip.IsValid() && !BridgeAddrOK(t.ip) {
		return RelayTarget{}, fmt.Errorf("socket target %s is not a private address", t.String())
	}
	return t, nil
}

// BridgeConfig is everything the bridge needs. Zero limits take the defaults of NewBridge.
type BridgeConfig struct {
	Target        RelayTarget
	RatePerMinute int           // new connections per minute; default 120
	MaxConns      int           // connections at the same time; default 8
	IdleTimeout   time.Duration // a connection with no bytes either way for this long is closed; default 65 min
	Resolver      Resolver      // default: the Go resolver
	Dial          DialFunc      // default: a dialer guarded by the bridge's Control hook
	Logf          func(format string, args ...any)
	Now           func() time.Time
}

// Bridge carries connections from a listener (the Unix socket) to the configured target.
type Bridge struct {
	cfg BridgeConfig
	sem chan struct{}

	mu          sync.Mutex
	windowStart time.Time
	windowCount int
}

// NewBridge checks the configuration and returns the bridge.
func NewBridge(cfg BridgeConfig) (*Bridge, error) {
	if cfg.Target.Host == "" || cfg.Target.Port < 1 || cfg.Target.Port > 65535 {
		return nil, errors.New("egress: socket mode needs a target host:port")
	}
	if cfg.Target.ip.IsValid() && !BridgeAddrOK(cfg.Target.ip) {
		return nil, fmt.Errorf("egress: socket target %s is not a private address", cfg.Target.String())
	}
	if cfg.RatePerMinute == 0 {
		cfg.RatePerMinute = 120
	}
	if cfg.MaxConns == 0 {
		cfg.MaxConns = 8
	}
	if cfg.IdleTimeout == 0 {
		cfg.IdleTimeout = bridgeIdleDefault
	}
	if cfg.RatePerMinute < 0 || cfg.MaxConns < 0 || cfg.IdleTimeout < 0 {
		return nil, errors.New("egress: limits must be positive")
	}
	if cfg.Resolver == nil {
		cfg.Resolver = &net.Resolver{PreferGo: true}
	}
	if cfg.Dial == nil {
		port := uint16(cfg.Target.Port)
		// SECURITY: judged once more right before connect(2): a private address and the configured port only.
		control := func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return refuse(CodeInvalidTarget, 400)
			}
			if !BridgeAddrOK(ap.Addr()) {
				return refuse(CodeAddress, 403)
			}
			if ap.Port() != port {
				return refuse(CodePort, 403)
			}
			return nil
		}
		d := &net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second, Control: control}
		cfg.Dial = d.DialContext
	}
	if cfg.Logf == nil {
		cfg.Logf = log.Printf
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Bridge{cfg: cfg, sem: make(chan struct{}, cfg.MaxConns)}, nil
}

// admit applies the connection rate and takes a slot; the caller must call release() when it returned nil.
func (b *Bridge) admit() *Refusal {
	now := b.cfg.Now()
	b.mu.Lock()
	if now.Sub(b.windowStart) >= time.Minute {
		b.windowStart, b.windowCount = now, 0
	}
	if b.windowCount >= b.cfg.RatePerMinute {
		b.mu.Unlock()
		return refuse(CodeRate, 429)
	}
	b.windowCount++
	b.mu.Unlock()
	select {
	case b.sem <- struct{}{}:
		return nil
	default:
		return refuse(CodeBusy, 503)
	}
}

func (b *Bridge) release() { <-b.sem }

// dial resolves the target (unless it is an IP literal), judges every answer and connects to a judged address.
//
// Security: one answer the address rule refuses refuses the whole name, and the connection goes to the judged
// literal, never to the name, so a second DNS answer cannot differ (CWE-918, CWE-367).
func (b *Bridge) dial(ctx context.Context) (net.Conn, *Refusal) {
	t := b.cfg.Target
	addrs := []netip.Addr{t.ip}
	if !t.ip.IsValid() {
		rctx, cancel := context.WithTimeout(ctx, resolveTimeout)
		var err error
		addrs, err = b.cfg.Resolver.LookupNetIP(rctx, "ip", t.Host)
		cancel()
		if err != nil || len(addrs) == 0 {
			return nil, refuse(CodeResolve, 502)
		}
	}
	for _, a := range addrs {
		if !BridgeAddrOK(a) {
			return nil, refuse(CodeAddress, 403)
		}
	}
	if len(addrs) > maxDialAddrs {
		addrs = addrs[:maxDialAddrs]
	}
	for _, a := range addrs {
		conn, err := b.cfg.Dial(ctx, "tcp", netip.AddrPortFrom(a.Unmap(), uint16(t.Port)).String())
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

// Serve accepts connections from ln until ctx ends or ln fails, and carries each one to the target.
func (b *Bridge) Serve(ctx context.Context, ln net.Listener) error {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			return err
		}
		go b.handle(ctx, c)
	}
}

// handle carries one client connection to the target. A refused connection is closed without a byte: the node
// sees a failed request and reports the runner as unavailable.
func (b *Bridge) handle(ctx context.Context, client net.Conn) {
	start := b.cfg.Now()
	defer client.Close()
	if ref := b.admit(); ref != nil {
		b.logLine("refused:"+ref.Code, 0, 0, start)
		return
	}
	defer b.release()
	up, ref := b.dial(ctx)
	if ref != nil {
		b.logLine("refused:"+ref.Code, 0, 0, start)
		return
	}
	defer up.Close()
	var sent int64
	done := make(chan struct{})
	go func() {
		sent = idleCopy(up, client, client, b.cfg.IdleTimeout)
		_ = up.Close()
		_ = client.Close()
		close(done)
	}()
	received := idleCopy(client, up, up, b.cfg.IdleTimeout)
	_ = up.Close()
	_ = client.Close()
	<-done
	b.logLine("ok", sent, received, start)
}

// logLine writes one line per connection. SECURITY: only the configured target is named (CWE-117, CWE-532).
func (b *Bridge) logLine(outcome string, up, down int64, start time.Time) {
	b.cfg.Logf("egress kind=bridge target=%s outcome=%s bytes_up=%d bytes_down=%d ms=%d",
		b.cfg.Target.String(), outcome, up, down, b.cfg.Now().Sub(start).Milliseconds())
}
