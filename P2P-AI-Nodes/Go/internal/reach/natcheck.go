package reach

// natcheck.go: the NAT check ("can others reach me?"), phase 0 of docs/features/nat-traversal-design.md.
//
// Purpose: send Binding requests from ONE UDP socket to two or more STUN servers and compare the public
// address:port they each saw. That tells the agent (and the desktop app's Connectivity panel) which path of the
// connectivity ladder can work from this network:
//
//	open       the mapped address is one of this host's own addresses: no address translation (typical for
//	           IPv6). A stateful firewall on the router or host may still drop unsolicited packets, so peers keep
//	           using simultaneous sends (hole punching) rather than assuming the port is reachable.
//	cone       every server saw the same address:port: an endpoint-independent NAT, hole punching works
//	symmetric  servers saw different ports or addresses: punching usually fails, the relay is needed
//	unknown    only one server answered, so cone and symmetric cannot be told apart
//	no_udp     no server answered: UDP is blocked or the servers are down; only TCP paths (relay) remain
//
// Inputs / trust boundaries: the server list comes from the operator (flags or environment, trusted after
// parsing); every answer is untrusted network input (stun.go). A server can lie; the result is a hint for
// choosing paths, never a trust decision (design R7).
// Outputs: a Report. It holds this host's public address, which is personal data: callers print it only to the
// local operator and never log it (CWE-532, NIST AU-9).
//
// Security controls:
//   - Answers are accepted only from the exact server address a request went to, with the matching random
//     transaction id (CWE-345).
//   - Bounded work: at most maxServers servers, a fixed number of retransmissions, an overall deadline from the
//     caller's context, reads capped at MaxMessage bytes (CWE-400, CWE-770).
//   - Server host names are resolved once; a name may resolve only to public addresses unless the caller
//     explicitly allows private ones (a STUN responder on the LAN in a test), so a crafted name cannot aim the
//     probe at the LAN (CWE-918).
//
// Dependencies: Go standard library and this module's netguard package (the address rule).

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/netguard"
)

// NAT types reported by Check.
const (
	NATOpen      = "open"
	NATCone      = "cone"
	NATSymmetric = "symmetric"
	NATUnknown   = "unknown"
	NATNoUDP     = "no_udp"
)

const (
	maxServers  = 8
	retransmits = 3                      // requests per server (RFC 8489 uses 7; a check should answer in seconds)
	retryEvery  = 500 * time.Millisecond // first gap; it doubles after each try
)

// PublicSTUNServers is the optional list of free public STUN servers (decision Q2, 2026-11-16: off by default;
// the agent uses only servers the operator names unless --use-public-stun is given). Their operators see this
// host's public address.
var PublicSTUNServers = []string{
	"stun.l.google.com:19302",
	"stun1.l.google.com:19302",
	"stun.cloudflare.com:3478",
}

// ServerResult is what one STUN server said.
type ServerResult struct {
	Server string         `json:"server"`           // host:port as configured
	Mapped netip.AddrPort `json:"mapped,omitempty"` // zero when the server did not answer
	RTTms  int64          `json:"rtt_ms,omitempty"`
	Error  string         `json:"error,omitempty"`
}

// Report is the result of a NAT check.
type Report struct {
	NAT     string         `json:"nat"`
	Local   netip.AddrPort `json:"local"`
	Mapped  netip.AddrPort `json:"mapped,omitempty"` // the address peers would use, when one is known
	Servers []ServerResult `json:"servers"`
}

// CheckOptions configures Check.
type CheckOptions struct {
	Servers      []string // host:port entries, 1 to maxServers
	AllowPrivate bool     // allow STUN servers on private addresses (tests, a LAN responder)
	// LocalAddrs lists this host's own addresses; nil means ask the operating system. Used to detect "open".
	LocalAddrs []netip.Addr
	// Family limits server addresses to "4" (IPv4) or "6" (IPv6); empty means either. It must match the socket
	// (a "udp4" socket cannot send to an IPv6 server).
	Family string
}

// ParseServers splits a comma or space separated host:port list and checks each entry.
//
// Security: at most maxServers entries; the port must be 1-65535; the host must be a DNS name or an IP literal
// without a zone (CWE-20). Resolution and the address rule happen in Check.
func ParseServers(text string) ([]string, error) {
	fields := strings.FieldsFunc(text, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' })
	if len(fields) == 0 {
		return nil, errors.New("reach: no STUN server given")
	}
	if len(fields) > maxServers {
		return nil, fmt.Errorf("reach: at most %d STUN servers", maxServers)
	}
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		host, port, err := net.SplitHostPort(f)
		if err != nil || host == "" || strings.Contains(host, "%") {
			return nil, fmt.Errorf("reach: STUN server %q is not host:port", f)
		}
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("reach: STUN server %q has a bad port", f)
		}
		if _, err := netip.ParseAddr(host); err != nil && !validDNSName(host) {
			return nil, fmt.Errorf("reach: STUN server %q has a bad host name", f)
		}
		out = append(out, net.JoinHostPort(strings.ToLower(host), port))
	}
	return out, nil
}

// validDNSName accepts letters, digits, hyphens and dots, 1 to 253 bytes, no empty label.
func validDNSName(h string) bool {
	h = strings.TrimSuffix(h, ".")
	if h == "" || len(h) > 253 {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// AddrAllowed is the address rule for STUN, TURN, relay and rendezvous servers named by others: public unicast only,
// unless allowPrivate (then private and loopback are allowed too, for tests). Link-local, multicast, unspecified and
// cloud metadata addresses are always refused. The documentation and benchmark ranges pass: nothing of the host or its
// network lives there, and the NAT labs use them as their internet (deploy/compose.punch-test.yml).
//
// Security: netguard's rule, so an IPv4 address inside an IPv6 one is judged as the address that is reached (CWE-918).
func AddrAllowed(a netip.Addr, allowPrivate bool) bool {
	return netguard.Allowed(a, allowPrivate) || netguard.Classify(a) == netguard.Special
}

// serverControl is the net.Dialer hook of connections to relays and rendezvous services: AddrAllowed on the address the
// name resolved to, right before every connect. Without publicOnly (the operator's own servers) private and loopback
// addresses pass; cloud metadata and link-local addresses never do (CWE-918, CWE-367).
func serverControl(publicOnly bool) func(string, string, syscall.RawConn) error {
	return netguard.Control(func(ap netip.AddrPort) bool { return AddrAllowed(ap.Addr(), !publicOnly) })
}

// isCGNAT reports 100.64.0.0/10 (carrier-grade NAT, RFC 6598), which Go's IsPrivate does not cover.
func isCGNAT(a netip.Addr) bool {
	return a.Is4() && netip.MustParsePrefix("100.64.0.0/10").Contains(a)
}

// Check runs the NAT check on conn, which must be the socket later used for peer traffic (so the mapping
// matches). The caller bounds the time with ctx (5 to 10 s is plenty).
func Check(ctx context.Context, conn net.PacketConn, opt CheckOptions) (Report, error) {
	rep := Report{NAT: NATNoUDP}
	if len(opt.Servers) == 0 || len(opt.Servers) > maxServers {
		return rep, errors.New("reach: 1 to 8 STUN servers are needed")
	}
	if la, ok := conn.LocalAddr().(*net.UDPAddr); ok {
		rep.Local = la.AddrPort()
	}
	type pending struct {
		idx  int
		dst  netip.AddrPort
		id   TransactionID
		sent time.Time
	}
	var reqs []*pending
	rep.Servers = make([]ServerResult, len(opt.Servers))
	for i, s := range opt.Servers {
		rep.Servers[i].Server = s
		dst, err := resolveServer(ctx, s, opt.AllowPrivate, opt.Family)
		if err != nil {
			rep.Servers[i].Error = err.Error()
			continue
		}
		id, err := NewTransactionID()
		if err != nil {
			return rep, err
		}
		reqs = append(reqs, &pending{idx: i, dst: dst, id: id})
	}
	if len(reqs) == 0 {
		return rep, nil
	}

	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(5 * time.Second)
	}
	buf := make([]byte, MaxMessage+1) // one extra byte detects an oversized datagram
	gap := retryEvery
	for try := 0; try < retransmits; try++ {
		open := 0
		for _, r := range reqs {
			if rep.Servers[r.idx].Mapped.IsValid() {
				continue
			}
			open++
			r.sent = time.Now() // RTT is measured from the latest send; a late answer to an earlier send only overstates it
			_, _ = conn.WriteTo(BuildBindingRequest(r.id), net.UDPAddrFromAddrPort(r.dst))
		}
		if open == 0 {
			break
		}
		until := time.Now().Add(gap)
		if until.After(deadline) || try == retransmits-1 {
			until = deadline
		}
		for time.Now().Before(until) && ctx.Err() == nil {
			_ = conn.SetReadDeadline(until)
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				break // deadline reached (or the socket closed)
			}
			if n > MaxMessage {
				continue // SECURITY: oversized datagram ignored (CWE-400)
			}
			fa, ok := from.(*net.UDPAddr)
			if !ok {
				continue
			}
			src := netip.AddrPortFrom(fa.AddrPort().Addr().Unmap(), fa.AddrPort().Port())
			for _, r := range reqs {
				// SECURITY: the answer must come from the address we asked, for our transaction (CWE-345).
				if rep.Servers[r.idx].Mapped.IsValid() || src != netip.AddrPortFrom(r.dst.Addr().Unmap(), r.dst.Port()) {
					continue
				}
				if m, err := ParseBindingResponse(buf[:n], r.id); err == nil {
					rep.Servers[r.idx].Mapped = netip.AddrPortFrom(m.Addr().Unmap(), m.Port())
					rep.Servers[r.idx].RTTms = time.Since(r.sent).Milliseconds()
					rep.Servers[r.idx].Error = ""
				}
			}
		}
		if ctx.Err() != nil || !time.Now().Before(deadline) {
			break
		}
		gap *= 2
	}
	_ = conn.SetReadDeadline(time.Time{})
	for i := range rep.Servers {
		if !rep.Servers[i].Mapped.IsValid() && rep.Servers[i].Error == "" {
			rep.Servers[i].Error = "no answer"
		}
	}
	local := opt.LocalAddrs
	if local == nil {
		local = hostAddrs()
	}
	rep.NAT, rep.Mapped = classify(rep, local)
	return rep, nil
}

// classify turns the per-server answers into a NAT type (see the file header).
func classify(rep Report, local []netip.Addr) (string, netip.AddrPort) {
	var seen []netip.AddrPort
	for _, s := range rep.Servers {
		if s.Mapped.IsValid() {
			seen = append(seen, s.Mapped)
		}
	}
	if len(seen) == 0 {
		return NATNoUDP, netip.AddrPort{}
	}
	first := seen[0]
	for _, m := range seen[1:] {
		if m != first {
			return NATSymmetric, netip.AddrPort{} // no single mapping peers could use
		}
	}
	for _, a := range local {
		if a.Unmap() == first.Addr() && first.Port() == rep.Local.Port() {
			return NATOpen, first
		}
	}
	if len(seen) == 1 {
		return NATUnknown, first
	}
	return NATCone, first
}

// resolveServer resolves host:port once and returns the first allowed address.
func resolveServer(ctx context.Context, hostport string, allowPrivate bool, family string) (netip.AddrPort, error) {
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		return netip.AddrPort{}, err
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return netip.AddrPort{}, errors.New("bad port")
	}
	var addrs []netip.Addr
	if a, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{a}
	} else {
		rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		ips, err := net.DefaultResolver.LookupNetIP(rctx, "ip", host)
		if err != nil {
			return netip.AddrPort{}, errors.New("name lookup failed")
		}
		addrs = ips
	}
	sawFamily := false
	for _, a := range addrs {
		a = a.Unmap()
		if (family == "4" && !a.Is4()) || (family == "6" && !a.Is6()) {
			continue
		}
		sawFamily = true
		// SECURITY: only allowed addresses, so a name cannot aim the probe at the LAN (CWE-918).
		if AddrAllowed(a, allowPrivate) {
			return netip.AddrPortFrom(a.Unmap(), uint16(p)), nil
		}
	}
	if !sawFamily {
		return netip.AddrPort{}, errors.New("no IPv" + family + " address")
	}
	return netip.AddrPort{}, errors.New("address not allowed")
}

// hostAddrs lists this host's interface addresses (for the "open" test).
func hostAddrs() []netip.Addr {
	ifs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []netip.Addr
	for _, a := range ifs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, p.Addr().Unmap())
		}
	}
	return out
}
