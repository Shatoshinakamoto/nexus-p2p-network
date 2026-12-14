package reach

// netscope.go: tells a LAN direct path apart from an internet one (ADR-026 section 4.9, phase 5b follow-up, PRC-B-38,
// 2026-12-12, docs/features/reach-mode.md section 3). The per-link statistics showed "direct" for both a punch across
// the internet and a connection to a gateway in the same house; the design asks for "LAN" as its own path.
//
// Inputs: the remote address of an established direct path (QUIC connection or TLS-over-TCP socket). Nothing from the
// network is parsed here beyond what the OS already put in net.Addr.
// Outputs: one fixed word, "lan" or "wan", appended to the dialer's log lines as net=<word>.
//
// Security controls: the classification is display-only and never changes which path is used or how it is verified
// (the gateway key check is the same on every path); the log gets a fixed word, never the address (CWE-532, CWE-200).
//
// Dependencies: standard library (net/netip).

import (
	"net"
	"net/netip"
)

// Network scopes as the log lines name them.
const (
	ScopeLAN = "lan" // private (RFC 1918, RFC 4193 ULA), link-local or loopback remote address
	ScopeWAN = "wan" // anything else, every relayed or TURN path, or an address that cannot be read
)

// AddrScope classifies a remote address. Carrier-grade NAT space (100.64.0.0/10) is "wan": it is the operator's
// network, not the user's own LAN.
func AddrScope(a net.Addr) string {
	var ap netip.AddrPort
	switch v := a.(type) {
	case *net.UDPAddr:
		ap = v.AddrPort()
	case *net.TCPAddr:
		ap = v.AddrPort()
	default:
		if a == nil {
			return ScopeWAN
		}
		p, err := netip.ParseAddrPort(a.String())
		if err != nil {
			return ScopeWAN
		}
		ap = p
	}
	ip := ap.Addr().Unmap()
	if ip.IsValid() && (ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLoopback()) {
		return ScopeLAN
	}
	return ScopeWAN
}

// NetScope names the network of a QUIC stream's path; a TURN path is always "wan" (it runs through the TURN server).
func (s *streamConn) NetScope() string {
	if s.via != "" {
		return ScopeWAN
	}
	return AddrScope(s.c.RemoteAddr())
}

// NetScope names the network of a phase 4b TLS-over-TCP path.
func (c *tcpPathConn) NetScope() string { return AddrScope(c.Conn.RemoteAddr()) }

// scope names the network of an established direct path for the punch log line.
func (p *quicPath) scope() string {
	switch {
	case p.via != "":
		return ScopeWAN
	case p.c != nil:
		return AddrScope(p.c.RemoteAddr())
	default:
		return AddrScope(net.TCPAddrFromAddrPort(p.tcp))
	}
}
