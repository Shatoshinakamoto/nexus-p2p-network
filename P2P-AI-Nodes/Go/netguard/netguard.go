// Package netguard is the one rule for connections to an address that somebody else supplied: a node that registered
// itself, an advert, a webhook, a directory entry, a page a witness is asked to check. The gateway
// (P2P-AI-Gateways/Go) and the Go node import it, so there is one list to keep right instead of one per feature.
//
// How it is used: put Control on the net.Dialer that makes the connection. The hook runs for every connection attempt
// (first call, retry, each address of a name with several, each redirect) after the name was resolved and before a
// byte is sent, and it sees the address the socket is about to connect to. A check on the text of a URL alone cannot
// do that: a name can resolve to anything, and to something else the next time.
//
// Four classes (Classify), most closed first:
//   - Never:   closed whatever the settings say: cloud metadata and host-control addresses, link-local, multicast,
//     "this network", reserved and unallocated space, addresses with a zone, and IPv6 forms whose IPv4 part is one of
//     these or cannot be read for certain;
//   - Private: loopback, private, carrier NAT, unique local and tunnel ranges: only with the operator's yes;
//   - Special: set aside for documentation, benchmarks and protocol use. No ordinary host lives there, so callers treat
//     it like Private; only the NAT labs, which use these ranges as their "internet", let it pass (internal/reach);
//   - Public:  ordinary public unicast.
//
// Inputs: addresses as the resolver or a URL gave them (untrusted). Outputs: a class or an error with a fixed text.
//
// Security controls: server-side request forgery (CWE-918, OWASP API7:2023, NIST SC-7), checked on the connected
// address, so DNS rebinding is covered (CWE-350, CWE-367); IPv4 addresses written inside IPv6 are judged as the IPv4
// address that is really reached (CWE-184); everything unknown is refused (CWE-636).
//
// Sources, looked up on 2026-12-22: the IANA IPv4 and IPv6 special-purpose address registries; metadata addresses
// from the providers' own documentation (AWS, Google Cloud, Azure, Oracle Cloud, Alibaba Cloud, Scaleway).
// Dependencies: Go standard library only. Every range: docs/files/address-rule.md.
package netguard

import (
	"errors"
	"net/netip"
	"syscall"
)

// Class says who may connect to an address. The zero value is Never, so a forgotten case stays closed.
type Class uint8

const (
	// Never is closed whatever the settings say.
	Never Class = iota
	// Private is open only when the operator allowed private addresses for this use.
	Private
	// Special is set aside for documentation, benchmarks and protocol use; treated like Private.
	Special
	// Public is an ordinary public unicast address.
	Public
)

// String names the class for operator logs and test output.
func (c Class) String() string {
	switch c {
	case Private:
		return "private"
	case Special:
		return "special"
	case Public:
		return "public"
	}
	return "never"
}

func prefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(ss))
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// SECURITY: addresses no setting may open. The metadata services hand out credentials of the machine to anyone who
// can make it send a request (CWE-918, CWE-522); most of them are link-local, the others are listed one by one.
var never4 = prefixes(
	"0.0.0.0/8",          // "this network"; 0.0.0.0 reaches the local host on Linux
	"169.254.0.0/16",     // link-local: AWS, Google Cloud, Azure, Oracle Cloud and most other metadata services
	"224.0.0.0/4",        // multicast
	"240.0.0.0/4",        // reserved, and 255.255.255.255 broadcast
	"100.100.100.200/32", // Alibaba Cloud metadata, inside the carrier NAT range
	"168.63.129.16/32",   // Azure wire server: looks public, answers only the virtual machine it runs on
	"192.0.0.192/32",     // Oracle Cloud classic metadata, inside 192.0.0.0/24
)

var private4 = prefixes(
	"10.0.0.0/8",     // private (RFC 1918)
	"100.64.0.0/10",  // carrier NAT (RFC 6598); also used by VPN overlays
	"127.0.0.0/8",    // loopback
	"172.16.0.0/12",  // private (RFC 1918); Docker's default bridges
	"192.168.0.0/16", // private (RFC 1918); home routers
)

var special4 = prefixes(
	"192.0.0.0/24",    // IETF protocol assignments
	"192.0.2.0/24",    // documentation
	"192.88.99.0/24",  // former 6to4 relay anycast
	"198.18.0.0/15",   // benchmarking
	"198.51.100.0/24", // documentation
	"203.0.113.0/24",  // documentation
)

// SECURITY: metadata services that live in unique local space, so "private addresses are fine" must not open them.
var never6 = prefixes(
	"fd00:ec2::/32",          // AWS: metadata ::254, DNS ::253, time ::123
	"fd20:ce::254/128",       // Google Cloud metadata on IPv6-only machines
	"fd00:c1::a9fe:a9fe/128", // Oracle Cloud metadata on IPv6-only networks
	"fd00:42::42/128",        // Scaleway metadata
	"64:ff9b:1::/48",         // local-use NAT64 (RFC 8215): where the IPv4 part sits is the network's choice
)

var private6 = prefixes(
	"::1/128",   // loopback
	"fc00::/7",  // unique local
	"fec0::/10", // site-local (deprecated, still private)
)

var special6 = prefixes(
	"2001::/23",     // IETF protocol assignments: ORCHID, benchmarking; Teredo is judged by its IPv4 parts first
	"2001:db8::/32", // documentation
	"3fff::/20",     // documentation
)

var (
	// SECURITY: an IPv6 address is public only inside global unicast; the rest of the space is refused (allow rule).
	global6   = netip.MustParsePrefix("2000::/3")
	nat64     = netip.MustParsePrefix("64:ff9b::/96") // RFC 6052: the last 32 bits are the IPv4 address reached
	sixToFour = netip.MustParsePrefix("2002::/16")    // RFC 3056: bits 16-47 are the IPv4 address of the tunnel's end
	teredo    = netip.MustParsePrefix("2001::/32")    // RFC 4380: server IPv4, and the client's IPv4 inverted
)

func within(a netip.Addr, ps []netip.Prefix) bool {
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func classify4(a netip.Addr) Class {
	switch {
	case within(a, never4): // SECURITY: before the private ranges, which contain some of these
		return Never
	case within(a, private4):
		return Private
	case within(a, special4):
		return Special
	}
	return Public
}

// Classify returns the class of a.
//
// Security: IPv4 addresses inside IPv6 (IPv4-mapped, NAT64, 6to4, Teredo) are judged as the IPv4 address that the
// connection would really reach. A tunnel address (6to4, Teredo) is never Public: it reaches wherever the tunnel's end
// sends it. IPv4-compatible (::a.b.c.d) and IPv4-translated (::ffff:0:a.b.c.d) addresses are outside global unicast
// and so Never, like an invalid address and one with a zone (fe80::1%eth0).
func Classify(a netip.Addr) Class {
	if !a.IsValid() || a.Zone() != "" {
		return Never
	}
	if a = a.Unmap(); a.Is4() { // SECURITY: ::ffff:169.254.169.254 is judged as 169.254.169.254
		return classify4(a)
	}
	b := a.As16()
	inner := func(i int, invert byte) Class {
		return classify4(netip.AddrFrom4([4]byte{b[i] ^ invert, b[i+1] ^ invert, b[i+2] ^ invert, b[i+3] ^ invert}))
	}
	switch {
	case nat64.Contains(a):
		return inner(12, 0)
	case sixToFour.Contains(a):
		return min(Private, inner(2, 0))
	case teredo.Contains(a):
		return min(Private, inner(4, 0), inner(12, 0xff))
	case within(a, never6):
		return Never
	case within(a, private6):
		return Private
	case within(a, special6):
		return Special
	case global6.Contains(a):
		return Public
	}
	return Never // SECURITY: ::, link-local, multicast, discard-only, unallocated space (fail closed, CWE-636)
}

// IsPublic reports whether a is an ordinary public unicast address.
func IsPublic(a netip.Addr) bool { return Classify(a) == Public }

// Allowed reports whether a connection to a may be made: Public always, Private and Special only with allowPrivate,
// Never not at all.
func Allowed(a netip.Addr, allowPrivate bool) bool {
	c := Classify(a)
	return c == Public || allowPrivate && c != Never
}

// ErrAddress is the error of a connection that Control refused. It carries no address, so it can be shown and logged.
// errors.Is finds it through the errors that net and net/http wrap around it.
var ErrAddress = errors.New("destination address not allowed")

// Control returns a net.Dialer Control hook that connects only to addresses for which allow is true.
//
// Security: net calls the hook with the resolved ip:port, once per connection attempt and before the connection is
// made, so nothing between the check and the connection can change the address (CWE-367). An address that cannot be
// read (a unix socket, a malformed text) is refused.
func Control(allow func(netip.AddrPort) bool) func(network, address string, c syscall.RawConn) error {
	return func(_, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil || !allow(ap) {
			return ErrAddress
		}
		return nil
	}
}
