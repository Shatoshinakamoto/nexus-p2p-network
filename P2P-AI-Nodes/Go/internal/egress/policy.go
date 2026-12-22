// Package egress is the egress proxy of a volunteer node's internet tools
// (docs/features/egress-proxy.md, design: docs/features/node-net-compose-desktop-design.md part A).
//
// Purpose: the node's web runner (web fetch, browser) sits on a Docker network that is marked
// `internal: true`, so its only way out is this proxy. The proxy lets it reach the public
// internet and nothing else: not the volunteer's LAN, router, NAS, other containers, the host
// or a cloud metadata service.
//
// policy.go holds the rules that need no network: which addresses are public, which host names
// are well-formed, and which hosts the volunteer's mode allows. proxy.go applies them.
//
// Inputs / trust boundaries: host names and URLs come from a job that a model steers, and a model
// can be steered by a web page it read (prompt injection). They are untrusted. The allow and block
// lists come from the volunteer (operator configuration) and are trusted after validation.
// Outputs: a decision (allowed, or a Refusal with a fixed code). No text of the request is echoed.
//
// Security controls:
//   - Addresses are allowed by class, not refused by list: IPv4 must be outside every
//     special-purpose range, IPv6 must be global unicast (2000::/3) outside its special ranges.
//     IPv4-mapped and NAT64 addresses are judged by the IPv4 address inside them
//     (CWE-918 SSRF, NIST SP 800-53 SC-7 boundary protection, AC-4 information flow).
//   - Host names have one strict grammar: lower-case letters, digits and hyphens, at least two
//     labels, no IP literals in any spelling (`127.1`, `0x7f.0.0.1`, `[::1]`), no local-only
//     suffixes (CWE-20).
//   - Fails closed: a list entry that does not parse is a configuration error, not a skipped line.
//
// Dependencies: Go standard library only (net/netip, strings).
package egress

import (
	"fmt"
	"net/netip"
	"strings"
)

// Mode is the volunteer's choice of how much of the internet the node's tools may reach.
type Mode string

const (
	// ModeDocs allows only the hosts on the allow-list (documentation and package sites).
	ModeDocs Mode = "docs"
	// ModeOpen allows every public host that is not on the block list.
	ModeOpen Mode = "open"
)

// Refusal codes. They are fixed words, so a refusal never repeats text the caller sent
// (OWASP LLM01: a refusal must not carry injected text back to the model).
const (
	CodeClient        = "client_not_allowed"
	CodeInvalidTarget = "invalid_target"
	CodeIPLiteral     = "ip_literal"
	CodeLocalName     = "local_name"
	CodePort          = "port_not_allowed"
	CodeMethod        = "method_not_allowed"
	CodeBody          = "body_not_allowed"
	CodeURLTooLong    = "url_too_long"
	CodeHostNotListed = "host_not_listed"
	CodeHostBlocked   = "host_blocked"
	CodePrivate       = "private_address"
	CodeResolve       = "resolve_failed"
	CodeConnect       = "connect_failed"
	CodeRate          = "rate_limited"
	CodeBudget        = "budget_exhausted"
	CodeBusy          = "busy"
	// CodePostQuantum: mode gateway with the switch on (SHP-N3): a relay-name target's session has no post-quantum key
	// exchange.
	CodePostQuantum = "post_quantum_required"
	// CodeAddress: mode socket (bridge.go): the target resolved to an address outside the bridge's rule (not private,
	// or loopback, link-local, metadata).
	CodeAddress = "address_not_allowed"
)

// Refusal is a request the proxy did not carry out: a fixed code and the HTTP status to answer.
type Refusal struct {
	Code   string
	Status int
}

// Error makes a Refusal usable as an error (it travels through http.Transport's dial hook).
func (r *Refusal) Error() string { return "egress: " + r.Code }

func refuse(code string, status int) *Refusal { return &Refusal{Code: code, Status: status} }

func prefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(ss))
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// SECURITY: every IPv4 range that is not ordinary public unicast (IANA IPv4 special-purpose
// registry), plus cloud control addresses that sit in public space. A connection to any of them
// would leave the "public internet only" rule (CWE-918, NIST SC-7).
var notPublicV4 = prefixes(
	"0.0.0.0/8",        // "this network"; 0.0.0.0 reaches the local host on Linux
	"10.0.0.0/8",       // private (RFC 1918)
	"100.64.0.0/10",    // carrier NAT (RFC 6598); also cloud metadata 100.100.100.200
	"127.0.0.0/8",      // loopback
	"169.254.0.0/16",   // link-local; cloud metadata 169.254.169.254
	"172.16.0.0/12",    // private (RFC 1918); Docker's default bridges
	"192.0.0.0/24",     // IETF protocol assignments
	"192.0.2.0/24",     // documentation
	"192.88.99.0/24",   // former 6to4 relay anycast
	"192.168.0.0/16",   // private (RFC 1918); home routers
	"198.18.0.0/15",    // benchmarking
	"198.51.100.0/24",  // documentation
	"203.0.113.0/24",   // documentation
	"224.0.0.0/4",      // multicast
	"240.0.0.0/4",      // reserved, and 255.255.255.255 broadcast
	"168.63.129.16/32", // Azure wire server (a public-looking address that is host-local)
)

// SECURITY: IPv6 is allowed only inside global unicast, minus these ranges inside it.
var globalV6 = netip.MustParsePrefix("2000::/3")
var notPublicV6 = prefixes(
	"2001::/23",     // IETF protocol assignments: Teredo (2001::/32), ORCHID, benchmarking
	"2001:db8::/32", // documentation
	"2002::/16",     // 6to4: carries an IPv4 address that a relay would connect to
	"3fff::/20",     // documentation
)

// The well-known NAT64 prefix: the last 32 bits are the IPv4 address that is really reached.
var nat64 = netip.MustParsePrefix("64:ff9b::/96")

// IsPublic reports whether a is an ordinary public unicast address.
//
// Security: this is the address rule of the proxy. It is an allow rule (IPv6) and a complete list
// of special ranges (IPv4), applied to the address that is connected to, after resolving. An
// address with a zone (`fe80::1%eth0`) is never public.
func IsPublic(a netip.Addr) bool {
	if !a.IsValid() || a.Zone() != "" {
		return false
	}
	if a.Is4In6() {
		a = a.Unmap() // SECURITY: ::ffff:192.168.1.1 is judged as 192.168.1.1
	} else if a.Is6() && nat64.Contains(a) {
		b := a.As16() // SECURITY: 64:ff9b::a00:1 is judged as 10.0.0.1
		a = netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
	}
	if a.Is4() {
		for _, p := range notPublicV4 {
			if p.Contains(a) {
				return false
			}
		}
		return true
	}
	if !globalV6.Contains(a) {
		return false // ::, ::1, fc00::/7 (unique local), fe80::/10 (link-local), ff00::/8, 64:ff9b:1::/48 ...
	}
	for _, p := range notPublicV6 {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// SECURITY: names that only mean something inside a private network. They would resolve to a
// private address and be refused there too; refusing the name first gives a clear answer and
// saves the lookup (no query for `nas.lan` leaves towards the volunteer's resolver).
var localSuffixes = []string{"localhost", "local", "localdomain", "internal", "intranet", "lan", "home",
	"corp", "private", "home.arpa", "test", "invalid", "onion"}

// NormalizeHost returns the lower-case form of a host name, or a Refusal.
//
// Accepted: 2 to 127 labels of a-z, 0-9 and hyphen (not at the ends), 253 bytes in total, one
// optional trailing dot, a last label that is not all digits. Punycode names (xn--) pass, raw
// non-ASCII does not.
//
// Security: IP literals are refused in every spelling, so the only way to an address is a DNS
// answer that IsPublic judges, and a refused name is never written to a log (CWE-20, CWE-117).
func NormalizeHost(h string) (string, *Refusal) {
	h = strings.TrimSuffix(strings.ToLower(h), ".")
	if h == "" || len(h) > 253 {
		return "", refuse(CodeInvalidTarget, 400)
	}
	if strings.ContainsAny(h, "[]:") {
		return "", refuse(CodeIPLiteral, 403) // [::1], ::ffff:10.0.0.1
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return "", refuse(CodeIPLiteral, 403)
	}
	labels := strings.Split(h, ".")
	for _, l := range labels {
		if len(l) < 1 || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return "", refuse(CodeInvalidTarget, 400)
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", refuse(CodeInvalidTarget, 400)
			}
		}
	}
	last := labels[len(labels)-1]
	// SECURITY: `127.1`, `2130706433`, `0x7f.0.0.1` and `010.0.0.1` are IPv4 addresses to some
	// resolvers. A real top-level domain starts with a letter, so anything else is a literal.
	if c := last[0]; c >= '0' && c <= '9' {
		return "", refuse(CodeIPLiteral, 403)
	}
	if len(labels) < 2 {
		return "", refuse(CodeLocalName, 403) // `router`, `nas`, `localhost`: single-label names are local
	}
	for _, s := range localSuffixes {
		if h == s || strings.HasSuffix(h, "."+s) {
			return "", refuse(CodeLocalName, 403)
		}
	}
	return h, nil
}

// HostList is a set of host names: exact names, and names with a leading dot that also cover
// every name below them (`.example.org` covers example.org and docs.example.org).
type HostList struct {
	exact  map[string]bool
	suffix []string // each without the leading dot
}

// ParseHostList reads a comma- or white-space-separated list. An empty string is an empty list.
// It returns an error for an entry that NormalizeHost refuses (fail closed: a typo must not
// silently turn an allow-list entry into nothing, or a block-list entry into no block).
func ParseHostList(text string) (HostList, error) {
	l := HostList{exact: map[string]bool{}}
	for _, e := range strings.FieldsFunc(text, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' || r == '\r' }) {
		wild := strings.HasPrefix(e, ".")
		h, ref := NormalizeHost(strings.TrimPrefix(e, "."))
		if ref != nil {
			return HostList{}, fmt.Errorf("host list entry %d bytes long is not a valid host name (%s)", len(e), ref.Code)
		}
		if wild {
			l.suffix = append(l.suffix, h)
		} else {
			l.exact[h] = true
		}
	}
	return l, nil
}

// Len is the number of entries.
func (l HostList) Len() int { return len(l.exact) + len(l.suffix) }

// Match reports whether host (already normalized) is on the list.
func (l HostList) Match(host string) bool {
	if l.exact[host] {
		return true
	}
	for _, s := range l.suffix {
		// SECURITY: the dot before the suffix is required, so `.example.org` does not cover
		// `evilexample.org`.
		if host == s || strings.HasSuffix(host, "."+s) {
			return true
		}
	}
	return false
}

// DefaultDocsHosts is the built-in allow-list of ModeDocs: documentation and package index sites
// of the languages the sandbox images carry. Every entry is explained in
// docs/files/egress-docs-allowlist.md (why, who asked, when). Sites that serve arbitrary user
// content (code hosting, pastebins, forums) are deliberately not here.
const DefaultDocsHosts = `docs.python.org pypi.org files.pythonhosted.org
developer.mozilla.org nodejs.org registry.npmjs.org docs.npmjs.com www.typescriptlang.org
go.dev pkg.go.dev proxy.golang.org sum.golang.org
doc.rust-lang.org docs.rs crates.io static.crates.io index.crates.io
en.cppreference.com cmake.org www.gnu.org man7.org
learn.microsoft.com docs.docker.com docs.github.com
www.postgresql.org www.sqlite.org`

// Policy is the volunteer's rule for host names.
type Policy struct {
	Mode  Mode
	Allow HostList // used in ModeDocs
	Block HostList // used in both modes; a block always wins
}

// CheckHost applies the mode to a normalized host name. It needs no network.
//
// Security: deny by default. An unknown mode refuses everything (NIST AC-3, CM-7).
func (p Policy) CheckHost(host string) *Refusal {
	if p.Block.Match(host) {
		return refuse(CodeHostBlocked, 403)
	}
	switch p.Mode {
	case ModeOpen:
		return nil
	case ModeDocs:
		if p.Allow.Match(host) {
			return nil
		}
	}
	return refuse(CodeHostNotListed, 403)
}
