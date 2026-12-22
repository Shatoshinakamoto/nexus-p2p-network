// Package reachagent is the public face of internal/reach for programs in other modules (ADR-026 phase 6, "native
// agent", docs/features/nat-traversal-design.md section 6): the Go gateway links the gateway side of the connectivity
// agent (the relay tunnel, hole punching, rendezvous registration, router mapping) in-process instead of running a
// `p2preach serve` container beside it.
//
// It only re-exports; every check lives in internal/reach, so the in-process agent and `p2preach serve` behave the
// same (one implementation to audit and patch, design section 4.1).
//
// Inputs / trust boundaries: the caller's configuration (operator input, validated by the caller and again by
// RunTunnel's tunnelDefaults); the relay, rendezvous services, STUN servers and dialers are untrusted network peers
// handled inside internal/reach.
//
// Security controls (all in internal/reach): signed, host-bound relay and rendezvous registrations (CWE-290,
// CWE-294); TLS to relays verified (CWE-295); a forward map of fixed ports only, so a relay cannot reach anything
// else (CWE-441); bounded connections and timeouts (CWE-400, CWE-770); router mapping only for the agent's own
// sockets (risk R9, NIST CM-7).
//
// Phase 7 (2026-12-07): operator-run TURN (TURNSetup, TURNConfig): short-lived credentials from a shared-secret
// file, allow-listed lending and peers, all off by default (docs/features/turn-relay.md).
//
// Dependencies: this module's internal/reach (Go standard library plus quic-go v0.65.0 and pion/turn v4.1.4, pinned
// in go.mod).
package reachagent

import "github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/reach"

// TunnelConfig sets up the gateway side of a relay and the direct paths (see internal/reach.TunnelConfig).
type TunnelConfig = reach.TunnelConfig

// RelayEndpoint is one relay (address and TLS name).
type RelayEndpoint = reach.RelayEndpoint

// RendezvousEndpoint is one HTTPS rendezvous service.
type RendezvousEndpoint = reach.RendezvousEndpoint

// Dialer is the dial side (relay, punch, rendezvous) for Go programs that reach gateways behind NAT.
type Dialer = reach.Dialer

// TURNSetup is the operator's TURN text (URLs, secret file, lifetime, CA, lending); TURNConfig is the checked form
// for TunnelConfig.TURN and Dialer.TURN.
type (
	TURNSetup  = reach.TURNSetup
	TURNConfig = reach.TURNConfig
)

// RelayConfig and Relay are the relay role, for a public gateway or hub that links it (and for tests).
type (
	RelayConfig = reach.RelayConfig
	Relay       = reach.Relay
)

// ResponderConfig and Responder answer STUN Binding requests (a relay's own STUN port).
type (
	ResponderConfig = reach.ResponderConfig
	Responder       = reach.Responder
)

// DialAllowList is the SHP-N2 list of device keys allowed to dial an agent (TunnelConfig.DialAllow).
type DialAllowList = reach.DialAllowList

var (
	// NewDialAllowList returns a list; its Set replaces it, which ends removed devices' sessions at once.
	NewDialAllowList = reach.NewDialAllowList
	// LoadDialAllowFile reads a list file: base64 Ed25519 public keys, one per line, '#' comments, at most 64.
	LoadDialAllowFile = reach.LoadDialAllowFile
	// RouteIDOf is the route an allow-list relay knows a node by (SHA-256 of its public key).
	RouteIDOf = reach.RouteIDOf
	// ErrOffline is a dial to an absent node, or by a device it does not list (the same answer by design).
	ErrOffline = reach.ErrOffline
	// NewResponder returns a STUN responder; run it with (*Responder).Serve on a UDP socket.
	NewResponder = reach.NewResponder
	// LoadOrCreateRelayCert returns a volunteer relay's self-signed certificate and its pin, made once in a folder.
	LoadOrCreateRelayCert = reach.LoadOrCreateRelayCert
	// PinnedRelayURL is https://host:port/pin/<pin>, the URL gateways use for such a relay.
	PinnedRelayURL = reach.PinnedRelayURL
	// NewRelay checks a relay configuration and returns the relay; run it with (*Relay).Serve.
	NewRelay = reach.NewRelay
	// RunTunnel holds the tunnel until ctx ends, reconnecting with backoff; it returns early only on a bad config.
	RunTunnel = reach.RunTunnel
	// ParseRelayURL checks a relay URL (https, public unless allowPrivate, never a relay name).
	ParseRelayURL = reach.ParseRelayURL
	// ParseRendezvousURL checks a rendezvous URL with the same rules.
	ParseRendezvousURL = reach.ParseRendezvousURL
	// ParsePortMap reads off, auto or a private router IPv4 address.
	ParsePortMap = reach.ParsePortMap
	// ParseServers checks a STUN host:port list.
	ParseServers = reach.ParseServers
	// LoadCAFile reads a PEM CA bundle for relay TLS.
	LoadCAFile = reach.LoadCAFile
	// GatewayIDOf is the 40-hex gateway id of an Ed25519 public key (the relay name's label).
	GatewayIDOf = reach.GatewayIDOf
	// RelayName is "<gateway id>.reach.p2p-ai.invalid".
	RelayName = reach.RelayName
	// ParsePrefixList reads a TURN allow-list (comma-separated canonical CIDR prefixes, none broader than /8 or /16).
	ParsePrefixList = reach.ParsePrefixList
	// ParseTURNURL checks one turn:/turns: URL and returns its canonical form.
	ParseTURNURL = reach.ParseTURNURL
)
