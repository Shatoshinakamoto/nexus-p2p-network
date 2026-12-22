package node

// reach_client.go: the Go node's own reach dialer (ADR-026 phase 6, "native agent", docs/features/nat-traversal-design.md
// section 6 and docs/features/native-reach.md). The node links internal/reach in-process, so a node on a computer
// (native install, desktop Built-in engine) reaches a gateway behind NAT with no `p2preach dial` process and no
// gateway_proxy. The same package also lets discovery probe gateways whose advert names a relay host, which a plain
// HTTP client cannot resolve (`.invalid` never resolves, RFC 6761).
//
// Inputs / trust boundaries: the `reach` block of node.json (operator input) and, in discovery auto mode, the relay
// and rendezvous URLs of a signed, verified advert (adReach already checked them). Relays, rendezvous services and
// STUN servers are untrusted network peers.
// Outputs: net.Conn streams to the gateway's port. The node's own TLS (CA or pin, optional mTLS) runs end to end
// inside every path, so a relay or rendezvous sees ciphertext only.
//
// Security controls: the keys mirror the Python node's `reach` block (reach.py) and `p2preach dial` (same rules, one
// behaviour); relays only for a gateway_url that is a relay name, so a normal gateway is never dialled through a relay
// by mistake (CWE-441); not together with gateway_proxy (one path owner, CWE-636); relay and rendezvous URLs public
// https unless allow_private_relay (CWE-918, reach.ParseRelayURL); TLS to relays verified with the system roots or
// ca_file (CWE-295), the relay private-CA option; at most 4 of each list (CWE-770); strict types (a string "false"
// cannot switch punching on, CWE-1287). require_post_quantum (SHP-N3, key_exchange.go) refuses a gateway connection
// without a post-quantum key exchange (CWE-757, NIST SC-8, SC-13).
//
// Dependencies: this module's internal/reach (quic-go for the punched path, already pinned in go.mod); no new module.

import (
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/reach"
)

// maxReachList is the most relays, rendezvous services or STUN servers one reach block may hold (as in adverts).
const maxReachList = 4

// ReachConfig is the node.json `reach` block. All empty = off (the default): the gateway is dialled directly, or
// through gateway_proxy when that is set.
type ReachConfig struct {
	// Relays: 1-4 https URLs of the gateway's relays (its advert's reach.relays). Needs gateway_url
	// https://<gateway id>.reach.p2p-ai.invalid:PORT.
	Relays []string `json:"relays"`
	// Rendezvous: 0-4 https URLs of HTTPS rendezvous services for hole-punch signaling (phase 3b).
	Rendezvous []string `json:"rendezvous"`
	// STUN: 0-4 extra STUN servers host:port; the relays answer STUN too. Required without relays.
	STUN []string `json:"stun"`
	// Punch: try a direct QUIC (or TCP, phase 4b) path after the first relayed connection. nil = true.
	Punch *bool `json:"punch"`
	// CAFile: PEM bundle the relays' and rendezvous services' TLS is checked against (a relay operator's private
	// CA); empty = the system roots. The gateway's own TLS is still checked by `tls` as before.
	CAFile string `json:"ca_file"`
	// AllowPrivateRelay lets relays and rendezvous sit on private or loopback addresses (a LAN relay, tests).
	AllowPrivateRelay bool `json:"allow_private_relay"`
	// TURN (phase 7, 2026-12-07, docs/features/turn-relay.md): this node's TURN options for UDP-blocked networks.
	// It is the node's own setting, so unlike the other keys it is allowed (and kept) in discovery auto mode.
	TURN *ReachTURNConfig `json:"turn"`
	// DialerKeyFile and GatewayPublicKey (SHP-N2/N4, 2026-12-22, docs/features/relay-dial-allow-list.md) go together: the
	// node proves the Ed25519 key in DialerKeyFile (64 hex seed, owner-only; the node's own identity_key_file is the
	// key a fleet log lists) to relays in dial allow-list mode. GatewayPublicKey is the gateway's base64 public key and
	// must match the id in gateway_url. Relays only: punch is off, rendezvous, stun and turn are refused.
	DialerKeyFile    string `json:"dialer_key_file"`
	GatewayPublicKey string `json:"gateway_public_key"`
	// publicGateway is set by discovery auto mode, never by a file: the gateway's address comes from an advert that
	// somebody else signed, so a direct connection goes to public addresses only (NewGatewayClientReach, CWE-918).
	publicGateway bool
	// RequirePostQuantum (SHP-N3, 2026-12-22, docs/features/reach-post-quantum.md): refuse the gateway connection when
	// its key exchange is not the post-quantum hybrid. It is about the connection, not about its path, so it is the one
	// key of this block that also counts for a gateway reached directly or through gateway_proxy; discovery auto mode
	// and reach_mode keep it. Default false: a classical session works and /status names it.
	RequirePostQuantum bool `json:"require_post_quantum"`
}

// ReachTURNConfig is node.json reach.turn. Every key is optional; nothing set = off.
type ReachTURNConfig struct {
	// Borrow asks the gateway for lent, short-lived TURN credentials with every punch (the gateway must run TURN with
	// lending on). The default way for a node on a UDP-blocked network: no TURN server or secret of its own.
	Borrow bool `json:"borrow"`
	// URLs: 0-4 turn:/turns: URLs of TURN servers this node's operator runs (own TURN).
	URLs []string `json:"urls"`
	// SecretFile: file with the shared secret of URLs (coturn static-auth-secret); required with URLs.
	SecretFile string `json:"secret_file"`
	// TTLSeconds: credential lifetime, 120-3600 (0 = 600).
	TTLSeconds int `json:"ttl_s"`
	// CAFile: PEM CA bundle for turns: servers, own and borrowed; empty = the system roots.
	CAFile string `json:"ca_file"`
}

// Active reports whether the block turns the in-process dialer on.
func (r ReachConfig) Active() bool { return len(r.Relays) > 0 || len(r.Rendezvous) > 0 }

// deviceKey reports whether the block sets the allow-list relay keys (either of them).
func (r ReachConfig) deviceKey() bool { return r.DialerKeyFile != "" || r.GatewayPublicKey != "" }

// punchOn is Punch with its default: true, or false with a device key (only the relay checks the allow-list).
func (r ReachConfig) punchOn() bool {
	if r.Punch == nil {
		return !r.deviceKey()
	}
	return *r.Punch
}

// reachTarget returns the gateway id and port of an https relay-name URL (https://<id>.reach.p2p-ai.invalid[:PORT]),
// or ok=false for any other URL.
func reachTarget(gatewayURL string) (id string, port int, ok bool) {
	u, err := url.Parse(gatewayURL)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Opaque != "" {
		return "", 0, false
	}
	id, ok = reach.ParseRelayName(strings.ToLower(u.Hostname()))
	if !ok {
		return "", 0, false
	}
	port = 443
	if p := u.Port(); p != "" {
		if port, err = strconv.Atoi(p); err != nil || port < 1 || port > 65535 {
			return "", 0, false
		}
	}
	return id, port, true
}

// validateReach checks a reach block against the gateway URL it serves. prefix names the block in errors ("reach"
// or "upstreams[i].reach"). auto is discovery auto mode, where the block is filled from each picked advert and must
// stay empty in the file.
//
// Security: fail closed on every malformed entry (NIST CM-6, CWE-20); relays only for a relay-name gateway URL
// (CWE-441); never together with gateway_proxy (CWE-636); without a relay, a direct path is the only one, so it needs
// punching and a STUN server (the same rule as `p2preach dial`).
func validateReach(r ReachConfig, prefix, gatewayURL, proxy string, auto bool) error {
	for name, list := range map[string][]string{"relays": r.Relays, "rendezvous": r.Rendezvous, "stun": r.STUN} {
		if len(list) > maxReachList {
			return cfgErr("%s.%s holds at most %d entries", prefix, name, maxReachList)
		}
	}
	// SECURITY: plain http has no key exchange at all, so the setting could only fail later, at every connect
	// (CWE-319, NIST CM-6). Auto mode has no URL yet; its adverts are https by rule.
	if r.RequirePostQuantum && !auto && !strings.HasPrefix(gatewayURL, "https://") {
		return cfgErr("%s.require_post_quantum needs an https gateway_url", prefix)
	}
	if len(r.CAFile) > 4096 || strings.ContainsRune(r.CAFile, 0) {
		return cfgErr("%s.ca_file must be a path", prefix)
	}
	if r.deviceKey() {
		// SECURITY: both or neither; relays only, since no other path checks the gateway's list and a fallback would
		// be anonymous (NIST AC-3, CWE-636); the key must be the one gateway_url names (CWE-345).
		if r.DialerKeyFile == "" || r.GatewayPublicKey == "" || len(r.DialerKeyFile) > 4096 || strings.ContainsRune(r.DialerKeyFile, 0) {
			return cfgErr("%s.dialer_key_file and %s.gateway_public_key go together", prefix, prefix)
		}
		if len(r.Relays) == 0 || len(r.Rendezvous) > 0 || len(r.STUN) > 0 || r.TURN != nil || r.punchOn() {
			return cfgErr("%s.dialer_key_file needs %s.relays and no punch, rendezvous, stun or turn", prefix, prefix)
		}
		pub, err := reach.ParsePublicKey(r.GatewayPublicKey)
		if err != nil {
			return cfgErr("%s.gateway_public_key must be a base64 Ed25519 public key", prefix)
		}
		if id, _, ok := reachTarget(gatewayURL); ok && id != reach.GatewayIDOf(pub) {
			return cfgErr("%s.gateway_public_key does not match the gateway id in gateway_url", prefix)
		}
	}
	if r.TURN != nil {
		t := r.TURN
		if len(t.URLs) > maxReachList || len(t.SecretFile) > 4096 || len(t.CAFile) > 4096 ||
			strings.ContainsRune(t.SecretFile+t.CAFile, 0) || t.TTLSeconds < 0 || t.TTLSeconds > 3600 {
			return cfgErr("%s.turn: at most %d urls, paths, ttl_s 0-3600", prefix, maxReachList)
		}
		if !r.punchOn() {
			return cfgErr("%s.turn uses the direct path, so it needs %s.punch", prefix, prefix)
		}
		if !r.Active() && !auto {
			return cfgErr("%s.turn needs %s.relays or %s.rendezvous (or discovery auto)", prefix, prefix, prefix)
		}
		if _, err := turnSettings(t); err != nil {
			return cfgErr("%s.turn: %v", prefix, err)
		}
	}
	if !r.Active() {
		if len(r.STUN) > 0 || r.CAFile != "" {
			return cfgErr("%s.stun and %s.ca_file need %s.relays or %s.rendezvous", prefix, prefix, prefix, prefix)
		}
		return nil
	}
	if auto {
		// SECURITY: auto mode takes the relays from the picked gateway's signed advert; a fixed list would belong to
		// one gateway only (CWE-636).
		return cfgErr("discovery auto takes the relays from the advert: unset %s", prefix)
	}
	if proxy != "" {
		return cfgErr("%s and gateway_proxy both carry the gateway connection: set one of them", prefix)
	}
	if _, _, ok := reachTarget(gatewayURL); !ok {
		return cfgErr("%s needs gateway_url https://<gateway id>.reach.p2p-ai.invalid:PORT", prefix)
	}
	if len(r.Relays) == 0 && (!r.punchOn() || len(r.STUN) == 0) {
		return cfgErr("without %s.relays, %s.punch and at least one %s.stun server are needed", prefix, prefix, prefix)
	}
	if len(r.Rendezvous) > 0 && !r.punchOn() {
		return cfgErr("%s.rendezvous carries punch signaling only, so it needs %s.punch", prefix, prefix)
	}
	r.DialerKeyFile = "" // read when the client is made: relative paths are resolved after this check, and the node creates its identity key later
	if _, err := reachDialer(r, nil); err != nil {
		return cfgErr("%s: %v", prefix, err)
	}
	return nil
}

// reachDialer builds the in-process dialer for a checked block. logf receives path changes (nil = the standard log).
// Errors name the bad entry kind, never its text (it may be long or odd; CWE-117).
func reachDialer(r ReachConfig, logf func(string, ...any)) (*reach.Dialer, error) {
	if logf == nil {
		logf = log.Printf
	}
	// SECURITY: the names in the lists may resolve to anything, so the switch decides on every connection too (CWE-918).
	d := &reach.Dialer{Punch: r.punchOn(), Logf: logf, RequirePostQuantum: r.RequirePostQuantum, PublicOnly: !r.AllowPrivateRelay}
	seen := map[string]bool{}
	for _, raw := range r.Relays {
		ep, err := reach.ParseRelayURL(raw, r.AllowPrivateRelay)
		if err != nil || seen["r"+ep.Addr] {
			return nil, errors.New("bad or duplicate relay URL")
		}
		seen["r"+ep.Addr] = true
		d.Relays = append(d.Relays, ep)
	}
	for _, raw := range r.Rendezvous {
		ep, err := reach.ParseRendezvousURL(raw, r.AllowPrivateRelay)
		if err != nil || seen["v"+ep.Base] {
			return nil, errors.New("bad or duplicate rendezvous URL")
		}
		seen["v"+ep.Base] = true
		d.Rendezvous = append(d.Rendezvous, ep)
	}
	if len(r.STUN) > 0 {
		stun, err := reach.ParseServers(strings.Join(r.STUN, ","))
		if err != nil || len(stun) != len(r.STUN) {
			return nil, errors.New("bad STUN server (host:port)")
		}
		d.STUN = stun
	}
	if r.CAFile != "" {
		pool, err := reach.LoadCAFile(r.CAFile)
		if err != nil {
			return nil, fmt.Errorf("ca_file: %v", err)
		}
		d.RootCAs = pool
	}
	if r.DialerKeyFile != "" {
		key, err := reach.LoadSeedKey(r.DialerKeyFile)
		if err != nil {
			return nil, fmt.Errorf("dialer_key_file: %v", err)
		}
		if d.Target, err = reach.ParsePublicKey(r.GatewayPublicKey); err != nil {
			return nil, errors.New("bad gateway_public_key")
		}
		d.DialerKey = key
	}
	if r.TURN != nil {
		ts, err := turnSettings(r.TURN)
		if err != nil {
			return nil, fmt.Errorf("turn: %v", err)
		}
		d.TURN, d.TURNBorrow, d.TURNRootCAs = ts.own, r.TURN.Borrow, ts.roots
	}
	return d, nil
}

// turnDialerSettings is a checked reach.turn block.
type turnDialerSettings struct {
	own   *reach.TURNConfig
	roots *x509.CertPool
}

// turnSettings checks reach.turn with the same rules as `p2preach dial --turn*`.
//
// Security: the secret only from a file that others cannot write (CWE-214, CWE-732), TURN URLs allow-list parsed
// and resolved to public addresses only when used (CWE-918), errors never carry the secret (CWE-532).
func turnSettings(t *ReachTURNConfig) (turnDialerSettings, error) {
	var out turnDialerSettings
	own, err := reach.TURNSetup{URLs: strings.Join(t.URLs, ","), SecretFile: t.SecretFile,
		TTL: time.Duration(t.TTLSeconds) * time.Second, CAFile: t.CAFile}.Config()
	if err != nil {
		return out, err
	}
	out.own = own
	if t.CAFile != "" {
		if out.roots, err = reach.LoadCAFile(t.CAFile); err != nil {
			return out, err
		}
	}
	if own == nil && !t.Borrow {
		return out, errors.New("set borrow, or urls with secret_file")
	}
	return out, nil
}

// probeReach is the reach block discovery uses to probe and join a gateway whose advert names its relay host: the
// advert's relays, rendezvous and STUN servers. With a relay, punching is off for probes (a probe is a few small
// requests; the relay is enough). A rendezvous-only advert (2026-12-07) has no relay, so the probe punches a direct
// path with the advert's STUN servers, the same way the node will connect. With a relay, its round trip is the honest
// latency of a relayed gateway (design section 4.7). requirePQ is the node's own reach.require_post_quantum.
func probeReach(relays, rendezvous, stun []string, allowPrivate, requirePQ bool) (*reach.Dialer, error) {
	punch := len(relays) == 0
	return reachDialer(ReachConfig{Relays: relays, Rendezvous: rendezvous, STUN: stun, Punch: &punch, AllowPrivateRelay: allowPrivate,
		RequirePostQuantum: requirePQ}, func(string, ...any) {})
}
