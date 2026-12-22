package gateway

// reach_relay_offer.go: a volunteer relay inside the Go gateway (2026-12-07, docs/features/volunteer-relay.md; ADR-026
// design section 4.6 "a new opt-in role ... on any gateway or hub with a public address"). A gateway with a public
// address or a forwarded port can carry the relay traffic of gateways behind NAT. With GATEWAY_REACH_RELAY_OFFER=on it
// listens on its own relay port (TCP for the relay, UDP for STUN), uses a self-signed certificate made once in
// GATEWAY_REACH_RELAY_STATE_DIR, and logs the pinned URL other gateways use: https://<name>:<port>/pin/<sha256>.
//
// Inputs / trust boundaries: GATEWAY_REACH_RELAY_* (operator input, checked here); every connection to the relay port
// is untrusted internet input, handled by the shared relay code in P2P-AI-Nodes/Go/internal/reach (reached through
// the public reachagent package).
// Outputs: spliced TLS streams between dialers and registered gateways (ciphertext only); log lines with gateway ids
// and outcomes, never addresses (CWE-532).
//
// SHP-N2 (2026-12-22): GATEWAY_REACH_RELAY_DIAL_ALLOWLIST=on runs the same relay in dial allow-list mode
// (docs/features/relay-dial-allow-list.md): registered nodes are reachable only by the device keys they list, and an
// unlisted dialer cannot tell a node from an absent one (CWE-203, NIST AC-3).
//
// Security controls: off by default (NIST CM-7); only gateways that register with a signed message can be reached, so
// the relay is not an open proxy (CWE-441); optional allow-list of gateway ids; per-gateway, per-source and total
// limits (CWE-400, CWE-770, NIST SC-5); the relay never sees plaintext (TLS end to end inside, CWE-319); the
// certificate key is made with crypto/rand and kept owner-only (CWE-338, CWE-732); the relay port is separate from
// the API and node ports, so its traffic never reaches the gateway's handlers.
//
// Dependencies: github.com/shatoshinakamoto/p2p-ai-nodes/go/reachagent (this repository's Go node module).

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"log"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/reachagent"
)

var relayGatewayIDRe = regexp.MustCompile(`^[0-9a-f]{40}$`)

// relayOfferSettings is the checked GATEWAY_REACH_RELAY_* configuration.
type relayOfferSettings struct {
	listen, name, stateDir string
	publicPort             int
	stun                   bool
	allow                  map[string]bool
	dialAllow              bool // SHP-N2 dial allow-list mode
}

// validRelayOfferConfig checks GATEWAY_REACH_RELAY_* (nil when off).
//
// Security: fail closed (NIST CM-6, CWE-20); the name must be a DNS name or a public IP literal (the certificate names
// it, and gateways put it in their adverts, so a private address would be refused by every node anyway, CWE-918);
// the relay port must differ from the API and node ports.
func validRelayOfferConfig(c *Config) (*relayOfferSettings, error) {
	switch c.ReachRelayOffer {
	case "", "off":
		return nil, nil
	case "on":
	default:
		return nil, errors.New("GATEWAY_REACH_RELAY_OFFER must be off or on")
	}
	s := &relayOfferSettings{listen: orDefault(c.ReachRelayListen, ":8444"), name: strings.ToLower(c.ReachRelayName),
		stateDir: c.ReachRelayStateDir, publicPort: c.ReachRelayPublicPort}
	_, portText, err := net.SplitHostPort(s.listen)
	port, perr := strconv.Atoi(portText)
	if err != nil || perr != nil || port < 1 || port > 65535 {
		return nil, errors.New("GATEWAY_REACH_RELAY_LISTEN must be HOST:PORT with a port 1-65535")
	}
	for _, other := range []string{c.Listen, c.NodeListen, c.FederationHubListen} {
		if _, p, err := net.SplitHostPort(other); err == nil && p == portText {
			return nil, errors.New("GATEWAY_REACH_RELAY_LISTEN must use its own port, not the API, node or hub port")
		}
	}
	if ip := net.ParseIP(s.name); ip != nil {
		if ip.IsPrivate() || ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
			if c.ReachServeAllowPrivate != "on" { // the same LAN / test switch as the agent side
				return nil, errors.New("GATEWAY_REACH_RELAY_NAME must be this relay's public host name or public IP address")
			}
		}
	} else if !validRendezvousHost(s.name) || strings.Contains(s.name, ":") {
		return nil, errors.New("GATEWAY_REACH_RELAY_NAME must be this relay's public host name or public IP address")
	}
	if s.stateDir == "" {
		return nil, errors.New("GATEWAY_REACH_RELAY_OFFER=on needs GATEWAY_REACH_RELAY_STATE_DIR (its certificate is kept there)")
	}
	if s.publicPort < 0 || s.publicPort > 65535 {
		return nil, errors.New("GATEWAY_REACH_RELAY_PUBLIC_PORT must be 1-65535 (0 = the listen port)")
	}
	if s.publicPort == 0 {
		s.publicPort = port
	}
	switch c.ReachRelaySTUN {
	case "", "on":
		s.stun = true
	case "off":
	default:
		return nil, errors.New("GATEWAY_REACH_RELAY_STUN must be on or off")
	}
	if c.ReachRelayMaxGateways < 1 || c.ReachRelayMaxGateways > 10000 {
		return nil, errors.New("GATEWAY_REACH_RELAY_MAX_GATEWAYS must be 1-10000")
	}
	if c.ReachRelayDialsPerMin < 1 || c.ReachRelayDialsPerMin > 6000 {
		return nil, errors.New("GATEWAY_REACH_RELAY_DIALS_PER_MIN must be 1-6000")
	}
	// SECURITY: fail closed on any other value; a typo must not leave the relay open (CWE-636, NIST CM-6).
	switch c.ReachRelayDialAllowList {
	case "", "off":
	case "on":
		s.dialAllow = true
	default:
		return nil, errors.New("GATEWAY_REACH_RELAY_DIAL_ALLOWLIST must be off or on")
	}
	if c.ReachRelayMaxPerSource < 1 || c.ReachRelayMaxPerSource > 1000 {
		return nil, errors.New("GATEWAY_REACH_RELAY_MAX_PER_SOURCE must be 1-1000")
	}
	if c.ReachRelayRouteBytesPerSec < 64<<10 || c.ReachRelayRouteBytesPerSec > 1<<30 {
		return nil, errors.New("GATEWAY_REACH_RELAY_ROUTE_BYTES_PER_SEC must be 65536-1073741824")
	}
	if c.ReachRelayAllowIDsFile != "" {
		if s.allow, err = loadRelayAllowIDs(c.ReachRelayAllowIDsFile); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// loadRelayAllowIDs reads gateway ids (40 hex), one per line, '#' comments; any other line fails (fail closed).
func loadRelayAllowIDs(path string) (map[string]bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("GATEWAY_REACH_RELAY_ALLOW_IDS_FILE cannot be read")
	}
	defer f.Close()
	out := map[string]bool{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !relayGatewayIDRe.MatchString(line) || len(out) >= 10000 {
			return nil, errors.New("GATEWAY_REACH_RELAY_ALLOW_IDS_FILE must hold gateway ids (40 lowercase hex), one per line")
		}
		out[line] = true
	}
	if sc.Err() != nil {
		return nil, errors.New("GATEWAY_REACH_RELAY_ALLOW_IDS_FILE cannot be read")
	}
	return out, nil
}

// startRelayOffer opens the relay port and serves until the gateway closes. Returns the pinned URL ("" when off).
func (g *Gateway) startRelayOffer() (string, error) {
	s, err := validRelayOfferConfig(&g.Cfg)
	if err != nil || s == nil {
		return "", err
	}
	cert, pin, err := reachagent.LoadOrCreateRelayCert(s.stateDir, s.name)
	if err != nil {
		return "", err
	}
	r, err := reachagent.NewRelay(reachagent.RelayConfig{Name: s.name, TLS: &tls.Config{Certificates: []tls.Certificate{cert}},
		MaxGateways: g.Cfg.ReachRelayMaxGateways, DialsPerMin: g.Cfg.ReachRelayDialsPerMin, AllowIDs: s.allow, Logf: g.relayLogf(),
		DialAllowList: s.dialAllow, MaxPerSource: g.Cfg.ReachRelayMaxPerSource, RouteBytesPerSec: int64(g.Cfg.ReachRelayRouteBytesPerSec)})
	if err != nil {
		return "", err
	}
	ln, err := net.Listen("tcp", s.listen)
	if err != nil {
		return "", errors.New("GATEWAY_REACH_RELAY_LISTEN: cannot listen")
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { <-g.stop; cancel(); _ = ln.Close() }()
	if s.stun {
		// SECURITY: answers only well-formed Binding requests within per-source and global budgets (CWE-406, CWE-400).
		pc, err := net.ListenPacket("udp", s.listen)
		if err != nil {
			cancel()
			_ = ln.Close()
			return "", errors.New("GATEWAY_REACH_RELAY_LISTEN: cannot listen for STUN (set GATEWAY_REACH_RELAY_STUN=off)")
		}
		go func() { <-ctx.Done(); _ = pc.Close() }()
		go func() { _ = reachagent.NewResponder(reachagent.ResponderConfig{}).Serve(ctx, pc) }()
	}
	go func() { _ = r.Serve(ctx, ln) }()
	url := reachagent.PinnedRelayURL(s.name, s.publicPort, pin)
	// Public values only: the URL other gateways list as their relay (CWE-532).
	log.Printf("reach relay offer: serving on %s; relay url=%s", ln.Addr(), url)
	if s.dialAllow {
		log.Printf("reach relay offer: dial allow-list on; nodes are reachable only by the device keys they list")
	}
	g.relayOfferURL = url
	return url, nil
}
