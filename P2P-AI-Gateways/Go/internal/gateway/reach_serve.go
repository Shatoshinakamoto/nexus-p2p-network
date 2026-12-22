package gateway

// reach_serve.go: the gateway side of the connectivity agent, in-process (ADR-026 phase 6, "native agent",
// docs/features/nat-traversal-design.md section 6, docs/features/native-reach.md). With GATEWAY_REACH_SERVE=on a
// Go gateway behind NAT holds its relay tunnel, answers hole punches and registers at rendezvous services itself, so a
// native install (no Docker) or a desktop Built-in setup needs no `p2preach serve` beside it. Nodes keep dialling
// https://<gateway id>.reach.p2p-ai.invalid:<node port> exactly as before.
//
// Inputs / trust boundaries: GATEWAY_REACH_SERVE_* (operator input, validated here and again by reach.RunTunnel);
// the relay, rendezvous services, STUN servers and dialers are untrusted network peers handled in the shared
// internal/reach package through P2P-AI-Nodes/Go/reachagent.
// Outputs: forwarded TCP streams to this gateway's own node listener (and API listener when asked) on loopback; log
// lines with the gateway id and outcomes, never addresses (CWE-532).
//
// Security controls: off by default (NIST CM-7); the relay name is the hash of the discovery key, so it matches the
// signed advert (CWE-345); the forward map holds only this gateway's own node port (and API port if asked) on
// loopback, so a relay cannot reach anything else (CWE-441, NIST SC-7); needs TLS on the gateway, because the relay
// and the punched path carry the node's TLS end to end and must never carry plain HTTP (CWE-319); TLS to the relay
// verified with the system roots or GATEWAY_REACH_SERVE_CA_FILE (CWE-295); router mapping opt-in and only for the
// agent's own sockets (risk R9); private relays only with GATEWAY_REACH_SERVE_ALLOW_PRIVATE=on (LAN, tests; CWE-918).
//
// SHP-N2 (2026-12-22, docs/features/relay-dial-allow-list.md): with GATEWAY_REACH_SERVE_DIAL_ALLOW_FILE the agent gives
// its relay the device keys allowed to dial it, registers only at a relay that enforces them, and refuses every path
// around that relay, as `p2preach serve --dial-allow` does (NIST AC-3, CWE-636). The file is looked at every few
// seconds, so a removed line ends that device's sessions without a restart (CWE-613).
//
// SHP-N3 (2026-12-22, docs/features/reach-post-quantum.md): the agent's log names the key exchange of every session, and
// GATEWAY_REACH_SERVE_REQUIRE_POST_QUANTUM=on refuses a classical one, as `p2preach serve --require-post-quantum on`
// does (CWE-757, NIST SC-8). The gateway's own TLS offers the post-quantum hybrid without any setting (Go 1.24 or newer).
//
// Dependencies: github.com/shatoshinakamoto/p2p-ai-nodes/go/reachagent (this repository's Go node module, replace
// directive in go.mod), which brings quic-go v0.65.0 for the direct path; nothing else.

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/reachagent"
)

// reachServeSettings is the parsed, checked GATEWAY_REACH_SERVE_* configuration.
type reachServeSettings struct {
	tun reachagent.TunnelConfig // without Key and Logf
}

// validReachServeConfig checks GATEWAY_REACH_SERVE_* and returns the tunnel settings (nil when off).
//
// Security: fail closed on every value (NIST CM-6, CWE-20); the same rules as `p2preach serve` (relay URL, rendezvous
// URL, STUN list, portmap, punch-tcp needs punch); TLS required (CWE-319); a key file required so the relay name is a
// stable, signed identity (the discovery key by default).
func validReachServeConfig(c *Config) (*reachServeSettings, error) {
	switch c.ReachServe {
	case "", "off":
		return nil, nil
	case "on":
	default:
		return nil, errors.New("GATEWAY_REACH_SERVE must be off or on")
	}
	if c.TLSCert == "" || c.TLSKey == "" {
		return nil, errors.New("GATEWAY_REACH_SERVE=on needs GATEWAY_TLS_CERT and GATEWAY_TLS_KEY (nodes reach this gateway through relays)")
	}
	if c.reachServeKeyFile() == "" {
		return nil, errors.New("GATEWAY_REACH_SERVE=on needs GATEWAY_REACH_SERVE_KEY_FILE or GATEWAY_DISCOVERY_KEY_FILE")
	}
	var punch, punchTCP, allowPrivate, api, turnLend, turnPeers, requirePQ bool
	for name, v := range map[string]struct {
		raw string
		dst *bool
		def bool
	}{"PUNCH": {c.ReachServePunch, &punch, true}, "PUNCH_TCP": {c.ReachServePunchTCP, &punchTCP, false},
		"ALLOW_PRIVATE": {c.ReachServeAllowPrivate, &allowPrivate, false}, "API": {c.ReachServeAPI, &api, false},
		"TURN_LEND": {c.ReachServeTURNLend, &turnLend, false}, "TURN_PEERS": {c.ReachServeTURNPeers, &turnPeers, false},
		"REQUIRE_POST_QUANTUM": {c.ReachServeRequirePQ, &requirePQ, false}} {
		switch v.raw {
		case "":
			*v.dst = v.def
		case "on":
			*v.dst = true
		case "off":
			*v.dst = false
		default:
			return nil, fmt.Errorf("GATEWAY_REACH_SERVE_%s must be off or on", name)
		}
	}
	s := &reachServeSettings{tun: reachagent.TunnelConfig{Punch: punch, PunchTCP: punchTCP, PunchBind: c.ReachServePunchBind, MaxConns: c.ReachServeMaxConns,
		RequirePostQuantum: requirePQ}}
	if c.ReachServeDialAllowFile != "" {
		// SECURITY: only an allow-list relay checks dialers' keys, so every other path must be off. The default of
		// PUNCH (on) turns off; an explicit "on" is a contradiction and stops the start.
		if c.ReachServeRelay == "" || c.ReachServePunch == "on" || punchTCP || turnPeers || len(c.ReachServeRendezvous) > 0 ||
			c.ReachServeTURN != "" || orDefault(c.ReachServePortMap, "off") != "off" {
			return nil, errors.New("GATEWAY_REACH_SERVE_DIAL_ALLOW_FILE needs GATEWAY_REACH_SERVE_RELAY and cannot be used with _PUNCH=on, " +
				"_PUNCH_TCP, _RENDEZVOUS, _TURN, _TURN_PEERS or _PORTMAP (they reach this gateway around the list)")
		}
		keys, err := reachagent.LoadDialAllowFile(c.ReachServeDialAllowFile)
		if err == nil {
			s.tun.DialAllow, err = reachagent.NewDialAllowList(keys)
		}
		if err != nil {
			return nil, fmt.Errorf("GATEWAY_REACH_SERVE_DIAL_ALLOW_FILE: %v", err)
		}
		s.tun.Punch = false
	}
	if c.ReachServeRelay != "" {
		ep, err := reachagent.ParseRelayURL(c.ReachServeRelay, allowPrivate)
		if err != nil {
			return nil, errors.New("GATEWAY_REACH_SERVE_RELAY must be one public https relay URL")
		}
		s.tun.RelayAddr, s.tun.RelayName, s.tun.RelayPin = ep.Addr, ep.Name, ep.Pin
	}
	if len(c.ReachServeRendezvous) > 4 {
		return nil, errors.New("GATEWAY_REACH_SERVE_RENDEZVOUS holds at most 4 URLs")
	}
	for _, raw := range c.ReachServeRendezvous {
		ep, err := reachagent.ParseRendezvousURL(raw, allowPrivate)
		if err != nil {
			return nil, errors.New("GATEWAY_REACH_SERVE_RENDEZVOUS has a bad https URL")
		}
		s.tun.Rendezvous = append(s.tun.Rendezvous, ep)
	}
	if s.tun.RelayAddr == "" && len(s.tun.Rendezvous) == 0 {
		return nil, errors.New("GATEWAY_REACH_SERVE=on needs GATEWAY_REACH_SERVE_RELAY or GATEWAY_REACH_SERVE_RENDEZVOUS")
	}
	if len(c.ReachServeSTUN) > 0 {
		stun, err := reachagent.ParseServers(strings.Join(c.ReachServeSTUN, ","))
		if err != nil {
			return nil, errors.New("GATEWAY_REACH_SERVE_STUN must be 1-4 host:port entries")
		}
		s.tun.STUN = stun
	}
	pm, err := reachagent.ParsePortMap(orDefault(c.ReachServePortMap, "off"))
	if err != nil {
		return nil, errors.New("GATEWAY_REACH_SERVE_PORTMAP must be off, auto or the router's private IPv4 address")
	}
	s.tun.PortMap = pm
	if pb := c.ReachServePunchBind; pb != "" {
		if _, _, err := net.SplitHostPort(pb); err != nil {
			return nil, errors.New("GATEWAY_REACH_SERVE_PUNCH_BIND must be HOST:PORT (for example :0)")
		}
	}
	if c.ReachServeMaxConns < 1 || c.ReachServeMaxConns > 1024 {
		return nil, errors.New("GATEWAY_REACH_SERVE_MAX_CONNS must be 1-1024")
	}
	// Phase 7, operator-run TURN (docs/features/turn-relay.md). SECURITY: off by default (NIST CM-7); the shared
	// secret only from a file (CWE-214, CWE-732), never logged; lending and TURN peers separately opt-in with CIDR
	// allow-lists (NIST AC-3); TURN servers must be public (CWE-918, checked when allocating).
	var ttl time.Duration
	if c.ReachServeTURNTTL != "" {
		d, err := time.ParseDuration(c.ReachServeTURNTTL)
		if err != nil {
			return nil, errors.New("GATEWAY_REACH_SERVE_TURN_TTL must be a duration such as 10m (2m-1h)")
		}
		ttl = d
	}
	turnCfg, err := reachagent.TURNSetup{URLs: c.ReachServeTURN, SecretFile: c.ReachServeTURNSecretFile, TTL: ttl,
		CAFile: c.ReachServeTURNCAFile, Lend: turnLend, LendAllow: c.ReachServeTURNLendAllow}.Config()
	if err != nil {
		// SECURITY: the message names the setting, never the secret (CWE-209, CWE-532).
		return nil, fmt.Errorf("GATEWAY_REACH_SERVE_TURN*: %v", err)
	}
	peerAllow, err := reachagent.ParsePrefixList(c.ReachServeTURNPeerAllow)
	if err != nil {
		return nil, errors.New("GATEWAY_REACH_SERVE_TURN_PEER_ALLOW must be comma-separated CIDR prefixes (none broader than /8)")
	}
	s.tun.TURN, s.tun.TURNPeers, s.tun.TURNPeerAllow = turnCfg, turnPeers, peerAllow
	if c.ReachServeCAFile != "" {
		pool, err := reachagent.LoadCAFile(c.ReachServeCAFile)
		if err != nil {
			return nil, errors.New("GATEWAY_REACH_SERVE_CA_FILE must be a readable PEM CA bundle")
		}
		s.tun.RootCAs = pool
	}
	// SECURITY: only this gateway's own listeners, on loopback when they listen on every address (CWE-441).
	s.tun.Forward = map[int]string{}
	if c.NodeListen != "" {
		port, target, err := loopbackTarget(c.NodeListen)
		if err != nil {
			return nil, errors.New("GATEWAY_REACH_SERVE: GATEWAY_NODE_LISTEN must be HOST:PORT")
		}
		s.tun.Forward[port] = target
	}
	if api {
		port, target, err := loopbackTarget(c.Listen)
		if err != nil {
			return nil, errors.New("GATEWAY_REACH_SERVE_API: GATEWAY_LISTEN must be HOST:PORT")
		}
		if _, dup := s.tun.Forward[port]; dup {
			return nil, errors.New("GATEWAY_REACH_SERVE_API: the API and node listeners share a port")
		}
		s.tun.Forward[port] = target
	}
	if len(s.tun.Forward) == 0 {
		return nil, errors.New("GATEWAY_REACH_SERVE=on needs GATEWAY_NODE_LISTEN (the node port nodes reach) or GATEWAY_REACH_SERVE_API=on")
	}
	// The remaining rules (punch-tcp and portmap need punch, rendezvous needs punch, no relay needs STUN) are the
	// shared ones in reach's tunnelDefaults, checked here once with a throwaway key so a bad mix fails at start.
	probe := s.tun
	_, probe.Key, _ = ed25519.GenerateKey(nil)
	if err := reachTunnelRules(probe); err != nil {
		return nil, err
	}
	return s, nil
}

// reachTunnelRules mirrors the dependent-flag rules of `p2preach serve` with GATEWAY_REACH_SERVE_* names.
func reachTunnelRules(t reachagent.TunnelConfig) error {
	switch {
	case (t.TURN != nil || t.TURNPeers) && !t.Punch:
		return errors.New("GATEWAY_REACH_SERVE_TURN and _TURN_PEERS add direct-path candidates, so they need GATEWAY_REACH_SERVE_PUNCH=on")
	case t.PunchTCP && !t.Punch:
		return errors.New("GATEWAY_REACH_SERVE_PUNCH_TCP=on needs GATEWAY_REACH_SERVE_PUNCH=on")
	case t.PortMap.IsValid() && !t.Punch:
		return errors.New("GATEWAY_REACH_SERVE_PORTMAP maps the punch socket, so it needs GATEWAY_REACH_SERVE_PUNCH=on")
	case len(t.Rendezvous) > 0 && !t.Punch:
		return errors.New("GATEWAY_REACH_SERVE_RENDEZVOUS carries punch signaling only, so it needs GATEWAY_REACH_SERVE_PUNCH=on")
	case t.RelayAddr == "" && len(t.STUN) == 0:
		return errors.New("without GATEWAY_REACH_SERVE_RELAY, give at least one GATEWAY_REACH_SERVE_STUN server")
	}
	return nil
}

// loopbackTarget turns a listen address into (port, dial target): an every-address listener (":8090", "0.0.0.0:8090",
// "[::]:8090") is reached on 127.0.0.1, any other host as written.
func loopbackTarget(listen string) (int, string, error) {
	host, portText, err := net.SplitHostPort(listen)
	if err != nil {
		return 0, "", err
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return 0, "", errors.New("bad port")
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	return port, net.JoinHostPort(host, portText), nil
}

// reachServeKeyFile is the key the relay name is made from: GATEWAY_REACH_SERVE_KEY_FILE, else the discovery key, so
// the relay name and the signed advert's gateway id are the same (adEndpoint on nodes checks that).
func (c *Config) reachServeKeyFile() string {
	if c.ReachServeKeyFile != "" {
		return c.ReachServeKeyFile
	}
	return c.DiscoveryKeyFile
}

func orDefault(v, d string) string {
	if v == "" {
		return d
	}
	return v
}

// startReachServe runs the in-process agent until the gateway closes. Called from Serve after the listeners are
// configured; a bad key stops the start (fail closed).
func (g *Gateway) startReachServe() error {
	s, err := validReachServeConfig(&g.Cfg)
	if err != nil || s == nil {
		return err
	}
	key, err := loadOrCreateSeedKey(g.Cfg.reachServeKeyFile(), "reach key file")
	if err != nil {
		return err
	}
	cfg := s.tun
	cfg.Key = key
	cfg.Logf = log.Printf
	id := reachagent.GatewayIDOf(key.Public().(ed25519.PublicKey))
	ctx, cancel := context.WithCancel(context.Background())
	go func() { <-g.stop; cancel() }()
	if cfg.RelayAddr != "" {
		log.Printf("reach: serving gateway %s through relay %s (nodes dial %s)", id, cfg.RelayName, reachagent.RelayName(id))
	} else {
		// SECURITY-WARNING: with no relay there is no fallback path; a symmetric NAT on either side means no connection.
		log.Printf("reach: serving gateway %s by hole punching only, %d rendezvous, no relay fallback (nodes dial %s)",
			id, len(cfg.Rendezvous), reachagent.RelayName(id))
	}
	if cfg.DialAllow != nil {
		// Public values only: the route and the list size (CWE-532).
		log.Printf("reach: dial allow-list on: route %s, %d device keys", reachagent.RouteIDOf(key.Public().(ed25519.PublicKey)), cfg.DialAllow.Len())
		go watchDialAllow(ctx, g.Cfg.ReachServeDialAllowFile, cfg.DialAllow, dialAllowPoll)
	}
	go func() {
		if err := reachagent.RunTunnel(ctx, cfg); err != nil && ctx.Err() == nil {
			log.Printf("reach: agent stopped: %v", err)
		}
	}()
	return nil
}

// dialAllowPoll is how often the dial allow-list file is looked at. Polling works on every system and in containers
// where the file is a mounted secret or config map; the file is at most 64 KiB.
const dialAllowPoll = 5 * time.Second

// watchDialAllow reads the file every interval and gives a changed list to the relay, which ends removed devices'
// sessions at once (SHP-N2).
//
// Security: a file that is missing or does not parse leaves the list as it is and is logged once, without its content
// (a typo neither opens the gateway nor hides, CWE-636, CWE-532).
func watchDialAllow(ctx context.Context, path string, list *reachagent.DialAllowList, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	var last []ed25519.PublicKey
	first, failed := true, false
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		keys, err := reachagent.LoadDialAllowFile(path)
		if err != nil {
			if !failed {
				log.Printf("reach: dial allow-list reload failed (list unchanged)")
			}
			failed = true
			continue
		}
		recovered := failed
		failed = false
		// The first look always sets the list: the file may have changed between the start-up read and now.
		if !first && !recovered && slices.EqualFunc(keys, last, func(a, b ed25519.PublicKey) bool { return a.Equal(b) }) {
			continue
		}
		if err := list.Set(keys); err != nil {
			continue // LoadDialAllowFile already applied the same bounds
		}
		if !first {
			log.Printf("reach: dial allow-list reloaded, %d device keys", list.Len()) // audit (NIST AU-2)
		}
		first, last = false, keys
	}
}
