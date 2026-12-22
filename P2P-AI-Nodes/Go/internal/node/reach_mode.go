package node

// reach_mode.go: the Go node's one "reach mode" switch (ADR-026 section 4.9, PRC-B-38, 2026-12-12,
// docs/features/reach-mode.md). node.json "reach_mode" is the node-side twin of the gateway's GATEWAY_REACH_MODE and
// of the desktop app's Reach mode setting. Like the gateway's, it is a ceiling: it only ever turns reach features off.
//
//	auto   (default, also when the key is absent) every reach setting applies as configured: as before this file.
//	public the node connects to gateways at their own address only (public or LAN): the reach blocks (relays,
//	       rendezvous, STUN, punching, TURN) of the main gateway and of every upstream are dropped, and discovery skips
//	       gateways that can only be reached through a relay or a punch (a relay-name attach URL). What stays is
//	       reach.require_post_quantum: it opens no path, it only refuses connections (SHP-N3).
//	off    as public, and also no LAN discovery (discovery_lan): no multicast DNS question is ever sent.
//
// Inputs / trust boundaries: node.json reach_mode (operator input, allow-listed) and the signed, verified adverts that
// discovery considers (their attach and probe URLs, already checked by verifyAdvert).
// Outputs: the effective Config and ReachModeOff, the node.json key names the mode turned off (logged once by LoadConfig).
//
// Security controls: allow-list, unknown word = start error (NIST CM-6, CWE-20); only removes outbound paths, never adds
// one (NIST CM-7, SC-7), so a wrong value cannot send traffic to a relay; a gateway_url that only a relay can reach is
// refused in public/off rather than dialled some other way (CWE-441, CWE-636); turned-off keys are logged, not
// silently ignored (NIST AU-12, CWE-1188).
//
// Dependencies: standard library only.

import (
	"fmt"
	"log"
	"strings"
)

// Reach modes for node.json reach_mode.
const (
	ReachModeAuto   = "auto"
	ReachModePublic = "public"
	ReachModeOff    = "off"
)

// limitsReach reports whether the mode drops relayed and punched paths (public or off).
func limitsReach(mode string) bool { return mode == ReachModePublic || mode == ReachModeOff }

// applyReachMode allow-lists c.ReachMode (empty = auto), then clears the reach settings it does not allow and records
// the key names in c.ReachModeOff. Upstreams loaded later from upstreams_file go through applyUpstreamReachMode.
//
// Security: a gateway_url that is a relay name cannot be reached without the relay, so public/off refuse it with a
// clear error instead of failing at every connect (CWE-636).
func applyReachMode(c *Config) error {
	c.ReachMode = strings.ToLower(strings.TrimSpace(c.ReachMode))
	switch c.ReachMode {
	case "":
		c.ReachMode = ReachModeAuto
	case ReachModeAuto, ReachModePublic, ReachModeOff:
	default:
		return cfgErr("reach_mode must be auto, public or off")
	}
	c.ReachModeOff = nil
	if !limitsReach(c.ReachMode) {
		return nil
	}
	if isReachHost(c.GatewayURL) {
		return cfgErr("reach_mode %s: gateway_url is a relay name, which only a relay can reach; use the gateway's own address or reach_mode auto", c.ReachMode)
	}
	if !reachEmpty(c.Reach) {
		c.Reach = c.Reach.withoutPaths()
		c.ReachModeOff = append(c.ReachModeOff, "reach")
	}
	if err := applyUpstreamReachMode(c); err != nil {
		return err
	}
	// SECURITY: off also stops the multicast DNS question (UDP 5353 to 224.0.0.251), NIST SC-7.
	if c.ReachMode == ReachModeOff && c.DiscoveryLAN {
		c.DiscoveryLAN = false
		c.ReachModeOff = append(c.ReachModeOff, "discovery_lan")
	}
	return nil
}

// applyUpstreamReachMode drops every upstream's reach block under public/off (also for upstreams_file, which is read
// after ParseConfig). An upstream whose gateway_url is a relay name is refused.
func applyUpstreamReachMode(c *Config) error {
	if !limitsReach(c.ReachMode) {
		return nil
	}
	for i := range c.Upstreams {
		u := &c.Upstreams[i]
		if isReachHost(u.GatewayURL) {
			return cfgErr("reach_mode %s: upstreams[%d].gateway_url is a relay name, which only a relay can reach", c.ReachMode, i)
		}
		if !reachEmpty(u.Reach) {
			u.Reach = u.Reach.withoutPaths()
			name := fmt.Sprintf("upstreams[%d].reach", i)
			if !contains(c.ReachModeOff, name) {
				c.ReachModeOff = append(c.ReachModeOff, name)
			}
		}
	}
	return nil
}

// withoutPaths is r with every setting that opens or shapes a path gone.
//
// Security: the ceiling removes paths, never a check: require_post_quantum stays, so a reach mode cannot switch off a
// refusal the operator asked for (CWE-636, CWE-757).
func (r ReachConfig) withoutPaths() ReachConfig {
	return ReachConfig{RequirePostQuantum: r.RequirePostQuantum}
}

// reachEmpty is true for a reach block that opens no path (require_post_quantum alone opens none).
func reachEmpty(r ReachConfig) bool {
	return len(r.Relays) == 0 && len(r.Rendezvous) == 0 && len(r.STUN) == 0 && r.Punch == nil && r.CAFile == "" &&
		!r.AllowPrivateRelay && r.TURN == nil && !r.deviceKey()
}

// relayOnlyAdvert reports whether a verified advert can only be reached through a relay or a punch: its attach or probe
// URL is a relay name and it was not found on this LAN. Discovery skips such gateways under public/off.
func relayOnlyAdvert(a *advert) bool {
	return a.lan.IP == nil && (isReachHost(a.Attach) || isReachHost(a.Probe))
}

// logReachMode writes one start line naming the keys the mode turned off. Only fixed key names and indexes (CWE-117).
func logReachMode(c Config) {
	if len(c.ReachModeOff) > 0 {
		log.Printf("node: reach_mode %s turned off %s", c.ReachMode, strings.Join(c.ReachModeOff, ","))
	}
}
