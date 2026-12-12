package gateway

// reach_mode.go: the one "reach mode" switch for a gateway (ADR-026 section 4.9, PRC-B-38, 2026-12-12,
// docs/features/reach-mode.md). Until now the reach features were spread over many GATEWAY_REACH_* and
// GATEWAY_DISCOVERY_* settings, and the design's single "reach mode" switch (Auto; Public address only; Off) was not
// built. GATEWAY_REACH_MODE is that switch. It never turns a feature ON: it is a ceiling that turns configured features
// OFF, so flipping it to "public" or "off" is always the safe direction.
//
//	auto   (default) every reach setting applies as configured; behaviour is exactly as before this file.
//	public           the gateway is reached at its own public or LAN address only: the in-process agent
//	                 (GATEWAY_REACH_SERVE: relay tunnel, hole punching, TURN, router mapping) is off and the signed
//	                 advert names no relays, rendezvous or STUN servers (GATEWAY_DISCOVERY_REACH_*). LAN discovery and
//	                 the services this gateway runs for others are separate switches and stay as configured.
//	off              as public, and also no LAN discovery (GATEWAY_DISCOVERY_LAN), no relay offered to other gateways
//	                 (GATEWAY_REACH_RELAY_OFFER) and no rendezvous service (GATEWAY_REACH_RENDEZVOUS): no
//	                 NAT-traversal traffic of any kind, in or out.
//
// Inputs / trust boundaries: GATEWAY_REACH_MODE (operator input; allow-listed, anything else is a start error).
// Outputs: the effective Config (settings cleared) and the names of the settings the mode turned off, logged once at
// start and returned by GET /v1/admin/reach/stats (names only, never values: relay URLs can identify an operator).
//
// Security controls: allow-list parse, fail closed on an unknown mode (NIST CM-6, CWE-20); the switch only removes
// exposure (NIST CM-7 least functionality, SC-7 boundary protection), so a mistaken value can never open a port or
// start an outbound tunnel; the turned-off list is logged so an operator is never surprised by a silently ignored
// setting (NIST AU-12, CWE-1188 insecure default avoided by keeping "auto" identical to the previous behaviour).
//
// Dependencies: standard library only.

import (
	"errors"
	"log"
	"strings"
)

// Reach modes, as GATEWAY_REACH_MODE and the desktop app's Gateway settings page name them.
const (
	reachModeAuto   = "auto"
	reachModePublic = "public"
	reachModeOff    = "off"
)

// parseReachMode allow-lists GATEWAY_REACH_MODE. Empty means auto (the default).
//
// Security: an unknown word is an error, not "auto", so a typo such as "of" cannot leave every feature on (CWE-20).
func parseReachMode(raw string) (string, error) {
	switch m := strings.ToLower(strings.TrimSpace(raw)); m {
	case "", reachModeAuto:
		return reachModeAuto, nil
	case reachModePublic, reachModeOff:
		return m, nil
	default:
		return "", errors.New("GATEWAY_REACH_MODE must be auto, public or off")
	}
}

// applyReachMode clears the settings that c.ReachMode does not allow and records their GATEWAY_* names in
// c.ReachModeOff, in a fixed order. It runs once, right after parsing, so every later check (Validate, the admin
// config wizard) and every start function sees only the effective settings.
//
// Preconditions: c.ReachMode is already allow-listed by parseReachMode.
// Security: only ever sets a feature to its off value (NIST CM-7); never reads files or the network.
func applyReachMode(c *Config) {
	c.ReachModeOff = nil
	if c.ReachMode != reachModePublic && c.ReachMode != reachModeOff {
		return
	}
	off := func(name string) { c.ReachModeOff = append(c.ReachModeOff, name) }
	// SECURITY: public and off: no outbound relay tunnel, punch socket, TURN allocation or router mapping (R9).
	if c.ReachServe != "" && c.ReachServe != "off" {
		c.ReachServe = "off"
		off("GATEWAY_REACH_SERVE")
	}
	// SECURITY: the signed advert must not send nodes to relays this gateway no longer holds a tunnel on (CWE-441).
	if len(c.DiscoveryReachRelays) > 0 {
		c.DiscoveryReachRelays = nil
		off("GATEWAY_DISCOVERY_REACH_RELAYS")
	}
	if len(c.DiscoveryReachRendezvous) > 0 {
		c.DiscoveryReachRendezvous = nil
		off("GATEWAY_DISCOVERY_REACH_RENDEZVOUS")
	}
	if len(c.DiscoveryReachSTUN) > 0 {
		c.DiscoveryReachSTUN = nil
		off("GATEWAY_DISCOVERY_REACH_STUN")
	}
	if c.ReachMode != reachModeOff {
		return
	}
	// SECURITY: off also closes the multicast DNS socket (UDP 5353) and the services run for other gateways, so the
	// gateway answers no NAT-traversal traffic at all (NIST SC-7).
	if c.DiscoveryLAN == "on" {
		c.DiscoveryLAN = "off"
		off("GATEWAY_DISCOVERY_LAN")
	}
	if c.ReachRelayOffer == "on" {
		c.ReachRelayOffer = "off"
		off("GATEWAY_REACH_RELAY_OFFER")
	}
	if c.ReachRendezvous == "on" {
		c.ReachRendezvous = "off"
		off("GATEWAY_REACH_RENDEZVOUS")
	}
}

// logReachMode writes one start line when the mode turned settings off. Only fixed setting names are logged (CWE-117).
func logReachMode(c *Config) {
	if len(c.ReachModeOff) > 0 {
		log.Printf("gateway: reach mode %s turned off %s", c.ReachMode, strings.Join(c.ReachModeOff, ","))
	}
}
