package gateway

// master.go -- sharing with the P2P-AI master gateway (ADR-032 phase 2, docs/features/master-gateway-design.md).
//
// Purpose: the master gateway is the project's root federation hub. A gateway with GATEWAY_MASTER=on (the default,
// decision M1: opt-out) joins it as an open federation member, so the master can send it work that runs on this
// gateway's nodes. This file only turns the master settings into the existing federation member settings
// (federation_member.go does the link, the signed commands and the limits) and names the separate origin "master"
// (decision M5) that nodes can refuse with serve_master=false.
//
// Settings:
//
//	GATEWAY_MASTER            on | off (default, opt in since ADR-037). off = never contact the master: no member
//	                          link, no master work. STUN does not depend on it (setup.sh --stun, ADR-037).
//	GATEWAY_MASTER_URL        the master's https member address; default DefaultMasterURL (empty until the master is
//	                          live). Empty = sharing is on but dormant: nothing is sent anywhere.
//	GATEWAY_MASTER_HUB_KEYS   the master's command public keys (64 hex, one or two during a rotation); default
//	                          DefaultMasterHubKeys (decision M7: shipped in releases once the master is live).
//
// Precedence: a gateway that already belongs to a hub (GATEWAY_FEDERATION=on) keeps that hub; master work reaches it
// through its hub (hubs nest, ADR-024), so it is not joined twice. The master link otherwise uses the federation
// settings GATEWAY_FEDERATION_KEY_FILE (required), _MAX_CONCURRENT, _MODELS and _PROXY like any member.
//
// Inputs / trust boundaries: environment settings (operator, trusted but validated, CWE-20). Everything the master
// sends later is verified by federation_member.go against the pinned keys (CWE-345, CWE-347).
//
// Security:
//   - Opt-out is honoured completely (NIST CM-7): with GATEWAY_MASTER=off this file changes nothing, so no request ever
//     reaches the master URL (tested in master_test.go).
//   - Decision M2 "unrestricted": no monthly token cap for master work by default, every model, nodes at trust public
//     and up. What is NOT lifted: the node's own sandbox, isolation level and offered work types (master work is a
//     stranger origin for host runners, runs.go hostCodeAllowed), and the concurrency limit, which keeps room for the
//     owner's own requests (GATEWAY_FEDERATION_MAX_CONCURRENT, default 2).
//   - Master work carries origin "master" in the signed node command; only nodes that report serve_master=true get it
//     and those nodes refuse it themselves when their setting is false (fail closed twice, CWE-636, NIST AC-3).
//   - The master URL must be https with no user info (CWE-319, CWE-522); keys are exactly 32-byte Ed25519 keys.
// Dependencies: Go standard library only.

import (
	"errors"
	"strings"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/master"
)

const (
	// originMaster is the signed command origin of work sent by the P2P-AI master gateway (ADR-032 M5). It is
	// separate from originPublicNetwork, so a node can serve the master but not strangers' open hubs.
	originMaster = master.Origin
	// masterUnlimitedTokens is the monthly token cap of master work when the operator sets none (decision M2: no
	// gateway-side quota). It is the largest value validFederationConfig accepts.
	masterUnlimitedTokens = master.UnlimitedTokens
)

// DefaultMasterURL and DefaultMasterHubKeys are the master gateway's address and command keys built into releases
// (ADR-032 M7). Both are empty until the master is live: GATEWAY_MASTER=on is then dormant and sends nothing.
// TODO(security): set both in the release that ships the live master, from the key ceremony in the private master repository.
var (
	DefaultMasterURL     = ""
	DefaultMasterHubKeys []string
)

// applyMaster reads the GATEWAY_MASTER* settings into c and, when sharing is on, the master is known and no other
// hub is configured, sets the federation member settings for an open join of the master.
//
// g is parseEnv's lookup (GATEWAY_ prefix added, default returned when unset); set reports whether the operator set a
// variable explicitly. Returns an error for a bad GATEWAY_MASTER value, URL or key; it does no I/O.
func applyMaster(c *Config, g func(k, d string) string, set func(k string) bool) error {
	// SECURITY: off unless the operator opts in (ADR-037, 2026-11-30; NIST CM-7 least functionality).
	c.Master = strings.ToLower(strings.TrimSpace(g("MASTER", "off")))
	switch c.Master {
	case "on", "off":
	default:
		return errors.New("GATEWAY_MASTER must be on or off")
	}
	c.MasterURL = strings.TrimSpace(g("MASTER_URL", DefaultMasterURL))
	c.MasterHubKeys = nil
	if raw := strings.TrimSpace(g("MASTER_HUB_KEYS", "")); raw != "" {
		for _, k := range strings.Split(raw, ",") {
			if k = strings.ToLower(strings.TrimSpace(k)); k != "" {
				c.MasterHubKeys = append(c.MasterHubKeys, k)
			}
		}
	} else {
		c.MasterHubKeys = append([]string(nil), DefaultMasterHubKeys...)
	}
	c.MasterActive, c.MasterNote = false, ""
	// SECURITY: off means off. Nothing below runs, so no setting points at the master (NIST CM-7).
	if c.Master == "off" || c.MasterURL == "" {
		return nil
	}
	// SECURITY: the same checks as a fixed hub: https only, no credentials, one or two 32-byte keys (CWE-319, CWE-20).
	probe := Config{FederationURL: c.MasterURL, FederationHubKeys: c.MasterHubKeys}
	if err := validFixedHub(&probe); err != nil {
		return errors.New("GATEWAY_MASTER_URL must be an https:// URL with a host (no user info, query or fragment) and GATEWAY_MASTER_HUB_KEYS one or two different 64-hex keys")
	}
	if c.Federation == "on" {
		// This gateway already has a hub: master work reaches it through that hub (nested hubs), not twice.
		c.MasterNote = "this gateway already belongs to a federation hub; master work reaches it through that hub"
		return nil
	}
	if c.FederationKeyFile == "" {
		// Dormant rather than a start-up failure: the member key file is where the link's own key lives, and a gateway
		// that never had one must keep starting when a release begins to ship the master address.
		c.MasterNote = "set GATEWAY_FEDERATION_KEY_FILE (the member key) to join the master"
		return nil
	}
	c.MasterActive = true
	c.Federation = "on"
	c.FederationOpen = true // the master is an open hub: no enrollment token (ADR-032 M3)
	c.FederationURL = c.MasterURL
	c.FederationHubKeys = append([]string(nil), c.MasterHubKeys...)
	// Decision M2: unrestricted unless the operator chose limits. Nodes at public trust and up (volunteers' nodes),
	// no monthly token cap. The concurrency limit stays (owner first).
	if !set("FEDERATION_MIN_NODE_TRUST") {
		c.FederationMinNodeTrust = "public"
	}
	if !set("FEDERATION_MONTHLY_TOKENS") {
		c.FederationMonthlyTokens = masterUnlimitedTokens
	}
	return nil
}

// fedOrigin is the command origin of work that arrived over this gateway's federation member link: originMaster for
// the master, originPublicNetwork for any other open hub, "" for a hub joined with a token (the operator's own
// federation, ordinary work).
func fedOrigin(c *Config) string {
	switch {
	case c.MasterActive:
		return originMaster
	case c.FederationOpen:
		return originPublicNetwork
	}
	return ""
}

// nodeServesOrigin reports whether n opted in to work of this origin. SECURITY: strict opt-in per origin; an
// unknown origin is refused (deny by default, CWE-636).
func nodeServesOrigin(n *Node, origin string) bool {
	switch origin {
	case "":
		return true
	case originPublicNetwork:
		return n.ServesPublic
	case originMaster:
		return n.ServesMaster
	}
	return false
}

// strangerOrigin reports whether code of this origin came from outside this gateway's own operator (the public
// network or the master). Such code reaches a host runner only with GATEWAY_PUBLIC_HOST_CODE (decision M2: the
// node's isolation is never bypassed).
func strangerOrigin(origin string) bool {
	return master.StrangerOrigin(origin, originPublicNetwork, originMaster)
}
