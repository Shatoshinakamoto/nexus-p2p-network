package gateway

import "errors"

// PolyglotTransport enumerates zero-port-forwarding P2P transports (DBlockbuster-inspired
// multi-network resilience + native NEXUS P2P + LAN open-source dev mesh + opt-in central).
type PolyglotTransport string

const (
	TransportNexusQuicStun      PolyglotTransport = "nexus_native_quic_stun"
	TransportWebRtcIceStun      PolyglotTransport = "webrtc_ice_public_stun"
	TransportLibp2pAutoNatDcutr PolyglotTransport = "libp2p_autonat_dcutr_relay"
	TransportIrohDerpMagic      PolyglotTransport = "iroh_derp_magic_sock"
	TransportMainlineDhtTorrent PolyglotTransport = "mainline_dht_webtorrent"
	TransportNostrRelaySignal   PolyglotTransport = "nostr_public_relay_signaling"
	TransportLanMdnsDevMesh     PolyglotTransport = "lan_mdns_open_dev_mesh"
	TransportCentralOptInDir    PolyglotTransport = "central_opt_in_directory"
)

// SelectZeroPortForwardChain returns all available zero-router-config transports in
// priority order (LAN/decentralized-first, central only if mutually opted in).
func SelectZeroPortForwardChain(available map[PolyglotTransport]bool, allowCentralFallback bool) []PolyglotTransport {
	order := []PolyglotTransport{
		TransportLanMdnsDevMesh,
		TransportNexusQuicStun,
		TransportWebRtcIceStun,
		TransportLibp2pAutoNatDcutr,
		TransportIrohDerpMagic,
		TransportMainlineDhtTorrent,
		TransportNostrRelaySignal,
		TransportCentralOptInDir,
	}
	out := make([]PolyglotTransport, 0, len(order))
	for _, t := range order {
		if !available[t] {
			continue
		}
		if t == TransportCentralOptInDir && !allowCentralFallback {
			continue
		}
		out = append(out, t)
	}
	return out
}

// AutopilotMode covers TandemForge-inspired Dreaming, Interactive Autopilot,
// and Opt-In Unattended Auto-Autopilot (no per-step approval required).
type AutopilotMode string

const (
	ModeGithubDreaming          AutopilotMode = "github_dreaming"
	ModeInteractiveAutopilot    AutopilotMode = "interactive_autopilot"
	ModeUnattendedAutoAutopilot AutopilotMode = "unattended_auto_autopilot"
)

type AutopilotNodeOptIn struct {
	NodeID                   string
	Mode                     AutopilotMode
	OptInUnattendedNoConfirm bool
	UseSandboxedContainer    bool
	Uacl                     *UACLPolicy
}

// ValidateAutopilotNodeExecution is a library check that no route calls yet (only its tests do): do not count on it as a
// protection of a running gateway. Autopilot itself is guarded in missions_autopilot.go. The check enforces opt-in consent and defaults to sandboxed
// container execution; out-of-sandbox requires explicit UACL OutOfSandboxProcessExec.
func ValidateAutopilotNodeExecution(cfg AutopilotNodeOptIn) (string, error) {
	if cfg.Uacl == nil {
		return "", errors.New("missing UACL policy")
	}
	if cfg.Mode == ModeUnattendedAutoAutopilot && !cfg.OptInUnattendedNoConfirm {
		return "", errors.New("unattended auto-autopilot requires explicit OptInUnattendedNoConfirm=true")
	}
	if cfg.UseSandboxedContainer {
		if !cfg.Uacl.IsAllowed(UaclSandboxExec) {
			return "", errors.New("sandboxed autopilot requires UACL sandbox_exec grant")
		}
		return "ok:sandboxed-container", nil
	}
	if !cfg.Uacl.IsAllowed(UaclOutOfSandboxProcessExec) {
		return "", errors.New("out-of-sandbox autopilot refused without explicit UACL out_of_sandbox_process_exec grant")
	}
	return "ok:out-of-sandbox-explicit-high-risk", nil
}
