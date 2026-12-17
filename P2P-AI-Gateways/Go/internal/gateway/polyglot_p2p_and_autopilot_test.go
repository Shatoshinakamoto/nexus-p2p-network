package gateway

import "testing"

func TestPolyglotZeroPortForwardAndTandemForgeAutopilot(t *testing.T) {
	avail := map[PolyglotTransport]bool{
		TransportLanMdnsDevMesh:     true,
		TransportNexusQuicStun:      true,
		TransportWebRtcIceStun:      true,
		TransportLibp2pAutoNatDcutr: true,
		TransportIrohDerpMagic:      true,
		TransportMainlineDhtTorrent: true,
		TransportNostrRelaySignal:   true,
		TransportCentralOptInDir:    true,
	}
	dec := SelectZeroPortForwardChain(avail, false)
	if len(dec) != 7 || dec[0] != TransportLanMdnsDevMesh {
		t.Fatalf("expected 7 zero-port-forward decentralized transports, got %+v", dec)
	}
	withCentral := SelectZeroPortForwardChain(avail, true)
	if len(withCentral) != 8 || withCentral[7] != TransportCentralOptInDir {
		t.Fatalf("expected 8 transports with central fallback, got %+v", withCentral)
	}

	uacl := NewUACLPolicy("node-dream-1")
	_ = uacl.Grant(UaclSandboxExec)

	// Sandboxed unattended auto-autopilot allowed when explicitly opted in
	res, err := ValidateAutopilotNodeExecution(AutopilotNodeOptIn{
		NodeID:                   "node-dream-1",
		Mode:                     ModeUnattendedAutoAutopilot,
		OptInUnattendedNoConfirm: true,
		UseSandboxedContainer:    true,
		Uacl:                     uacl,
	})
	if err != nil || res != "ok:sandboxed-container" {
		t.Fatalf("expected sandboxed unattended autopilot pass, got %q err=%v", res, err)
	}

	// Out-of-sandbox refused unless UACL OutOfSandboxProcessExec explicitly granted
	if _, err := ValidateAutopilotNodeExecution(AutopilotNodeOptIn{
		NodeID:                   "node-dream-1",
		Mode:                     ModeGithubDreaming,
		OptInUnattendedNoConfirm: true,
		UseSandboxedContainer:    false,
		Uacl:                     uacl,
	}); err == nil {
		t.Fatalf("expected out-of-sandbox refusal without UACL grant")
	}

	_ = uacl.Grant(UaclOutOfSandboxProcessExec)
	res2, err := ValidateAutopilotNodeExecution(AutopilotNodeOptIn{
		NodeID:                   "node-dream-1",
		Mode:                     ModeGithubDreaming,
		OptInUnattendedNoConfirm: true,
		UseSandboxedContainer:    false,
		Uacl:                     uacl,
	})
	if err != nil || res2 != "ok:out-of-sandbox-explicit-high-risk" {
		t.Fatalf("expected explicit high-risk out-of-sandbox pass, got %q err=%v", res2, err)
	}
}
