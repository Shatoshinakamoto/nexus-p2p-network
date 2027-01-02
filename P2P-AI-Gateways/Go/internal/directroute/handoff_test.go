package directroute

import (
	"errors"
	"testing"
)

func TestAuditHandoffAllowsDirectZeroGatewayBytes(t *testing.T) {
	h := ActivationHandoff{
		SessionID:           "sess-1",
		HeadPeerID:          "peer-head",
		TailPeerID:          "peer-tail",
		StepIndex:           0,
		DirectBytesSent:     65536,
		GatewayBytesCarried: 0,
		ReturnedTokenIDs:    []int64{101, 202},
	}
	if err := AuditHandoff(h); err != nil {
		t.Fatalf("expected valid direct handoff, got %v", err)
	}
}

func TestAuditHandoffRejectsGatewayActivationBytes(t *testing.T) {
	h := ActivationHandoff{
		SessionID:           "sess-1",
		HeadPeerID:          "peer-head",
		TailPeerID:          "peer-tail",
		DirectBytesSent:     65536,
		GatewayBytesCarried: 1,
	}
	if err := AuditHandoff(h); !errors.Is(err, ErrGatewayCarriedActivation) {
		t.Fatalf("expected ErrGatewayCarriedActivation, got %v", err)
	}
	h.GatewayBytesCarried = 0
	h.GatewayPayloadPresent = true
	if err := AuditHandoff(h); !errors.Is(err, ErrGatewayCarriedActivation) {
		t.Fatalf("expected ErrGatewayCarriedActivation for payload flag, got %v", err)
	}
}
