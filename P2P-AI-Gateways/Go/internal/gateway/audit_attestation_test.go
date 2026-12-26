package gateway

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
)

func TestAuditAttestationKernelFixturesAndTamperDetection(t *testing.T) {
	plan, err := BuildAuditPlaybookPlan("kernel-audit-repo", KernelPatchFixturePaths(), true)
	if err != nil {
		t.Fatalf("BuildAuditPlaybookPlan: %v", err)
	}
	if !plan.RequiresMicroVM || plan.AllowNetwork || len(plan.Stages) == 0 {
		t.Fatalf("unexpected kernel plan: %+v", plan)
	}
	for _, st := range plan.Stages {
		if st.Backend != SandboxBackendQemuMicro || st.AllowNet {
			t.Fatalf("kernel stage escaped microVM or network policy: %+v", st)
		}
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	stmt := AuditAttestationStatement{
		Schema:              AuditAttestationSchema,
		Target:              plan.Target,
		Stacks:              plan.Stacks,
		RequiresMicroVM:     plan.RequiresMicroVM,
		StageCount:          len(plan.Stages),
		ReceiptDigestSHA256: strings.Repeat("a", 64),
		Envelope: AuditSessionEnvelope{
			Model:           "qwen2.5-coder:7b",
			RouteMode:       "peer",
			SandboxBackend:  SandboxBackendQemuMicro,
			AllowNetwork:    false,
			AllowLocalMcp:   true,
			RequireApproval: true,
			FilesystemScope: "read-only",
		},
		IssuedAtUnix: 1_700_000_000,
	}

	signed, err := SignAuditAttestation(priv, stmt)
	if err != nil {
		t.Fatalf("SignAuditAttestation: %v", err)
	}
	if err := VerifyAuditAttestation(pub, signed); err != nil {
		t.Fatalf("VerifyAuditAttestation: %v", err)
	}

	// Tampered receipt digest fails closed.
	tampered := signed
	tampered.Statement.ReceiptDigestSHA256 = strings.Repeat("b", 64)
	if err := VerifyAuditAttestation(pub, tampered); err == nil {
		t.Fatal("expected tampered attestation rejected")
	}

	// Wrong backend on kernel stack fails closed.
	badBackend := stmt
	badBackend.Envelope.SandboxBackend = SandboxBackendBubblewrap
	if _, err := SignAuditAttestation(priv, badBackend); err == nil {
		t.Fatal("expected non-microVM kernel attestation rejected")
	}

	// Network enabled on kernel stack fails closed.
	badNet := stmt
	badNet.Envelope.AllowNetwork = true
	if _, err := SignAuditAttestation(priv, badNet); err == nil {
		t.Fatal("expected networked kernel attestation rejected")
	}

	// Peer route with local MCP and no approval fails closed (A-3).
	badApproval := stmt
	badApproval.Envelope.RequireApproval = false
	if _, err := SignAuditAttestation(priv, badApproval); err == nil {
		t.Fatal("expected unapproved peer->local MCP envelope rejected")
	}
}
