package gateway

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func TestSandboxEcosphereMatchingAndWebviewSecurity(t *testing.T) {
	// SBX-CLOUD-01/02/04: Compose sandbox matches capable peer within ProviderHostBudget.
	spec := SandboxTemplateSpec{
		TemplateID:    "tpl-compose-app",
		Kind:          SandboxKindDockerCompose,
		Runtime:       "node22+postgres",
		ExposeWebview: true,
		WebviewPort:   3000,
		ReqRAMMB:      1024,
	}
	peers := []SandboxPeerCap{
		{PeerID: "peer-small", SupportedKinds: []string{SandboxKindLanguage}, Budget: DefaultProviderHostBudget(), Healthy: true},
		{PeerID: "peer-compose", SupportedKinds: []string{SandboxKindDockerCompose}, Budget: DefaultProviderHostBudget(), Healthy: true},
	}
	chosen, err := MatchSandboxPeer(spec, peers)
	if err != nil || chosen.PeerID != "peer-compose" {
		t.Fatalf("MatchSandboxPeer: %+v err=%v", chosen, err)
	}

	// Kernel microVM with allow_network=true is refused (AUDIT-SEC-02).
	badVM := SandboxTemplateSpec{
		TemplateID:   "tpl-kpatch",
		Kind:         SandboxKindKernelMicroVM,
		Runtime:      "qemu-linux-6.12",
		AllowNetwork: true,
		ReqRAMMB:     2048,
	}
	if err := badVM.Validate(); err == nil {
		t.Fatal("expected kernel-microvm with allow_network=true to be refused")
	}

	// SBX-CLOUD-03: Webview preview blocks unauthenticated, cross-tenant, and SSRF/metadata targets.
	for _, bad := range []WebviewPreviewRequest{
		{TenantID: "t1", SessionTenantID: "t1", CapabilityToken: "", TargetURL: "https://sandbox.tunnel.invalid/app"},
		{TenantID: "t1", SessionTenantID: "t2", CapabilityToken: "cap", TargetURL: "https://sandbox.tunnel.invalid/app"},
		{TenantID: "t1", SessionTenantID: "t1", CapabilityToken: "cap", TargetURL: "http://169.254.169.254/latest/meta-data"},
		{TenantID: "t1", SessionTenantID: "t1", CapabilityToken: "cap", TargetURL: "http://127.0.0.1:8080/"},
	} {
		if err := AuthorizeWebviewPreview(bad); err == nil {
			t.Errorf("expected webview preview refusal for %+v", bad)
		}
	}
	if err := AuthorizeWebviewPreview(WebviewPreviewRequest{
		TenantID: "t1", SessionTenantID: "t1", CapabilityToken: "cap-1", TargetURL: "https://preview-1.sandbox.nexus.invalid/",
	}); err != nil {
		t.Fatalf("expected valid webview preview to pass: %v", err)
	}
}

func TestAuditTargetProfilingAndScopeReceipt(t *testing.T) {
	// AUDIT-SEC-01/02: Polyglot + kernel patch profiling.
	prof := ProfileAuditTarget([]string{"Cargo.toml", "go.mod", "package.json", "pyproject.toml", "mm/oom_kill.patch"})
	if !prof.RequiresMicroVM || len(prof.Stacks) < 5 {
		t.Fatalf("unexpected audit profile: %+v", prof)
	}

	// AUDIT-SEC-03: Scope & SHA-256 verification.
	payload := []byte(`{"sarif":"2.1.0"}`)
	sum := sha256.Sum256(payload)
	rec := AuditReceipt{Target: "repo/app", Payload: payload, DigestSHA256: hex.EncodeToString(sum[:])}
	if err := VerifyAuditReceipt([]string{"repo/other"}, rec); err == nil {
		t.Fatal("expected out-of-scope target to be refused")
	}
	if err := VerifyAuditReceipt([]string{"repo/app"}, rec); err != nil {
		t.Fatalf("expected in-scope receipt to verify: %v", err)
	}
}
