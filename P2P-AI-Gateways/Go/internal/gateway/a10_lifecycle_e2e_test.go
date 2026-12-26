package gateway

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
)

// TestA10EndToEndLifecycle verifies the full A-10 provider pipeline without external services:
// signed capacity advert -> reservation -> rootless sandbox plan -> immutable deploy preview + rollback
// -> signed usage receipt chain -> budget release.
func TestA10EndToEndLifecycle(t *testing.T) {
	now := int64(1_800_000_000)
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Register signed offer (relay-only, zero port forwarding required).
	offer := sampleCapacityOffer(now)
	offer.Reachability = ProviderReachability{RelayURLs: []string{"wss://relay.example.org"}}
	ad, err := SignProviderCapacityOffer(offer, "11223344556677889900aabbccddeeff", priv, now)
	if err != nil {
		t.Fatal(err)
	}
	reg := NewProviderCapacityRegistry()
	if err := reg.Register(ad, now); err != nil {
		t.Fatal(err)
	}

	// 2. Check marketplace policy & reserve capacity.
	svc, err := AuthorizeMarketplaceDispatch("compose-app-host", true, false)
	if err != nil || svc.SandboxBackend != SandboxBackendPodman {
		t.Fatalf("unexpected marketplace decision: %+v err=%v", svc, err)
	}
	dec, _, err := reg.Reserve("tenant-e2e", ProviderReservationRequest{
		ReservationID:  "res-e2e-1",
		ProviderID:     offer.ProviderID,
		StorageBytes:   10 << 30,
		WorkspaceBytes: 4 << 30,
		CPUMillis:      2000,
		Jobs:           1,
		Sandboxes:      1,
	}, now)
	if err != nil || dec.Path != "relay" {
		t.Fatalf("expected relay reservation, got %+v err=%v", dec, err)
	}

	// 3. Plan hardened rootless Podman execution & validate pause/resume lifecycle.
	spec := SandboxLifecycleSpec{
		SessionID:       "sess-e2e",
		WorkspaceID:     "ws-e2e",
		TenantID:        "tenant-e2e",
		CapabilityToken: "cap-e2e",
		Template: SandboxTemplateSpec{
			TemplateID: "tmpl-web", Kind: SandboxKindLanguage, Runtime: "node-22", AllowNetwork: false, ReqRAMMB: 512,
		},
	}
	plan, err := BuildRootlessSandboxPlan(spec, svc.SandboxBackend, "docker.io/library/node:22-alpine", SandboxExecRequest{
		Command: []string{"npm", "run", "build"},
	})
	if err != nil || !plan.Rootless || plan.AllowNetwork {
		t.Fatalf("unexpected rootless plan: %+v err=%v", plan, err)
	}
	if err := TransitionSandboxLifecycleState(SandboxLifecycleCreated, SandboxLifecycleRunning); err != nil {
		t.Fatal(err)
	}
	if err := TransitionSandboxLifecycleState(SandboxLifecycleRunning, SandboxLifecyclePaused); err != nil {
		t.Fatal(err)
	}

	// 4. Publish immutable preview through relay & confirm cross-tenant rollback fails.
	deploys := NewDeployPreviewRegistry()
	dep, err := deploys.Publish(DeployArtifactSpec{
		Schema: DeployPreviewSchema, DeploymentID: "dep-e2e-1", ProjectID: "proj-e2e",
		TenantID: "tenant-e2e", ProviderID: offer.ProviderID,
		ArtifactSHA256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		ArtifactBytes:  4096, RelayBaseURL: "https://preview.example.org", HealthPath: "/healthz",
		SecretScanOK: true, LicenseGateOK: true,
	})
	if err != nil || !dep.Active {
		t.Fatalf("preview publish failed: %+v err=%v", dep, err)
	}
	if _, err := deploys.Rollback("other-tenant", "proj-e2e", "dep-e2e-1"); err == nil {
		t.Fatal("expected cross-tenant rollback refusal")
	}

	// 5. Record signed usage receipt & release reservation.
	ledger := NewUsageReceiptLedger()
	rcpt, err := SignUsageReceipt(UsageReceipt{
		Schema: UsageReceiptSchema, ReceiptID: "rcpt-e2e-1", IdempotencyKey: "idemp-e2e-1",
		ProviderID: offer.ProviderID, TenantID: "tenant-e2e", SessionID: "sess-e2e",
		WindowStartUnix: now, WindowEndUnix: now + 60,
		Meters: UsageMeterSnapshot{ComputeSeconds: 60, SandboxSeconds: 60, EstimatedMicro: 100},
	}, priv)
	if err != nil {
		t.Fatal(err)
	}
	if _, dup, err := ledger.Record(rcpt); err != nil || dup {
		t.Fatalf("record receipt failed: dup=%v err=%v", dup, err)
	}
	if err := reg.Release("tenant-e2e", "res-e2e-1", now); err != nil {
		t.Fatal(err)
	}
}
