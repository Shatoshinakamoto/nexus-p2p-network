package gateway

import "testing"

func TestDeployPreviewPublishRollbackAndGates(t *testing.T) {
	reg := NewDeployPreviewRegistry()
	base := DeployArtifactSpec{
		Schema:         DeployPreviewSchema,
		DeploymentID:   "dep-001",
		ProjectID:      "site-alpha",
		TenantID:       "tenant-a",
		ProviderID:     "node-01",
		ArtifactSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		ArtifactBytes:  10240,
		RelayBaseURL:   "https://preview.example.org",
		HealthPath:     "/healthz",
		SecretScanOK:   true,
		LicenseGateOK:  true,
	}

	// Refuse missing security/license gates and private relay URLs.
	noSec := base
	noSec.SecretScanOK = false
	if _, err := reg.Publish(noSec); err == nil {
		t.Fatal("expected secret scan gate refusal")
	}
	noLic := base
	noLic.LicenseGateOK = false
	if _, err := reg.Publish(noLic); err == nil {
		t.Fatal("expected license gate refusal")
	}
	priv := base
	priv.RelayBaseURL = "https://127.0.0.1:8443"
	if _, err := reg.Publish(priv); err == nil {
		t.Fatal("expected loopback relay refusal")
	}

	r1, err := reg.Publish(base)
	if err != nil || !r1.Active || r1.PreviousID != "" {
		t.Fatalf("publish r1 failed: %+v err=%v", r1, err)
	}
	// Duplicate immutable id fails.
	if _, err := reg.Publish(base); err == nil {
		t.Fatal("expected duplicate deployment_id refusal")
	}
	// Publish v2 chains to v1.
	v2 := base
	v2.DeploymentID = "dep-002"
	v2.ArtifactSHA256 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	r2, err := reg.Publish(v2)
	if err != nil || !r2.Active || r2.PreviousID != "dep-001" {
		t.Fatalf("publish r2 failed: %+v err=%v", r2, err)
	}
	// Cross-tenant rollback fails closed.
	if _, err := reg.Rollback("tenant-b", "site-alpha", "dep-001"); err == nil {
		t.Fatal("expected cross-tenant rollback refusal")
	}
	// Same-tenant rollback restores dep-001.
	rb, err := reg.Rollback("tenant-a", "site-alpha", "dep-001")
	if err != nil || !rb.Active || rb.Spec.DeploymentID != "dep-001" {
		t.Fatalf("rollback failed: %+v err=%v", rb, err)
	}
}
