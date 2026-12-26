package gateway

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestA10MarketplaceHTTPRoutesAuthGateAndLifecycle(t *testing.T) {
	mk := func(on bool) (*Gateway, *httptest.Server, string) {
		dir := t.TempDir()
		cfg := DefaultConfig()
		cfg.AdminKey = "admin-secret-a10-marketplace-test-0123456789"
		cfg.AttachmentDir = filepath.Join(dir, "attachments")
		cfg.WorkspaceDir = filepath.Join(dir, "workspaces")
		cfg.StateFile = filepath.Join(dir, "state.json")
		cfg.A10Marketplace = on
		if err := cfg.Validate(); err != nil {
			t.Fatalf("validate: %v", err)
		}
		gw := New(cfg)
		if err := gw.InitErr(); err != nil {
			t.Fatalf("init: %v", err)
		}
		_, user, err := gw.Keys.Create("u-a10", "user", nil, nil)
		if err != nil {
			t.Fatalf("key: %v", err)
		}
		srv := httptest.NewServer(gw.Handler())
		t.Cleanup(func() {
			srv.Close()
			gw.Close()
		})
		return gw, srv, user
	}

	doReq := func(srv *httptest.Server, key, method, path string, body any) (int, []byte) {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req, _ := http.NewRequest(method, srv.URL+path, &buf)
		if key != "" {
			req.Header.Set("Authorization", "Bearer "+key)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out bytes.Buffer
		_, _ = out.ReadFrom(resp.Body)
		return resp.StatusCode, out.Bytes()
	}

	// Default-off gateway: 401 unauth before revealing 404 a10_marketplace_off.
	_, srvOff, userOff := mk(false)
	if code, _ := doReq(srvOff, "", "GET", "/v1/p2p/marketplace/catalog", nil); code != 401 {
		t.Fatalf("expected 401 unauth, got %d", code)
	}
	if code, b := doReq(srvOff, userOff, "GET", "/v1/p2p/marketplace/catalog", nil); code != 404 || !bytes.Contains(b, []byte("a10_marketplace_off")) {
		t.Fatalf("expected 404 a10_marketplace_off, got %d %s", code, b)
	}

	// Enabled gateway runs full HTTP lifecycle.
	gwOn, srvOn, userOn := mk(true)
	if code, b := doReq(srvOn, userOn, "GET", "/v1/p2p/marketplace/catalog", nil); code != 200 || !bytes.Contains(b, []byte("kernel-security-lab")) {
		t.Fatalf("catalog failed: %d %s", code, b)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	offer := sampleCapacityOffer(now)
	ad, err := SignProviderCapacityOffer(offer, "abcdef0123456789abcdef0123456789", priv, now)
	if err != nil {
		t.Fatal(err)
	}
	if code, b := doReq(srvOn, userOn, "POST", "/v1/p2p/capacity/offers", ad); code != 200 {
		t.Fatalf("offer register failed: %d %s", code, b)
	}
	if code, b := doReq(srvOn, userOn, "POST", "/v1/p2p/capacity/offers", ad); code != 400 {
		t.Fatalf("expected replay rejection 400, got %d %s", code, b)
	}
	if code, b := doReq(srvOn, userOn, "POST", "/v1/p2p/capacity/reserve", ProviderReservationRequest{
		ReservationID: "res-http-1", ProviderID: offer.ProviderID, CPUMillis: 1000, Jobs: 1,
	}); code != 200 || !bytes.Contains(b, []byte(`"direct"`)) {
		t.Fatalf("reserve failed: %d %s", code, b)
	}
	if code, b := doReq(srvOn, userOn, "POST", "/v1/p2p/capacity/release", map[string]string{"reservation_id": "res-http-1"}); code != 200 {
		t.Fatalf("release failed: %d %s", code, b)
	}
	rcpt, err := SignUsageReceipt(UsageReceipt{
		Schema: UsageReceiptSchema, ReceiptID: "rcpt-http-1", IdempotencyKey: "idemp-http-1",
		ProviderID: offer.ProviderID, TenantID: "t1", SessionID: "s1",
		WindowStartUnix: now - 60, WindowEndUnix: now,
		Meters: UsageMeterSnapshot{ComputeSeconds: 60},
	}, priv)
	if err != nil {
		t.Fatal(err)
	}
	if code, b := doReq(srvOn, userOn, "POST", "/v1/p2p/usage-receipts", rcpt); code != 200 || !bytes.Contains(b, []byte(`"duplicate":false`)) {
		t.Fatalf("usage receipt failed: %d %s", code, b)
	}
	if code, b := doReq(srvOn, userOn, "POST", "/v1/p2p/usage-receipts", rcpt); code != 200 || !bytes.Contains(b, []byte(`"duplicate":true`)) {
		t.Fatalf("idempotent retry failed: %d %s", code, b)
	}

	// DSV-01: a second key cannot act for the first one, whatever it writes into the body.
	_, other, err := gwOn.Keys.Create("u-a10-other", "user", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var cat struct {
		Tenant string `json:"tenant_id"`
	}
	_, b := doReq(srvOn, userOn, "GET", "/v1/p2p/marketplace/catalog", nil)
	if err := json.Unmarshal(b, &cat); err != nil || cat.Tenant == "" {
		t.Fatalf("no tenant: %s", b)
	}
	spec := DeployArtifactSpec{Schema: DeployPreviewSchema, DeploymentID: "dep-1", ProjectID: "p", TenantID: cat.Tenant, ProviderID: offer.ProviderID,
		ArtifactSHA256: strings.Repeat("ab", 32), ArtifactBytes: 1, RelayBaseURL: "https://preview.example.org", HealthPath: "/", SecretScanOK: true, LicenseGateOK: true}
	hold := ProviderReservationRequest{ReservationID: "mine", ProviderID: offer.ProviderID, CPUMillis: 10}
	back := map[string]string{"tenant_id": cat.Tenant, "project_id": "p", "deployment_id": "dep-1"}
	forged := rcpt
	forged.ReceiptID, forged.IdempotencyKey, forged.PrevDigestHex = "rcpt-forged", "idemp-forged", rcpt.DigestSHA256
	_, thief, _ := ed25519.GenerateKey(rand.Reader)
	if forged, err = SignUsageReceipt(forged, thief); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, key, path string
		body            any
		code            int
		want            string
	}{
		{"other key publishes for the tenant", other, "/v1/p2p/deploy-previews", spec, 403, "tenant_mismatch"},
		{"owner publishes", userOn, "/v1/p2p/deploy-previews", spec, 200, "not checked by this gateway"},
		{"other key rolls back for the tenant", other, "/v1/p2p/deploy-previews/rollback", back, 403, "tenant_mismatch"},
		{"other key rolls back without a tenant", other, "/v1/p2p/deploy-previews/rollback", map[string]string{"project_id": "p", "deployment_id": "dep-1"}, 403, "rollback_refused"},
		{"owner rolls back without a tenant", userOn, "/v1/p2p/deploy-previews/rollback", map[string]string{"project_id": "p", "deployment_id": "dep-1"}, 200, cat.Tenant},
		{"owner reserves", userOn, "/v1/p2p/capacity/reserve", hold, 200, "expires_at"},
		{"other key releases it", other, "/v1/p2p/capacity/release", map[string]string{"reservation_id": "mine"}, 404, "reservation_unknown"},
		{"owner releases it", userOn, "/v1/p2p/capacity/release", map[string]string{"reservation_id": "mine"}, 200, "true"},
		{"receipt with a stranger's key", other, "/v1/p2p/usage-receipts", forged, 403, "receipt_key_unknown"},
	} {
		if code, b := doReq(srvOn, c.key, "POST", c.path, c.body); code != c.code || !bytes.Contains(b, []byte(c.want)) {
			t.Errorf("%s: %d %s", c.name, code, b)
		}
	}
}
