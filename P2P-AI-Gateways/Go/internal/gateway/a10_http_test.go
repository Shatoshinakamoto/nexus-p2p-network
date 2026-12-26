package gateway

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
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
	_, srvOn, userOn := mk(true)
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
}
