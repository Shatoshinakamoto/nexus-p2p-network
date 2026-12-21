package benchprov

// advert_test.go — tests for NBS-16 adverts (advert.go): the line format matches the vector shared with the gateway
// (P2P-AI-Gateways/Go/internal/gateway/testdata/bench-advert-vector.json); a provider with an advert key learns its
// key id, posts a signed advert bound to it before claiming, renews it only when due or when its caps grew, claims
// with one slot, and gives back a lease bound to another node key without running anything.

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAdvertVectorMatchesGateway(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "bench-advert-vector.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Seed      string `json:"seed_hex"`
		Advert    Advert `json:"advert"`
		Canonical string `json:"canonical_hex"`
		Signature string `json:"signature"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	seed, _ := hex.DecodeString(v.Seed)
	priv := ed25519.NewKeyFromSeed(seed)
	if hex.EncodeToString(AdvertCanonical(v.Advert)) != v.Canonical {
		t.Fatal("advert line format differs from the gateway's")
	}
	a := v.Advert
	if sig := SignAdvert(priv, &a); sig != v.Signature || a.NodePub != v.Advert.NodePub {
		t.Fatal("advert signature differs from the gateway vector")
	}
}

func TestAdvertPostedBeforeClaimAndBoundLease(t *testing.T) {
	f := &fakeGW{}
	ts := httptest.NewServer(f)
	defer ts.Close()
	srv := ts.URL
	_, priv, _ := ed25519.GenerateKey(nil)
	c, _ := newCfg(t, srv, script(t, `printf '{}' > result.json`))
	c.AdvertKey = priv
	if o := c.RunOnce(context.Background()); !o.Idle || o.Err != nil {
		t.Fatalf("idle run: %+v", o)
	}
	if len(f.adverts) != 1 || len(f.claims) != 1 {
		t.Fatalf("adverts %d claims %d", len(f.adverts), len(f.claims))
	}
	raw, _ := json.Marshal(f.adverts[0]["advert"])
	var a Advert
	_ = json.Unmarshal(raw, &a)
	sig, _ := hex.DecodeString(f.adverts[0]["signature"].(string))
	pub := priv.Public().(ed25519.PublicKey)
	if a.KeyID != "kprov1" || a.NodePub != hex.EncodeToString(pub) || a.Slots != 1 ||
		!ed25519.Verify(pub, AdvertCanonical(a), sig) || a.ExpiresAt-a.IssuedAt != int64(time.Hour/time.Second) {
		t.Fatalf("advert: %+v", a)
	}
	if caps := f.claims[0]["caps"].(map[string]any); caps["slots"] != float64(1) {
		t.Fatalf("claim caps: %v", caps)
	}
	// Not renewed on the next poll (not due, caps did not grow) ...
	c.RunOnce(context.Background())
	if len(f.adverts) != 1 {
		t.Fatalf("advert renewed too early: %d", len(f.adverts))
	}
	// ... but renewed when the free disk grew a lot (a claim is bounded by the advert).
	c.FreeDisk = func(string) int64 { return 500_000 * mib }
	c.RunOnce(context.Background())
	if len(f.adverts) != 2 {
		t.Fatalf("advert not renewed after caps grew: %d", len(f.adverts))
	}
	// A lease bound to another node key is given back before anything runs.
	other, _, _ := ed25519.GenerateKey(nil)
	l := lease(2000, 4000)
	l["node_public_key"] = hex.EncodeToString(other)
	f.mu.Lock()
	f.lease, f.released = l, 0
	f.mu.Unlock()
	if o := c.RunOnce(context.Background()); o.Err == nil || f.released != 1 || f.submitted != nil {
		t.Fatalf("foreign-bound lease: %+v released=%d", o, f.released)
	}
}
