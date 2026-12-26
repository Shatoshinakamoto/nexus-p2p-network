package gateway

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strconv"
	"testing"
)

func sampleCapacityOffer(now int64) ProviderCapacityOffer {
	return ProviderCapacityOffer{
		Schema:                ProviderCapacitySchema,
		ProviderID:            "node-alpha.01",
		IssuedAt:              now,
		ExpiresAt:             now + 3600,
		StorageBytes:          100 << 30,
		WorkspaceBytes:        20 << 30,
		CPUMillis:             4000,
		GPUCount:              1,
		GPUVRAMBytes:          12 << 30,
		NetworkEgressMbps:     200,
		MaxConcurrentJobs:     4,
		MaxSandboxes:          2,
		LowPriorityBackground: true,
		Pricing: &ProviderPriceQuote{
			Asset:                 ProviderCreditAsset,
			ComputeMicroPerMinute: 100,
			StorageMicroPerGiBDay: 50,
			EgressMicroPerGiB:     25,
			QuoteTTLSeconds:       600,
		},
		Reachability: ProviderReachability{
			DirectURLs:     []string{"https://direct.example.org"},
			RendezvousURLs: []string{"https://rv.example.org"},
			RelayURLs:      []string{"wss://relay.example.org"},
		},
	}
}

func TestParseProviderCapacityOfferStrictAndReachability(t *testing.T) {
	now := int64(1_800_000_000)
	offer := sampleCapacityOffer(now)
	raw, err := json.Marshal(offer)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseProviderCapacityOfferJSON(raw, now)
	if err != nil {
		t.Fatalf("expected valid offer, got %v", err)
	}
	dec, ok := ChooseReachabilityPath(got.Reachability)
	if !ok || dec.Path != "direct" || dec.Endpoint != "https://direct.example.org" {
		t.Fatalf("unexpected reach decision: %+v ok=%v", dec, ok)
	}
	got.Reachability.DirectURLs = nil
	if dec, ok = ChooseReachabilityPath(got.Reachability); !ok || dec.Path != "rendezvous" {
		t.Fatalf("expected rendezvous fallback, got %+v ok=%v", dec, ok)
	}
	got.Reachability.RendezvousURLs = nil
	if dec, ok = ChooseReachabilityPath(got.Reachability); !ok || dec.Path != "relay" {
		t.Fatalf("expected relay fallback, got %+v ok=%v", dec, ok)
	}
	got.Reachability.RelayURLs = nil
	if dec, ok = ChooseReachabilityPath(got.Reachability); ok || dec.Path != "unavailable" {
		t.Fatalf("expected unavailable, got %+v ok=%v", dec, ok)
	}

	// Unknown field (e.g., wallet) must fail closed.
	badWallet := `{"schema":"nexus-provider-capacity/v1","provider_id":"n1","wallet":"0xdead"}`
	if _, err := ParseProviderCapacityOfferJSON([]byte(badWallet), now); err == nil {
		t.Fatal("expected unknown field wallet to be rejected")
	}
	// Private / loopback / metadata / query / userinfo URLs must be rejected.
	badURLs := []string{
		"https://127.0.0.1:8443",
		"https://10.0.0.5",
		"https://192.168.1.10",
		"https://169.254.169.254/latest",
		"https://metadata.google.internal",
		"https://user:pass@relay.example.org",
		"https://relay.example.org?token=abc",
		"http://relay.example.org",
	}
	for _, u := range badURLs {
		bad := sampleCapacityOffer(now)
		bad.Reachability = ProviderReachability{RelayURLs: []string{u}}
		if err := ValidateAndNormalizeProviderCapacityOffer(&bad, now); err == nil {
			t.Fatalf("expected URL %q to be rejected", u)
		}
	}
	// low_priority_background=false must fail closed.
	noBG := sampleCapacityOffer(now)
	noBG.LowPriorityBackground = false
	if err := ValidateAndNormalizeProviderCapacityOffer(&noBG, now); err == nil {
		t.Fatal("expected low_priority_background=false to be rejected")
	}
	// Expired offer fails closed.
	if err := ValidateAndNormalizeProviderCapacityOffer(&offer, now+4000); err == nil {
		t.Fatal("expected expired offer to be rejected")
	}
}

func TestSignedProviderCapacityRegistryAndReservations(t *testing.T) {
	now := int64(1_800_000_000)
	_, privA, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, privB, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	offer := sampleCapacityOffer(now)
	ad, err := SignProviderCapacityOffer(offer, "0123456789abcdef0123456789abcdef", privA, now)
	if err != nil {
		t.Fatalf("sign failed: %v", err)
	}

	reg := NewProviderCapacityRegistry()
	if err := reg.Register(ad, now); err != nil {
		t.Fatalf("register failed: %v", err)
	}
	// Replay must fail closed.
	if err := reg.Register(ad, now); err == nil {
		t.Fatal("expected replay nonce rejection")
	}
	// Tampering payload must fail signature check.
	tampered := ad
	tampered.NonceHex = "fedcba9876543210fedcba9876543210"
	tampered.Offer.CPUMillis = 8000
	if err := reg.Register(tampered, now); err == nil {
		t.Fatal("expected tampered offer signature rejection")
	}
	// Different key trying to hijack live provider_id must fail.
	hijack, err := SignProviderCapacityOffer(offer, "aaaabbbbccccddddeeeeffff00001111", privB, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(hijack, now); err == nil {
		t.Fatal("expected key takeover rejection")
	}
	// Reservation within idle budget succeeds.
	dec, _, err := reg.Reserve("a", ProviderReservationRequest{
		ReservationID:  "res-1",
		ProviderID:     offer.ProviderID,
		StorageBytes:   10 << 30,
		WorkspaceBytes: 5 << 30,
		CPUMillis:      2000,
		GPUCount:       1,
		GPUVRAMBytes:   8 << 30,
		Jobs:           2,
		Sandboxes:      1,
	}, now)
	if err != nil || dec.Path != "direct" {
		t.Fatalf("expected direct reservation, got %+v err=%v", dec, err)
	}
	// Over-budget reservation fails.
	if _, _, err := reg.Reserve("a", ProviderReservationRequest{
		ReservationID: "res-2",
		ProviderID:    offer.ProviderID,
		CPUMillis:     3000,
		Jobs:          1,
	}, now); err == nil {
		t.Fatal("expected over-budget reservation rejection")
	}
	// Releasing restores budget so a new reservation succeeds.
	if err := reg.Release("a", "res-1", now); err != nil {
		t.Fatalf("release failed: %v", err)
	}
	if _, _, err := reg.Reserve("a", ProviderReservationRequest{
		ReservationID: "res-2",
		ProviderID:    offer.ProviderID,
		CPUMillis:     3000,
		Jobs:          1,
	}, now); err != nil {
		t.Fatalf("expected reservation after release to succeed, got %v", err)
	}
}

// TestReservationsBelongToATenantAndEnd covers DSV-01: owner, overflow, limit per tenant, and the automatic end.
// TestProviderIDStaysWithItsKey: a provider that was away for a day keeps its name (CWE-345), and the table is bounded.
func TestProviderIDStaysWithItsKey(t *testing.T) {
	reg, now := NewProviderCapacityRegistry(), int64(1_800_000_000)
	offer := func(id string, priv ed25519.PrivateKey, at int64) error {
		ad, err := SignProviderCapacityOffer(ProviderCapacityOffer{Schema: ProviderCapacitySchema, ProviderID: id, IssuedAt: at, ExpiresAt: at + 3600,
			StorageBytes: 1, CPUMillis: 1, MaxConcurrentJobs: 1, LowPriorityBackground: true,
			Reachability: ProviderReachability{RelayURLs: []string{"https://relay.example.com/"}}}, randHex(16), priv, at)
		if err != nil {
			t.Fatal(err)
		}
		return reg.Register(ad, at)
	}
	_, first, _ := ed25519.GenerateKey(nil)
	_, other, _ := ed25519.GenerateKey(nil)
	if err := offer("p", first, now); err != nil {
		t.Fatal(err)
	}
	if offer("p", other, now+2*86400) == nil {
		t.Error("another key took the name of a provider that is away")
	}
	if err := offer("p", first, now+2*86400); err != nil {
		t.Errorf("the owner came back: %v", err)
	}
	if err := offer("p", other, now+2*86400+3600+capacityOwnerKeepSec+1); err != nil {
		t.Errorf("a name that nobody used for a month: %v", err)
	}
	for i := len(reg.owners); i < maxCapacityOwners; i++ {
		reg.owners["x"+strconv.Itoa(i)] = capacityOwner{"k", now + int64(i)}
	}
	if err := offer("new", first, now+2*86400); err != nil || len(reg.owners) != maxCapacityOwners || reg.owners["x1"].key != "" || reg.owners["p"].key == "" {
		t.Errorf("a full table: %v, %d owners", err, len(reg.owners))
	}
}

func TestReservationsBelongToATenantAndEnd(t *testing.T) {
	now := int64(1_800_000_000)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	offer := sampleCapacityOffer(now)
	ad, err := SignProviderCapacityOffer(offer, "0123456789abcdef0123456789abcdef", priv, now)
	if err != nil {
		t.Fatal(err)
	}
	reg := NewProviderCapacityRegistry()
	if err := reg.Register(ad, now); err != nil {
		t.Fatal(err)
	}
	req := ProviderReservationRequest{ReservationID: "r", ProviderID: offer.ProviderID, CPUMillis: 3000, TTLSeconds: 60}
	if _, end, err := reg.Reserve("a", req, now); err != nil || end != now+60 {
		t.Fatalf("end %d, %v", end, err)
	}
	if err := reg.Release("b", "r", now); err == nil {
		t.Fatal("another tenant released the reservation")
	}
	if _, _, err := reg.Reserve("b", req, now+59); err == nil {
		t.Fatal("the budget was given out twice")
	}
	if _, _, err := reg.Reserve("b", req, now+60); err != nil {
		t.Fatalf("an ended reservation still holds capacity: %v", err)
	}
	for name, bad := range map[string]ProviderReservationRequest{
		"overflow": {ReservationID: "x", ProviderID: offer.ProviderID, StorageBytes: 1<<63 - 1},
		"jobs":     {ReservationID: "x", ProviderID: offer.ProviderID, Jobs: 1<<63 - 1},
		"ttl":      {ReservationID: "x", ProviderID: offer.ProviderID, TTLSeconds: maxReservationTTLSec + 1},
		"past":     {ReservationID: "x", ProviderID: offer.ProviderID, TTLSeconds: -1},
	} {
		if _, _, err := reg.Reserve("a", bad, now); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	empty := ProviderReservationRequest{ProviderID: offer.ProviderID, TTLSeconds: maxReservationTTLSec}
	for i := range maxReservationsPerTenant + 1 {
		empty.ReservationID = "n" + strconv.Itoa(i)
		if _, _, err := reg.Reserve("c", empty, now+61); (err == nil) != (i < maxReservationsPerTenant) {
			t.Fatalf("reservation %d: %v", i, err)
		}
	}
	// The offer ends, and everything reserved on it.
	if !reg.SignedBy(offer.ProviderID, ad.PublicKeyHex, now+3600) || reg.SignedBy(offer.ProviderID, ad.PublicKeyHex, now+3601) {
		t.Fatal("SignedBy does not follow the offer")
	}
	if len(reg.reservations) != 0 || len(reg.usage) != 0 {
		t.Fatalf("left over: %d reservations, %d budgets", len(reg.reservations), len(reg.usage))
	}
}
