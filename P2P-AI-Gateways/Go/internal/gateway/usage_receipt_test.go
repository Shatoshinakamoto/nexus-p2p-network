package gateway

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
)

func TestUsageReceiptChainIdempotencyAndTamperRejection(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r1, err := SignUsageReceipt(UsageReceipt{
		Schema:          UsageReceiptSchema,
		ReceiptID:       "rcpt-1",
		IdempotencyKey:  "idemp-1",
		ProviderID:      "node-alpha.01",
		TenantID:        "tenant-1",
		SessionID:       "sess-1",
		WindowStartUnix: 1000,
		WindowEndUnix:   1600,
		Meters: UsageMeterSnapshot{
			ComputeSeconds:  600,
			StorageGiBHours: 10,
			EgressBytes:     1 << 20,
			SandboxSeconds:  600,
			EstimatedMicro:  500,
		},
	}, priv)
	if err != nil {
		t.Fatalf("sign r1 failed: %v", err)
	}

	ledger := NewUsageReceiptLedger()
	got, dup, err := ledger.Record(r1)
	if err != nil || dup || got.DigestSHA256 != r1.DigestSHA256 {
		t.Fatalf("record r1 failed: dup=%v err=%v", dup, err)
	}
	// Identical retry is idempotent.
	if _, dup2, err := ledger.Record(r1); err != nil || !dup2 {
		t.Fatalf("expected idempotent duplicate, dup=%v err=%v", dup2, err)
	}
	// Conflicting payload reusing idempotency key fails closed.
	conflict := r1
	conflict.Meters.EstimatedMicro = 999
	conflict, err = SignUsageReceipt(conflict, priv)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ledger.Record(conflict); err == nil {
		t.Fatal("expected idempotency conflict error")
	}
	// Broken prev_digest_hex fails closed.
	brokenChain, err := SignUsageReceipt(UsageReceipt{
		Schema:          UsageReceiptSchema,
		ReceiptID:       "rcpt-2",
		IdempotencyKey:  "idemp-2",
		ProviderID:      "node-alpha.01",
		TenantID:        "tenant-1",
		SessionID:       "sess-1",
		WindowStartUnix: 1600,
		WindowEndUnix:   2200,
		Meters:          UsageMeterSnapshot{ComputeSeconds: 300},
		PrevDigestHex:   "0000000000000000000000000000000000000000000000000000000000000000",
	}, priv)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ledger.Record(brokenChain); err == nil {
		t.Fatal("expected broken chain rejection")
	}
	// Valid chained receipt succeeds.
	r2 := brokenChain
	r2.PrevDigestHex = r1.DigestSHA256
	r2, err = SignUsageReceipt(r2, priv)
	if err != nil {
		t.Fatal(err)
	}
	if _, dup, err := ledger.Record(r2); err != nil || dup {
		t.Fatalf("expected chained r2 accepted, dup=%v err=%v", dup, err)
	}
	// Tampering post-sign fails verification.
	tampered := r2
	tampered.Meters.EgressBytes += 1
	if err := VerifyUsageReceipt(tampered); err == nil {
		t.Fatal("expected tampered receipt rejection")
	}
}
