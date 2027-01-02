package evalcache

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

func TestContentAddressedCacheIsolationExpiryAndCap(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	c := New(Options{
		MaxEntries: 2,
		TTL:        5 * time.Minute,
		Now:        func() time.Time { return now },
	})

	input := []byte("bench-input-1")
	val := []byte(`{"score":912}`)
	if _, err := c.Put("tenant-a", input, val); err != nil {
		t.Fatal(err)
	}

	// Tenant isolation (CWE-639).
	if _, hit, err := c.Get("tenant-b", input); err != nil || hit {
		t.Fatalf("expected cross-tenant miss, got hit=%v err=%v", hit, err)
	}

	got, hit, err := c.Get("tenant-a", input)
	if err != nil || !hit || !bytes.Equal(got, val) {
		t.Fatalf("expected hit with matching bytes, got hit=%v err=%v got=%q", hit, err, got)
	}

	// Tampering detected fail-closed.
	key := ContentKey("tenant-a", input)
	c.mu.Lock()
	e := c.items[key]
	e.payload[0] = 'X'
	c.items[key] = e
	c.mu.Unlock()
	if _, _, err := c.Get("tenant-a", input); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("expected ErrIntegrity on tampered entry, got %v", err)
	}

	// TTL expiry.
	_, _ = c.Put("tenant-a", input, val)
	now = now.Add(6 * time.Minute)
	if _, hit, err := c.Get("tenant-a", input); err != nil || hit {
		t.Fatalf("expected TTL miss, got hit=%v err=%v", hit, err)
	}

	// Size cap (CWE-400).
	if _, err := c.Put("tenant-a", input, make([]byte, MaxValueBytes+1)); !errors.Is(err, ErrInvalidEntry) {
		t.Fatalf("expected ErrInvalidEntry on oversize value, got %v", err)
	}
}
