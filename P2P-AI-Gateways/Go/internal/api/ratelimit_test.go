package api

// ratelimit_test.go -- ADR-051 R-3 step 5 (PRC-F-28c): direct tests of the api leaf package. The fuller ADR-053 flood
// tests still run in package gateway through the forwarding aliases. Controls: CWE-770 (bounded), NIST AC-7 (lockout).

import "testing"

func TestBucketDeniesThenRefills(t *testing.T) {
	now := 0.0
	b := NewBucket(1, 2, func() float64 { return now })
	if ok, _ := b.Allow(); !ok {
		t.Fatal("first")
	}
	if ok, _ := b.Allow(); !ok {
		t.Fatal("second")
	}
	if ok, wait := b.Allow(); ok || wait <= 0 {
		t.Fatalf("third allowed=%v wait=%v", ok, wait)
	}
	now = 1.5
	if ok, _ := b.Allow(); !ok {
		t.Fatal("refill")
	}
}

func TestLockoutAndIPv6Prefix(t *testing.T) {
	now := 0.0
	a := NewAuthFailTracker(2, 60, 300, func() float64 { return now })
	a.Failure("2001:db8:1:2::1")
	a.Failure("2001:db8:1:2:ffff::9") // same /64 -> same source
	if a.LockedFor("2001:db8:1:2::77") <= 0 {
		t.Fatal("a /64 must be one lockout source")
	}
	if a.LockedFor("2001:db8:1:3::1") != 0 {
		t.Fatal("another /64 must not be locked")
	}
}

func TestEvictOldestKeepsRecent(t *testing.T) {
	m := map[int]float64{}
	for i := 0; i < 16; i++ {
		m[i] = float64(i)
	}
	if n := EvictOldest(m, func(v float64) float64 { return v }); n != 2 || len(m) != 14 {
		t.Fatalf("evicted %d left %d", n, len(m))
	}
	if _, ok := m[15]; !ok {
		t.Fatal("newest evicted")
	}
}
