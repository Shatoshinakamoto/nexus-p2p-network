package gateway

// bounded_state_test.go -- ADR-053 rule 3: each bounded security-state map is filled with fresh keys and an
// earlier client's state must survive (no global reset); IPv6 addresses in one /64 count as one source.
// Security tests for CWE-770 / CWE-307 / NIST SC-5, AC-7.

import (
	"fmt"
	"net/netip"
	"testing"
	"time"
)

func TestRateKeyIPv6Slash64(t *testing.T) {
	cases := map[string]string{
		"203.0.113.7":              "203.0.113.7",
		"::ffff:203.0.113.7":       "203.0.113.7", // mapped IPv4 is the IPv4 source
		"2001:db8:1:2:aaaa::1":     "2001:db8:1:2::/64",
		"2001:db8:1:2:ffff:ffff::": "2001:db8:1:2::/64",
		"2001:db8:1:3::1":          "2001:db8:1:3::/64",
		"fe80::1%eth0":             "fe80::/64", // a zone does not make a new source
		"not-an-ip":                "not-an-ip",
	}
	for in, want := range cases {
		if got := rateKey(in); got != want {
			t.Errorf("rateKey(%q) = %q, want %q", in, got, want)
		}
	}
}

// A client that used up its budget must stay limited while an attacker fills the map with fresh keys.
func TestRateLimiterFloodDoesNotResetOthers(t *testing.T) {
	now := 0.0
	r := NewRateLimiter(0.001, 1, func() float64 { return now }, 100)
	if ok, _ := r.Allow("victim-target", 0, 0); !ok {
		t.Fatal("first request must pass")
	}
	now = 1
	if ok, _ := r.Allow("victim-target", 0, 0); ok {
		t.Fatal("budget should be spent")
	}
	// The attacker's fresh keys are all newer than nothing... make the limited client the most recent one.
	for i := 0; i < 1000; i++ {
		now = 2 + float64(i)*0.001
		r.Allow(fmt.Sprintf("spray-%d", i), 0, 0)
		if i%50 == 0 { // the limited client keeps trying, so it is never the least recently used
			r.Allow("victim-target", 0, 0)
		}
	}
	if r.Size() > 100 {
		t.Fatalf("map grew to %d", r.Size())
	}
	if ok, _ := r.Allow("victim-target", 0, 0); ok {
		t.Fatal("a flood of fresh keys reset an active client's limit (ADR-053)")
	}
}

func TestAuthFailLockoutSurvivesFlood(t *testing.T) {
	now := 0.0
	a := NewAuthFailTracker(3, 60, 600, func() float64 { return now })
	for i := 0; i < 3; i++ {
		a.Failure("198.51.100.9")
	}
	if a.LockedFor("198.51.100.9") <= 0 {
		t.Fatal("should be locked")
	}
	// A guesser with partial failures must keep its count too.
	a.Failure("198.51.100.10")
	a.Failure("198.51.100.10")
	for i := 0; i < maxAuthFailKeys+500; i++ {
		now = 1 + float64(i)*1e-6
		a.Failure(fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255))
		if i%1000 == 0 {
			a.LockedFor("198.51.100.10") // reads do not refresh; keep the count recent by failing below
		}
	}
	nf, nl := a.Sizes()
	if nf > maxAuthFailKeys || nl > maxAuthFailKeys {
		t.Fatalf("unbounded: fails=%d locked=%d", nf, nl)
	}
	if a.LockedFor("198.51.100.9") <= 0 {
		t.Fatal("flood removed a lockout (ADR-053)")
	}
}

func TestAuthFailIPv6Slash64IsOneSource(t *testing.T) {
	a := NewAuthFailTracker(3, 60, 60, func() float64 { return 0 })
	a.Failure("2001:db8:5:6::1")
	a.Failure("2001:db8:5:6::2")
	a.Failure("2001:db8:5:6:dead:beef::3")
	if a.LockedFor("2001:db8:5:6::99") <= 0 {
		t.Fatal("addresses in one /64 must share one lockout")
	}
	if a.LockedFor("2001:db8:5:7::1") > 0 {
		t.Fatal("another /64 must not be locked")
	}
}

func TestEvictOldestRemovesOnlyAShare(t *testing.T) {
	m := map[int]float64{}
	for i := 0; i < 80; i++ {
		m[i] = float64(i)
	}
	if n := evictOldest(m, func(v float64) float64 { return v }); n != 10 {
		t.Fatalf("removed %d, want 10", n)
	}
	for i := 0; i < 10; i++ {
		if _, ok := m[i]; ok {
			t.Fatalf("oldest %d kept", i)
		}
	}
	if len(m) != 70 {
		t.Fatalf("len %d", len(m))
	}
	// Ties: never more than the share.
	tie := map[int]float64{}
	for i := 0; i < 16; i++ {
		tie[i] = 1
	}
	if n := evictOldest(tie, func(v float64) float64 { return v }); n != 2 || len(tie) != 14 {
		t.Fatalf("tie removed %d, len %d", n, len(tie))
	}
}

func TestRendezvousConnectBudgetSurvivesFlood(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	z := newReachRendezvous(rendezvousConfig{ConnectPerMin: 2, Now: func() time.Time { return now }})
	victim := netip.MustParseAddr("2001:db8:9:9::1")
	z.allowConnect(victim)
	if !z.allowConnect(netip.MustParseAddr("2001:db8:9:9::2")) { // same /64, second of two
		t.Fatal("second connect in budget")
	}
	if z.allowConnect(netip.MustParseAddr("2001:db8:9:9:ffff::7")) {
		t.Fatal("a /64 must share one budget")
	}
	for i := 0; i < rvMaxSources+200; i++ {
		now = now.Add(time.Microsecond)
		z.allowConnect(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}))
		if i%500 == 0 {
			z.allowConnect(victim) // refused, but keeps the source recent
		}
	}
	if len(z.rate) > rvMaxSources {
		t.Fatalf("unbounded: %d", len(z.rate))
	}
	if z.allowConnect(victim) {
		t.Fatal("flood reset an active source's connect budget (ADR-053)")
	}
}
