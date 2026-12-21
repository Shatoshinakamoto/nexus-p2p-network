// Package dht — token_peerstore_test.go
//
// Unit tests for the announce-token (IP binding, rotation, constant-time
// verify) and the bounded/expiring peer store.
package dht

import (
	"net"
	"testing"
	"time"
)

func TestTokenBindsToIP(t *testing.T) {
	tm, err := newTokenManager(time.Hour, time.Now)
	if err != nil {
		t.Fatalf("newTokenManager: %v", err)
	}
	ip1 := net.IPv4(1, 2, 3, 4)
	ip2 := net.IPv4(5, 6, 7, 8)
	tok := tm.Issue(ip1)
	if len(tok) != tokenLen {
		t.Fatalf("token len %d, want %d", len(tok), tokenLen)
	}
	if !tm.Verify(ip1, tok) {
		t.Fatal("token should verify for the issuing IP")
	}
	// SECURITY: a token for ip1 must not verify for ip2 (CWE-345).
	if tm.Verify(ip2, tok) {
		t.Fatal("token must NOT verify for a different IP")
	}
	// IPv4 and its v4-in-v6 form key identically.
	if !tm.Verify(net.ParseIP("::ffff:1.2.3.4"), tok) {
		t.Fatal("v4-mapped form should verify identically")
	}
}

func TestTokenRejectsForgeryAndBadLength(t *testing.T) {
	tm, _ := newTokenManager(time.Hour, time.Now)
	ip := net.IPv4(9, 9, 9, 9)
	if tm.Verify(ip, nil) {
		t.Fatal("nil token must fail")
	}
	if tm.Verify(ip, []byte("short")) {
		t.Fatal("wrong-length token must fail")
	}
	forged := make([]byte, tokenLen) // all zeros
	if tm.Verify(ip, forged) {
		t.Fatal("forged token must fail")
	}
	if tm.Verify(nil, tm.Issue(ip)) {
		t.Fatal("nil IP must fail verification")
	}
}

func TestTokenRotationKeepsPreviousValid(t *testing.T) {
	// Drive a synthetic clock across one rotation; a token from before the
	// rotation must still verify (previous secret kept one interval), but after
	// two rotations it must fail.
	now := time.Unix(1_700_000_000, 0)
	clock := func() time.Time { return now }
	tm, _ := newTokenManager(time.Minute, clock)
	ip := net.IPv4(2, 2, 2, 2)
	tok := tm.Issue(ip)

	now = now.Add(70 * time.Second) // one rotation elapsed
	if !tm.Verify(ip, tok) {
		t.Fatal("token should still verify one rotation later (previous secret)")
	}

	now = now.Add(70 * time.Second) // second rotation; issue to force rotate
	_ = tm.Issue(ip)                // triggers maybeRotate so previous advances
	now = now.Add(70 * time.Second)
	_ = tm.Issue(ip)
	if tm.Verify(ip, tok) {
		t.Fatal("token must fail after two rotations")
	}
}

func TestPeerStoreBoundsAndExpiry(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	clock := func() time.Time { return now }
	ps := newPeerStore(time.Minute, clock)

	var ih NodeID
	ih[0] = 0x01

	// Fill beyond the per-hash cap; the store must keep at most maxPeersPerHash.
	for i := 0; i < maxPeersPerHash+20; i++ {
		ps.Put(ih, PeerAddr{IP: net.IPv4(10, 0, byte(i/256), byte(i%256)), Port: uint16(1000 + i)})
	}
	got := ps.Get(ih, maxPeersPerHash+100)
	if len(got) > maxPeersPerHash {
		t.Fatalf("per-hash cap breached: %d > %d", len(got), maxPeersPerHash)
	}

	// Expiry: advance past TTL, entries drop.
	now = now.Add(2 * time.Minute)
	if got := ps.Get(ih, 10); len(got) != 0 {
		t.Fatalf("expected all entries expired, got %d", len(got))
	}
}

func TestPeerStoreRefusesNewHashWhenFull(t *testing.T) {
	// SECURITY (CWE-770): a flood of fresh info-hashes cannot grow the table past
	// maxInfoHashes nor evict existing keys.
	ps := newPeerStore(time.Hour, time.Now)
	for i := 0; i < maxInfoHashes; i++ {
		var ih NodeID
		ih[0] = byte(i / 256)
		ih[1] = byte(i % 256)
		ps.Put(ih, PeerAddr{IP: net.IPv4(10, 0, 0, 1), Port: 6881})
	}
	if ps.lenHashes() != maxInfoHashes {
		t.Fatalf("expected %d hashes, got %d", maxInfoHashes, ps.lenHashes())
	}
	// One more distinct hash must be refused.
	var extra NodeID
	extra[0] = 0xFF
	extra[19] = 0xFF
	ps.Put(extra, PeerAddr{IP: net.IPv4(10, 0, 0, 2), Port: 6882})
	if ps.lenHashes() != maxInfoHashes {
		t.Fatalf("table grew past cap to %d", ps.lenHashes())
	}
	if got := ps.Get(extra, 10); len(got) != 0 {
		t.Fatal("new hash should have been refused (anti-flush)")
	}
}
