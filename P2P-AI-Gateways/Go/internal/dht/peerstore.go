// Package dht — peerstore.go
//
// Purpose: a bounded, expiring store of announced peers per info-hash. When a
// node accepts a valid announce_peer it records (info_hash -> peer address);
// a later get_peers for that info-hash returns the recorded peers. This is the
// only mutable state a remote peer can cause this node to keep, so it is tightly
// bounded.
//
// Trust boundary: Put is reached only after the announce_peer token has been
// verified (token.go), so the announcing IP is confirmed; the stored port is
// still peer-asserted and treated as a hint. Get returns hints; nothing here is
// dialed or trusted for identity (CWE-345).
//
// Security controls:
//   - Hard caps: at most maxInfoHashes distinct info-hashes and maxPeersPerHash
//     peers each, so the total is bounded (CWE-400/CWE-770). When an info-hash is
//     full the oldest entry is evicted; when the table is full a new info-hash is
//     refused rather than evicting an existing one (an attacker cannot flush the
//     table by flooding fresh info-hashes).
//   - Time-to-live expiry: entries older than ttl are dropped on access, so a
//     one-shot announcement cannot linger forever.
//   - Concurrency-safe (sync.Mutex) — accessed from the UDP read loop and from
//     query handling (CWE-362).
//
// Dependencies: Go standard library only (sync, time). PeerAddr (net.IP) is
// defined in node.go; only its methods are used here, so net is not imported.
package dht

import (
	"sync"
	"time"
)

const (
	// maxInfoHashes bounds how many distinct keys the store holds (CWE-770).
	maxInfoHashes = 1024
	// maxPeersPerHash bounds peers kept per info-hash (CWE-770).
	maxPeersPerHash = 64
	// defaultPeerTTL is how long an announced peer is retained.
	defaultPeerTTL = 30 * time.Minute
)

type storedPeer struct {
	addr PeerAddr
	at   time.Time
}

// peerStore maps an info-hash to recently announced peers, bounded and expiring.
type peerStore struct {
	mu   sync.Mutex
	byIH map[NodeID][]storedPeer
	ttl  time.Duration
	now  func() time.Time // injectable clock for tests
}

// newPeerStore creates an empty store.
func newPeerStore(ttl time.Duration, now func() time.Time) *peerStore {
	if ttl <= 0 {
		ttl = defaultPeerTTL
	}
	if now == nil {
		now = time.Now
	}
	return &peerStore{byIH: make(map[NodeID][]storedPeer), ttl: ttl, now: now}
}

// Put records a peer for an info-hash.
//
// Security: enforces the per-hash and table-wide caps (CWE-400/CWE-770). A full
// table refuses a brand-new info-hash (no eviction of existing keys by a flood
// of new ones). A full per-hash list evicts its oldest entry.
func (ps *peerStore) Put(ih NodeID, addr PeerAddr) {
	if addr.IP.To4() == nil && addr.IP.To16() == nil {
		return // no usable address
	}
	ps.mu.Lock()
	defer ps.mu.Unlock()
	now := ps.now()
	list, exists := ps.byIH[ih]
	if !exists && len(ps.byIH) >= maxInfoHashes {
		// Table full and this is a new key: refuse (anti-flush, CWE-770).
		return
	}
	// Drop expired entries and any existing record of the same address.
	pruned := list[:0:0]
	for _, p := range list {
		if now.Sub(p.at) >= ps.ttl {
			continue
		}
		if p.addr.Port == addr.Port && p.addr.IP.Equal(addr.IP) {
			continue // replace with a refreshed timestamp below
		}
		pruned = append(pruned, p)
	}
	if len(pruned) >= maxPeersPerHash {
		// Per-hash full: evict the oldest (front) to make room.
		pruned = pruned[1:]
	}
	pruned = append(pruned, storedPeer{addr: addr, at: now})
	ps.byIH[ih] = pruned
}

// Get returns up to max non-expired peers for an info-hash as compact-ready
// PeerAddr values. Expired entries are pruned as a side effect.
//
// Security: max is clamped (CWE-400); the returned slice is a fresh copy so the
// caller cannot mutate stored state.
func (ps *peerStore) Get(ih NodeID, max int) []PeerAddr {
	if max <= 0 {
		return nil
	}
	if max > maxPeersPerHash {
		max = maxPeersPerHash
	}
	ps.mu.Lock()
	defer ps.mu.Unlock()
	now := ps.now()
	list := ps.byIH[ih]
	out := make([]PeerAddr, 0, len(list))
	kept := list[:0:0]
	for _, p := range list {
		if now.Sub(p.at) >= ps.ttl {
			continue
		}
		kept = append(kept, p)
		if len(out) < max {
			out = append(out, p.addr)
		}
	}
	if len(kept) == 0 {
		delete(ps.byIH, ih)
	} else {
		ps.byIH[ih] = kept
	}
	return out
}

// lenHashes returns the number of distinct info-hashes held (for tests/metrics).
func (ps *peerStore) lenHashes() int {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	return len(ps.byIH)
}
