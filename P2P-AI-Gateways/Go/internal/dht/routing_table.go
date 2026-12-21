// Package dht — routing_table.go
//
// Purpose: a Kademlia k-bucket routing table (BEP-5) for the Mainline DHT. It
// keeps up to K contacts per bucket, indexed by shared-prefix length with the
// local node id, and answers "the N closest known contacts to a target" — the
// core query behind find_node / get_peers iterative lookups.
//
// Trust boundary: contacts added here come from parsed (untrusted) KRPC
// responses. The table bounds how many it keeps and never dials or trusts a
// contact; it is a local address hint cache (CWE-345). Identity/authority stays
// with the signed-advert path elsewhere.
//
// Security controls:
//   - Hard per-bucket size (K) and therefore a hard total bound of K*160
//     contacts (CWE-400/CWE-770): a flood of discovered contacts cannot grow the
//     table without bound. A full bucket keeps its existing (older, more-proven)
//     contacts rather than evicting them for an unproven newcomer — a cheap
//     eclipse-resistance measure (new nodes cannot force-evict known-good ones).
//   - Concurrency-safe (sync.RWMutex): the table is read by lookups and written
//     by response handling, so a data race (CWE-362) is prevented.
//   - A node never stores itself and never stores a duplicate id.
//
// Dependencies: Go standard library only (sort, sync).
package dht

import (
	"sort"
	"sync"
)

// K is the Kademlia bucket size (BEP-5 uses 8).
const K = 8

// RoutingTable is a thread-safe k-bucket table around a fixed local node id.
type RoutingTable struct {
	self    NodeID
	mu      sync.RWMutex
	buckets [NodeIDLen * 8][]Contact // one bucket per shared-prefix length (0..159)
}

// NewRoutingTable creates an empty table for the given local node id.
func NewRoutingTable(self NodeID) *RoutingTable {
	return &RoutingTable{self: self}
}

// Add inserts or refreshes a contact.
//
// Returns true if the contact is now present (inserted, or already known and
// moved to most-recently-seen), false if it was dropped because its bucket is
// full of other contacts (the full-bucket-keeps-old policy) or because it is the
// local node itself.
//
// Security: the self-check stops the table referencing the local node; the
// full-bucket policy bounds growth (CWE-400) and resists eviction of proven
// contacts by unproven newcomers.
func (rt *RoutingTable) Add(c Contact) bool {
	if c.ID == rt.self {
		return false
	}
	idx := rt.self.bucketIndex(c.ID)
	if idx >= len(rt.buckets) { // equal id => bucketIndex returns 160; already excluded above
		return false
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	b := rt.buckets[idx]
	for i := range b {
		if b[i].ID == c.ID {
			// Known contact: move to the end (most-recently-seen) and refresh addr.
			b = append(b[:i], b[i+1:]...)
			b = append(b, c)
			rt.buckets[idx] = b
			return true
		}
	}
	if len(b) >= K {
		// Bucket full: keep the existing (older, more-proven) contacts. BEP-5's
		// full policy is to ping the least-recently-seen and evict only if it is
		// dead; without liveness probing here we conservatively keep what we have.
		return false
	}
	rt.buckets[idx] = append(b, c)
	return true
}

// Remove drops a contact by id (e.g. after it is found dead). Safe if absent.
func (rt *RoutingTable) Remove(id NodeID) {
	idx := rt.self.bucketIndex(id)
	if idx >= len(rt.buckets) {
		return
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	b := rt.buckets[idx]
	for i := range b {
		if b[i].ID == id {
			rt.buckets[idx] = append(b[:i], b[i+1:]...)
			return
		}
	}
}

// Len returns the total number of contacts held (bounded by K*160).
func (rt *RoutingTable) Len() int {
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	n := 0
	for i := range rt.buckets {
		n += len(rt.buckets[i])
	}
	return n
}

// Closest returns up to n contacts closest to target under XOR distance.
//
// Security: n is clamped to the table size and to a sane ceiling so a caller
// (or a lookup driven by untrusted responses) cannot request an unbounded slice
// (CWE-400). The returned slice is a copy; callers cannot mutate the table.
func (rt *RoutingTable) Closest(target NodeID, n int) []Contact {
	if n <= 0 {
		return nil
	}
	if n > MaxCompactContacts {
		n = MaxCompactContacts
	}
	rt.mu.RLock()
	all := make([]Contact, 0, rt.lenLocked())
	for i := range rt.buckets {
		all = append(all, rt.buckets[i]...)
	}
	rt.mu.RUnlock()

	sort.Slice(all, func(i, j int) bool {
		return target.Closer(all[i].ID, all[j].ID)
	})
	if n > len(all) {
		n = len(all)
	}
	out := make([]Contact, n)
	copy(out, all[:n])
	return out
}

// lenLocked returns the total count assuming the caller holds at least RLock.
func (rt *RoutingTable) lenLocked() int {
	n := 0
	for i := range rt.buckets {
		n += len(rt.buckets[i])
	}
	return n
}
