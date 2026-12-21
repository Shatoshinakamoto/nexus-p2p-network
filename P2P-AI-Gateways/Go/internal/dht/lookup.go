// Package dht — lookup.go
//
// Purpose: the iterative Kademlia node/peer lookups of the Mainline DHT (BEP-5).
// Starting from the closest contacts known in the routing table, it queries α
// of them in parallel for the target, folds the contacts they return back into
// the candidate set, and repeats toward the target until no closer node is
// learned or a hard bound is hit. FindNodeIterative converges on the K closest
// nodes to a target id; GetPeersIterative does the same while collecting any
// peers (values) seen along the way.
//
// Trust boundary: the candidate set is grown from contacts parsed out of
// untrusted KRPC responses. Every contact is an address hint only; it is queried
// over UDP (bounded, timed) but never otherwise trusted (CWE-345). The search is
// bounded in rounds, in total queries and in candidate-set size so a hostile
// responder cannot drive it without limit.
//
// Security controls:
//   - Hard caps on rounds (maxRounds) and total queries (maxQueries) so a peer
//     that keeps returning fresh-but-useless contacts cannot cause unbounded work
//     or traffic (CWE-400/CWE-770).
//   - Candidate set bounded (candidateCap) and de-duplicated by node id and by
//     address, so a response stuffing many contacts cannot blow up memory.
//   - α-bounded concurrency (alpha in-flight queries) with a per-query timeout
//     inherited from the Server (CWE-400).
//   - Each round only advances if it learns a node strictly closer than the best
//     seen; otherwise the search terminates (progress guarantee, no livelock).
//
// Dependencies: Go standard library only (context, net, sync).
package dht

import (
	"context"
	"net"
	"sync"
)

const (
	// alpha is the Kademlia concurrency parameter: queries in flight per round.
	alpha = 3
	// maxRounds bounds iterative rounds regardless of progress (CWE-400).
	maxRounds = 20
	// maxQueries bounds total outbound queries in one lookup (CWE-770).
	maxQueries = 128
	// candidateCap bounds the candidate set size (CWE-770).
	candidateCap = 256
)

// candidate is a contact being considered in a lookup, with its state.
type candidate struct {
	c       Contact
	queried bool
	failed  bool
}

// lookupState holds the de-duplicated, distance-sorted candidate set.
type lookupState struct {
	target NodeID
	byID   map[NodeID]*candidate
	// addrSeen de-duplicates by ip:port too, so the same box under different
	// (possibly forged) ids cannot be inserted many times.
	addrSeen map[string]bool
	order    []*candidate
}

func newLookupState(target NodeID) *lookupState {
	return &lookupState{
		target:   target,
		byID:     make(map[NodeID]*candidate),
		addrSeen: make(map[string]bool),
	}
}

// addrString is the de-dup key for a contact's transport address.
func addrString(c Contact) string {
	return c.IP.String() + ":" + itoa(int(c.Port))
}

// itoa is a tiny int->string without importing strconv for one use.
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [6]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// add inserts a contact if new (by id and by address) and the set has room.
//
// Security: bounded by candidateCap (CWE-770); duplicate id or address is
// ignored so a response cannot pad the set with repeats.
func (ls *lookupState) add(c Contact) {
	if c.ID == ls.target {
		// The target id itself as a contact is fine to keep, but still bounded.
	}
	if _, ok := ls.byID[c.ID]; ok {
		return
	}
	if len(ls.byID) >= candidateCap {
		return
	}
	key := addrString(c)
	if ls.addrSeen[key] {
		return
	}
	cand := &candidate{c: c}
	ls.byID[c.ID] = cand
	ls.addrSeen[key] = true
	ls.order = append(ls.order, cand)
}

// closestUnqueried returns up to n not-yet-queried, not-failed candidates,
// nearest first.
func (ls *lookupState) closestUnqueried(n int) []*candidate {
	sortByDistance(ls.order, ls.target)
	out := make([]*candidate, 0, n)
	for _, cand := range ls.order {
		if cand.queried || cand.failed {
			continue
		}
		out = append(out, cand)
		if len(out) >= n {
			break
		}
	}
	return out
}

// closestKnown returns the n closest candidates overall (for the final result).
func (ls *lookupState) closestKnown(n int) []Contact {
	sortByDistance(ls.order, ls.target)
	out := make([]Contact, 0, n)
	for _, cand := range ls.order {
		if cand.failed {
			continue
		}
		out = append(out, cand.c)
		if len(out) >= n {
			break
		}
	}
	return out
}

// sortByDistance sorts candidates nearest-first to target (XOR distance). Uses
// an insertion sort to avoid pulling in sort for a small, mostly-sorted slice.
func sortByDistance(cs []*candidate, target NodeID) {
	for i := 1; i < len(cs); i++ {
		j := i
		for j > 0 && target.Closer(cs[j].c.ID, cs[j-1].c.ID) {
			cs[j], cs[j-1] = cs[j-1], cs[j]
			j--
		}
	}
}

// FindNodeIterative runs an iterative find_node lookup and returns up to K
// contacts closest to target that it could reach/learn.
//
// Security: bounded in rounds, total queries and candidate-set size
// (CWE-400/CWE-770); every query is address-verified and timed by the Server.
func (s *Server) FindNodeIterative(ctx context.Context, target NodeID) []Contact {
	peers, nodes := s.iterate(ctx, target, false)
	_ = peers
	return nodes
}

// GetPeersIterative runs an iterative get_peers lookup, returning any peers
// found and the K closest nodes seen. The same bounds apply.
func (s *Server) GetPeersIterative(ctx context.Context, infoHash NodeID) ([]PeerAddr, []Contact) {
	return s.iterate(ctx, infoHash, true)
}

// iterate is the shared iterative engine. When getPeers is true it issues
// get_peers (collecting values); otherwise find_node.
func (s *Server) iterate(ctx context.Context, target NodeID, getPeers bool) ([]PeerAddr, []Contact) {
	ls := newLookupState(target)
	for _, c := range s.rt.Closest(target, K) {
		ls.add(c)
	}

	var (
		peers    []PeerAddr
		peerSeen = make(map[string]bool)
		totalQ   int
		bestDist NodeID
		haveBest bool
	)

	addPeers := func(ps []PeerAddr) {
		for _, p := range ps {
			key := p.IP.String() + ":" + itoa(int(p.Port))
			if peerSeen[key] {
				continue
			}
			peerSeen[key] = true
			peers = append(peers, p)
		}
	}

	for round := 0; round < maxRounds; round++ {
		if ctx.Err() != nil {
			break
		}
		batch := ls.closestUnqueried(alpha)
		if len(batch) == 0 {
			break // converged: nothing left to query
		}
		if totalQ >= maxQueries {
			break
		}

		type result struct {
			cand  *candidate
			nodes []Contact
			peers []PeerAddr
			ok    bool
		}
		results := make(chan result, len(batch))
		var wg sync.WaitGroup
		for _, cand := range batch {
			cand.queried = true
			totalQ++
			wg.Add(1)
			go func(cd *candidate) {
				defer wg.Done()
				addr := contactUDPAddr(cd.c)
				if addr == nil {
					results <- result{cand: cd, ok: false}
					return
				}
				if getPeers {
					gp, err := s.GetPeers(ctx, addr, target)
					if err != nil {
						results <- result{cand: cd, ok: false}
						return
					}
					results <- result{cand: cd, nodes: gp.Nodes, peers: gp.Peers, ok: true}
					return
				}
				nodes, err := s.FindNode(ctx, addr, target)
				if err != nil {
					results <- result{cand: cd, ok: false}
					return
				}
				results <- result{cand: cd, nodes: nodes, ok: true}
			}(cand)
		}
		wg.Wait()
		close(results)

		improved := false
		for r := range results {
			if !r.ok {
				r.cand.failed = true
				continue
			}
			if len(r.peers) > 0 {
				addPeers(r.peers)
			}
			for _, c := range r.nodes {
				ls.add(c)
				d := target.Xor(c.ID)
				if !haveBest || isCloser(d, bestDist) {
					bestDist = d
					haveBest = true
					improved = true
				}
			}
		}
		// Terminate when a full round brings nothing strictly closer, so a peer
		// returning churn of equally-distant contacts cannot spin the search.
		if !improved {
			// Still allow draining remaining closest-unqueried in later rounds
			// only if they are closer than what we've queried; closestUnqueried
			// already orders by distance, so if the nearest unqueried is not
			// closer than bestDist we are done.
			next := ls.closestUnqueried(1)
			if len(next) == 0 {
				break
			}
			if haveBest && !isCloser(target.Xor(next[0].c.ID), bestDist) {
				break
			}
		}
	}

	return peers, ls.closestKnown(K)
}

// isCloser reports whether XOR distance a < b (big-endian unsigned).
func isCloser(a, b NodeID) bool {
	for i := 0; i < NodeIDLen; i++ {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}

// contactUDPAddr builds a *net.UDPAddr from a contact, or nil if the address is
// not a usable IPv4 (fail-closed; this module is IPv4 compact-form only).
func contactUDPAddr(c Contact) *net.UDPAddr {
	ip4 := c.IP.To4()
	if ip4 == nil {
		return nil
	}
	return &net.UDPAddr{IP: ip4, Port: int(c.Port)}
}
