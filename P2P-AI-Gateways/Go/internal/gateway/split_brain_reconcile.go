package gateway

// File: internal/gateway/split_brain_reconcile.go
//
// Purpose and place in the project:
//
//	Split-brain recovery for the decentralized ↔ centralized discovery boundary (roadmap P06 / E12
//	"Split-Brain-Recovery" / "Split-Brain-Reconcile"). When the mesh (decentralized) and the central
//	directory run as separate partitions for a while — a network split, or a gateway reachable on one
//	side only — each accumulates its own view of who is in the network. When the partition heals the
//	two views must be merged back into ONE consistent view. The audit found no such code at all
//	(both items MISSING): there was no way to detect that the two views had diverged, let alone
//	reconcile them.
//
//	This file adds a deterministic, fail-closed reconcile. It takes the two views as lists of already-
//	admitted discovery records (each keyed by a gateway/peer id, carrying the advertiser's public key,
//	a monotonic sequence number and a content hash) and produces one merged authoritative view plus an
//	explicit list of conflicts a split created that it will NOT silently guess at.
//
// Inputs, outputs and trust boundaries:
//   - Inputs: two []ReconcileRecord (mesh view, central view). Each record is assumed ALREADY
//     signature-verified by the discovery-advert layer (discovery_advertise.go) and/or the mutual
//     opt-in handshake before it reaches here — this function resolves DIVERGENCE between views, it
//     does not re-authenticate. Records are otherwise untrusted structured data (bounded + validated).
//   - now_unix: caller-supplied current time, so staleness is deterministic (no hidden clock read).
//   - Output: a ReconcileResult with the merged view (deterministically sorted), the conflicts, and
//     counts. No network, no disk — a pure function, trivial to test and reason about.
//
// Security controls it implements (with references):
//   - CWE-345 (insufficient verification of data authenticity): a record whose public key DIFFERS
//     between the two views for the SAME id is treated as an identity conflict (possible impersonation
//     across the split), kept out of the merged view and reported — never silently merged.
//   - "Deny by default" / fail-closed: divergent records of the SAME version (same id+key+seq but
//     different content) are a genuine split the data cannot resolve; they are excluded from the
//     authoritative merge and listed as conflicts for an operator, rather than guessed. NIST AC-3.
//   - CWE-20 (input validation): every record field is bounded and charset-checked; an invalid record
//     is dropped (counted), never merged.
//   - CWE-400 / CWE-770 (resource exhaustion): each view and the record fields are capacity-bounded.
//   - CWE-190 (integer handling): sequence numbers are int64 and only compared, never arithmetic'd.
//   - CWE-200 / CWE-532 (info exposure): conflict reasons are fixed enums; no record content, address
//     or secret is echoed.
//   - Determinism (reproducible recovery): identical inputs always yield identical output (stable sort
//     by id), so two gateways reconciling the same views reach the same merged view.
//
// Dependencies and why they were chosen:
//   - sort, strings: Go standard library only. No third-party dependency. The records are plain data
//     the discovery layer already builds; this file adds only the set algebra over them.

import (
	"sort"
	"strings"
)

// Reconcile bounds. Small fixed limits (CWE-400/770, CWE-20).
const (
	// reconcileMaxView is the most records accepted per view; a larger view is a misuse/attack and is
	// refused rather than processed.
	reconcileMaxView = 100_000
	// reconcileMaxIDLen / reconcileMaxHashHex bound the id and content-hash fields (CWE-20).
	reconcileMaxIDLen   = 256
	reconcileMaxHashHex = 128
	// reconcilePubkeyHexLen is the expected Ed25519 public-key hex length when a key is present.
	reconcilePubkeyHexLen = 64
)

// ReconcileSide names which view a record or a decision came from.
type ReconcileSide string

const (
	// SideMesh is the decentralized / mesh view.
	SideMesh ReconcileSide = "mesh"
	// SideCentral is the centralized directory view.
	SideCentral ReconcileSide = "central"
	// SideBoth marks a record both views agreed on.
	SideBoth ReconcileSide = "both"
)

// ReconcileRecord is one discovery entry in a view. It is the already-admitted projection of a signed
// advertisement: the gateway/peer id, the advertiser's Ed25519 public key (lowercase hex, may be empty
// if the view does not carry keys), a monotonic sequence number (higher = newer; the advert's seq) and
// a hash of the advertised content (addresses, models, reach). Reconcile compares versions and content
// by these fields; it does not interpret the content itself.
type ReconcileRecord struct {
	ID             string `json:"id"`
	PubkeyHex      string `json:"pubkey_hex,omitempty"`
	Seq            int64  `json:"seq"`
	UpdatedAtUnix  int64  `json:"updated_at_unix"`
	ContentHashHex string `json:"content_hash_hex"`
}

// ReconcileConflictReason is a fixed enum (no free text leaks record content, CWE-200/532).
type ReconcileConflictReason string

const (
	// ReasonKeyMismatch: the same id advertises a DIFFERENT public key on each side (CWE-345).
	ReasonKeyMismatch ReconcileConflictReason = "public_key_mismatch"
	// ReasonSameSeqDifferentContent: same id+key+seq but a different content hash — a true split the
	// data cannot resolve without an operator (fail-closed).
	ReasonSameSeqDifferentContent ReconcileConflictReason = "same_seq_different_content"
)

// ReconcileConflict names an id that could not be merged, with the reason and the two sides' versions
// (for an operator log). No content/address is included.
type ReconcileConflict struct {
	ID            string                  `json:"id"`
	Reason        ReconcileConflictReason `json:"reason"`
	MeshSeq       int64                   `json:"mesh_seq"`
	CentralSeq    int64                   `json:"central_seq"`
	MeshPubkey    string                  `json:"mesh_pubkey_hex,omitempty"`
	CentralPubkey string                  `json:"central_pubkey_hex,omitempty"`
}

// ReconcileStats are counts for observability.
type ReconcileStats struct {
	MeshOnly          int `json:"mesh_only"`           // id present only in the mesh view
	CentralOnly       int `json:"central_only"`        // id present only in the central view
	AgreedSameVersion int `json:"agreed_same_version"` // same id+key+seq+content on both sides
	HealedByNewerSeq  int `json:"healed_by_newer_seq"` // both sides had it; the higher seq won
	Conflicts         int `json:"conflicts"`           // unresolved (see Conflicts)
	Dropped           int `json:"dropped"`             // records dropped as malformed
}

// ReconcileResult is the merged authoritative view plus conflicts and stats.
type ReconcileResult struct {
	Merged    []ReconcileRecord   `json:"merged"`
	Conflicts []ReconcileConflict `json:"conflicts"`
	Stats     ReconcileStats      `json:"stats"`
}

// reconcileValidID reports whether an id is a bounded printable-ASCII token (no control chars, CWE-20).
func reconcileValidID(id string) bool {
	if id == "" || len(id) > reconcileMaxIDLen {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

// reconcileValidRecord validates a record's fields before it may enter the merge (CWE-20). An invalid
// record is dropped, never merged — a malformed entry from one side cannot corrupt the merged view.
func reconcileValidRecord(r ReconcileRecord) bool {
	if !reconcileValidID(r.ID) {
		return false
	}
	if r.Seq < 0 || r.UpdatedAtUnix < 0 {
		return false
	}
	if r.ContentHashHex == "" || len(r.ContentHashHex) > reconcileMaxHashHex || !reconcileIsLowerHex(r.ContentHashHex, len(r.ContentHashHex)) {
		return false
	}
	if r.PubkeyHex != "" && !reconcileIsLowerHex(r.PubkeyHex, reconcilePubkeyHexLen) {
		return false
	}
	return true
}

// reconcileIsLowerHex reports whether s is exactly n lowercase-hex characters. A local helper (its own
// name) so this file stays independent of other gateway files and their merge order; a single linear
// scan with no regex engine (no ReDoS surface, CWE-1333).
func reconcileIsLowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// dedupeLatestPerID collapses a single view to at most one record per id, keeping the highest seq (and,
// on an exact seq tie, the lexicographically smaller content hash so the choice is deterministic). This
// makes the per-view input well-formed before the cross-view merge, and drops malformed records.
func dedupeLatestPerID(view []ReconcileRecord, dropped *int) map[string]ReconcileRecord {
	out := make(map[string]ReconcileRecord, len(view))
	for _, r := range view {
		if !reconcileValidRecord(r) {
			*dropped++
			continue
		}
		cur, ok := out[r.ID]
		if !ok || r.Seq > cur.Seq || (r.Seq == cur.Seq && r.ContentHashHex < cur.ContentHashHex) {
			out[r.ID] = r
		}
	}
	return out
}

// Reconcile merges the mesh and central discovery views into one authoritative view, healing a split
// deterministically and reporting conflicts it will not silently guess.
//
// Parameters:
//   - mesh, central: the two views (each ≤ reconcileMaxView records; a larger view yields an empty
//     result so the caller fails closed).
//
// Rules (per id, after de-duping each view to its latest record):
//   - present on one side only  -> included in the merged view (union of disjoint entries).
//   - present on both, SAME public key:
//   - higher seq wins (the healed, newer advertisement);
//   - equal seq, SAME content hash -> agreed, kept once;
//   - equal seq, DIFFERENT content hash -> CONFLICT (same version, divergent content), excluded.
//   - present on both, DIFFERENT public key -> CONFLICT (identity mismatch / possible impersonation
//     across the split), excluded. Deny by default (CWE-345, NIST AC-3).
//
// Returns a ReconcileResult; the merged slice is stably sorted by id so identical inputs always give
// identical output (reproducible recovery). Never panics; never performs I/O.
func Reconcile(mesh, central []ReconcileRecord) ReconcileResult {
	var res ReconcileResult
	// SECURITY: refuse an oversized view rather than processing it (CWE-400/770). Fail closed: empty.
	if len(mesh) > reconcileMaxView || len(central) > reconcileMaxView {
		return res
	}

	dropped := 0
	m := dedupeLatestPerID(mesh, &dropped)
	c := dedupeLatestPerID(central, &dropped)
	res.Stats.Dropped = dropped

	// Walk the union of ids. Collect into slices, then sort for deterministic output.
	seen := make(map[string]struct{}, len(m)+len(c))
	ids := make([]string, 0, len(m)+len(c))
	for id := range m {
		if _, ok := seen[id]; !ok {
			seen[id] = struct{}{}
			ids = append(ids, id)
		}
	}
	for id := range c {
		if _, ok := seen[id]; !ok {
			seen[id] = struct{}{}
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)

	for _, id := range ids {
		mr, inM := m[id]
		cr, inC := c[id]
		switch {
		case inM && !inC:
			res.Stats.MeshOnly++
			res.Merged = append(res.Merged, mr)
		case inC && !inM:
			res.Stats.CentralOnly++
			res.Merged = append(res.Merged, cr)
		default: // present on both
			// SECURITY: a key change for the same id across the split is an identity conflict, not a
			// content update — never merge it (CWE-345). Compare case-insensitively (keys are hex).
			if !strings.EqualFold(mr.PubkeyHex, cr.PubkeyHex) {
				res.Conflicts = append(res.Conflicts, ReconcileConflict{
					ID: id, Reason: ReasonKeyMismatch,
					MeshSeq: mr.Seq, CentralSeq: cr.Seq,
					MeshPubkey: mr.PubkeyHex, CentralPubkey: cr.PubkeyHex,
				})
				res.Stats.Conflicts++
				continue
			}
			switch {
			case mr.Seq > cr.Seq:
				res.Stats.HealedByNewerSeq++
				res.Merged = append(res.Merged, mr)
			case cr.Seq > mr.Seq:
				res.Stats.HealedByNewerSeq++
				res.Merged = append(res.Merged, cr)
			default: // equal seq
				if mr.ContentHashHex == cr.ContentHashHex {
					res.Stats.AgreedSameVersion++
					res.Merged = append(res.Merged, mr)
				} else {
					// Same version, different content: a true split the data cannot resolve. Fail
					// closed — exclude and report (NIST AC-3).
					res.Conflicts = append(res.Conflicts, ReconcileConflict{
						ID: id, Reason: ReasonSameSeqDifferentContent,
						MeshSeq: mr.Seq, CentralSeq: cr.Seq,
						MeshPubkey: mr.PubkeyHex, CentralPubkey: cr.PubkeyHex,
					})
					res.Stats.Conflicts++
				}
			}
		}
	}
	return res
}

// SideOf reports which view(s) an id in the merged result came from, for an operator view. It is a
// convenience over the two input views and makes no trust decision.
func SideOf(id string, mesh, central []ReconcileRecord) ReconcileSide {
	inM, inC := false, false
	for _, r := range mesh {
		if r.ID == id {
			inM = true
			break
		}
	}
	for _, r := range central {
		if r.ID == id {
			inC = true
			break
		}
	}
	switch {
	case inM && inC:
		return SideBoth
	case inM:
		return SideMesh
	default:
		return SideCentral
	}
}
