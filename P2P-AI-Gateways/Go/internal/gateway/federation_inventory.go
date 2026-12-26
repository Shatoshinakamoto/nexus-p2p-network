package gateway

// federation_inventory.go — NR-11 wiring, step 1: L1 inventory digests on the federation link (brainstorm/07 L1,
// internal/syncfabric). Opt-in on both sides: GATEWAY_FABRIC_INVENTORY_SYNC=on (default off).
//
// Problem: a member sends its whole capacity record (up to 256 models with digests and node counts, plus shard
// adverts) on every heartbeat, although it rarely changes. With inventory sync the member sends the full inventory
// only when it changed; otherwise only a 32-byte digest.
//
// Protocol (negotiated like trace_v1 and shards_v1):
//  1. A hub with the setting on adds "inventory_v1" to its hello features.
//  2. A member with the setting on, joined to such a hub, adds "inventory_root" to every capacity record: the
//     syncfabric Merkle root over its inventory entries ("model/<name>" and "shard/<tier>/<pool>/<class>", each valued
//     by SHA-256 of the entry's canonical JSON).
//  3. The hub recomputes the root from the models and shards it received and refuses a record whose root does not
//     match (400). When it accepts, its heartbeat answer echoes "inventory_root".
//  4. While the member's current root equals the root the hub last echoed, the member leaves "models" and "shards"
//     out and sends "models_unchanged": true. The hub fills them from the inventory it accepted with that root. If
//     the hub has no inventory with that root (hub restart, new session), it answers 409 "inventory_resync" and the
//     member sends the full record at once.
//
// Why the root alone and not the 256-bucket exchange: a member's inventory is capped at 256 models, so one full
// resend on change costs less than a bucket round trip. The bucket digests (syncfabric.Digest.Diff) are kept for
// the larger inventories of later steps (gateway <-> master, shard boards).
//
// Security controls:
//   - Integrity (CWE-345, NIST SI-7): the hub never trusts the member's root; it recomputes it from the data and only
//     reuses data it validated itself earlier in the SAME session. The link is already authenticated (Ed25519
//     challenge, session token, TLS 1.2+), so the digest needs no separate signature.
//   - Input validation (CWE-20): inventory_root must be 64 lower-case hex characters, models_unchanged must be the
//     boolean true and comes without models or shards; anything else refuses the record. The fields are removed
//     before parseHubCapacity, which keeps its strict allow-list unchanged.
//   - Fail closed: unknown root -> 409 and a full resend; the hub never keeps a stale inventory under a new root.
//   - Bounded state (CWE-770): one stored inventory per live link, at most the heartbeat body bound, dropped with
//     the link.
//   - Off by default; an older hub never receives the fields (it would refuse them as unknown).
// Dependencies: standard library and internal/syncfabric (stdlib only).

import (
	"encoding/json"
	"slices"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/federation"
)

// fedInventoryFeature is the hello answer feature of a hub that takes inventory digests.
const fedInventoryFeature = federation.InventoryFeature

var invRootRe = federation.InvRootRe

// memberInventory is the member's side of the exchange (guarded by fedMember.mu).
type memberInventory struct {
	hubOn bool   // the hub announced inventory_v1 in this session
	acked string // the root the hub last echoed in this session ("" = send the full record)
	// counters for the member's admin status
	full, unchanged, resyncs int64
}

// hubInventory is what the hub keeps per link (guarded by fedHub.mu).
type hubInventory struct {
	root            string
	models, shards  any // the raw, validated fields of the record accepted with root
	full, unchanged int64
}

// inventoryRoot computes the Merkle root over a record's models and shards (forwarded to internal/federation).
var inventoryRoot = federation.InventoryRoot

// ---- member side ----

// noteInventoryHello records whether the hub takes inventory digests; a new session starts with nothing acked.
// Caller holds m.mu.
func (m *fedMember) noteInventoryHello(features []string) {
	m.inv.hubOn = m.g.Cfg.Fabric.inventorySyncOn() && slices.Contains(features, fedInventoryFeature)
	m.inv.acked = ""
}

// inventoryWire returns the record to send for rec (rec itself is kept unchanged for the admin status) and the root
// it carries ("" when inventory sync is not in use).
func (m *fedMember) inventoryWire(rec Map) (Map, string) {
	m.mu.Lock()
	on, acked := m.inv.hubOn, m.inv.acked
	m.mu.Unlock()
	if !on {
		return rec, ""
	}
	root, ok := inventoryRoot(rec["models"], rec["shards"])
	if !ok {
		return rec, "" // fail safe: the plain full record
	}
	wire := make(Map, len(rec)+2)
	for k, v := range rec {
		wire[k] = v
	}
	wire["inventory_root"] = root
	if root == acked {
		delete(wire, "models")
		delete(wire, "shards")
		wire["models_unchanged"] = true
	}
	m.mu.Lock()
	if root == acked {
		m.inv.unchanged++
	} else {
		m.inv.full++
	}
	m.mu.Unlock()
	return wire, root
}

// inventoryAnswer reads the hub's echo from a 200 heartbeat answer.
func (m *fedMember) inventoryAnswer(data []byte, sent string) {
	if sent == "" {
		return
	}
	var a struct {
		Root string `json:"inventory_root"`
	}
	if json.Unmarshal(data, &a) != nil || a.Root != sent {
		return
	}
	m.mu.Lock()
	m.inv.acked = sent
	m.mu.Unlock()
}

// inventoryResync reports whether a 409 answer asks for the full record, and forgets the acked root if so.
func (m *fedMember) inventoryResync(st int, data []byte) bool {
	if st != 409 {
		return false
	}
	var a struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if json.Unmarshal(data, &a) != nil || a.Error.Code != "inventory_resync" {
		return false
	}
	m.mu.Lock()
	m.inv.acked = ""
	m.inv.resyncs++
	m.mu.Unlock()
	return true
}

// inventoryStatus is the member's admin view of the exchange (nil when not in use).
func (m *fedMember) inventoryStatusLocked() Map {
	if !m.inv.hubOn {
		return nil
	}
	return Map{"acked": m.inv.acked != "", "full_records": m.inv.full, "unchanged_records": m.inv.unchanged,
		"resyncs": m.inv.resyncs}
}

// ---- hub side ----

// hubInventoryFeatures adds inventory_v1 when this hub has the setting on.
func (h *fedHub) hubInventoryFeatures(features []string) []string {
	if h.g.Cfg.Fabric.inventorySyncOn() {
		features = append(features, fedInventoryFeature)
	}
	return features
}

// inventoryExpand takes the inventory fields out of a heartbeat body and, for an unchanged record, puts back the
// models and shards accepted earlier with the same root. It returns the root to verify after parsing ("" when the
// record carries none).
func (h *fedHub) inventoryExpand(l *hubLink, b Map) (string, *apiErr) {
	c, ok := b["capacity"].(Map)
	if !ok || !h.g.Cfg.Fabric.inventorySyncOn() {
		return "", nil // parseHubCapacity refuses unknown fields when the hub has the feature off
	}
	rv, has := c["inventory_root"]
	if !has {
		if _, u := c["models_unchanged"]; u {
			return "", newErr(400, "invalid capacity record", "invalid_request")
		}
		return "", nil
	}
	root, _ := rv.(string)
	if !invRootRe.MatchString(root) { // SECURITY: strict format (CWE-20)
		return "", newErr(400, "invalid capacity record", "invalid_request")
	}
	delete(c, "inventory_root")
	u, unchanged := c["models_unchanged"]
	if !unchanged {
		return root, nil
	}
	_, hasM := c["models"]
	_, hasS := c["shards"]
	if u != true || hasM || hasS {
		return "", newErr(400, "invalid capacity record", "invalid_request")
	}
	delete(c, "models_unchanged")
	h.mu.Lock()
	inv := l.inv
	if inv == nil || inv.root != root {
		h.mu.Unlock()
		// SECURITY: fail closed; nothing stale is reused under a root the hub did not compute (CWE-345).
		return "", newErr(409, "the hub has no inventory with this digest; send the full record", "inventory_resync")
	}
	c["models"] = inv.models
	if inv.shards != nil {
		c["shards"] = inv.shards
	}
	h.mu.Unlock()
	return "", nil // already verified when it was stored; the answer echoes it (inventoryCommit)
}

// inventoryCommit verifies a full record's root against its data and stores it, or counts an unchanged record.
// sent is inventoryExpand's result; reused is the root of an unchanged record (or "").
func (h *fedHub) inventoryCommit(l *hubLink, b Map, sent, reused string) (string, *apiErr) {
	switch {
	case reused != "":
		h.mu.Lock()
		if l.inv != nil {
			l.inv.unchanged++
		}
		h.mu.Unlock()
		return reused, nil
	case sent == "":
		return "", nil
	}
	c := b["capacity"].(Map)
	root, ok := inventoryRoot(c["models"], c["shards"])
	if !ok || root != sent {
		// SECURITY: the member's digest must describe exactly the data it sent (CWE-345, NIST SI-7).
		return "", newErr(400, "invalid capacity record", "invalid_request")
	}
	h.mu.Lock()
	full := int64(1)
	unch := int64(0)
	if l.inv != nil {
		full, unch = l.inv.full+1, l.inv.unchanged
	}
	l.inv = &hubInventory{root: root, models: c["models"], shards: c["shards"], full: full, unchanged: unch}
	h.mu.Unlock()
	return root, nil
}

// inventoryView is the per-member admin view (caller holds h.mu).
func (l *hubLink) inventoryViewLocked() Map {
	if l.inv == nil {
		return nil
	}
	return Map{"root": l.inv.root, "full_records": l.inv.full, "unchanged_records": l.inv.unchanged}
}

// unchangedRoot peeks whether a heartbeat body is an unchanged-inventory record and returns its root.
func unchangedRoot(b Map) string {
	c, _ := b["capacity"].(Map)
	if c == nil || c["models_unchanged"] != true {
		return ""
	}
	r, _ := c["inventory_root"].(string)
	if !invRootRe.MatchString(r) {
		return ""
	}
	return r
}
