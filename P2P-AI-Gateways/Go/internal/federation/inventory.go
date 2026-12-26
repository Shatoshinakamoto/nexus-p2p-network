package federation

// inventory.go -- NR-11 step 1: pure Merkle inventory root over federation capacity models and
// shard adverts (moved from package gateway federation_inventory.go by ADR-051 R-3, PRC-F-28d,
// 2026-12-26; no behaviour change).
//
// Security controls:
//   - Integrity (CWE-345, NIST SI-7): canonical sorted-key JSON per entry hashed with SHA-256 into
//     syncfabric.DigestOf; duplicate keys refused.
//   - Input validation (CWE-20): InvRootRe accepts exactly 64 lowercase hex characters.
//
// Dependencies: standard library and internal/syncfabric (stdlib only).

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/syncfabric"
)

// InventoryFeature is the hello answer feature of a hub that takes inventory digests.
const InventoryFeature = "inventory_v1"

// InvRootRe validates a hex-encoded SHA-256 inventory Merkle root.
var InvRootRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// InventoryRoot computes the Merkle root over a record's models and shards using canonical JSON
// encoding per entry. Duplicate keys or unmarshalable inputs return ("", false).
func InventoryRoot(models, shards any) (string, bool) {
	entries := map[string][32]byte{}
	add := func(list any, key func(map[string]any) string) bool {
		if list == nil {
			return true
		}
		raw, err := json.Marshal(list)
		if err != nil {
			return false
		}
		var items []map[string]any
		if json.Unmarshal(raw, &items) != nil {
			return false
		}
		for _, it := range items {
			b, err := json.Marshal(it)
			if err != nil {
				return false
			}
			k := key(it)
			if _, dup := entries[k]; dup {
				return false
			}
			entries[k] = sha256.Sum256(b)
		}
		return true
	}
	str := func(m map[string]any, k string) string { s, _ := m[k].(string); return s }
	if !add(models, func(m map[string]any) string { return "model/" + str(m, "name") }) ||
		!add(shards, func(m map[string]any) string {
			return "shard/" + str(m, "tier") + "/" + str(m, "pool") + "/" + str(m, "trust_class")
		}) {
		return "", false
	}
	d := syncfabric.DigestOf(entries)
	return hex.EncodeToString(d.Root[:]), true
}
