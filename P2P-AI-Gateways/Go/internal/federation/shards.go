package federation

// shards.go -- NR-6 part 2: pure automatic-cluster shard summary parsing, views, and hub-side
// ordering rank (moved from package gateway federation_shards.go and federation_hub_shard_route.go
// by ADR-051 R-3, PRC-F-28d, 2026-12-26; no behaviour change).
//
// Security controls:
//   - Aggregates only: no node names, ids, addresses or shard member lists leave a member network
//     (data minimisation, NIST AC-21, SC-7; CWE-200).
//   - Strict allow-list validation on untrusted member records (CWE-20, CWE-770): exactly six keys
//     per entry, known pools and trust classes, bounded tier pattern, whole counts in range,
//     members+free <= shards*MaxShardSize, no duplicate families, at most MaxShardFamilies entries.
//   - Ordering hint only (NIST AC-4, AC-6): never raises trust or alters quotas.
//
// Dependencies: standard library only.

import "regexp"

const (
	// ShardsFeature is the hello answer feature of a hub that takes the "shards" capacity field.
	ShardsFeature = "shards_v1"
	// MaxShardFamilies caps the entries of one record (tiers x 5 pools x 2 classes is far below this).
	MaxShardFamilies = 64
	// MaxShardsCap and MaxShardSize are the largest GATEWAY_CLUSTER_MAX_SHARDS and CLUSTER_SIZE_*
	// values used to bound a member's reported counts.
	MaxShardsCap = 1024
	MaxShardSize = 256
)

// ShardTierRe is the tier-name pattern (the same shape as GATEWAY_CLUSTERS names).
var ShardTierRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

// ShardAdvert is one shard family as a member reports it.
type ShardAdvert struct {
	Tier, Pool, Trust     string
	Shards, Members, Free int
}

// View formats one shard advert for the capacity record and admin views.
func (s ShardAdvert) View() map[string]any {
	return map[string]any{
		"tier":        s.Tier,
		"pool":        s.Pool,
		"trust_class": s.Trust,
		"shards":      s.Shards,
		"members":     s.Members,
		"free":        s.Free,
	}
}

type shardFamilyKey struct{ tier, pool, trust string }

// ParseShardAdverts validates the optional "shards" field of a capacity record.
func ParseShardAdverts(v any) ([]ShardAdvert, bool) {
	list, ok := v.([]any)
	if !ok || len(list) > MaxShardFamilies {
		return nil, false
	}
	pools := map[string]bool{"ollama": true, "nexus": true, "mixed": true, "tools": true, "any": true}
	whole := func(x any, hi float64) (int, bool) {
		f, ok := x.(float64)
		return int(f), ok && f >= 0 && f <= hi && f == float64(int(f))
	}
	seen := map[shardFamilyKey]bool{}
	out := make([]ShardAdvert, 0, len(list))
	for _, x := range list {
		e, ok := x.(map[string]any)
		if !ok || len(e) != 6 {
			return nil, false
		}
		tier, _ := e["tier"].(string)
		pool, _ := e["pool"].(string)
		trust, _ := e["trust_class"].(string)
		if !ShardTierRe.MatchString(tier) || !pools[pool] || (trust != "public" && trust != "private") {
			return nil, false
		}
		k := shardFamilyKey{tier, pool, trust}
		if seen[k] {
			return nil, false
		}
		seen[k] = true
		sh, ok1 := whole(e["shards"], MaxShardsCap)
		mem, ok2 := whole(e["members"], float64(MaxShardsCap*MaxShardSize))
		free, ok3 := whole(e["free"], float64(MaxShardsCap*MaxShardSize))
		if !ok1 || !ok2 || !ok3 || sh < 1 || mem+free > sh*MaxShardSize {
			return nil, false
		}
		out = append(out, ShardAdvert{Tier: tier, Pool: pool, Trust: trust, Shards: sh, Members: mem, Free: free})
	}
	return out, true
}

// ShardAdvertViews is the admin view of a member's reported shards.
func ShardAdvertViews(list []ShardAdvert) []map[string]any {
	out := make([]map[string]any, 0, len(list))
	for _, s := range list {
		out = append(out, s.View())
	}
	return out
}

// HubShardRank returns the 0/1/2 ordering rank for one member's shard summaries and trust class:
// 0 = matching class with free space, 1 = matching class full, 2 = absent or other class only.
func HubShardRank(adverts []ShardAdvert, class string) int {
	rank := 2
	for _, a := range adverts {
		if a.Trust != class {
			continue
		}
		if a.Free > 0 {
			return 0
		}
		rank = 1
	}
	return rank
}
