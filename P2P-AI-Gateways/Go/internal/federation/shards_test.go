package federation

import "testing"

func TestParseShardAdvertsAndViews(t *testing.T) {
	good := map[string]any{
		"tier":        "mid",
		"pool":        "nexus",
		"trust_class": "public",
		"shards":      float64(2),
		"members":     float64(7),
		"free":        float64(1),
	}
	got, ok := ParseShardAdverts([]any{good})
	if !ok || len(got) != 1 {
		t.Fatalf("expected 1 valid advert, got %v (ok=%v)", got, ok)
	}
	views := ShardAdvertViews(got)
	if len(views) != 1 || views[0]["tier"] != "mid" || views[0]["free"] != 1 {
		t.Fatalf("unexpected view: %v", views)
	}
	if _, ok := ParseShardAdverts([]any{good, good}); ok {
		t.Fatal("expected duplicate shard family to be rejected")
	}
	badPool := map[string]any{"tier": "mid", "pool": "evil", "trust_class": "public", "shards": float64(1), "members": float64(0), "free": float64(1)}
	badTrust := map[string]any{"tier": "mid", "pool": "nexus", "trust_class": "trusted", "shards": float64(1), "members": float64(0), "free": float64(1)}
	badSum := map[string]any{"tier": "mid", "pool": "nexus", "trust_class": "public", "shards": float64(1), "members": float64(MaxShardSize), "free": float64(1)}
	badExtra := map[string]any{"tier": "mid", "pool": "nexus", "trust_class": "public", "shards": float64(1), "members": float64(0), "free": float64(1), "x": true}
	for name, bad := range map[string]any{"pool": badPool, "trust": badTrust, "sum": badSum, "extra": badExtra, "not-list": "x"} {
		if _, ok := ParseShardAdverts([]any{bad}); ok {
			t.Fatalf("expected %s case to be rejected", name)
		}
	}
	if _, ok := ParseShardAdverts("nope"); ok {
		t.Fatal("expected non-slice to be rejected")
	}
}

func TestHubShardRank(t *testing.T) {
	full := ShardAdvert{Tier: "mid", Pool: "nexus", Trust: "public", Shards: 1, Members: 4, Free: 0}
	free := ShardAdvert{Tier: "mid", Pool: "nexus", Trust: "public", Shards: 1, Members: 3, Free: 1}
	other := ShardAdvert{Tier: "mid", Pool: "nexus", Trust: "private", Shards: 1, Members: 0, Free: 4}
	if r := HubShardRank(nil, "public"); r != 2 {
		t.Fatalf("empty rank=%d, want 2", r)
	}
	if r := HubShardRank([]ShardAdvert{other}, "public"); r != 2 {
		t.Fatalf("other-class rank=%d, want 2", r)
	}
	if r := HubShardRank([]ShardAdvert{full}, "public"); r != 1 {
		t.Fatalf("full rank=%d, want 1", r)
	}
	if r := HubShardRank([]ShardAdvert{full, free}, "public"); r != 0 {
		t.Fatalf("full+free rank=%d, want 0", r)
	}
}
