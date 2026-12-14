// plan_place_test.go -- PRC-A-22 / PRC-B-22 (plan_place.go): stages come only from attached, approved peers at the
// request's trust level, and the plan journal drives re-placement of a plan whose lease expired.
package gateway

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func placeEnv(t *testing.T) *attachEnv {
	t.Helper()
	dir := t.TempDir()
	return setupAttach(t, func(c *Config) {
		c.PlanKeyFile = filepath.Join(dir, "plan.key")
		c.PlanJournalFile = filepath.Join(dir, "plans.jsonl")
		c.Fabric = defaultFabric()
		c.Fabric.NxmPlans = "on"
	})
}

// SECURITY: a peer below the request's level is never a candidate; an equal or higher level is.
func TestPlacementFiltersByTrust(t *testing.T) {
	ae := placeEnv(t)
	d := strings.Repeat("c3", 32)
	a := slicesNode(t, ae, slice(d, 10, 0, 6))
	b := slicesNode(t, ae, slice(d, 10, 4, 10))
	g := ae.gw
	// Close the plan journal before TempDir cleanup: Windows cannot delete a file that is still open
	// (PC run 2026-12-12_130429Z_gateway_032ccd4 failed 20/20 on cleanup without this).
	defer g.plans.journal.Close()
	for _, p := range []string{a.peer, b.peer} {
		if _, ok := g.Reg.TrustOfPeer(p); !ok {
			t.Fatalf("peer %s not registered", p)
		}
	}
	if _, ok := g.Reg.TrustOfPeer("nobody"); ok {
		t.Fatal("unknown peer has a level")
	}
	// Raise a to private, leave b at its enrolled level.
	g.Reg.mu.Lock()
	for _, n := range g.Reg.Nodes {
		if n.attachPeer == a.peer {
			n.SetTrust(TrustPrivate)
		}
		if n.attachPeer == b.peer {
			n.SetTrust(TrustPublic)
		}
	}
	g.Reg.mu.Unlock()
	if got := len(g.nxmCandidates(d, TrustPublic)); got != 2 {
		t.Fatalf("public: %d", got)
	}
	got := g.nxmCandidates(d, TrustPrivate)
	if len(got) != 1 || got[0].peerID != a.peer {
		t.Fatalf("private: %v", got)
	}
	// No lower-level fallback: a private plan cannot be tiled from one peer.
	if pickNxmStages(got, 10, 4) != nil {
		t.Fatal("private candidates left a gap but a plan was chosen")
	}
}

// The journal drives re-placement: an expired auto plan is replaced once, a hand-written one never.
func TestExpiredLeaseIsReplaced(t *testing.T) {
	ae := placeEnv(t)
	g := ae.gw
	defer g.plans.journal.Close()
	d := strings.Repeat("c3", 32)
	a := slicesNode(t, ae, slice(d, 10, 0, 6))
	b := slicesNode(t, ae, slice(d, 10, 6, 10))
	base := time.Now()
	g.plans.now = func() time.Time { return base }
	r := mustStatus(t, ae.call("POST", nxmPlansRoute, adminKey, Map{"model_sha256": d, "ttl_s": 60}), 200, "auto")
	oldID := r.json["plan"].(Map)["plan_id"].(string)
	// A hand-written plan with the same peers is journaled but never re-placed.
	mustStatus(t, ae.call("POST", "/v1/admin/plans", adminKey, Map{
		"model":  Map{"name": "m", "digest": d, "layer_count": 10},
		"stages": []any{Map{"peer_id": a.peer, "layer_begin": 0, "layer_end": 6}, Map{"peer_id": b.peer, "layer_begin": 6, "layer_end": 10}},
		"ttl_s":  60}), 200, "manual")

	if n := g.replaceExpiredPlans(base.Unix() + 10); len(n) != 0 {
		t.Fatalf("replaced a live lease: %v", n)
	}
	g.plans.now = func() time.Time { return base.Add(100 * time.Second) }
	placed := g.replaceExpiredPlans(base.Unix() + 100)
	if len(placed) != 1 || placed[0] == oldID {
		t.Fatalf("placed: %v", placed)
	}
	// Idempotent: the old plan is superseded, the new one is live.
	if n := g.replaceExpiredPlans(base.Unix() + 101); len(n) != 0 {
		t.Fatalf("replaced twice: %v", n)
	}
	// A lease that ended longer than planMaxTTL ago is stale and left alone.
	if n := g.replaceExpiredPlans(base.Unix() + 100 + planMaxTTL*3); len(n) != 0 {
		t.Fatalf("stale: %v", n)
	}
}

// With no peer left at the plan's level the plan stays pending (fail closed) and is placed once a peer returns.
func TestReplacementWaitsForEligiblePeer(t *testing.T) {
	ae := placeEnv(t)
	g := ae.gw
	defer g.plans.journal.Close()
	d := strings.Repeat("c3", 32)
	slicesNode(t, ae, slice(d, 10, 0, 6))
	b := slicesNode(t, ae, slice(d, 10, 6, 10))
	base := time.Now()
	g.plans.now = func() time.Time { return base }
	mustStatus(t, ae.call("POST", nxmPlansRoute, adminKey, Map{"model_sha256": d, "ttl_s": 60}), 200, "auto")
	g.plans.now = func() time.Time { return base.Add(70 * time.Second) }
	mustStatus(t, ae.call("POST", "/v1/admin/nodes/state", adminKey, Map{"peer_id": b.peer, "state": "quarantined"}), 200, "q")
	if n := g.replaceExpiredPlans(base.Unix() + 70); len(n) != 0 {
		t.Fatalf("placed with a gap: %v", n)
	}
	mustStatus(t, ae.call("POST", "/v1/admin/nodes/state", adminKey, Map{"peer_id": b.peer, "state": "ready"}), 200, "r")
	if n := g.replaceExpiredPlans(base.Unix() + 71); len(n) != 1 {
		t.Fatalf("not placed after recovery: %v", n)
	}
}
