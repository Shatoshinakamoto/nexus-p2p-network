package gateway

// autocluster_sim_test.go -- D17 / ADR-042: deterministic 500-event simulation of automatic sharding.
// Exercises attach, leave, tier moves, trust changes, busy in-flight nodes, hysteresis merge delays,
// and periodic rebalancing across both `engine` and `total` modes.

import (
	"fmt"
	mrand "math/rand"
	"strconv"
	"strings"
	"testing"
)

func parseShardNum(name string) (string, int, bool) {
	idx := strings.LastIndexByte(name, '-')
	if idx <= 0 || idx == len(name)-1 {
		return "", 0, false
	}
	num, err := strconv.Atoi(name[idx+1:])
	if err != nil {
		return "", 0, false
	}
	return name[:idx], num, true
}

func assertShardInvariants(t *testing.T, r *Registry, mode string, size, maxShards int, retired map[string]bool) {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.shards == nil {
		t.Fatal("shards disabled")
	}
	seenPerShard := map[string][]Trust{}
	shardsPerFamily := map[string]map[int]bool{}
	for _, n := range r.Nodes {
		if n.Shard == "" {
			continue
		}
		fam, num, ok := parseShardNum(n.Shard)
		if !ok {
			t.Fatalf("invalid shard label %q for %s", n.Shard, n.Name)
		}
		if retired[n.Shard] {
			t.Fatalf("retired shard number reused: %s", n.Shard)
		}
		if mode == "engine" && n.Trust() == TrustPublic && !strings.Contains(n.Shard, "-public-") {
			t.Fatalf("public node %s placed in non-public shard %s", n.Name, n.Shard)
		}
		if mode == "total" && n.Trust() == TrustPublic && !strings.Contains(n.Shard, "-public-") {
			t.Fatalf("public node %s placed in non-public shard %s", n.Name, n.Shard)
		}
		if n.Trust() != TrustPublic && strings.Contains(n.Shard, "-public-") {
			t.Fatalf("private/trusted node %s placed in public shard %s", n.Name, n.Shard)
		}
		seenPerShard[n.Shard] = append(seenPerShard[n.Shard], n.Trust())
		if shardsPerFamily[fam] == nil {
			shardsPerFamily[fam] = map[int]bool{}
		}
		shardsPerFamily[fam][num] = true
	}
	for sName, trusts := range seenPerShard {
		if len(trusts) > size {
			t.Fatalf("shard %s exceeded size cap: %d > %d", sName, len(trusts), size)
		}
		hasPub, hasPriv := false, false
		for _, tr := range trusts {
			if tr == TrustPublic {
				hasPub = true
			} else {
				hasPriv = true
			}
		}
		if hasPub && hasPriv {
			t.Fatalf("NIST AC-4 violation: public and private nodes share shard %s", sName)
		}
	}
	for fam, nums := range shardsPerFamily {
		if len(nums) > maxShards {
			t.Fatalf("family %s exceeded maxShards: %d > %d", fam, len(nums), maxShards)
		}
	}
}

func TestAutoCluster500EventSimulation(t *testing.T) {
	for _, mode := range []string{"engine", "total"} {
		t.Run(mode, func(t *testing.T) {
			const (
				totalEvents = 500
				shardSize   = 4
				maxShards   = 10
			)
			rng := mrand.New(mrand.NewSource(42))
			r, now := shardTestRegistry(t, mode, shardSize, maxShards)
			r.mu.Lock()
			r.shards.cfg.RebalanceSec = 30
			r.shards.cfg.MergeAfterSec = 60
			r.mu.Unlock()

			active := []*Node{}
			activeIDs := []string{}
			liveShards := map[string]bool{}
			retiredShards := map[string]bool{}
			nextNode := 0
			busyMoves := 0
			vramChoices := []float64{8, 20, 48}
			trustChoices := []Trust{TrustPublic, TrustTrusted, TrustPrivate}
			laneChoices := [][]string{{"ollama"}, {"nexus-native"}, {"ollama", "nexus-proxy"}}

			snapshotShards := func() {
				cur := map[string]bool{}
				st := r.ShardsStatus()
				for _, entry := range st["shards"].([]Map) {
					name := entry["name"].(string)
					cur[name] = true
					liveShards[name] = true
				}
				for name := range liveShards {
					if !cur[name] {
						retiredShards[name] = true
					}
				}
			}

			for ev := 0; ev < totalEvents; ev++ {
				*now += 5.0
				busyBefore := map[string]string{}
				r.mu.Lock()
				for id, n := range r.Nodes {
					if n.Inflight > 0 && n.Shard != "" {
						busyBefore[id] = n.Shard
					}
				}
				r.mu.Unlock()

				op := rng.Intn(10)
				switch {
				case op < 4 || len(active) < 4:
					// Attach a new volunteer node.
					name := fmt.Sprintf("sim-%s-%d", mode, nextNode)
					nextNode++
					vram := vramChoices[rng.Intn(len(vramChoices))]
					trust := trustChoices[rng.Intn(len(trustChoices))]
					lanes := laneChoices[rng.Intn(len(laneChoices))]
					n := addNode(t, r, name, vram, trust, lanes...)
					active = append(active, n)
					activeIDs = append(activeIDs, n.ID)
				case op < 7:
					// Leave (unregister).
					i := rng.Intn(len(active))
					r.Remove(activeIDs[i])
					active = append(active[:i], active[i+1:]...)
					activeIDs = append(activeIDs[:i], activeIDs[i+1:]...)
				case op == 7:
					// Flip a node busy or idle.
					i := rng.Intn(len(active))
					r.mu.Lock()
					if n := r.Nodes[activeIDs[i]]; n != nil {
						if n.Inflight == 0 {
							n.Inflight = 1
						} else {
							n.Inflight = 0
						}
					}
					r.mu.Unlock()
				case op == 8:
					// Move a node's trust level (must re-place cleanly out of old trust class).
					i := rng.Intn(len(active))
					newTrust := trustChoices[rng.Intn(len(trustChoices))]
					r.mu.Lock()
					if n := r.Nodes[activeIDs[i]]; n != nil {
						n.SetTrust(newTrust)
					}
					r.mu.Unlock()
				case op == 9:
					// Advance clock enough on occasional ticks to trigger merges & rebalancing.
					*now += 65.0
				}

				r.ReconcileShards()

				// In-flight nodes whose trust/tier did not change must never be moved by rebalance/merge.
				r.mu.Lock()
				for id, prevShard := range busyBefore {
					n := r.Nodes[id]
					if n == nil || n.Inflight == 0 {
						continue
					}
					fam, _, ok := parseShardNum(prevShard)
					curFam, _, curOK := parseShardNum(n.Shard)
					if ok && curOK && fam == curFam && n.Shard != prevShard {
						busyMoves++
					}
				}
				r.mu.Unlock()

				snapshotShards()
				assertShardInvariants(t, r, mode, shardSize, maxShards, retiredShards)
			}

			if busyMoves != 0 {
				t.Fatalf("in-flight nodes moved within same family: %d", busyMoves)
			}
			st := r.ShardsStatus()
			t.Logf("mode=%s events=%d final_shards=%d opened=%v merged=%v retired=%d",
				mode, totalEvents, len(st["shards"].([]Map)), st["opened"], st["merged"], len(retiredShards))
		})
	}
}
