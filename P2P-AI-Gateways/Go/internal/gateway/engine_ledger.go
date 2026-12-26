package gateway

// engine_ledger.go — NR-7 (docs/brainstorm/04 section 4, NX-3): one memory budget per device for a dual-engine
// volunteer, and the node's slot split between its engines.
//
// Purpose: a volunteer can run Ollama and the native NEXUS runtime (NR-8) on the same machine. The scheduler already
// keeps one resident ledger per device (scheduler.go residents, usedOn, fitLocked); this file adds:
//   - the engine of each resident (`memBucket`): `nexus-native` for a `nexus/` model, else `ollama`. A NEXUS proxy
//     fronts Ollama's residents, so its requests are accounted to the Ollama resident and add no memory;
//   - per-engine in-flight counts per node, capped by the node's own slot split (`slots` on its `ollama` and
//     `nexus-native` lanes, chosen by the node's optimiser, P2P-AI-Nodes/Go/internal/node/slot_split.go);
//   - the network's demand share per engine (decayed counts of placed requests), sent back in the heartbeat answer
//     as `engine_demand` to nodes with a native lane, so their optimiser can weigh the two engines.
//
// Inputs: node lane claims (untrusted, bounded by engine_lanes.go), request placements (gateway's own).
// Outputs: an exclusion reason when a node's engine has no free slot, `engine_demand` shares, admin status fields.
// Security controls: a slot claim can only narrow routing for that node (NIST AC-6) and is bounded 1-256 by the lane
// parser (CWE-20); the demand record holds two rounded shares, no request data (CWE-200); counts never go below 0
// (CWE-191). Dependencies: standard library only.

import "math"

// Engine buckets of the memory ledger: the two engines that hold model memory.
const (
	bucketOllama = laneOllama      // Ollama residents, also used by a NEXUS proxy in front of them
	bucketNative = laneNexusNative // native NEXUS runtime residents (`nexus/` models)
)

// demandHalfLife is the half-life of the engine demand counts (seconds of registry clock).
const demandHalfLife = 600.0

// memBucket is the ledger bucket of model: the native runtime for a `nexus/` model, else Ollama.
func memBucket(model string) string {
	if isNativeModel(model) {
		return bucketNative
	}
	return bucketOllama
}

// laneSlots is n's own slot claim for bucket (0 = none reported: no per-engine cap). Caller holds r.mu.
func laneSlots(n *Node, bucket string) int {
	for _, l := range n.lanesOrLegacy() {
		if l.Kind == bucket {
			return l.Slots
		}
	}
	return 0
}

// laneSlotReasonLocked says why n cannot take one more request for model on its engine ("" = it can).
// Caller holds r.mu.
func laneSlotReasonLocked(n *Node, model string) string {
	b := memBucket(model)
	if s := laneSlots(n, b); s > 0 && n.sched.LaneInflight[b] >= s {
		return "node is at its " + b + " slot split"
	}
	return ""
}

// laneAcquireLocked counts one request of model on n's engine and returns the bucket. Caller holds r.mu.
func laneAcquireLocked(n *Node, model string) string {
	b := memBucket(model)
	if n.sched.LaneInflight == nil {
		n.sched.LaneInflight = map[string]int{}
	}
	n.sched.LaneInflight[b]++
	return b
}

// laneReleaseLocked ends the count of one request on bucket b. Caller holds r.mu.
func laneReleaseLocked(n *Node, b string) {
	if b != "" && n.sched.LaneInflight[b] > 0 {
		n.sched.LaneInflight[b]--
	}
}

// engineDemand is the decayed number of placed requests per engine bucket.
type engineDemand struct {
	ollama, native float64
	at             float64 // registry clock of the last update
}

// addLocked counts one placed request in bucket b at now. Caller holds r.mu.
func (d *engineDemand) addLocked(b string, now float64) {
	d.decayLocked(now)
	if b == bucketNative {
		d.native++
	} else {
		d.ollama++
	}
}

// decayLocked ages both counts to now.
func (d *engineDemand) decayLocked(now float64) {
	if d.at > 0 && now > d.at {
		f := math.Pow(0.5, (now-d.at)/demandHalfLife)
		d.ollama *= f
		d.native *= f
	}
	d.at = now
}

// EngineDemand is the network's current demand share per engine, {"ollama": x, "nexus": 1-x} rounded to 0.01, or
// nil while there has been (almost) no traffic. Nodes use it to weigh their slot split (NX-3).
func (r *Registry) EngineDemand() Map {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.demand.decayLocked(r.clock())
	total := r.demand.ollama + r.demand.native
	if total < 1 {
		return nil
	}
	o := round2(r.demand.ollama / total)
	return Map{"ollama": o, "nexus": round2(1 - o)}
}

// laneStatusLocked is the per-engine part of a node's /v1/status entry: in-flight requests and the node's slot
// claim per bucket, and the memory its residents hold per engine. nil when the node reports no native lane and no
// slots (nothing to show beyond the existing fields). Caller holds r.mu.
func laneStatusLocked(n *Node) Map {
	so, sn := laneSlots(n, bucketOllama), laneSlots(n, bucketNative)
	native := false
	for _, l := range n.lanesOrLegacy() {
		native = native || l.Kind == bucketNative
	}
	if !native && so == 0 {
		return nil
	}
	gb := map[string]float64{}
	for _, x := range n.sched.Residents {
		gb[memBucket(x.Name)] += x.GB + x.KVGB
	}
	return Map{
		bucketOllama: Map{"slots": so, "inflight": n.sched.LaneInflight[bucketOllama], "gb": round2(gb[bucketOllama])},
		bucketNative: Map{"slots": sn, "inflight": n.sched.LaneInflight[bucketNative], "gb": round2(gb[bucketNative])},
	}
}
