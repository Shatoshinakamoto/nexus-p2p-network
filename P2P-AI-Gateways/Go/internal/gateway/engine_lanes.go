package gateway

// engine_lanes.go — NX-1 (docs/brainstorm/04 section 2, ADR-041 proposed): which engine lanes a node offers.
//
// Purpose: a volunteer can run plain Ollama ("bruteforce" dense models), the NEXUS Engine proxy in front of that
// same Ollama, the native NEXUS runtime (ternary / Mamba hybrid models), and NEXUS slice swarms. The gateway keeps
// these apart so it can (a) advertise NEXUS capacity distinctly from Ollama capacity, (b) send heavy work to NEXUS
// lanes and light work to Ollama lanes (engine_routing.go), and (c) build automatic clusters per engine pool
// (autocluster.go).
//
// Inputs: the node's capabilities message (untrusted, from an authenticated, approved node session): the new
// optional `engines` list and the older `model_engine` string (ADR-038 E1).
// Outputs: Node.Lanes (bounded, allow-listed) and the derived engine pool ("ollama", "nexus", "mixed", "tools").
// Trust boundary: everything here is a node CLAIM. It is used only to order or narrow nodes that already passed
// trust, approval, licence and capacity filters; it never widens what a node may do (NIST AC-4, AC-6). The claim
// that a model is equivalent to its Ollama original still comes only from the gateway's own parity list
// (nexus_parity.go), never from a lane.
// Security controls: strict types; fixed allow-list of lane kinds; feature words matched by an anchored regexp
// with a length cap; at most maxEngineLanes lanes and maxLaneFeatures features each; duplicates dropped (CWE-20,
// CWE-400, CWE-117 for the admin view and logs).
// Dependencies: standard library only.

import "github.com/p2p-network-gpu/p2p-ai-gateway/internal/registry"

// Forwarding aliases to internal/registry (ADR-051 R-3, PRC-F-28a).
const (
	laneOllama      = registry.LaneOllama
	laneNexusProxy  = registry.LaneNexusProxy
	laneNexusNative = registry.LaneNexusNative
	laneNexusSwarm  = registry.LaneNexusSwarm

	poolOllama = registry.PoolOllama
	poolNexus  = registry.PoolNexus
	poolMixed  = registry.PoolMixed
	poolTools  = registry.PoolTools

	maxEngineLanes  = registry.MaxEngineLanes
	maxLaneFeatures = registry.MaxLaneFeatures
	maxLaneSlots    = registry.MaxLaneSlots
)

var laneFeatureRe = registry.LaneFeatureRe

// EngineLane forwards to registry.EngineLane.
type EngineLane = registry.EngineLane

func engineLanesOf(caps Map, modelEngine string) []EngineLane {
	return registry.EngineLanesOf(caps, modelEngine)
}

func parseEngineLanes(list []any) []EngineLane {
	return registry.ParseEngineLanes(list)
}

// HasLane reports whether n offers a lane of this kind.
func (n *Node) HasLane(kind string) bool {
	for _, l := range n.Lanes {
		if l.Kind == kind {
			return true
		}
	}
	return false
}

// hasNexusLane reports whether n offers any NEXUS lane (proxy, native or swarm).
func (n *Node) hasNexusLane() bool {
	return n.HasLane(laneNexusProxy) || n.HasLane(laneNexusNative) || n.HasLane(laneNexusSwarm)
}

// lanesOrLegacy returns n.Lanes, or the legacy derivation for nodes built before lanes were set (HTTP nodes,
// federation members, nodes from Redis). Never nil.
func (n *Node) lanesOrLegacy() []EngineLane {
	if len(n.Lanes) > 0 {
		return n.Lanes
	}
	return engineLanesOf(nil, n.ModelEngine)
}

// EnginePool is the node's engine pool for automatic clusters and engine routing:
//   - "tools":  the node says it serves tools only (ADR-037 role "tools"); it holds no model.
//   - "mixed":  a separate NEXUS residency (native or swarm) next to plain Ollama on one host. It is ONE pool
//     member, never two, because both share one memory budget (brainstorm/04 NX-3; CWE-400 double counting).
//   - "nexus":  any NEXUS lane (a proxy in front of Ollama counts here: same weights, NEXUS savings).
//   - "ollama": plain Ollama only (also every legacy node).
func (n *Node) EnginePool() string {
	if n.Role == roleTools {
		return poolTools
	}
	lanes := n.lanesOrLegacy()
	has := func(k string) bool {
		for _, l := range lanes {
			if l.Kind == k {
				return true
			}
		}
		return false
	}
	native := has(laneNexusNative) || has(laneNexusSwarm)
	switch {
	case native && has(laneOllama):
		return poolMixed
	case native || has(laneNexusProxy):
		return poolNexus
	}
	return poolOllama
}

// laneKinds forwards to registry.LaneKinds.
func laneKinds(lanes []EngineLane) []string {
	return registry.LaneKinds(lanes)
}
