package registry

// lanes.go -- engine lane constants, EngineLane value type, and strict parser (moved from package gateway
// engine_lanes.go by ADR-051 R-3, PRC-F-28a, 2026-12-25; no behaviour change; package gateway keeps forwarders).
//
// Security controls: strict types, fixed allow-list of lane kinds, anchored RE2 feature word pattern,
// bounded lists, duplicates dropped (CWE-20, CWE-400, CWE-117).
// Dependencies: standard library only.

import (
	"regexp"
	"sort"
)

const (
	LaneOllama      = "ollama"
	LaneNexusProxy  = "nexus-proxy"
	LaneNexusNative = "nexus-native"
	LaneNexusSwarm  = "nexus-swarm"

	PoolOllama = "ollama"
	PoolNexus  = "nexus"
	PoolMixed  = "mixed"
	PoolTools  = "tools"

	MaxEngineLanes  = 4
	MaxLaneFeatures = 16
	MaxLaneSlots    = 256
)

// LaneFeatureRe is the allow-list for a lane feature word.
var LaneFeatureRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// EngineLane is one execution engine a node offers. All fields are bounded node claims.
type EngineLane struct {
	Kind     string   `json:"kind"`
	FrontOf  string   `json:"front_of,omitempty"`
	Slots    int      `json:"slots,omitempty"`
	Features []string `json:"features,omitempty"`
}

// EngineLanesOf reads caps["engines"] or derives lanes from modelEngine (legacy ADR-038 E1 fallback).
func EngineLanesOf(caps map[string]any, modelEngine string) []EngineLane {
	if list, ok := caps["engines"].([]any); ok && len(list) > 0 {
		if lanes := ParseEngineLanes(list); len(lanes) > 0 {
			return lanes
		}
	}
	if modelEngine == LaneNexusProxy {
		return []EngineLane{{Kind: LaneOllama}, {Kind: LaneNexusProxy, FrontOf: LaneOllama}}
	}
	return []EngineLane{{Kind: LaneOllama}}
}

// ParseEngineLanes validates a raw engines list. Returns nil when nothing valid remains.
func ParseEngineLanes(list []any) []EngineLane {
	if len(list) > MaxEngineLanes*2 {
		return nil
	}
	seen := map[string]bool{}
	out := []EngineLane{}
	for _, x := range list {
		m, ok := x.(map[string]any)
		if !ok {
			continue
		}
		kind, _ := m["kind"].(string)
		switch kind {
		case LaneOllama, LaneNexusProxy, LaneNexusNative, LaneNexusSwarm:
		default:
			continue
		}
		if seen[kind] || len(out) >= MaxEngineLanes {
			continue
		}
		seen[kind] = true
		l := EngineLane{Kind: kind}
		if kind == LaneNexusProxy {
			l.FrontOf = LaneOllama
		}
		if s, ok := m["slots"].(float64); ok && s >= 1 && s <= MaxLaneSlots && s == float64(int(s)) {
			l.Slots = int(s)
		}
		if fl, ok := m["features"].([]any); ok && len(fl) <= MaxLaneFeatures*2 {
			fs := map[string]bool{}
			for _, f := range fl {
				if w, ok := f.(string); ok && LaneFeatureRe.MatchString(w) && !fs[w] && len(fs) < MaxLaneFeatures {
					fs[w] = true
					l.Features = append(l.Features, w)
				}
			}
			sort.Strings(l.Features)
		}
		out = append(out, l)
	}
	if seen[LaneNexusProxy] && !seen[LaneOllama] && len(out) < MaxEngineLanes {
		out = append(out, EngineLane{Kind: LaneOllama})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Kind < out[j].Kind })
	if len(out) == 0 {
		return nil
	}
	return out
}

// LaneKinds returns the sorted kind strings of lanes.
func LaneKinds(lanes []EngineLane) []string {
	out := make([]string, 0, len(lanes))
	for _, l := range lanes {
		out = append(out, l.Kind)
	}
	return out
}
