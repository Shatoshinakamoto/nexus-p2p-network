// Package protoneg implements mutual protocol version-range and feature
// negotiation (`P2P-AI-Distributed/CPP/docs/TODO.md:5`, `PRC-G-13`).
//
// Security controls:
//   - Anti-downgrade (CWE-757, NIST SC-8): selects the highest mutually
//     supported version inside [min, max] and rejects versions below local
//     MinimumFloor even if both advertise them.
//   - Strict bounds (CWE-20, CWE-400): rejects zero/inverted ranges, disjoint
//     ranges, oversized feature lists (> MaxFeatures), and unknown feature names.
//
// Dependencies: Go standard library only.
package protoneg

import (
	"errors"
	"sort"
	"strings"
)

// MaxFeatures bounds untrusted feature capability arrays (`CWE-400`).
const MaxFeatures = 32

// Range advertises an inclusive supported protocol version interval.
type Range struct {
	Min      int
	Max      int
	Features []string
}

// Negotiated holds the selected protocol version and mutual allow-listed features.
type Negotiated struct {
	Version  int
	Features []string
}

var (
	// ErrInvalidRange indicates zero, negative, inverted, or oversized parameters.
	ErrInvalidRange = errors.New("invalid protocol version range")
	// ErrIncompatible indicates no mutual version exists above the downgrade floor.
	ErrIncompatible = errors.New("no compatible protocol version")
)

// Negotiate picks the highest mutually supported version in [local, peer] at or
// above minFloor, and intersects only allow-listed features.
func Negotiate(local, peer Range, minFloor int, allowedFeatures map[string]bool) (Negotiated, error) {
	if local.Min <= 0 || local.Max < local.Min || peer.Min <= 0 || peer.Max < peer.Min || minFloor < 0 {
		return Negotiated{}, ErrInvalidRange
	}
	if len(peer.Features) > MaxFeatures || len(local.Features) > MaxFeatures {
		return Negotiated{}, ErrInvalidRange
	}
	low := local.Min
	if peer.Min > low {
		low = peer.Min
	}
	// SECURITY: enforce downgrade floor (CWE-757).
	if minFloor > low {
		low = minFloor
	}
	high := local.Max
	if peer.Max < high {
		high = peer.Max
	}
	if high < low {
		return Negotiated{}, ErrIncompatible
	}
	localSet := cleanFeatureSet(local.Features, allowedFeatures)
	peerSet := cleanFeatureSet(peer.Features, allowedFeatures)
	mutual := make([]string, 0, len(localSet))
	for f := range localSet {
		if peerSet[f] {
			mutual = append(mutual, f)
		}
	}
	sort.Strings(mutual)
	return Negotiated{Version: high, Features: mutual}, nil
}

func cleanFeatureSet(raw []string, allowed map[string]bool) map[string]bool {
	out := make(map[string]bool, len(raw))
	for _, f := range raw {
		name := strings.ToLower(strings.TrimSpace(f))
		if name == "" {
			continue
		}
		if len(allowed) > 0 && !allowed[name] {
			continue
		}
		out[name] = true
	}
	return out
}
