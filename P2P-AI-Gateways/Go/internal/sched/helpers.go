package sched

// helpers.go -- pure scheduler scoring helpers, Outcome struct, and explain model allow-list
// (moved from package gateway scheduler.go by ADR-051 R-3, PRC-F-28a, 2026-12-25; no behaviour
// change).
//
// Dependencies: standard library only.

import (
	"math"
	"regexp"
)

// MaxStartSeconds bounds a recorded start-latency sample (10 minutes).
const MaxStartSeconds = 600.0

// ExplainModelRe is the allow-list for model names on the admin explain route (CWE-20).
var ExplainModelRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,199}$`)

// Outcome is the result of one leased attempt against a node.
type Outcome struct {
	Fault        bool
	Busy         bool
	Tokens       int
	GenSeconds   float64
	StartSeconds float64
}

// Round2 rounds f to 2 decimal places.
func Round2(f float64) float64 { return math.Round(f*100) / 100 }

// Round3 rounds f to 3 decimal places.
func Round3(f float64) float64 { return math.Round(f*1000) / 1000 }

// EffectiveStart computes a node's decayed start latency for scoring, fading the excess over
// minStart toward minStart with half-life halfLife.
func EffectiveStart(s, at, minStart, now, halfLife float64) float64 {
	if s <= 0 || minStart <= 0 || s <= minStart || at <= 0 || now <= at {
		return s
	}
	return minStart + (s-minStart)*math.Exp2(-(now-at)/halfLife)
}
