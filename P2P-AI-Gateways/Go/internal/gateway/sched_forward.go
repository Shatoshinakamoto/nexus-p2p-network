package gateway

// sched_forward.go -- ADR-051 R-3 step 1: forwarding names for code moved to internal/sched.
//
// Purpose: the until-solved-index ladder maths moved to the leaf package internal/sched (no dependencies, pure
// functions of gateway-held counters). These aliases keep the old unexported names alive inside package gateway so
// run_route.go, climb_best.go and other threads' code compile unchanged. No behaviour change.
// Inputs / trust boundaries: none; names only. Security controls: unchanged (CWE-369, CWE-682 clamps live in sched).
// Dependencies: internal/sched (leaf; imports only the standard library, enforced by import_boundary_test.go).

import "github.com/p2p-network-gpu/p2p-ai-gateway/internal/sched"

const (
	routeUntilSolvedIndex = sched.RouteUntilSolvedIndex
	indexOverhead         = sched.IndexOverhead
	indexPriorEasy        = sched.IndexPriorEasy
	maxIndexFails         = sched.MaxIndexFails
)

type ladderPriors = sched.LadderPriors

var (
	defaultLadderPriors = sched.DefaultLadderPriors
	clampProb           = sched.ClampProb
	posteriorEasy       = sched.PosteriorEasy
	indexRung           = sched.IndexRung
)
