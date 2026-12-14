package gateway

// federation_forward.go -- ADR-051 R-3 step 2: forwarding names for code moved to internal/federation.
//
// Purpose: the nested-hub rules (limits, hub_path check, request chain, kinds) moved to the leaf package
// internal/federation. These aliases keep the old unexported names alive inside package gateway so the hub, the
// member and other threads' code compile unchanged. No behaviour change.
// Inputs / trust boundaries: none; names only. Security controls live in internal/federation (CWE-835, CWE-400,
// CWE-20, NIST AC-4).
// Dependencies: internal/federation (leaf; standard library only; import_boundary_test.go enforces it).

import "github.com/p2p-network-gpu/p2p-ai-gateway/internal/federation"

const (
	// MaxFederationDepth is the deepest member record a hub routes.
	MaxFederationDepth = federation.MaxFederationDepth
	fedMaxHubPath      = federation.MaxHubPath
	hubMaxGateways     = federation.MaxGateways
	fedNestedFeature   = federation.NestedFeature
	fedTraceFeature    = federation.TraceFeature
	fedLoopCode        = federation.LoopCode
)

type fedChain = federation.Chain

var (
	hubKinds     = federation.HubKinds
	withFedChain = federation.WithChain
	fedChainFrom = federation.ChainFrom
	parseHubPath = federation.ParseHubPath
	loops        = federation.Loops
)
