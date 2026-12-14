package gateway

// models_umd.go -- moved to internal/registry/recommend.go and umd.go (ADR-051 R-3 step 4, PRC-F-28a). This file keeps
// forwarding aliases so the gateway files and tests are unchanged. No logic lives here.

import "github.com/p2p-network-gpu/p2p-ai-gateway/internal/registry"

type (
	RecommendInputs    = registry.RecommendInputs
	RecommendationPick = registry.RecommendationPick
	Recommendation     = registry.Recommendation
)

const RecMaxSlots = registry.RecMaxSlots

// validUses is the set of use classes Recommend accepts (recommend_route.go checks a query against it).
var validUses = registry.ValidUses
