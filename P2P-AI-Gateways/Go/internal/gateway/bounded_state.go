package gateway

// bounded_state.go -- moved to internal/api/ratelimit.go (ADR-051 R-3 step 5, PRC-F-28c). Forwarding funcs only; the
// ADR-053 rules and their header live with the code.

import "github.com/p2p-network-gpu/p2p-ai-gateway/internal/api"

// evictOldest forwards to api.EvictOldest (see there).
func evictOldest[K comparable, V any](m map[K]V, lastUse func(V) float64) int {
	return api.EvictOldest(m, lastUse)
}

// rateKey forwards to api.RateKey (see there).
func rateKey(ip string) string { return api.RateKey(ip) }
