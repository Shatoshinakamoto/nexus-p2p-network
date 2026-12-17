package gateway

// DiscoveryTier defines the 5-tier decentralized-first failsafe discovery chain.
type DiscoveryTier string

const (
	TierDecentralizedDHT       DiscoveryTier = "decentralized_dht_gossip"
	TierLanMdns                DiscoveryTier = "lan_mdns_broadcast"
	TierPublicStun             DiscoveryTier = "public_stun_rendezvous"
	TierMeshDiscoveredCentral  DiscoveryTier = "mesh_discovered_central_directory"
	TierStaticCentralFallback  DiscoveryTier = "static_central_fallback"
)

// MutualDiscoveryPolicy enforces explicit opt-in from both decentralized and centralized sides.
type MutualDiscoveryPolicy struct {
	AllowDecentralizedDiscovery bool
	AllowCentralizedDiscovery   bool
	CentralAdvertisesToMesh     bool
	MeshDiscoversCentral        bool
}

// ResolveFailsafeDiscoveryChain returns ordered permitted discovery tiers (decentralized-first,
// falling back to centralized directories only when mutually opted in).
func ResolveFailsafeDiscoveryChain(pol MutualDiscoveryPolicy, available map[DiscoveryTier]bool) []DiscoveryTier {
	order := []DiscoveryTier{
		TierDecentralizedDHT,
		TierLanMdns,
		TierPublicStun,
		TierMeshDiscoveredCentral,
		TierStaticCentralFallback,
	}
	out := make([]DiscoveryTier, 0, len(order))
	for _, t := range order {
		if !available[t] {
			continue
		}
		allowed := false
		switch t {
		case TierDecentralizedDHT, TierLanMdns, TierPublicStun:
			allowed = pol.AllowDecentralizedDiscovery
		case TierMeshDiscoveredCentral:
			allowed = pol.AllowDecentralizedDiscovery && pol.AllowCentralizedDiscovery && pol.CentralAdvertisesToMesh && pol.MeshDiscoversCentral
		case TierStaticCentralFallback:
			allowed = pol.AllowCentralizedDiscovery
		}
		if allowed {
			out = append(out, t)
		}
	}
	return out
}
