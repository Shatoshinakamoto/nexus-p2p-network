package gateway

import "testing"

func TestDecentralizedFailsafeDiscoveryMutualOptIn(t *testing.T) {
	avail := map[DiscoveryTier]bool{
		TierDecentralizedDHT:      true,
		TierLanMdns:               true,
		TierPublicStun:            true,
		TierMeshDiscoveredCentral: true,
		TierStaticCentralFallback: true,
	}

	decOnly := ResolveFailsafeDiscoveryChain(MutualDiscoveryPolicy{
		AllowDecentralizedDiscovery: true,
		AllowCentralizedDiscovery:   false,
		CentralAdvertisesToMesh:     true,
		MeshDiscoversCentral:        true,
	}, avail)
	if len(decOnly) != 3 || decOnly[0] != TierDecentralizedDHT {
		t.Fatalf("expected 3 decentralized-only tiers, got %+v", decOnly)
	}

	mutual := ResolveFailsafeDiscoveryChain(MutualDiscoveryPolicy{
		AllowDecentralizedDiscovery: true,
		AllowCentralizedDiscovery:   true,
		CentralAdvertisesToMesh:     true,
		MeshDiscoversCentral:        true,
	}, avail)
	if len(mutual) != 5 || mutual[3] != TierMeshDiscoveredCentral || mutual[4] != TierStaticCentralFallback {
		t.Fatalf("expected full 5-tier decentralized-first + central failsafe chain, got %+v", mutual)
	}
}
