package gateway

import "testing"

func TestWorkloadAwareRoutingPairingAndAutoClustering(t *testing.T) {
	peers := []VolunteerPeer{
		{PeerID: "ollama-1", ModelKind: ModelKindOllamaBrute, HasModel: true, CurrentLoadPct: 20, MaxSafeLoadPct: 50},
		{PeerID: "nexus-1", ModelKind: ModelKindNexusTernaryMamba, HasModel: true, CurrentLoadPct: 15, MaxSafeLoadPct: 50},
		{PeerID: "box-rust", ModelKind: ModelKindSandboxOnly, HasSandbox: true, Language: "rust"},
	}

	if id, err := RouteWorkload(peers, true); err != nil || id != "nexus-1" {
		t.Fatalf("heavy task should route to nexus-1 ternary/Mamba peer, got %q err=%v", id, err)
	}
	if id, err := RouteWorkload(peers, false); err != nil || id != "ollama-1" {
		t.Fatalf("light task should route to ollama-1 peer, got %q err=%v", id, err)
	}
	mID, sID, err := PairModelWithSandbox(peers, "rust")
	if err != nil || mID == "" || sID != "box-rust" {
		t.Fatalf("expected model+sandbox pairing with box-rust, got %q + %q err=%v", mID, sID, err)
	}
	if clusters := AutoClusterCount(13, 4); clusters != 4 {
		t.Fatalf("expected 4 auto clusters for 13 volunteers @ 4/cluster, got %d", clusters)
	}
}
