package gateway

import "testing"

func TestColibriNorthPoleScoringAndNuboBotUACLHost(t *testing.T) {
	hot := ColibriExpertAdvert{PeerID: "p-hot", HotGpuExperts: 16, WarmRamExperts: 16, ColdNvmeExperts: 32, MaxBatchUsers: 16}
	cold := ColibriExpertAdvert{PeerID: "p-cold", HotGpuExperts: 0, WarmRamExperts: 4, ColdNvmeExperts: 60, MaxBatchUsers: 1}
	if ScoreNorthPoleLocality(hot) <= ScoreNorthPoleLocality(cold) {
		t.Fatalf("expected hot-GPU batched peer to outscore cold-NVMe single-user peer")
	}

	u := NewUACLPolicy("host-1")
	_ = u.Grant(UaclSandboxExec)
	if err := ValidateNuboBotHost(NuboBotWorkstationSpec{BotID: "nb-1", ModelTier: "expert", Sandboxed: true}, u); err != nil {
		t.Fatalf("expected sandboxed NuboBot host valid, got %v", err)
	}
	if err := ValidateNuboBotHost(NuboBotWorkstationSpec{BotID: "nb-2", ModelTier: "expert", Sandboxed: false}, u); err == nil {
		t.Fatalf("expected out-of-sandbox NuboBot refusal without explicit UACL grant")
	}
}
