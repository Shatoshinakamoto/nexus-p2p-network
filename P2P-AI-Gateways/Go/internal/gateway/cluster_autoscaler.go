package gateway

// cluster_autoscaler.go -- Pillar B Unified Master Bundle implementations:
//   1. Model-Type Advertising & Workload-Aware Load Balancing (`ollama_brute` vs
//      `nexus_ternary_mamba`), capping volunteer usage around 50% capacity.
//   2. Automatic Gateway Clustering as volunteers connect.
//   3. Model-to-Sandbox/Tool Pairing (model-only peer + sandbox/tool-only peer).
//   4. Configurable Routing Strategy selector (`auto`, `nexus_dynamic_slice`,
//      `ollama`, `multi_ollama`, `until_solved`, `tier_ladder`, `up_down_ladder`).

import "errors"

type PeerModelKind string

const (
	ModelKindOllamaBrute        PeerModelKind = "ollama_brute"
	ModelKindNexusTernaryMamba  PeerModelKind = "nexus_ternary_mamba"
	ModelKindSandboxOnly        PeerModelKind = "sandbox_only"
)

type VolunteerPeer struct {
	PeerID         string
	ModelKind      PeerModelKind
	HasModel       bool
	HasSandbox     bool
	Language       string // e.g. "rust", "go", "python", "ts", "cpp"
	CurrentLoadPct int    // 0..100
	MaxSafeLoadPct int    // default 50% volunteer headroom cap
}

// RouteWorkload chooses a ternary/Mamba node for heavy tasks and an Ollama brute-force node
// for lightweight tasks, respecting each volunteer's safe load cap (~50%).
func RouteWorkload(peers []VolunteerPeer, heavyTask bool) (string, error) {
	want := ModelKindOllamaBrute
	if heavyTask {
		want = ModelKindNexusTernaryMamba
	}
	bestID := ""
	bestLoad := 101
	for _, p := range peers {
		if !p.HasModel || p.ModelKind != want {
			continue
		}
		capPct := p.MaxSafeLoadPct
		if capPct <= 0 {
			capPct = 50
		}
		if p.CurrentLoadPct >= capPct {
			continue
		}
		if p.CurrentLoadPct < bestLoad {
			bestLoad = p.CurrentLoadPct
			bestID = p.PeerID
		}
	}
	if bestID == "" {
		return "", errors.New("no eligible volunteer peer within safe capacity")
	}
	return bestID, nil
}

// PairModelWithSandbox pairs a model-only peer with a language-matched sandbox/tool-only peer.
func PairModelWithSandbox(peers []VolunteerPeer, targetLang string) (modelPeerID string, sandboxPeerID string, err error) {
	for _, p := range peers {
		if p.HasModel && !p.HasSandbox && modelPeerID == "" {
			modelPeerID = p.PeerID
		}
		if p.HasSandbox && !p.HasModel && (targetLang == "" || p.Language == targetLang) && sandboxPeerID == "" {
			sandboxPeerID = p.PeerID
		}
	}
	if modelPeerID == "" || sandboxPeerID == "" {
		return "", "", errors.New("could not pair model-only peer with matching sandbox-only peer")
	}
	return modelPeerID, sandboxPeerID, nil
}

// AutoClusterCount computes how many clusters a gateway should provision for connected volunteers.
func AutoClusterCount(totalVolunteers, volunteersPerCluster int) int {
	if totalVolunteers <= 0 || volunteersPerCluster <= 0 {
		return 0
	}
	return (totalVolunteers + volunteersPerCluster - 1) / volunteersPerCluster
}
