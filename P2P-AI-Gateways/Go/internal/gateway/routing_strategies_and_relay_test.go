package gateway

import (
	"archive/zip"
	"bytes"
	"testing"
)

func TestRoutingStrategiesDockerPeerMatchingAndZipRelay(t *testing.T) {
	if got := len(AllRoutingStrategies()); got != 10 {
		t.Fatalf("expected 10 routing strategies, got %d", got)
	}
	if s := AutoSelectRoutingStrategy(128000, 16384, 2, 1); s != StrategyNexusDynamicSlice {
		t.Fatalf("expected StrategyNexusDynamicSlice for huge prompt, got %s", s)
	}
	if s := AutoSelectRoutingStrategy(2048, 16384, 1, 4); s != StrategyMultiOllama {
		t.Fatalf("expected StrategyMultiOllama for lightweight multi-ollama, got %s", s)
	}
	if TierLadderStep(StrategyLowerToTier4Apex, 0) != 1 || TierLadderStep(StrategyLowerToTier4Apex, 1) != 4 {
		t.Fatalf("LowerToTier4Apex escalation mismatch")
	}
	if TierLadderStep(StrategyTierLadderOscillate, 3) != 4 || TierLadderStep(StrategyTierLadderOscillate, 4) != 3 {
		t.Fatalf("TierLadderOscillate step mismatch")
	}

	peers := []PeerDockerImageCap{
		{PeerID: "peer-py", Image: "p2p-node:python", Language: "python", OS: "linux"},
		{PeerID: "peer-rs", Image: "p2p-node:rust", Language: "rust", OS: "windows"},
	}
	matched, ok := MatchLanguageDockerPeer(peers, "rust", "windows")
	if !ok || matched.PeerID != "peer-rs" {
		t.Fatalf("expected peer-rs match, got %+v (ok=%v)", matched, ok)
	}

	zipBytes, err := ArchiveWorkspaceFiles(map[string][]byte{
		"src/main.rs": []byte("fn main() {}\n"),
		"Cargo.toml":  []byte("[package]\nname = \"demo\"\n"),
	})
	if err != nil {
		t.Fatalf("ArchiveWorkspaceFiles failed: %v", err)
	}
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil || len(zr.File) != 2 {
		t.Fatalf("expected 2 entries in zip relay, got %d (err=%v)", len(zr.File), err)
	}

	// CWE-22 traversal must be refused
	if _, err := ArchiveWorkspaceFiles(map[string][]byte{"../evil.txt": []byte("x")}); err == nil {
		t.Fatalf("expected CWE-22 path traversal rejection")
	}
}
