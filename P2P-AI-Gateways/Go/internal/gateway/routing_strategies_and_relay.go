package gateway

import (
	"archive/zip"
	"bytes"
	"errors"
	"path"
	"strings"
)

// RoutingStrategy covers all 10 configurable routing strategies from Pillar B.6.
type RoutingStrategy string

const (
	StrategyNexusDirect          RoutingStrategy = "nexus_direct"
	StrategyNexusDynamicSlice    RoutingStrategy = "nexus_dynamic_slice"
	StrategyNexusProxy           RoutingStrategy = "nexus_proxy"
	StrategyOllamaSingle         RoutingStrategy = "ollama_single"
	StrategyMultiOllama          RoutingStrategy = "multi_ollama"
	StrategyHybridCombo          RoutingStrategy = "hybrid_combo"
	StrategyUntilSolved          RoutingStrategy = "until_solved"
	StrategyLowerToTier4Apex     RoutingStrategy = "lower_to_tier4_apex"
	StrategyTierLadderClimb      RoutingStrategy = "tier_ladder_climb"
	StrategyTierLadderOscillate  RoutingStrategy = "tier_ladder_oscillate"
)

// AllRoutingStrategies returns the canonical ordered list of all 10 routing modes.
func AllRoutingStrategies() []RoutingStrategy {
	return []RoutingStrategy{
		StrategyNexusDirect,
		StrategyNexusDynamicSlice,
		StrategyNexusProxy,
		StrategyOllamaSingle,
		StrategyMultiOllama,
		StrategyHybridCombo,
		StrategyUntilSolved,
		StrategyLowerToTier4Apex,
		StrategyTierLadderClimb,
		StrategyTierLadderOscillate,
	}
}

// AutoSelectRoutingStrategy picks the optimal strategy from prompt complexity,
// VRAM envelope, and cluster availability.
func AutoSelectRoutingStrategy(promptTokens int, vramMB int, ternaryPeers int, ollamaPeers int) RoutingStrategy {
	if promptTokens > 64000 && ternaryPeers > 0 {
		return StrategyNexusDynamicSlice
	}
	if promptTokens > 16000 && ternaryPeers > 0 && ollamaPeers > 0 {
		return StrategyHybridCombo
	}
	if vramMB < 8192 && ternaryPeers > 0 {
		return StrategyNexusProxy
	}
	if ollamaPeers >= 3 && promptTokens <= 4096 {
		return StrategyMultiOllama
	}
	if ollamaPeers > 0 && promptTokens <= 4096 {
		return StrategyOllamaSingle
	}
	if ternaryPeers > 0 {
		return StrategyNexusDirect
	}
	return StrategyTierLadderClimb
}

// TierLadderStep returns the next tier (1..4) for ladder escalation or up/down oscillation.
func TierLadderStep(strategy RoutingStrategy, attempt int) int {
	if attempt < 0 {
		attempt = 0
	}
	switch strategy {
	case StrategyLowerToTier4Apex:
		if attempt == 0 {
			return 1
		}
		return 4
	case StrategyTierLadderClimb:
		t := 1 + attempt
		if t > 4 {
			return 4
		}
		return t
	case StrategyTierLadderOscillate:
		cycle := []int{1, 2, 3, 4, 3, 2}
		return cycle[attempt%len(cycle)]
	default:
		return 2
	}
}

// PeerDockerImageCap advertises standardized p2p-node:<language> / p2p-gateway:<language> images.
type PeerDockerImageCap struct {
	PeerID   string
	Image    string // e.g. "p2p-node:rust"
	Language string
	OS       string // "linux" or "windows"
}

// MatchLanguageDockerPeer finds the first peer matching language and OS target.
func MatchLanguageDockerPeer(peers []PeerDockerImageCap, language string, targetOS string) (PeerDockerImageCap, bool) {
	lang := strings.ToLower(strings.TrimSpace(language))
	osTarget := strings.ToLower(strings.TrimSpace(targetOS))
	for _, p := range peers {
		if strings.ToLower(p.Language) == lang && (osTarget == "" || strings.ToLower(p.OS) == osTarget) {
			return p, true
		}
	}
	return PeerDockerImageCap{}, false
}

// CommandRelayLog carries full stdout/stderr logs (not just binary pass/fail).
type CommandRelayLog struct {
	PeerID   string
	Command  string
	ExitCode int
	Stdout   string
	Stderr   string
}

// ArchiveWorkspaceFiles compresses workspace files into an in-memory ZIP for gateway relay.
// Enforces CWE-22 path traversal rejection and CWE-400 total byte cap (16 MiB).
func ArchiveWorkspaceFiles(files map[string][]byte) ([]byte, error) {
	const maxTotalBytes = 16 * 1024 * 1024
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	total := 0

	for name, content := range files {
		clean := path.Clean(strings.ReplaceAll(name, "\\", "/"))
		if clean == "." || clean == "" || strings.HasPrefix(clean, "/") || strings.HasPrefix(clean, "..") || strings.Contains(clean, "../") || strings.Contains(clean, ":") {
			_ = zw.Close()
			return nil, errors.New("refused unsafe workspace archive path (CWE-22): " + name)
		}
		total += len(content)
		if total > maxTotalBytes {
			_ = zw.Close()
			return nil, errors.New("workspace archive exceeds 16 MiB cap (CWE-400)")
		}
		w, err := zw.Create(clean)
		if err != nil {
			_ = zw.Close()
			return nil, err
		}
		if _, err := w.Write(content); err != nil {
			_ = zw.Close()
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
