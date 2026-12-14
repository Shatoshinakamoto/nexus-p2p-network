// compress_zstd.go: opt-in zstd for attached Go nodes (PRC-G-12), negotiated per peer.
//
// Purpose: a node that lists "zstd" in its capabilities ("compression") may send its answer copy as
// result_zstd_b64 instead of result_gzip_b64, but only when this gateway turned it on (GATEWAY_COMPRESS_ZSTD,
// default off) and said so in the signed run command (accept_compression). gzip is unchanged.
// Trust boundary: the node's completed event is untrusted; the decoded text is still checked against
// result_sha256 by decodeResult's caller path (CWE-345).
// Controls: CWE-409 (zcodec caps output at maxResultBytes), CWE-20 (closed algorithm allow-list),
// NIST SC-5, SI-10. Dependency: P2P-AI-Nodes/Go/zcodec (klauspost/compress v1.20.5).
package gateway

import (
	"encoding/base64"
	"os"
	"strings"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/zcodec"
)

// zstdEnabled reports whether GATEWAY_COMPRESS_ZSTD is on. SECURITY: default off; only "1", "true", "yes", "on" enable.
func zstdEnabled() bool {
	switch strings.ToLower(os.Getenv("GATEWAY_COMPRESS_ZSTD")) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// peerAcceptsZstd is the per-peer negotiation: this gateway enabled zstd and the node's caps list it.
func peerAcceptsZstd(caps Map) bool {
	return zstdEnabled() && zcodec.Has(caps["compression"], zcodec.Zstd)
}

// decodeResultZstd unpacks result_zstd_b64 (bounded, CWE-409). It returns ("", false) unless zstd is enabled,
// so a node cannot push zstd at a gateway that did not ask for it.
func decodeResultZstd(ev Map) (string, bool) {
	b64, _ := ev["result_zstd_b64"].(string)
	if b64 == "" || !zstdEnabled() {
		return "", false
	}
	z, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return "", false
	}
	raw, err := zcodec.Decompress(zcodec.Zstd, z, maxResultBytes)
	if err != nil {
		return "", false
	}
	return string(raw), true
}
