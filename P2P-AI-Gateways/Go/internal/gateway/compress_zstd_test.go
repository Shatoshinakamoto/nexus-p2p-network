package gateway

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"testing"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/zcodec"
)

func zEvent(t *testing.T, text string, n int) Map {
	z, err := zcodec.Compress(zcodec.Zstd, []byte(text))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(text))
	_ = n
	return Map{"result_zstd_b64": base64.StdEncoding.EncodeToString(z), "result_sha256": hex.EncodeToString(sum[:])}
}

// PRC-G-12: default off; on, a hash-matching zstd copy decodes, a wrong hash and a bomb do not.
func TestDecodeResultZstd(t *testing.T) {
	ev := zEvent(t, "the answer", 0)
	t.Setenv("GATEWAY_COMPRESS_ZSTD", "")
	if _, ok := decodeResult(ev); ok {
		t.Fatal("zstd accepted while off")
	}
	t.Setenv("GATEWAY_COMPRESS_ZSTD", "1")
	if s, ok := decodeResult(ev); !ok || s != "the answer" {
		t.Fatalf("got %q %v", s, ok)
	}
	ev["result_sha256"] = hex.EncodeToString(make([]byte, 32))
	if _, ok := decodeResult(ev); ok {
		t.Fatal("hash mismatch accepted")
	}
	bomb, _ := zcodec.Compress(zcodec.Zstd, make([]byte, maxResultBytes+1<<20))
	if _, ok := decodeResult(Map{"result_zstd_b64": base64.StdEncoding.EncodeToString(bomb)}); ok {
		t.Fatal("zstd bomb accepted")
	}
}

func TestPeerAcceptsZstd(t *testing.T) {
	caps := Map{"compression": []any{"gzip", "zstd"}}
	t.Setenv("GATEWAY_COMPRESS_ZSTD", "")
	if peerAcceptsZstd(caps) {
		t.Fatal("negotiated while off")
	}
	t.Setenv("GATEWAY_COMPRESS_ZSTD", "true")
	if !peerAcceptsZstd(caps) || peerAcceptsZstd(Map{"compression": []any{"gzip"}}) || peerAcceptsZstd(nil) {
		t.Fatal("per-peer negotiation wrong")
	}
}
