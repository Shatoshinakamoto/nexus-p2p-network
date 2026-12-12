package node

import (
	"encoding/base64"
	"testing"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/zcodec"
)

func zb64(t *testing.T, b []byte) string {
	z, err := zcodec.Compress(zcodec.Zstd, b)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(z)
}

// PRC-G-12: zstd prompts and files are read only when compress_zstd is on, hash-checked, and capped.
func TestPreparePromptZstd(t *testing.T) {
	body := map[string]any{"prompt_zstd_b64": zb64(t, []byte("hello zstd"))}
	if _, err := PreparePromptZ(body, 1000, 500, false); err == nil {
		t.Fatal("zstd prompt accepted while compress_zstd is off")
	}
	out, err := PreparePromptZ(body, 1000, 500, true)
	if err != nil || out != "hello zstd" {
		t.Fatalf("out=%q err=%v", out, err)
	}
	f := map[string]any{"name": "a.txt", "zstd_b64": zb64(t, []byte("file body")), "sha256": SHA256Hex([]byte("file body"))}
	if out, err = PreparePromptZ(map[string]any{"prompt": "hi", "files": []any{f}}, 1000, 500, true); err != nil || out == "" {
		t.Fatalf("file: %q %v", out, err)
	}
	f["sha256"] = SHA256Hex([]byte("other"))
	if _, err = PreparePromptZ(map[string]any{"prompt": "hi", "files": []any{f}}, 1000, 500, true); err == nil {
		t.Fatal("hash mismatch accepted")
	}
	// bomb: 8 MiB of zeros under a 1000 byte cap
	big := map[string]any{"prompt_zstd_b64": zb64(t, make([]byte, 8<<20))}
	if _, err = PreparePromptZ(big, 1000, 500, true); err == nil {
		t.Fatal("zstd bomb accepted")
	}
}

func TestCapsOfferZstdOnlyWhenOn(t *testing.T) {
	if zcodec.Has(zcodec.Offered(false), zcodec.Zstd) || !zcodec.Has(zcodec.Offered(true), zcodec.Zstd) {
		t.Fatal("offer")
	}
}
