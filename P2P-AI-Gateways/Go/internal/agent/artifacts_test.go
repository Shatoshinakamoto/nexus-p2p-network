package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func TestVerifyArtifactMatch(t *testing.T) {
	data := []byte("hello artifact")
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	got := map[string]any{"path": "src/a.txt", "bytes": float64(len(data)), "sha256": digest}
	if d, ok := VerifyArtifactMatch("src/a.txt", data, got); !ok || d != digest {
		t.Fatalf("expected match, got %q %v", d, ok)
	}
	if _, ok := VerifyArtifactMatch("src/other.txt", data, got); ok {
		t.Fatal("expected path mismatch rejected")
	}
	if _, ok := VerifyArtifactMatch("src/a.txt", append(data, '!'), got); ok {
		t.Fatal("expected digest/size mismatch rejected")
	}
}
