package stageckpt

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
)

func digestHex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestVerifyBytesAndMigrationFencing(t *testing.T) {
	payload := []byte("kv-snapshot-v1")
	prev := StageCheckpoint{
		SessionID:     "sess-1",
		Epoch:         1,
		Seq:           4,
		StageIndex:    1,
		LayerStart:    16,
		LayerEnd:      32,
		TotalLayers:   32,
		PeerID:        "peer-0123456789abcdef01234567",
		SnapshotBytes: int64(len(payload)),
		SnapshotSHA:   digestHex(payload),
	}
	if err := VerifyBytes(prev, payload); err != nil {
		t.Fatalf("valid payload failed: %v", err)
	}
	if err := VerifyBytes(prev, []byte("kv-snapshot-v2")); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("tampered payload expected ErrDigestMismatch, got %v", err)
	}

	// Same epoch, lower/equal seq must be rejected (replay/stale write).
	replay := prev
	if err := AuthorizeMigration(prev, replay); !errors.Is(err, ErrStaleEpoch) {
		t.Fatalf("replayed seq expected ErrStaleEpoch, got %v", err)
	}

	// Altered layer range must be rejected.
	badRange := prev
	badRange.Epoch = 2
	badRange.LayerStart = 12
	if err := AuthorizeMigration(prev, badRange); !errors.Is(err, ErrLayerMismatch) {
		t.Fatalf("changed layer range expected ErrLayerMismatch, got %v", err)
	}

	// Newer epoch + replacement peer + matching range succeeds.
	next := prev
	next.Epoch = 2
	next.Seq = 0
	next.PeerID = "peer-fedcba9876543210fedcba98"
	if err := AuthorizeMigration(prev, next); err != nil {
		t.Fatalf("valid migration failed: %v", err)
	}
}
