package federation

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/syncfabric"
)

func TestSealAndOpenBoard(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	board := syncfabric.NewBoard()

	env, err := SealBoard(board, "roadmap", "member-a", 7, priv)
	if err != nil {
		t.Fatalf("SealBoard failed: %v", err)
	}
	got, seq, ok := OpenBoard(env, "roadmap", "member-a", []ed25519.PublicKey{pub})
	if !ok || seq != 7 || got == nil {
		t.Fatalf("OpenBoard rejected valid envelope: ok=%v seq=%d", ok, seq)
	}

	// Wrong writer, wrong topic, zero seq, unpinned key, and oversized payload must fail closed.
	if _, _, ok := OpenBoard(env, "roadmap", "member-b", []ed25519.PublicKey{pub}); ok {
		t.Fatal("wrong writer must fail")
	}
	if _, _, ok := OpenBoard(env, "other", "member-a", []ed25519.PublicKey{pub}); ok {
		t.Fatal("wrong topic must fail")
	}
	if _, _, ok := OpenBoard(env, "roadmap", "member-a", []ed25519.PublicKey{otherPub}); ok {
		t.Fatal("unpinned key must fail")
	}
	zeroSeq := *env
	zeroSeq.Seq = 0
	if _, _, ok := OpenBoard(&zeroSeq, "roadmap", "member-a", []ed25519.PublicKey{pub}); ok {
		t.Fatal("zero seq must fail")
	}
	huge := *env
	huge.Payload = strings.Repeat("A", syncfabric.MaxBoardBytes*2)
	if _, _, ok := OpenBoard(&huge, "roadmap", "member-a", []ed25519.PublicKey{pub}); ok {
		t.Fatal("oversized payload must fail")
	}
	if _, _, ok := OpenBoard(nil, "roadmap", "member-a", []ed25519.PublicKey{pub}); ok {
		t.Fatal("nil envelope must fail")
	}
}
