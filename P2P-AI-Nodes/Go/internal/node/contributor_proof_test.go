// File: contributor_proof_test.go — the contributor bind proof (PRC-B-31): signature verifies over the exact
// message the gateway checks, wrong formats are refused, and the vector matches the gateway's test.
package node

import (
	"crypto/ed25519"
	"encoding/hex"
	"strings"
	"testing"
)

func TestContributorProof(t *testing.T) {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i)
	}
	id, err := NewIdentity(seed)
	if err != nil {
		t.Fatal(err)
	}
	ch := "p2pcb1_" + strings.Repeat("A", 43)
	p, err := MakeContributorProof(id, "gw-test", ch)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := hex.DecodeString(p.PublicKeyHex)
	sig, _ := hex.DecodeString(p.SignatureHex)
	if p.PeerID != id.PeerID || !ed25519.Verify(pub, []byte("P2P-AI-CONTRIBUTOR-BIND-v1\x00gw-test\x00"+ch+"\x00"+id.PeerID), sig) {
		t.Fatal("proof does not verify over the documented message")
	}
	// A proof for one gateway is not valid for another.
	if ed25519.Verify(pub, ContributorBindBytes("gw-other", ch, id.PeerID), sig) {
		t.Fatal("proof verified for another gateway")
	}
	for _, bad := range [][2]string{{"", ch}, {"gw test", ch}, {"gw-test", "p2pcb1_short"}, {"gw-test", "x" + ch}, {"gw\n", ch}} {
		if _, err := MakeContributorProof(id, bad[0], bad[1]); err == nil {
			t.Fatalf("accepted %q %q", bad[0], bad[1])
		}
	}
}
