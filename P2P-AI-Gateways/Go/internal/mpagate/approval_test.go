package mpagate

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func TestVerifyQuorumAndReplayDefenses(t *testing.T) {
	pub1, priv1, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub2, priv2, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub3, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	digest := strings.Repeat("a", 64)
	const now int64 = 1766620800
	const exp int64 = now + 3600

	msg, err := CanonicalPayload("export-model", AssetCode, digest, "nonce-001", exp)
	if err != nil {
		t.Fatal(err)
	}
	sig1 := hex.EncodeToString(ed25519.Sign(priv1, msg))
	sig2 := hex.EncodeToString(ed25519.Sign(priv2, msg))

	approvers := []Approver{
		{ID: "alice", PublicKeyHex: hex.EncodeToString(pub1)},
		{ID: "bob", PublicKeyHex: hex.EncodeToString(pub2)},
		{ID: "carol", PublicKeyHex: hex.EncodeToString(pub3)},
	}

	// Valid 2-of-3 passes.
	res, err := Verify(VerifyRequest{
		Action: "export-model", AssetClass: AssetCode, AssetSHA256: digest,
		Nonce: "nonce-001", ExpiresUnix: exp, NowUnix: now, RequiredCount: 2,
		Approvers: approvers, Signatures: []Signature{
			{ApproverID: "alice", SignatureHex: sig1},
			{ApproverID: "bob", SignatureHex: sig2},
		},
	})
	if err != nil || !res.Authorized || len(res.ValidApproverIDs) != 2 {
		t.Fatalf("expected authorized 2-of-3, got err=%v res=%+v", err, res)
	}

	// Duplicate signature from same approver does NOT reach quorum.
	dupRes, err := Verify(VerifyRequest{
		Action: "export-model", AssetClass: AssetCode, AssetSHA256: digest,
		Nonce: "nonce-001", ExpiresUnix: exp, NowUnix: now, RequiredCount: 2,
		Approvers: approvers, Signatures: []Signature{
			{ApproverID: "alice", SignatureHex: sig1},
			{ApproverID: "alice", SignatureHex: sig1},
		},
	})
	if err != nil || dupRes.Authorized || dupRes.RejectedCount != 1 {
		t.Fatalf("expected duplicate signature rejected, got err=%v res=%+v", err, dupRes)
	}

	// Cross-asset-class replay (code sig used for weights) MUST fail.
	replayRes, err := Verify(VerifyRequest{
		Action: "export-model", AssetClass: AssetWeights, AssetSHA256: digest,
		Nonce: "nonce-001", ExpiresUnix: exp, NowUnix: now, RequiredCount: 2,
		Approvers: approvers, Signatures: []Signature{
			{ApproverID: "alice", SignatureHex: sig1},
			{ApproverID: "bob", SignatureHex: sig2},
		},
	})
	if err != nil || replayRes.Authorized || replayRes.RejectedCount != 2 {
		t.Fatalf("expected cross-class replay rejected, got err=%v res=%+v", err, replayRes)
	}

	// Single-approver policy rejected (MPA requires >= 2).
	if _, err := Verify(VerifyRequest{
		Action: "export-model", AssetClass: AssetCode, AssetSHA256: digest,
		Nonce: "nonce-001", ExpiresUnix: exp, NowUnix: now, RequiredCount: 1,
		Approvers: approvers,
	}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("expected ErrInvalidRequest for required_count=1, got %v", err)
	}
}
