package node

// contributor_proof.go -- the node side of contributor accounts (PRC-B-31; P2P-AI docs/features/contributor-accounts.md).
//
// Purpose: a contributor who signed in at a gateway with an MFA account asks it for a single-use challenge, then runs
// `p2pnode --contributor-proof KEYFILE --gateway-id ID --challenge C` on the node machine. This file builds the proof:
// an Ed25519 signature by the node's identity key over
//
//	"P2P-AI-CONTRIBUTOR-BIND-v1" 0x00 gateway_id 0x00 challenge 0x00 peer_id
//
// which the gateway checks (P2P-AI-Gateways/Go/internal/gateway/contributor_accounts.go contribSigned) before it binds
// this node to the account.
//
// Inputs / trust boundaries: the gateway id and challenge are typed by the person (untrusted, allow-listed here); the
// key file is read with the same checks as a node start (keyfile*.go).
// Security controls: domain-separated message (the attach and command signatures use other prefixes, so this
// signature cannot be replayed as one of them: CWE-347); the gateway id is inside the signed bytes (a proof for one
// gateway does not bind at another: CWE-294); only public values are printed, never the key (CWE-532).
// Dependencies: Go standard library only.

import (
	"encoding/hex"
	"errors"
	"regexp"
)

// ContributorBindDomain must equal the gateway's contribBindDomain.
const ContributorBindDomain = "P2P-AI-CONTRIBUTOR-BIND-v1"

var (
	contribGatewayIDRe = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	contribChallengeRe = regexp.MustCompile(`^p2pcb1_[A-Za-z0-9_-]{43}$`)
)

// ContributorProof is what the contributor pastes into POST /v1/contributor/nodes (with the challenge).
type ContributorProof struct {
	Challenge    string `json:"challenge"`
	PeerID       string `json:"peer_id"`
	PublicKeyHex string `json:"public_key_hex"`
	SignatureHex string `json:"signature_hex"`
}

// ContributorBindBytes is the signed message.
func ContributorBindBytes(gatewayID, challenge, peerID string) []byte {
	return []byte(ContributorBindDomain + "\x00" + gatewayID + "\x00" + challenge + "\x00" + peerID)
}

// MakeContributorProof signs the bind message with id.
//
// Errors: the gateway id or challenge is not in its allowed format (CWE-20; no signature is made over them).
func MakeContributorProof(id *Identity, gatewayID, challenge string) (*ContributorProof, error) {
	if id == nil {
		return nil, errors.New("no identity")
	}
	if !contribGatewayIDRe.MatchString(gatewayID) {
		return nil, errors.New("gateway id must be 1..128 of A-Z a-z 0-9 . _ : -")
	}
	if !contribChallengeRe.MatchString(challenge) {
		return nil, errors.New("challenge must be the p2pcb1_ value the gateway gave")
	}
	sig := id.Sign(ContributorBindBytes(gatewayID, challenge, id.PeerID))
	return &ContributorProof{Challenge: challenge, PeerID: id.PeerID, PublicKeyHex: hex.EncodeToString(id.Pub), SignatureHex: hex.EncodeToString(sig)}, nil
}
