package gateway

// pay_federation.go -- co-signed paid jobs across federation operators (NSR-33f).
//
// Purpose: a paid job on a federation hub can run on a member gateway, which belongs to another operator. Before
// this file such a job was recorded as "not co-signed" and its whole price stayed with the hub operator. The
// cross-operator settlement rule is a switch, GATEWAY_PAY_FEDERATION_PAYOUT (docs/features/paid-jobs.md, the
// options are written down in docs/features/network-selection-and-9router-plan.md NSR-33f):
//   - "operator" (default, the previous behaviour): member jobs are not co-signed; price and fee stay with the hub
//     operator, who settles with members outside the gateway. Nothing is owed to another operator by the ledger.
//   - "member": the hub announces "pay_attest_v1" at hello. A member that takes it advertises "pay_attest": true in
//     its capacity record. The hub then sends the paid job's 128-bit nonce in fed_infer ("attest_nonce"); the
//     member signs its answer with its federation identity key (the key it proved at connect, whose SHA-256 is its
//     member id) under the node job-attestation format, "NEXUS-JOB-ATTEST-v1\0" + request id, nonce,
//     "sha256:"+sha256(model), completion tokens and the answer's SHA-256. The hub checks the signature with the
//     member's registered key, that the tokens are the ones it charged and that the hash is of the text it got,
//     and writes a co-signed "served" record whose price is owed to payout key "fed-<member id>"; the hub's fee
//     stays with the hub. The member operator then pays its own contributors (its ledger is its own).
//   - A per-node pass-through (the member's contributor paid by the hub directly) was rejected: the hub can not
//     check that a node key on another operator's gateway belongs to a real node, and contributor accounts are
//     per gateway.
//
// Inputs / trust boundaries: fed_infer results come from another operator's gateway (untrusted until the
// signature verifies with the key registered when the member was approved); the nonce is hub-random and travels
// only inside hub-signed commands.
//
// Security controls:
//   - CWE-347 / CWE-345: member signature checked against the approved member's registered key; tokens and hash are
//     the hub's own values, so a member can not raise its share or claim a different answer.
//   - CWE-294: one nonce per paid job (pay_served.go), so a signature is credited at most once.
//   - NIST AC-6 / CWE-20: the nonce field is sent only to members that advertised the feature and is format-checked
//     on the member; the member signs only for a hub that announced the feature.
//   - NIST SP 800-57 key usage: the member key signs under the job-attestation prefix, distinct from the federation
//     authentication strings it also signs (fedAuthBytes), so a signature can not be moved between uses.
//
// Dependencies: Go standard library only (crypto/ed25519, crypto/sha256).

import (
	"crypto/ed25519"
	"errors"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/federation"
)

const (
	payFedAttestFeature = federation.PayAttestFeature // hub hello feature: the hub sends attest_nonce to members that take it
	payFedCapacityField = federation.PayCapacityField // member capacity field: this member signs paid answers
	payFedNonceField    = federation.PayNonceField    // fed_infer field: the paid job's nonce
	payFedResultField   = federation.PayResultField   // fed_infer result field: the member's signature (hex)
	payFedPayoutOn      = federation.PayPayoutOn
	payFedPayoutOff     = federation.PayPayoutOff
	payFedPayoutPrefix  = federation.PayPayoutPrefix // payout key of a member operator: "fed-" + 40-hex member id
)

// validPayFederationConfig checks GATEWAY_PAY_FEDERATION_PAYOUT (config.go chain).
func validPayFederationConfig(c *Config) error {
	switch c.PayFederationPayout {
	case "", payFedPayoutOff:
		return nil
	case payFedPayoutOn:
		if c.PayFacilitatorURL == "" {
			return errors.New("GATEWAY_PAY_FEDERATION_PAYOUT=member needs paid jobs on (GATEWAY_PAY_FACILITATOR_URL)")
		}
		return nil
	}
	return errors.New("GATEWAY_PAY_FEDERATION_PAYOUT must be operator or member")
}

// payFedMemberMode reports whether paid federation jobs are co-signed by members (hub side).
func (g *Gateway) payFedMemberMode() bool {
	return g.pay != nil && g.payQuotes != nil && g.Cfg.PayFederationPayout == payFedPayoutOn
}

// payFedModelDigest is the model field of a member attestation (forwarded to internal/federation).
var payFedModelDigest = federation.PayModelDigest

// payFedSign is the member's signature on one paid federated answer (member side).
func payFedSign(priv ed25519.PrivateKey, requestID, nonce, model string, completion int, content string) string {
	return federation.PaySign(priv, jobAttestCanonical, requestID, nonce, model, completion, content)
}

// payFedVerify checks a member's signature on the answer the hub received (forwarded to internal/federation).
func payFedVerify(memberID, pubHex, requestID, nonce, model string, completion int, content, sigHex string) Map {
	return federation.PayVerify(jobAttestCanonical, payAttestNonceRe, payAttestJobIDRe, memberID, pubHex, requestID, nonce, model, completion, content, sigHex)
}
