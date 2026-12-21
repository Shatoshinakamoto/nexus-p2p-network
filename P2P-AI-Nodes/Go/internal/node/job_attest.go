package node

// job_attest.go -- the node's signature over a finished paid job (NODE-SPEC 3.3 "Job attestation", NSR-33b).
//
// Purpose: when a person pays for a network job, the gateway signs a payment receipt. That receipt alone says
// only what the gateway claims. With job attestation the node that actually ran the job adds its own Ed25519
// signature, made with its identity key (the key it proved at hello), over the job id, a gateway nonce, the model
// digest, the generated token count and the answer's SHA-256. The gateway checks it and writes a co-signed
// "served" record, and only a co-signed record pays the node's contributor. Free jobs are unchanged.
//
// Inputs / trust boundaries: attest_nonce arrives inside the gateway's signed run_inference command (verified by
// the session before the executor sees it); job_id and model_digest come from the same command; tokens and the
// answer hash are the node's own. Output: one hex field, node_attest, on the completed event.
//
// Security controls:
//   - CWE-347 / NIST SP 800-57 key usage: domain prefix "NEXUS-JOB-ATTEST-v1\0" so this signature can never be
//     taken for a hello proof, a contributor proof or any other message the identity key signs.
//   - CWE-294 (replay): the nonce is 128 random bits chosen by the gateway per paid job; an attestation fits only
//     that job.
//   - CWE-20: the nonce, job id and digest must match fixed formats, else nothing is signed (the job still
//     completes; the gateway then records it as not co-signed).
//   - CWE-532: the private key never leaves crypto.Identity; nothing here is logged.
//
// Dependencies: Go standard library only (crypto/ed25519 via Identity).

import (
	"crypto/ed25519"
	"encoding/hex"
	"regexp"
	"strconv"
	"strings"
)

const (
	jobAttestPrefix  = "NEXUS-JOB-ATTEST-v1\x00"
	jobAttestFeature = "job_attest_v1" // listed in capabilities features when the node can sign
	jobAttestField   = "node_attest"
)

var (
	attestNonceRe  = regexp.MustCompile(`^[0-9a-f]{32}$`)
	attestJobIDRe  = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	attestDigestRe = regexp.MustCompile(`^[A-Za-z0-9:._-]{1,200}$`)
)

// JobAttestCanonical is the exact byte string the node signs and the gateway verifies: the prefix, then job id,
// nonce, model digest, generated tokens and result SHA-256, one per line.
func JobAttestCanonical(jobID, nonce, digest string, tokens int, resultSHA256 string) []byte {
	return []byte(jobAttestPrefix + strings.Join([]string{
		jobID, nonce, digest, strconv.Itoa(tokens), strings.ToLower(resultSHA256),
	}, "\n"))
}

// addJobAttestation signs the completed event ev when the gateway's command asked for it (attest_nonce) and the
// node has an identity. It never fails the job: a missing or malformed field just means no signature.
func addJobAttestation(ev map[string]any, ident *Identity, body map[string]any) {
	if ident == nil || len(ident.Priv) != ed25519.PrivateKeySize {
		return
	}
	nonce, _ := body["attest_nonce"].(string)
	jobID, _ := body["job_id"].(string)
	digest, _ := body["model_digest"].(string)
	sum, _ := ev["result_sha256"].(string)
	tokens, okT := ev["tokens"].(int)
	// SECURITY: sign only well-formed values from the signed command (CWE-20).
	if !attestNonceRe.MatchString(nonce) || !attestJobIDRe.MatchString(jobID) || !attestDigestRe.MatchString(digest) ||
		len(sum) != 64 || !okT || tokens < 0 {
		return
	}
	ev[jobAttestField] = hex.EncodeToString(ed25519.Sign(ident.Priv, JobAttestCanonical(jobID, nonce, digest, tokens, sum)))
}
