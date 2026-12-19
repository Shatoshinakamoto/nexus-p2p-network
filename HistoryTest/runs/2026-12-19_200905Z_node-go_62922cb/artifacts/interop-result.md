# Cross-library ML-DSA-65 interop check (aws-lc-rs -> Go crypto/mldsa)

Why: the committed Go tests sign AND verify with Go's own crypto/mldsa, so they prove the reader's
logic but not interop with the Rust writer (aws-lc-rs). This check closes that gap.

Method:
- Rust (nexus-engine crates/nexus-pq-sign, aws-lc-rs 1.20.0 ML_DSA_65_SIGNING) generated a key and
  signed a fixed message, emitting pubkey (3904 hex) + signature (6618 hex): aws_lc_rs_mldsa65_vector.txt.
- Go (crypto/mldsa, go1.27.4), pure mode / empty context (Verify(pk, msg, sig, nil)) verified it.

Result:
- INTEROP OK: Go crypto/mldsa accepted the aws-lc-rs ML-DSA-65 signature (pure, empty context).
- CONTROL OK: a signature with one flipped byte was rejected.

Conclusion: both libraries implement FIPS 204 ML-DSA-65 in pure mode with an empty context and are
wire-compatible, so the Go reader accepts the hybrid packs that nexus-embodb / NXDB write.
