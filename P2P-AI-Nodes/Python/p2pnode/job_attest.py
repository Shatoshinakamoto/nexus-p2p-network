"""The node's signature over a finished paid job (NODE-SPEC 3.3 "Job attestation", NSR-33b; Python port 2026-12-21).

Purpose: when a person pays for a network job the gateway signs a payment receipt, which says only what the gateway
claims. With job attestation the node that ran the job adds its own Ed25519 signature, made with its identity key
(the key it proved at hello), over the job id, a gateway nonce, the model digest, the generated token count and the
answer's SHA-256. The gateway checks it and writes a co-signed "served" record; only a co-signed record pays the
node's contributor. Free jobs are unchanged. Same format as the Go node (``Go/internal/node/job_attest.go``), checked
against the shared vector ``Go/internal/node/testdata/job-attest-vector.json``.

Inputs / trust boundaries: ``attest_nonce``, ``job_id`` and ``model_digest`` come from the gateway's signed
``run_inference`` command (verified before the executor sees it); tokens and the answer hash are the node's own.
Output: one hex field, ``node_attest``, on the completed event.

Security controls:
  - CWE-347 / NIST SP 800-57 key usage: domain prefix ``NEXUS-JOB-ATTEST-v1\\0``, so this signature can never be taken
    for a hello proof or any other message the identity key signs.
  - CWE-294 (replay): the nonce is 128 random bits chosen by the gateway per paid job; a signature fits only that job.
  - CWE-20: nonce, job id, digest, token count and hash must match fixed formats, else nothing is signed (the job
    still completes; the gateway then records it as not co-signed and pays the operator).
  - CWE-532: the private key stays inside ``crypto.Identity``; nothing here is logged.

Dependencies: ``crypto.Identity`` (Ed25519 from the ``cryptography`` package already used for hello).
"""
import re

PREFIX = b"NEXUS-JOB-ATTEST-v1\x00"
FEATURE = "job_attest_v1"  # listed in capabilities "features" when the node can sign
FIELD = "node_attest"

_NONCE = re.compile(r"[0-9a-f]{32}")
_JOB_ID = re.compile(r"[A-Za-z0-9._:-]{1,128}")
_DIGEST = re.compile(r"[A-Za-z0-9:._-]{1,200}")
_SHA256 = re.compile(r"[0-9a-fA-F]{64}")


def canonical(job_id, nonce, digest, tokens, result_sha256):
    """Return the exact bytes the node signs and the gateway verifies.

    :param job_id: the command's job id (str). :param nonce: the command's attest_nonce (32 lower-case hex).
    :param digest: the command's model_digest. :param tokens: generated tokens (int >= 0).
    :param result_sha256: hex SHA-256 of the answer text (lower-cased here, as in Go).
    :returns: bytes: prefix, then the five values joined with ``\\n`` (tokens in decimal).
    """
    parts = [job_id, nonce, digest, str(int(tokens)), result_sha256.lower()]
    return PREFIX + "\n".join(parts).encode("utf-8")


def add(ev, identity, body):
    """Sign the completed event ``ev`` in place when the gateway asked for it and the node has an identity.

    :param ev: the completed event dict (``tokens``, ``result_sha256``). :param identity: ``crypto.Identity`` or None.
    :param body: the run_inference command body.
    Never raises for bad input: a missing or malformed value just means no signature (fail safe for the job, and the
    gateway then pays the operator instead of a contributor).
    """
    if identity is None or not isinstance(body, dict):
        return
    nonce, job_id, digest = body.get("attest_nonce"), body.get("job_id"), body.get("model_digest")
    tokens, digest_sum = ev.get("tokens"), ev.get("result_sha256")
    # SECURITY: sign only well-formed values (CWE-20); bool is an int in Python, so it is refused explicitly.
    if not (isinstance(nonce, str) and _NONCE.fullmatch(nonce) and isinstance(job_id, str) and _JOB_ID.fullmatch(job_id)
            and isinstance(digest, str) and _DIGEST.fullmatch(digest) and isinstance(digest_sum, str)
            and _SHA256.fullmatch(digest_sum) and isinstance(tokens, int) and not isinstance(tokens, bool)
            and 0 <= tokens <= 10**9):
        return
    ev[FIELD] = identity.sign(canonical(job_id, nonce, digest, tokens, digest_sum)).hex()
