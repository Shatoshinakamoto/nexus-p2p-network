# Mutual opt-in handshake (decentralized ↔ centralized discovery)

## Overview

The 5-tier failsafe discovery chain (`decentralized_discovery_failsafe.go`) decides whether a
gateway may fall back from decentralized (DHT / LAN mDNS / public STUN) discovery to a central
directory, and whether the mesh and the central directory may discover and advertise to each
other. That decision is carried by a `MutualDiscoveryPolicy` — four willingness booleans.

Before this feature, that policy was set **locally**: one gateway could flip
`MeshDiscoversCentral` and `CentralAdvertisesToMesh` to `true` by itself. There was no protocol
and nothing proved the *other* side had agreed, so a "mutual" relationship could be declared
unilaterally. The 2026-12-19 audit flagged this (`P06 / E12 Mutual-OptIn-Handshake`) as a STUB:
"an AND of four booleans, with no protocol between gateway and mesh."

This feature adds the missing protocol. Each side publishes a **signed** `OptInOffer` stating what
it is willing to do. A party verifies the other side's signed offer and derives the effective
`MutualDiscoveryPolicy` as the **intersection** of the two offers. A cross-boundary tier is enabled
only when *both* signed offers permit it. The result feeds the existing
`ResolveFailsafeDiscoveryChain` / `EscalateDiscovery` engine unchanged.

## How it works

```mermaid
sequenceDiagram
    participant M as Mesh (decentralized side)
    participant C as Central directory
    M->>M: build OptInOffer{side=decentralized, willingness…, nonce, window}
    C->>C: build OptInOffer{side=centralized, willingness…, nonce, window}
    C->>M: SignedOptInOffer (Ed25519 over canonical bytes)
    M->>M: VerifySignedOptInOffer(peer, now, [pinned key])
    Note over M: shape → key pin → freshness → signature (fail-closed)
    M->>M: NegotiateMutualOptIn(local, peer) = intersection of booleans
    M->>M: ReplayGuard.Remember(peer.nonce)
    M->>M: ResolveFailsafeDiscoveryChain(negotiated policy, available)
```

Key components (all in `P2P-AI-Gateways/Go/internal/gateway/mutual_optin_handshake.go`):

- **`OptInOffer`** — one side's statement: its `Side` (`decentralized` / `centralized`), the four
  willingness booleans (mirroring `MutualDiscoveryPolicy`), a 16-byte nonce, an issued/expires
  window, and the issuer's Ed25519 public key.
- **`optInCanonical`** — the exact bytes signed: a versioned domain prefix
  (`NEXUS-MESH-OPTIN-HANDSHAKE-v1\x00`) then every field except the signature, one per line, in a
  fixed order. Each field is a constrained charset that cannot contain a newline, so the join is
  unambiguous (no field-boundary forgery).
- **`SignOptInOffer`** / **`VerifySignedOptInOffer`** — Ed25519 sign/verify. Verify checks shape,
  an optional peer-key pin (constant-time), the freshness window (symmetric clock skew), and the
  signature, and fails closed on any mismatch.
- **`NegotiateMutualOptIn`** — verifies the peer offer, requires opposite sides, and returns the
  intersection policy, or the zero policy (nothing allowed) on any error.
- **`OptInReplayGuard`** — a bounded, concurrency-safe nonce set so a captured offer cannot be
  replayed within its validity window.

## How it is secure

Trust boundary: the peer's offer arrives over the mesh/public network and is attacker-controlled.
Trust is established only by signature verification here.

| Threat | Control | Standard |
|---|---|---|
| Forged / altered peer offer (STRIDE: Spoofing, Tampering) | Ed25519 signature over domain-separated canonical bytes; a merely non-empty signature is rejected | CWE-347; FIPS 186-5; NIST SC-13, IA-7 |
| Impersonating a known peer | optional `expectedPeerPubkeyHex` pin, constant-time compare of decoded key bytes | CWE-290, CWE-345 |
| Replay of a captured offer | per-offer 16-byte CSPRNG nonce + bounded `OptInReplayGuard`; short validity window | CWE-294, CWE-330 |
| Use of an expired/premature offer | `issued_at` / `expires_at` window with symmetric skew; max-validity cap | CWE-324, CWE-613; NIST SC-12 |
| Malformed input | every field bounded and charset-checked before any crypto; no regex (no ReDoS) | CWE-20, CWE-1333 |
| Resource exhaustion | replay guard capacity-bounded, refuses when full (fail-closed) | CWE-400, CWE-770 |
| Info leak via errors | all errors are fixed text, never echo keys/signatures/input | CWE-200, CWE-209, CWE-532 |
| One side self-granting a cross-boundary tier | negotiated policy is the **intersection**; opposite-sides required; deny by default | NIST AC-3; CISA Secure-by-Design |

The handshake makes **no peer-trust decision beyond the policy**: a negotiated tier is only *what
discovery is permitted to do*, not an authenticated peer. Dialling a discovered peer still goes
through the signed-advertisement + certificate-pin path (CWE-345).

## How to use it

```go
// Each side builds and signs its own offer.
nonce, _ := gateway.GenerateOptInNonce()
central := gateway.OptInOffer{
    Side:                        gateway.SideCentralized,
    AllowDecentralizedDiscovery: true,
    AllowCentralizedDiscovery:   true,
    CentralAdvertisesToMesh:     true,   // the central directory consents to mesh advertising
    MeshDiscoversCentral:        true,
    NonceHex:                    nonce,
    IssuedAtUnix:                now,
    ExpiresAtUnix:               now + 300,
}
signedCentral, _ := gateway.SignOptInOffer(centralSigningKey, central)

// The mesh side verifies the central offer and negotiates.
mesh := gateway.OptInOffer{Side: gateway.SideDecentralized, /* its own willingness */ }
policy, err := gateway.NegotiateMutualOptIn(mesh, signedCentral, now, pinnedCentralKeyHex)
if err != nil {
    // fail closed: policy is the zero value (no cross-boundary discovery)
}
guard.Remember(signedCentral.Offer.NonceHex) // anti-replay, after a successful negotiation

chain := gateway.ResolveFailsafeDiscoveryChain(policy, availableTiers)
```

## Dependencies

- Go standard library only: `crypto/ed25519`, `crypto/rand`, `crypto/subtle`, `encoding/hex`
  (FIPS 186-5 Ed25519; same primitive and domain-separation style as `dual_ledger.go`). **No new
  module dependency.** CVE status: no third-party package added; checked 2026-12-20 (stdlib).

## Limitations & known risks

- **Mechanism, not transport.** This file is the offer format, signing/verification and
  negotiation. Exchanging offers over a concrete transport, and wiring the live mesh-discovery API
  (`fullstack_uacl_and_mesh_api.go`) to call `NegotiateMutualOptIn` instead of building a local
  `MutualDiscoveryPolicy`, is a tracked follow-up kept out of this change so the shared API file is
  untouched here.
- **Replay guard is per-process and in-memory.** It bounds replays within a validity window on one
  gateway; it is not shared across gateway replicas. A short `expires_at` keeps the window small.
- **Commit/identity ids are Ed25519 public keys**, not a PKI — trust-on-first-use or an out-of-band
  pin (`expectedPeerPubkeyHex`) is the caller's separate concern.

## Troubleshooting

- *`offer signature is missing, malformed, or does not verify`*: the offer bytes changed after
  signing, the wrong key signed it, or `sig_hex` is not 64 bytes of hex.
- *`offer pubkey does not match the pinned peer key`*: `expectedPeerPubkeyHex` differs from the
  offer's key — expected when pinning a specific peer; supply the correct key or `""` to skip.
- *`offer is not valid at the given time`*: `now` is outside `[issued_at-skew, expires_at+skew]`;
  check clock drift or that the offer is fresh.
- *`local and peer offers must be opposite sides`*: both offers are `decentralized` or both
  `centralized`; a handshake is between the two sides.

## Test evidence

`go test -race` (go1.27.5), 12 tests in `mutual_optin_handshake_test.go`: sign/verify round-trip,
tampered-payload and tampered-signature rejection, wrong-key-pin rejection, expired / not-yet-valid
rejection, malformed-shape rejection, mutual-intersection negotiation, fail-closed on a bad peer
offer, same-side rejection, negotiated policy feeding `ResolveFailsafeDiscoveryChain`, replay
rejection, and bounded-guard fail-closed. See the HistoryTest run linked from
[CHANGELOG](../CHANGELOG.md) and [SECURITY-LOG](../SECURITY-LOG.md).
