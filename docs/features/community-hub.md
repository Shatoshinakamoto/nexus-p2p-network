# Community sharing hub on the gateway (CSH-14)

Plan: nexus-engine [`docs/roadmap/COMMUNITY-SHARING-HUB-PLAN.md`](https://github.com/Shatoshinakamoto/nexus-engine/blob/main/docs/roadmap/COMMUNITY-SHARING-HUB-PLAN.md);
rows owned here: [roadmap/COMMUNITY-SHARING-HUB.md](../roadmap/COMMUNITY-SHARING-HUB.md). Code:
`P2P-AI-Gateways/Go/internal/gateway/community_hub.go`, reader `P2P-AI-Nodes/Go/sharepkg`. Off by default
(`GATEWAY_HUB=on`). Experimental, built 2026-12-22.

## 1. Overview

NEXUS nodes share quorums, LoRA adapters (with which base model and family they fit), skills, MoE router setups,
prompts, settings and models as signed `nexus-share-v1` packages (built in nexus-engine `crates/nexus-share`). The
gateway hub is the place a node can **list** such a package for everyone on the network, **find** listings (search
words, kind, category, publisher, mature switch), **download** the exact signed manifest, and post or read signed
**provider leases** ("I keep serving this package until ...") so readers see how many peers keep an item available.

The hub stores manifests and leases only. The package bytes travel between nodes (the NEXUS swarm block exchange,
optionally public IPFS), and every reader verifies the signature and hashes every block itself.

When the benchmark queue is on, listing a `model` package also queues its automatic Quick benchmark jobs (NBS-16,
[benchmark-queue.md](benchmark-queue.md)).

## 2. How it works

```mermaid
sequenceDiagram
  participant P as Publisher node
  participant G as Gateway hub
  participant R as Reader node
  P->>P: nexus-share pack (signed manifest.json + content.car)
  P->>G: POST /v1/hub/listings {manifest}
  G->>G: sharepkg.VerifyManifest (canonical text, Ed25519 or hybrid, field rules)
  P->>G: POST /v1/hub/leases {lease} (nexus-share lease)
  R->>G: GET /v1/hub/listings?q=sql&kind=lora
  R->>G: GET /v1/hub/listings/{cid} (signed manifest text, availability)
  R->>R: nexus share fetch / desktop "Fetch and install" (verifies again, fetches blocks from seeders)
```

- **Listings** are keyed by the manifest CID (CIDv1, raw codec, SHA-256 of the manifest bytes), the same id
  nexus-share and the desktop use. Listing the same manifest again answers 200 with the existing listing.
- **Search** matches every word against name, title, summary and tags; filters are kind, category (a top category
  also matches its sub-categories), publisher key and `mature=true`. Newest first, 50 per page (at most 200).
- **Node sync**: `GET /v1/hub/manifests?after=<listed_at>` pages through the signed manifest texts in listing order,
  so a node can keep its own index (`nexus-share index-add`) in step with a hub.
- **Leases**: a lease must name a manifest listed on this hub and that manifest's root CID; one lease per provider
  key per manifest (a newer `from` replaces the older); up to 64 providers per listing. Availability is the number
  of active leases and the latest end time; `recruit` is true below 3 providers or when coverage ends within 2 days
  (the same rule as nexus-share `lease.rs`).
- **Benchmark hook**: a `model` listing calls the NBS-16 automatic Quick path in-process: modality from a
  `models/<modality>` category (else `text`), size from the manifest's file sizes, owner = the publisher key, order
  time = the hub's listing time. Repeating it joins the same jobs.
- **Storage**: with `GATEWAY_HUB_DIR` the manifests live in `manifests/<cid>.json` and the index (listing times,
  uploader key ids, active leases) in `index.json`, all owner-only and written atomically.

## 3. How it is secure

| Threat (STRIDE) | Control | Standard |
|---|---|---|
| Forged or altered manifest or lease (S, T) | `sharepkg` accepts only the canonical text; Ed25519 over the record without `sig`, or hybrid Ed25519 AND ML-DSA-65 over the `NEXUS-HYBRID-SIG-V2` message with the format's domain line; a partial post-quantum set is malformed; `NEXUS_REQUIRE_PQ` refuses Ed25519-only records (unknown values = on) | CWE-347, CWE-757, CWE-636, NIST SC-13, FIPS 204 |
| Changed files on the gateway's disk (T) | every stored manifest is verified again at start-up and must hash to its CID; a mismatch stops the start instead of starting empty | CWE-345, CWE-636, NIST SI-7 |
| Equivocation: one publisher, two contents for one name and version (S, T) | the second is refused with 409 `conflict`; the first stays | NIST SI-7 |
| Fake availability / lease replay (S) | lease must match a listed manifest and its root; one per provider key and manifest, only a newer one replaces it; 30-day maximum, post-dated refused, ended refused, only active ones counted or served | CWE-294, CWE-613 |
| Unauthenticated use (S, E) | off by default; every route needs a key; writes pass the key's rate and quota; delete by the uploader or an admin only | NIST CM-7, AC-3, CWE-285 |
| Hostile query values (T) | words at most 200 characters without control characters, kind and category `[a-z0-9/-]{1,80}`, publisher 64 hex, CID by its own parser; file names are the CID text only | CWE-20, CWE-22 |
| Flooding (D) | 256 KiB per manifest, 16 KiB per lease, one listing per key per 2 s, 256 listings per key, 20,000 listings and 512 MiB per gateway, 64 providers per listing, 200 results per page, body read with a hard cap | CWE-400, CWE-770 |
| Who uploaded what (I) | the uploader key id is never shown to other keys (only `mine` to the uploader and admins); no IP addresses in any answer; mature listings hidden unless asked for | CWE-200, CWE-359 |
| Log injection or leaks (R, I) | log lines carry key id, CID, kind, size and fixed words only | CWE-117, CWE-532, NIST AU-3 |
| Script in a README or title (T) | JSON answers only (nosniff); titles and summaries are plain text without control characters; READMEs are rendered by the clients' safe renderers, never by the gateway | CWE-79, CWE-150 |
| Benchmark queue abuse through listings (E) | the hook uses the hub's own listing time and the publisher key as owner (it can watch or cancel, never grade its own jobs); runs only when `GATEWAY_BENCH=on` | CWE-285, CWE-345 |

The hub is not a trust anchor: a reader still decides which publisher keys it trusts and verifies everything again.
Following these controls does not by itself make a deployment compliant with any standard; that needs an assessment.

## 4. How to use it

```bash
# Gateway (operator)
export GATEWAY_HUB=on
export GATEWAY_HUB_DIR=/var/lib/p2p-gateway/hub   # optional; owner-only folder, empty = memory only

# Publisher node: pack and sign with nexus-engine's tool, then list it
nexus-share pack ./my-adapter --out ./pkg --kind lora --name py-lora --version 1.0.0 --title "Python LoRA" \
  --summary "Better Python." --licence Apache-2.0 --key-dir ~/.nexus/share-keys
jq -Rs '{manifest: .}' ./pkg/manifest.json | curl -s -H "Authorization: Bearer $P2P_KEY" \
  -H 'Content-Type: application/json' -d @- https://gateway.example/v1/hub/listings
nexus-share lease --manifest ./pkg/manifest.json --key-dir ~/.nexus/share-keys --out lease.json --days 14
jq -Rs '{lease: .}' lease.json | curl -s -H "Authorization: Bearer $P2P_KEY" \
  -H 'Content-Type: application/json' -d @- https://gateway.example/v1/hub/leases

# Reader: search, then take the signed manifest to `nexus share fetch` or the desktop Community card
curl -s -H "Authorization: Bearer $P2P_KEY" 'https://gateway.example/v1/hub/listings?q=python&kind=lora'
curl -s -H "Authorization: Bearer $P2P_KEY" https://gateway.example/v1/hub/listings/<cid> | jq -r .manifest > m.json
```

Routes and answers: [api/gateway.md](../api/gateway.md#community-sharing-hub-csh-14-go-gateway-only). Settings:
[configuration/nexus-fabric.md](../configuration/nexus-fabric.md).

## 5. Dependencies

Go standard library only: `crypto/ed25519`, `crypto/mldsa` (ML-DSA-65, FIPS 204, in the standard library since Go
1.26; the module uses the go1.27.x toolchain), `crypto/sha256`, `encoding/base32`, `encoding/json`. No new module
dependency, so `go.sum` is unchanged; govulncheck is run in CI on both modules (check date in the test run below).

## 6. Limitations & known risks

- Votes and "works with" reports, abuse reports and mirroring of package bytes are not built yet (later CSH-14 work);
  signed index snapshots and their federation exchange are CSH-15; Go nodes seeding and signing leases are CSH-16;
  the verified-publisher badge from MFA contributor accounts is CSH-17.
- Search is a word scan over at most 20,000 listings, not a ranked full-text index (nodes keep an FTS5 index).
- A listing proves who signed a package, not that it is good: readers should prefer publisher keys they trust.
- Listing times of the same millisecond are kept on one sync page, so a page can be slightly longer than `limit`.

## 7. Troubleshooting

| Answer | Meaning | Fix |
|---|---|---|
| 404 `not_found` on every route | `GATEWAY_HUB` is off | Set `GATEWAY_HUB=on` and restart |
| 400 `bad_manifest (not_canonical)` | the text was re-formatted (pretty-printed, line ending added) | send `manifest.json` exactly as `nexus-share pack` wrote it (`jq -Rs`) |
| 400 `bad_manifest (pq_required)` | the gateway runs with `NEXUS_REQUIRE_PQ` on and the manifest is Ed25519-only | pack with `--pq` |
| 409 `conflict` on a listing | this publisher key already listed another manifest for the name and version | bump the version |
| 409 `conflict` on a lease | an equal or newer lease from this provider is held, or 64 providers already | sign a newer lease |
| Start-up error "community hub manifest ... failed verification" | a stored file was changed or damaged | restore it from backup or remove it and its index entry |

## 8. Test evidence

- [2026-12-22_045023Z_hub_3c2383d](../../HistoryTest/runs/2026-12-22_045023Z_hub_3c2383d/RUN.md) (pass):
  `P2P-AI-Nodes/Go/sharepkg` (Rust-signed manifest and lease vectors, Ed25519 and hybrid; tamper, downgrade,
  canonical, field and period refusals) and the 5 `community_hub_test.go` tests under `-race`, plus API docs
  coverage. The full `go test -race ./...` of P2P-AI-Gateways/Go passed before the commit.
