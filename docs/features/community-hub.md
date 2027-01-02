# Community sharing hub on the gateway (CSH-14)

Plan: nexus-engine [`docs/roadmap/COMMUNITY-SHARING-HUB-PLAN.md`](https://github.com/Shatoshinakamoto/nexus-engine/blob/main/docs/roadmap/COMMUNITY-SHARING-HUB-PLAN.md);
rows owned here: [roadmap/COMMUNITY-SHARING-HUB.md](../roadmap/COMMUNITY-SHARING-HUB.md). Code:
`P2P-AI-Gateways/Go/internal/gateway/community_hub.go`, reader `P2P-AI-Nodes/Go/sharepkg`. Off by default
(`GATEWAY_HUB=on`). Experimental, built 2026-12-22.

## 1. Overview

NEXUS nodes share quorums, LoRA adapters (with which base model and family they fit), skills, MoE router setups,
prompts, settings, models and collections (signed lists of such items) as signed `nexus-share-v1` packages (built in nexus-engine `crates/nexus-share`). The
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
  (the same rule as nexus-share `lease.rs`). `GET /v1/hub/listings?needs_keepers=true` lists those items, fewest keepers
  first (CSH-51). Items whose files are hosted elsewhere, and items learned from another member (only a part of their leases
  travels), are left out. It is a hint for people who want to help and obliges nobody.
- **Benchmark hook**: a `model` listing calls the NBS-16 automatic Quick path in-process: modality from a
  `models/<modality>` category (else `text`), size from the manifest's file sizes, owner = the API key that listed it
  (it sees the jobs at `GET /v1/bench/jobs` and may cancel them), order time = the hub's listing time. Publishing the
  same manifest again joins the same jobs and queues those that are missing. The answer says how many jobs are queued
  and, when some are not, why (`bench.reason`).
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
| Benchmark queue abuse through listings (E) | the hook uses the hub's own listing time, and the jobs belong to the API key that listed the model, so its cap for unfinished jobs holds. That key, and a provider whose node key signed the listing, are never given a benchmark of this model, whoever asked for it; runs only when `GATEWAY_BENCH=on` | CWE-285, CWE-345, CWE-770 |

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

- Votes and "works with" reports are built (section 13); abuse reports go to the Private master (CSH-19);
  package mirrors (section 14) are uploaded by an admin, not fetched automatically from seeders;
  Go nodes seeding and signing leases are CSH-16; the verified-publisher badge from MFA contributor accounts is
  CSH-17.
- Federation (section 9) sends listings in rotating batches of 8 every 10 minutes, so a gateway with many listings
  takes a while to reach every member; a listing deleted on its own gateway stays on receivers until they restart or
  prune it (learned listings are memory only).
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
- [2026-12-22_050545Z_hub_98c8bb4](../../HistoryTest/runs/2026-12-22_050545Z_hub_98c8bb4/RUN.md) (pass): CSH-15 federation tests
  (`hub_federation_test.go`, 5) with the CSH-14 hub and ENW-1 federation tests under `-race`; the full gateway
  suite passed before the commit.

## 9. Federation between trusted members (CSH-15)

Trusted members of one federation exchange their community hub listings, so a search on one gateway also finds what
was listed on the others. Code: `P2P-AI-Gateways/Go/internal/gateway/hub_federation.go`. Three opt-ins, all off by
default:

| Party | Switch | What it does |
|---|---|---|
| sender (member) | `GATEWAY_HUB_FEDERATION=share` or `both` (needs `GATEWAY_HUB=on`) | every 10 min after a heartbeat, and only when the hub announced `hub_v1`, `POST /v1/member/hub {accept, manifests[], leases[]}` with up to 8 of the listings uploaded to this gateway (rotating, at most 64 KiB each) and up to 2 active leases each (16 a call) |
| hub | `GATEWAY_HUB_FEDERATION_HUB=on` (announces hello feature `hub_v1`) | takes batches only from members approved as `trusted`; verifies each manifest and lease (`sharepkg`), stamps `from` (`m-` + 12 hex of the member id), relays as signed command `fed_hub_listings` to accepting trusted members (fan-out 64, at most 4 queued), stores nothing |
| receiver (member) | `GATEWAY_HUB_FEDERATION=accept` or `both` | verifies every manifest and lease again and adds them to its hub in memory; they show in `GET /v1/hub/listings` with `"from"` |

```mermaid
sequenceDiagram
  participant A as Member A (share)
  participant H as Federation hub (hub_v1)
  participant B as Member B (accept)
  A->>H: POST /v1/member/hub {manifests, leases}
  H->>H: trusted? verify each record, stamp from
  H-->>B: signed fed_hub_listings (next heartbeat)
  B->>B: verify again, refuse equivocation, store in memory
```

How it is secure:

- Trusted members only (NIST AC-3): a member of `public` trust gets 403 `not_trusted` and stops asking for that
  session; the hub relays only to trusted members.
- Records verified at the hub and again at the receiver (CWE-345, CWE-347, NIST SI-7), with `NEXUS_REQUIRE_PQ`
  honoured on both (CWE-757). A lease must name a manifest of the same batch, carry its root and be active (CWE-613).
- Provenance comes from the hub's session, not from the sender (CWE-807).
- Never re-shared: a learned listing keeps its origin and is never sent on, so there are no loops. A local listing
  always wins: listing the same manifest on the receiver makes it local. A learned manifest whose publisher, name
  and version already map to another manifest is refused (equivocation).
- Bounded (CWE-400, CWE-770): one call per member per minute at the hub, 8 manifests and 16 leases a call,
  2,000 learned listings per origin and 10,000 in total (oldest seen go first), inside the hub's own caps. Learned
  listings are not written to `GATEWAY_HUB_DIR`. Logs carry counts and the origin label only (CWE-532).

Example (two member gateways and their federation hub):

```bash
# federation hub
GATEWAY_FEDERATION_HUB=on GATEWAY_HUB_FEDERATION_HUB=on ./gateway
# each member (approved by the hub admin with trust "trusted")
GATEWAY_FEDERATION=on GATEWAY_HUB=on GATEWAY_HUB_FEDERATION=both ./gateway
# on member B, ten minutes later
curl -s -H "Authorization: Bearer $KEY" https://gw-b.example.org/v1/hub/listings | jq '.data[] | {name, from}'
```

| Answer or log | Meaning | Fix |
|---|---|---|
| member log `hub_listings_unavailable code=not_trusted` | the hub approved this member as `public` | ask the hub admin to approve it as `trusted` |
| nothing arrives, no log line | the hub did not announce `hub_v1` | set `GATEWAY_HUB_FEDERATION_HUB=on` on the hub |
| receiver log `conflicts=1` | a learned manifest equivocates with one already held | nothing to do; the first one seen stays |

## 10. Go node seeding and leases (CSH-16)

A Go node can hold packages and promise to serve them, the same way a NEXUS node does with `nexus-share seed` and
`nexus-share lease`. Library `P2P-AI-Nodes/Go/sharestore`, command [`p2pshare`](../commands/p2pshare.md).

| Piece | What it does | Mirrors (nexus-engine `crates/nexus-share`) |
|---|---|---|
| `Store` | one file per block, named by CID; re-hash on write and read; byte cap; 0700, no symlinked folder | `blocks.rs` `DiskBlocks` |
| `ImportCAR` | reads a package's `content.car` (single-root header only), checks every block | `car.rs` `read_car`, `blocks.rs` `seed_car` |
| `Missing` | walks the dag-pb tree; empty = complete | `blocks.rs` `missing`, `unixfs.rs` `decode_node` |
| `Serve` | HAVE (bitmap) and GET answers with the same status codes; denied learns nothing; busy refuses GET | `exchange.rs` `serve` |
| `PlanLeases`, `SignLease` | lease only complete packages, at most `MaxPackages`, 1-30 days, renew two days before the end | `lease.rs` |

How it is secure: content addressing on every read and write (CWE-345, NIST SI-7); file names are CID text only
(CWE-22, CWE-59); atomic writes (CWE-367); every size bounded (CWE-400, CWE-409, CWE-770); the operator's caps decide
what is leased; `serve` listens on loopback unless told otherwise (NIST CM-7); keys are owner-only (CWE-732). On
Windows the store folder inherits its parent's ACL (TODO(security): owner-only DACL as the gateway does).

Cross-language check (in the test run below): `nexus-share` packs a package; `p2pshare` imports, checks and leases it
with the same key file; `nexus-share availability` accepts the Go-signed lease and `nexus-share fetch --peer-store`
installs the package from the Go-written store, byte-identical. Run:
[2026-12-22_051341Z_node-share_99ceb29](../../HistoryTest/runs/2026-12-22_051341Z_node-share_99ceb29/RUN.md) (pass).

Limitations: `p2pshare serve` speaks the exchange protocol over plain HTTP for a local proxy or tunnel; the swarm
transport (nexus-swarm request types 48/49 over QUIC) is NEXUS-only. Leases are posted to one gateway per run.

## 11. Verified publisher badge (CSH-17)

A listing shows `"verified": true` when its publisher key is bound to a contributor account on this gateway. Binding
needs an account sign-in with the `contribute` scope, which the account service grants only after a multi-factor
sign-in (passkey, or password plus authenticator code). Code: `hub_publishers.go`; needs
`GATEWAY_CONTRIBUTOR_ACCOUNTS=on|require` and `GATEWAY_HUB=on`.

```bash
# 1. contributor (account token with the contribute scope)
curl -s -X POST -H "Authorization: Bearer $ACCOUNT_TOKEN" https://gw.example.org/v1/contributor/challenge
# 2. where the publisher key lives (nexus-share's share-ed25519.pk8 works)
p2pshare publisher-proof --key ~/.nexus/share-keys/share-ed25519.pk8 --gateway-id gw-1 --challenge p2pcb1_... > proof.json
# 3. contributor
curl -s -X POST -H "Authorization: Bearer $ACCOUNT_TOKEN" --data @proof.json https://gw.example.org/v1/contributor/publishers
# readers: only verified publishers
curl -s -H "Authorization: Bearer $KEY" "https://gw.example.org/v1/hub/listings?verified=true"
```

How it is secure: MFA account only (NIST IA-2(1), SP 800-63B AAL2); possession of the key proven over a single-use,
10-minute challenge that names this gateway (CWE-287, CWE-294, CWE-347), consumed before the check, with bad proofs
counted toward the per-IP lockout (NIST AC-7); one account per key, own bindings only (NIST AC-3, CWE-639); at most
`GATEWAY_CONTRIBUTOR_MAX_NODES` keys per account and 10,000 in total (CWE-770); `GATEWAY_HUB_DIR/publishers.json`
owner-only and checked at start (CWE-636, CWE-732). The badge is a boolean; no account data is shown (CWE-359).

What it means: a person with an MFA account here holds the key. It does not say the package is good. The badge is
per gateway: listings learned by federation (section 9) show the receiver's own badge state. With several replicas
(`GATEWAY_REDIS_URL`) each replica keeps its own publisher bindings (limitation; bind on each, or run one replica for
the hub).

| Answer | Meaning | Fix |
|---|---|---|
| 403 on `/v1/contributor/publishers` | the token lacks the `contribute` scope (no MFA sign-in) or is a plain key | sign in with a passkey or authenticator code |
| 400 "does not prove the publisher key" | wrong key file, gateway id or challenge | ask a new challenge; use the gateway id it returned |
| 409 "bound to another account" | someone else bound this key | the other account unbinds it, or an admin removes it |
| 404 on every publisher route | `GATEWAY_HUB` or contributor accounts are off | turn both on |

Test evidence: [2026-12-22_052434Z_hub_d7a838b](../../HistoryTest/runs/2026-12-22_052434Z_hub_d7a838b/RUN.md) (pass; full gateway suite passed before the commit).

## 12. Master revocation list (CSH-18)

The Private master is the revocation authority of the hub: it signs a list of revoked manifest CIDs and publisher keys
(`GET /v1/hub/revocations`, the private master repository, `master/registry/src/hub_authority.ts`). With
`GATEWAY_HUB_REVOCATIONS_URL` and the pinned `GATEWAY_HUB_REVOCATIONS_KEY` set, the gateway fetches the list every
`GATEWAY_HUB_REVOCATIONS_POLL_SEC` (default 300) and:

- removes listings of revoked items and of revoked publishers (local manifests are deleted from `GATEWAY_HUB_DIR`;
  learned ones are dropped),
- refuses new listings of them with 403 `revoked`,
- never learns them from federation members (section 9).

The list is `{"list": "<canonical JSON>", "sig": hex}`; `sig` is Ed25519 over
`"NEXUS-SHARE-HUB-REVOCATIONS-V1\n" + list` with the master key. Code: `hub_revocations.go`; cross-language vector
`P2P-AI-Gateways/Go/internal/gateway/testdata/hub-authority-vector.json` (same bytes as the master's
`master/registry/tests/fixtures/hub-authority-vector.json`; keep both copies in step).

```bash
GATEWAY_HUB=on GATEWAY_HUB_DIR=/srv/gw/hub \
GATEWAY_HUB_REVOCATIONS_URL=https://master.example.org \
GATEWAY_HUB_REVOCATIONS_KEY=<64 hex from the master's "hub authority on" log line> ./gateway
```

How it is secure: only lists that verify with the pinned key are used (CWE-345, CWE-347, NIST SC-13); newer-only, so
an old list cannot un-revoke anything, and a list more than 5 minutes in the future is refused (CWE-294); strict JSON
and allow-listed CIDs and keys (CWE-20); no redirects, TLS 1.2+, 8 MiB and 10 s caps (CWE-918, NIST SC-8,
CWE-400). The last good list is stored owner-only in `GATEWAY_HUB_DIR/revocations.json` and verified again at start;
a stored list that no longer verifies stops start-up (CWE-636, CWE-732). Errors are logged once per change, without
bodies (CWE-532, CWE-779).

Limits: an unreachable master keeps the last good list, so a new revoke waits until the master answers. Un-revoking
does not bring a removed listing back; the publisher lists it again. Each replica polls on its own.

| Symptom | Fix |
|---|---|
| start-up refuses `GATEWAY_HUB_REVOCATIONS_URL ...` | https URL (or loopback http), both settings, `GATEWAY_HUB=on` |
| log `revocation list: signature does not verify` | wrong `GATEWAY_HUB_REVOCATIONS_KEY`; copy it from the master's start-up line |
| start-up refuses `stored hub revocation list` | `revocations.json` was changed on disk; delete it, the next poll fetches a fresh list |

Test evidence: [2026-12-22_054241Z_hub_6be36ac](../../HistoryTest/runs/2026-12-22_054241Z_hub_6be36ac/RUN.md) (pass; full gateway suite passed before the commit).

## 13. Votes and "works with" reports (CSH-14, CSH-25)

Anyone with a key can post a signed `nexus-share-vote-v1` record for a listed item: "this item version works / is
broken", optionally "... with <target>" (a model, quant or runtime label such as `Qwen/Qwen2.5-0.5B-Instruct`).
Votes are made with `nexus-share vote` (nexus-engine) or `sharepkg.SignRecord` in Go; the format is nexus-engine
`docs/files/share-package-format.md` section 7a.

| Method | Path | Body / answer |
|---|---|---|
| `POST` | `/v1/hub/votes` | `{"vote": "<signed text>"}` -> 201 `{accepted, tally}` |
| `GET` | `/v1/hub/listings/{cid}/votes` | `{object, data: [newest 500 signed vote texts], total, scored_by, tally: [{with, works, broken, score}]}` |

```bash
nexus-share vote --manifest manifest.json --key-dir ~/.nexus/share-keys --out vote.json \
  --works --with Qwen/Qwen2.5-0.5B-Instruct --note "loads and answers"
curl -sS -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
  --data "$(jq -Rs '{vote: .}' < vote.json)" https://gw.example.org/v1/hub/votes
curl -sS -H "Authorization: Bearer $KEY" https://gw.example.org/v1/hub/listings/<cid>/votes
```

The tally keeps one vote per voter key and target (newest `at` wins; a tie counts as broken) and ranks targets by
the Wilson lower bound (95 %), the same rule as nexus-engine `vote.rs` and `sharepkg.TallyVotes`. Readers can verify
and tally the served texts again.

**Packs have one score (CSH-37).** Items of kind `embodied-pack` and `nxdb-pack` take no votes here: a vote for one is
refused with `scored_by_replays`, and their votes answer has `"scored_by": "replays"` with an empty tally (every other
kind: `"votes"`). The embodied commons replays packs and scores them from the results; read that score at
`GET /v1/embodied/hub?cid=<cid>` ([embodied-commons.md](embodied-commons.md)). A second score that nobody measured
could disagree with it. Pack votes that an older version stored in `votes.json` are dropped at start.

How it is secure: votes verify before they are stored and again when `GATEWAY_HUB_DIR/votes.json` is loaded (a vote
changed on disk is dropped) (CWE-347, NIST SI-7); own signature domain, so a vote is never a manifest or lease
signature; one vote per key and target and only a newer one replaces it (CWE-294); the publisher's own key and
revoked keys (section 12) are refused, and the tally ignores the publisher (OWASP API6); 16 KiB per vote, 2,000 per
listing, 64 MiB per gateway, 120 votes per API key per hour, 500 texts per answer (CWE-400, CWE-770); notes are
never logged (CWE-532); `votes.json` is written atomically in the owner-only hub folder (CWE-732).

Limits: one person with many keys can still cast many votes (each key once); the Wilson bound and the verified
publisher badge make that costly, but it is a hint, never a trust signal: content is always checked by CID, and the
runtime's load check is the final word on "works with". Votes are not shared between federated gateways yet.

| Symptom | Fix |
|---|---|
| 400 `bad_vote (post_dated)` | the signer's clock is more than 10 minutes ahead |
| 403 `forbidden` | the publisher's own key cannot vote on its item |
| 409 `scored_by_replays` | the item is a pack; replay it and vote in the embodied commons instead |
| 409 `conflict` | an equal or newer vote from this key for this target is held; sign a newer one |
| 429 `rate_limited` | 120 votes per API key per hour |

Test evidence: [2026-12-26_132846Z_hub_69cf454](../../HistoryTest/runs/2026-12-26_132846Z_hub_69cf454/RUN.md) (whole gateway suite), `hub_votes_test.go` and `sharepkg/vote_test.go`.

## 14. Package mirrors (CSH-14)

With `GATEWAY_HUB_MIRROR=on` (and `GATEWAY_HUB=on`, `GATEWAY_HUB_DIR`) the gateway can keep the bytes of listed
packages, so an item stays available when no seeder is online (storage tier T4 in the nexus-engine plan). An admin
chooses what to host and uploads the package's CAR, which `nexus-share pack` writes beside the manifest
(`content.car`); the hub never fetches bytes on its own.

| Method | Path | Who | Answer |
|---|---|---|---|
| `PUT` | `/v1/hub/listings/{cid}/car` | admin | `{mirrored: true, root_cid, blocks, took_ms}`; 200 again when already mirrored |
| `GET` | `/v1/hub/listings/{cid}/car` | any key | the CAR v1, root block first (DFS), each block once |
| `DELETE` | `/v1/hub/listings/{cid}/car` | admin | `{mirrored: false}` |

A listing view and search row show `"mirrored": true` when this gateway holds the bytes.

```bash
# operator: host a listed package
curl -sS -X PUT -H "Authorization: Bearer $ADMIN_KEY" -H 'Content-Type: application/vnd.ipld.car' \
  --data-binary @content.car https://gw.example.org/v1/hub/listings/<manifest cid>/car
# anyone with a key: download it, then install with the signed manifest (checks every block and file again)
curl -sS -H "Authorization: Bearer $KEY" -o pkg.car https://gw.example.org/v1/hub/listings/<manifest cid>/car
```

How it works: the upload goes to a temporary block store under `<GATEWAY_HUB_DIR>/mirror/`; `sharestore.ImportCAR`
hashes each block against its CID; the CAR root must equal the listing's signed `root_cid` and the DAG must be
complete (`sharestore.Missing`); only then are the blocks copied into `mirror/blocks` (blocks shared with another
mirror are stored once) and `mirror/mirrors.json` records manifest CID -> root. On start every mirror is checked for
completeness again and dropped if a block is missing or changed. Left-over temporary stores of a
crashed upload are removed on start. Deleting or revoking the listing drops its mirror
and removes blocks no other mirror uses.

How it is secure:
- Integrity (CWE-345, NIST SI-7): nothing enters the mirror store unless every block hashes to its CID, the root is the
  signed one and nothing is missing; readers verify again on install, so the gateway is never trusted for content.
- Access (NIST AC-3, CWE-285): only admin keys upload or remove; reading needs a key, like every hub route.
- Licence (CSH-22): pointer-only listings are never mirrored; for `model` and `dataset` the SPDX licence must be in
  the gateway licence registry without the unknown or no-host flags; revoked items and publishers (section 12) are
  refused (409 `not_allowed`, 403 `revoked`).
- Resource limits (CWE-400, CWE-409, CWE-770): the body is capped at the signed size + 2 % + 64 MiB (+16 MiB framing);
  a transfer may take one minute plus its size at 64 KiB/s (longer than the server's 30 s read timeout, still bounded);
  the store has a byte cap (`GATEWAY_HUB_MIRROR_MAX_GB`, 507 when full, the upload's blocks are removed again); one
  upload at a time (429).
- Storage (CWE-22, CWE-732): blocks are files named by CID text in the owner-only hub folder; `mirrors.json` is
  written atomically; an unreadable `mirrors.json` stops start-up (CWE-636).
- Logging (CWE-117, NIST AU-3): key id, CID and fixed reason words only.

Limits: uploads are whole-CAR (no resume); a mirror is not shared with federated gateways; a mirror does not sign a
lease, so `availability` does not count it yet; the admin decides what to host (licence and legal checks beyond the
registry flags are the operator's).

| Symptom | Fix |
|---|---|
| 404 on `/car` routes | `GATEWAY_HUB_MIRROR` is off, the item is not listed, or (GET) not mirrored |
| 400 `bad_car (root_mismatch)` | the CAR is for another package version; use the `content.car` packed with this manifest |
| 400 `bad_car (incomplete)` | the CAR misses blocks (a cut download); export it again |
| 409 `not_allowed (licence_no_host)` | the model or dataset licence forbids hosting copies; leave it pointer-only |
| 507 `bad_car (mirror_full)` | raise `GATEWAY_HUB_MIRROR_MAX_GB` or remove mirrors |

Test evidence: [2026-12-22_073031Z_hub_b8d349b](../../HistoryTest/runs/2026-12-22_073031Z_hub_b8d349b/RUN.md), [2026-12-22_073538Z_hub_f245ec6](../../HistoryTest/runs/2026-12-22_073538Z_hub_f245ec6/RUN.md), `hub_mirror_test.go` (CAR packed by nexus-engine
`nexus-share`, testdata of `P2P-AI-Nodes/Go/sharestore`) and `sharestore` `TestWriteCARRoundTrip`.
