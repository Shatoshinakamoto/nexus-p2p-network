# Community sharing hub: P2P-AI side (CSH rows)

Status: **CSH-14 partly built 2026-12-22** ([features/community-hub.md](../features/community-hub.md): listings,
search, node sync, provider leases, benchmark hook, Go reader `P2P-AI-Nodes/Go/sharepkg`); CSH-15 built 2026-12-22 (federation between trusted members, section 9 of the feature page); CSH-16 built 2026-12-22 (Go node seeding, `p2pshare`, section 10); CSH-17 built 2026-12-22 (verified publisher badge, section 11). The full plan, format and owner decisions live in nexus-engine
[`docs/roadmap/COMMUNITY-SHARING-HUB-PLAN.md`](https://github.com/Shatoshinakamoto/nexus-engine/blob/main/docs/roadmap/COMMUNITY-SHARING-HUB-PLAN.md).
This page lists only the rows this repository owns.

## What the hub is

One signed, content-addressed package format (`nexus-share-v1`) for every shareable NEXUS item: quorums, LoRA
adapters (with "which model is this for / what else does it fit" grades), skills, MoE router setups, redacted
settings, MCP toolkits, prompts, runtime presets, embodied and NXDB packs, and model files. Items carry a summary, a
Markdown README preview, categories and tags, and are searchable. Content is served by many providers: the publisher,
users who seed, volunteers holding time-limited **leases**, gateways and federation hubs, and optionally public IPFS.
Nobody has to be trusted for the bytes: every block is hashed by the reader.

## What this repository builds

| Id | Task | Builds on |
|---|---|---|
| CSH-14 | **Partial 2026-12-22:** listings, search, signed-manifest download, node sync, provider leases, uploader delete, NBS-16 benchmark hook, votes and "works with" reports (section 13), admin package mirrors `GATEWAY_HUB_MIRROR` (section 14, 2026-12-22). Open: automatic mirroring of popular items from seeders (abuse reports are on the master, CSH-19). Gateway hub routes `/v1/hub/*`: listings, signed index snapshots, leases, votes and "works with" reports, abuse reports, optional mirroring. Off by default (`GATEWAY_HUB`). Same storage, caps, owner-only file and vote rules as `embodied_commons.go` | [features/embodied-commons.md](../features/embodied-commons.md) |
| CSH-15 | **Done 2026-12-22** (`hub_federation.go`, `GATEWAY_HUB_FEDERATION`, `GATEWAY_HUB_FEDERATION_HUB`): listings and their leases, verified twice, trusted members only, never re-shared. Federation exchange of index snapshots and leases (hello feature `hub_v1`, trusted members only) | federation hub, `federation_inventory.go` |
| CSH-16 | **Done 2026-12-22** (`P2P-AI-Nodes/Go/sharestore`, `cmd/p2pshare`): store, CAR import, completeness walk, exchange answers, leases within operator caps, checked against the Rust tool. Go node: seed blocks and hold leases within operator caps | node packages |
| CSH-17 | **Done 2026-12-22** (`hub_publishers.go`, `p2pshare publisher-proof`, `?verified=true`). Verified publisher badge for keys bound to MFA contributor accounts | contributor accounts |

Rules carried over: the gateway is never a trust anchor (readers verify signatures and hashes themselves), no IPs in
listings, caps per key and per gateway, log only key id / item id / size, commits signed off (`git commit -s`, DCO).

## Security notes (planned controls)

CWE-345/347 (signed manifests, hashed blocks), CWE-400/770 (caps and rate limits), CWE-79 (Markdown rendered safely
by clients, never as HTML by the gateway), CWE-502 (no pickle weights), CWE-732 (owner-only storage), CWE-117/532
(log hygiene). Revocation lists come from the Private master (CSH-18, built 2026-12-22); the gateway reads them with `GATEWAY_HUB_REVOCATIONS_URL` (`hub_revocations.go`, community-hub.md section 12).
