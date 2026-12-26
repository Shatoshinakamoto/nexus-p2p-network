# Master gateway, P2P-AI-Stuns and the opt-out (design)

> **Changed 2026-11-30 by [ADR-037](../DECISIONS.md):** sharing with the master is now **opt in** (`--master`,
> `GATEWAY_MASTER` default `off`, node `serve_master` default `false`), replacing M1 and the default in M5 below; and
> STUN no longer depends on the master: setup asks the public STUN servers by default (`--stun public|custom|off`).
> See [desktop-config-gateway-sandbox.md](desktop-config-gateway-sandbox.md). The rest of this design stands.

Status: **accepted 2026-11-21**: the maintainer chose the recommended answers to M1-M7 (section 8). Built so far:
phase 1 (the STUN server setting with the "Use TandemForge template" preset) and phase 2 (the master on/off switch on
gateways, the `master` origin and the `serve_master` switch on nodes, the desktop setting with its warning). See
section 7. Decision record:
[ADR-032](../DECISIONS.md#adr-032--a-private-master-gateway-registers-public-gateways-and-p2p-ai-stuns-gateways-and-nodes-can-opt-out).
Private parts (hosting, key custody, the Cloudflare setup, the copied decentralized code) live in the private
repository the private master repository (`docs/master-gateway.md` there).

Requested by Pheonix on 2026-11-18: "P2P-AI-Stuns (... our own ... stun servers responsible for helping act as public
stun servers for us which can automatically be detected from within the applications ...) would be able to be auto
populated through eventually our P2P-AI-Master-Gateway, which will be a separate repo which we will keep private ...
gateways and stun servers ... speak and populate themselves over a centralized main server ... hosted ... on a domain
through Cloudflare ... port all the existing P2P-AI decentralized folder over to this private master repository ...
this master-gateway to also be able to send and utilize all these gateways and their connected nodes with unrestricted
access and unrestricted usage ... Include the ability for them to be able to opt out ... at the cost that if the usage
of already existing public stun servers doesn't work then they wouldn't be able to work without port forwarding and
wouldn't be auto detectable ... The P2P-AI-Desktop app should properly allow them to easily see and configure and
disable this ... use the same public stun servers as tandemforge ... a use tandemforge template button but also should
display the discoverable P2P-AI-Stuns."

## 1. Overview

Today every piece of the public network is **operator-chosen and off by default**: a gateway advertises only in the
directories its operator names (ADR-021), joins a federation hub only when given its URL and key (ADR-024, O4: "no hub
URL or key ships as a default"), and the connectivity agent asks only the STUN servers and relays its operator names
(ADR-026, Q2). That keeps the network safe, but a new volunteer has nothing to connect to until someone hands them
addresses.

The **master gateway** is one well-known server, run by the project, that:

1. keeps the **registry** of gateways and **P2P-AI-Stuns** servers that registered with it (they dial it; it never
   scans the internet);
2. publishes the list of healthy P2P-AI-Stuns servers, **signed with the master key**, so the apps can offer them;
3. is the **top federation hub**: registered gateways become members and it can send work to them and through them to
   their nodes;
4. is reached on a domain behind **Cloudflare**.

Gateways and nodes **can opt out** (decision M1). Opting out means: the gateway is not in the registry, the master
sends it no work, it is not auto-discoverable through the master, and it gets no P2P-AI-Stuns list. It then depends on
public STUN servers and the relays its operator names; if those do not work it needs port forwarding.

## 2. How it works

```mermaid
flowchart TB
  subgraph Cloudflare["Cloudflare (proxied HTTPS, orange cloud)"]
    M[master gateway<br/>registry + signed lists + top hub]
  end
  S1[P2P-AI-Stuns server<br/>p2preach stun-serve, UDP 3478<br/>DNS-only, own public IP] -->|signed register + heartbeat, HTTPS| M
  M -->|STUN probe before listing| S1
  G1[volunteer gateway<br/>master sharing ON] -->|outbound: register, federation member link| M
  G2[volunteer gateway<br/>opted out] -. nothing .- M
  N1[node, serve_master true] --> G1
  N2[node, serve_master false] --> G1
  D[desktop app / setup] -->|GET signed /v1/stuns, /v1/gateways| M
  G1 -->|STUN| S1
```

### 2.1 What already exists and is reused

| Need | Already built | Reused as |
|---|---|---|
| A gateway joins a hub without a token | Go gateway `GATEWAY_FEDERATION_OPEN` (tokenless member, origin `public_network`) and `GATEWAY_FEDERATION_HUB_OPEN` (ADR-021 3b/3c) | the master is an open hub; registered gateways are open members |
| Hubs nest, clusters, placement by pooled power | ADR-024 slices 7e-7g | the master is the root hub |
| Signed adverts with gateway id, keys, `reach` block | `decentralized/protocol` (all five nodes and the Go gateway parse it) | registration body = a signed advert, so no new signing format |
| Directory of adverts | `decentralized/directory` | the master's registry starts from this code |
| A STUN server | `p2preach stun-serve` (rate-limited per /24 and globally, logs counts only) | **P2P-AI-Stuns** = this command packaged on its own |
| Extra STUN servers in the agent | `p2preach serve --stun`, `P2P_EGRESS_REACH_STUN`, `natcheck --stun` | the setup's STUN list (phase 1) feeds all three |
| Node refuses public work | `serve_public_network` (default false) in all five nodes | model for the new `serve_master` switch |

### 2.2 New pieces

| Piece | Repo | What |
|---|---|---|
| Master registry service | The private master repository | `POST /v1/register` (signed advert of a gateway or a Stuns server), `GET /v1/stuns` and `GET /v1/gateways` (signed lists, short validity), health checks |
| Master hub deploy | The private master repository | Go gateway as open root hub + registry + web, Compose for one server behind Cloudflare |
| Gateway switch | P2P-AI | `GATEWAY_MASTER` = `on`/`off` (setup `--master-sharing`), master URL + pinned public key; `on` registers and joins the master as an open member |
| Node switch | P2P-AI | `serve_master` in node config (all five nodes), refuses commands whose origin is `master` when false |
| New origin `master` | P2P-AI | the master's work arrives with origin `master`, separate from `public_network`, so a node can serve the master but not strangers' hubs |
| P2P-AI-Stuns | P2P-AI (image, binaries) | `p2preach stun-serve` + `p2preach stuns-register` (signed heartbeat to the master) |
| Desktop | P2P-AI | Setup: master sharing checkbox with the opt-out warning; STUN list with "Use TandemForge template" and the discovered P2P-AI-Stuns list |

### 2.3 Registration

A gateway with master sharing on sends its normal signed advert (`decentralized/protocol`, the same one directories
take) to `POST /v1/register` every 10 minutes. The master checks the signature, that the advert's gateway id matches
its key, and the advert's freshness, then keeps it for 30 minutes. A P2P-AI-Stuns server sends a signed `stuns` record
(its own Ed25519 key, host, port, a nonce); the master sends it a STUN Binding request and lists it only when it answers.

### 2.4 Lists the apps read

`GET /v1/stuns` returns at most 16 healthy servers as canonical JSON signed by the master key, valid 1 hour. The
desktop app and the connectivity agent verify the signature with the **master public key built into the release**
(M7) and refuse an expired or unsigned list. The list is a suggestion: the person still chooses which servers go into
the setup.

## 3. How it is secure

| Threat (STRIDE) | Control | Reference |
|---|---|---|
| Fake master hands out attacker STUN servers or sends work (spoofing) | Master public key pinned in each release; every list and every hub command is signed; TLS to the master always verified | CWE-295, CWE-347, NIST SC-8, SC-23 |
| Someone registers a gateway that is not theirs | The advert is signed by the gateway's own key and must name that key; registration only adds the gateway's own record | CWE-345, ASVS V1.2 |
| Registry flooded with fake gateways or Stuns servers (DoS) | Per-IP and per-key rate limits, record cap, health probe before a Stuns server is listed, records expire | CWE-400, NIST SC-5 |
| STUN servers learn volunteers' public addresses (information disclosure) | Using a STUN server is always the person's choice in setup; the hint names who sees the address; the TandemForge preset fills the list only on a click | CWE-359, decision Q2 (ADR-026) |
| Master work reaches a node that did not agree (elevation) | Origin `master` is a separate trust origin; nodes refuse it when `serve_master` is false; the master never gets owner or trusted rights | NIST AC-3, AC-6, CWE-862 |
| "Unrestricted" turns into host access | Unrestricted means no gateway-side quota for the master (M2). The node's sandbox, isolation level, offered work types and resource limits are unchanged; nothing bypasses them | ADR-028, CWE-250, NIST AC-6 |
| Master key stolen | Key kept offline-signed: an online signing key certified by an offline root; rotation by a signed key-change record; the release can carry two keys during a change | NIST SP 800-57 part 1, SC-12 |
| Opt-out silently ignored | Off means no registration, no member link, and the setup writes `GATEWAY_MASTER=off`; the gateway logs at start which mode it runs; a test proves no request reaches the master URL when off | NIST CM-7, AU-2 |
| The person does not notice the default | The setup shows the master sharing choice on the first page with what it shares and what opting out costs; `setup.sh` prints the same text | CISA Secure by Design (transparency) |

Writing this design does not make anything compliant with these standards; that needs an assessment.

## 4. How to use it

1. Desktop app, Setup page, "Connectivity" group: leave **Share with the P2P-AI master gateway** on, or choose
   **Off (opt out)** and read the warning that appears under it.
2. Same group, **STUN servers**: click **Use TandemForge template** (phase 1), or **Use P2P-AI-Stuns** (phase 5). That
   button fills in servers from the master's signed list, verified by the app, and appears once the master is live and
   lists servers. The Connectivity page shows that list, or why there is none.
3. Press Set up. With sharing off, the setup's node also gets `serve_master: false`, so it refuses master work even if
   a hub sends some.

Command line, today:

```bash
# Opt out of the master gateway (gateway and node); the script prints what this costs.
deploy/volunteer/setup.sh --role both --master off
```

The gateway joins the master only when all of these hold: `GATEWAY_MASTER=on` (default), a master address is known
(`GATEWAY_MASTER_URL`, built into releases from phase 6; empty today, so nothing is sent anywhere),
`GATEWAY_FEDERATION_KEY_FILE` is set (the volunteer compose sets it), and the gateway is not already a member of
another hub (then master work reaches it through that hub). The start-up log says which case applies.

```bash
deploy/volunteer/setup.sh --role both --relay https://relay.example.org \
  --stun-servers stun.l.google.com:19302,stun.cloudflare.com:3478,stun1.l.google.com:19302,stun.nextcloud.com:3478
```

## 5. Dependencies

No new third-party dependency in phase 1. The master registry starts from `decentralized/directory` (Node.js, its own
locked dependencies) and the Go gateway; dependency checks are done when that code is copied (phase 3). Cloudflare is a
hosting service, not a library.

## 6. Limitations and known risks

* **Cloudflare's proxy carries HTTPS, not STUN.** STUN is UDP on port 3478; Cloudflare's normal proxy (orange cloud)
  does not pass it. P2P-AI-Stuns servers need their own public IP with a DNS-only (grey cloud) record. The master's
  HTTPS API can be proxied.
* **A central point.** If the master is down, new volunteers get no list and no master work; gateways keep their
  current nodes, members and named relays. Nothing in the existing decentralized design depends on the master.
* **Opt-out default is a privacy trade-off** (M1). Sharing on by default sends the gateway's advert (its id, key,
  public host or relay name, models) to the master.
* The TandemForge preset uses Google, Cloudflare and Nextcloud STUN servers: their operators see this computer's public
  address, as the hint says.

## 7. Phases

| Phase | What | Where | Status |
|---|---|---|---|
| 1 | Setup STUN list (`--stun-servers`, `P2P_REACH_STUN_SERVERS`), options `presets` with **Use TandemForge template**, agent + natcheck use the list, Connectivity page shows it and a "P2P-AI-Stuns: none published yet" panel | P2P-AI | built (this PR) |
| 2 | Origin `master`, node `serve_master` (5 nodes), gateway `GATEWAY_MASTER` on/off + pinned key, desktop checkbox with the warning | P2P-AI | built (this PR); the master URL and key stay empty until phase 6 |
| 3 | Master registry service + root hub deploy, copy of decentralized code | The private master repository | registry, Compose deploy and local test runs built and merged 2026-11-21 (the private master repository, #1, tested locally first, per the maintainer); the Cloudflare tunnel profiles are tested in phase 6 |
| 4 | P2P-AI-Stuns image and binaries, `stuns-register` heartbeat | P2P-AI | built 2026-11-21 ([p2p-ai-stuns.md](p2p-ai-stuns.md)) |
| 5 | Desktop reads and verifies the signed Stuns list, shows it beside the TandemForge preset | P2P-AI | built 2026-11-23 (desktop core `master_list`, Connectivity page, Setup **Use P2P-AI-Stuns**; dormant until phase 6 ships the registry address and root key) |
| 6 | Cloudflare domain, first live master + 2 Stuns servers | The private master repository, Pheonix | needs Pheonix's domain and server |

Releases stay paused (2026-11-21): binaries for P2P-AI-Stuns are built and tested, not released.

## 8. Decisions for the maintainer

Answered 2026-11-21: **all recommended answers** (the maintainer chose "Go with recommendations").

| | Question | Recommended | Alternative |
|---|---|---|---|
| M1 | Default for sharing with the master | **On by default (opt-out)** as asked, shown on the first setup page with the cost of opting out, never hidden | Off by default (opt-in) |
| M2 | What "unrestricted" means | **No gateway-side quota or rate cap for master work, all offered models; the owner's own requests first; the node's sandbox, isolation and work types unchanged** | The same caps as public-network work |
| M3 | What the master is built from | **The Go gateway as open root hub + a small registry service, in the private master repository** | A new master from the TypeScript decentralized gateway |
| M4 | "Port the decentralized folder" | **Copy** `gateway`, `gateway-core`, `web`, `directory` into the private master repository; keep `decentralized/` public, because all five nodes and the Go gateway use `decentralized/protocol` | Move it and delete it from the public repo |
| M5 | Origin of master work on nodes | **New origin `master` with its own node switch `serve_master` (default on; off in all nodes since ADR-037 and 2026-12-26)**, separate from `public_network` (default off) | Reuse `public_network` |
| M6 | Who runs P2P-AI-Stuns | **The project runs the first ones; volunteers may opt in to run one** (it only answers STUN) | Project-run only |
| M7 | Ship the master URL and key in releases | **Yes** (needed for an opt-out default; changes ADR-024 O4 for the master only) | No, the person pastes them |

## 9. Troubleshooting

* `GATEWAY_MASTER must be on or off`: use exactly `on` or `off`. `setup.sh: --master: on or off` is the same check.
* Log line `master gateway sharing on but dormant: no master address is published yet`: expected until the master is
  live (phase 6).
* Log line `... dormant: set GATEWAY_FEDERATION_KEY_FILE (the member key) to join the master`: add the member key file.
* Master work fails with `permission_denied` / `origin_denied`: the node has `serve_master: false` (or
  `P2P_NODE_SERVE_MASTER=0`); a gateway skips such nodes and answers 503 "node does not serve this origin".

* `setup.sh: --stun-servers: 1 to 4 host:port entries separated by commas`: use names like `stun.cloudflare.com:3478`,
  no `stun:` prefix, no spaces.
* The NAT check still says "this setup has no relay to ask": run Set up again after adding STUN servers, so `.env` has
  `P2P_REACH_STUN_SERVERS`.

## 10. Test evidence

Phase 5: [cloud run 2026-11-23](../../HistoryTest/runs/2026-11-23_031548Z_desktop-stuns_fb48f8e/RUN.md): 203 passed, 0 failed (desktop core with registry-signed vectors, live registry test, UI smoke 72/72).

Phase 1: [cloud run 2026-11-21](../../HistoryTest/runs/2026-11-21_121500Z_stun_e2b05f6/RUN.md): 187 passed, 0 failed (setup refusals, preset checks in Python, Rust and the view, Connectivity and Setup pages in headless Chromium, Compose render, Go agents).

Phase 2: [cloud run 2026-11-21](../../HistoryTest/runs/2026-11-21_151330Z_master_9ef70b0/RUN.md): all suites passed, 0 failed (Go gateway and Go node full suites; Python 985, TypeScript 324, Rust 84, C++ 165 node tests; desktop core 98, app 19, ui-smoke 70; setup and entrypoint script tests).
