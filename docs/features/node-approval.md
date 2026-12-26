# Node approval and approved hardware limits (Go gateway)

## 1. Overview
A node that attaches to the Go gateway's node port (`GATEWAY_NODE_LISTEN`) proves two things: it holds the enrollment token, and it holds the private key behind its peer id. Everything else it says about itself is a claim, including its CPU cores, RAM and GPU VRAM. The gateway sorts nodes into tiers by claimed VRAM, so a node that claims a large GPU is sent apex-tier prompts.

With `GATEWAY_NODE_REQUIRE_APPROVAL=true`:
* a newly attached node gets **no work** until an admin approves its peer id;
* the approval records the **most hardware the gateway will believe** for that node. A later claim above those limits is cut down to them and logged;
* revoking the approval takes the node out of routing at once.

It is off by default, so existing deployments behave as before. Turn it on for any gateway that accepts nodes from people other than its operator.

Added 2026-11-08. It closes the `TODO(security)` "an enrolled node reports its own hardware" from the 2026-11-07 SECURITY-LOG entry, as far as an operator check can. It is not hardware attestation (see section 6).

## 2. How it works
```mermaid
sequenceDiagram
  participant N as Node
  participant G as Gateway (node port :8090)
  participant A as Admin (API port :8080)
  N->>G: hello (enrollment token), auth (node key), capabilities
  Note over G: attached, "awaiting approval", not routed
  A->>G: GET /v1/admin/nodes/attached
  G-->>A: peer_id, name, claimed hardware, approved: false
  A->>G: POST /v1/admin/nodes/approve {peer_id, max_vram_gb, max_ram_gb, max_cpu_cores}
  Note over G: approval stored (GATEWAY_NODE_APPROVALS_FILE)
  G->>G: node routed with min(claim, limit)
  A->>G: DELETE /v1/admin/nodes/approved/{peer_id}
  Note over G: node removed from routing, session kept
```
* Code: `P2P-AI-Gateways/Go/internal/gateway/node_approval.go` (store, admin handlers, clamping), with hooks in `node_attach.go` (`syncNode`, `dispatch`) and routes in `server.go`.
* **Gate 1, routing.** Each time a node sends capabilities or the approval changes, `syncNode` checks the approval. An unapproved node is removed from the registry (or never added). The gateway logs once that it is awaiting approval.
* **Gate 2, dispatch.** Every job sent to an attached node checks the approval again and fails with 503 "node not approved" if it is gone. This holds even if a registry entry were somehow left behind.
* **Re-check after registering.** After adding the node to the registry, `syncNode` checks the approval once more and removes the entry if an admin revoked it in the meantime.
* **Clamping.** The gateway reads the node's claim (largest GPU VRAM, system RAM and CPU cores from its capabilities) and routes with the smaller of each claim and its limit. The first over-claim is logged.
* **Defaults when approving.** A limit left out defaults to what the attached node claims now, so approving with only `peer_id` pins today's claim. Approving a node that is not attached (pre-approval) needs all three limits.
* **Persistence.** With `GATEWAY_NODE_APPROVALS_FILE` set, approvals are written to that file, atomically and owner-only, and read once at start. Without it they live in memory and are lost on restart, so nodes wait for approval again (fail closed).
* `GET /v1/status` shows each routed node's `vram_gb`, `ram_gb` and `cpu_cores` as routing uses them, which means after clamping.

### Servers that register over HTTP (since 2026-12-26)
A server that registers with `POST /v1/nodes/register` (a LAN server, the head of a split model) is held in the same way
(`node_approval_http.go`). Its answer carries `state: "awaiting_approval"` and `approval_id`, 40 hex characters made from
its name and address, because such a server has no key of its own. The gateway logs the id and lists the server in
`GET /v1/admin/nodes/attached` with `transport: "http"`, `node_id` and `endpoint`. Approve and revoke it with that id, as
any node. The approval survives a restart of the server under the same name and address; another name or address waits
again. A registration from another address cannot push out a working node of the same name (409 `name_in_use`).
`contributor_key` is refused for these servers. The static node (`GATEWAY_OLLAMA_URL`) and federation members have their own rules.

**Upgrading:** a gateway that already runs with approval on must approve its HTTP servers once; until then they get no work.

### Admin endpoints (API port, admin key)
| Method and path | Body | Answer |
|---|---|---|
| `GET /v1/admin/nodes/attached` | none | `{approval_required, nodes:[{peer_id, node_name, capabilities_received, routed, approved?, claimed:{vram_gb, ram_gb, cpu_cores, attestation_status, quantities?}, models, last_seen_s}], approvals?:[...]}`. Works with approval off too (lists attached nodes and their claims). |
| `POST /v1/admin/nodes/approve` | `{peer_id, max_vram_gb?, max_ram_gb?, max_cpu_cores?, trust?, contributor_key?, terms_version?}` | 200 `{approved:{peer_id, node_name, max_vram_gb, max_ram_gb, max_cpu_cores, approved_at, approved_by, trust?, contributor_key?, terms_version?}, effective_trust}`. `effective_trust` stands beside `approved` and is the level the node really gets: a node that came in without the token (open enrollment) stays `public` whatever `trust` says. `contributor_key` (id of an existing non-admin key) earns credits for the node's work, and `terms_version` must equal `GATEWAY_CONTRIBUTOR_TERMS_VERSION` when that is set; an approval under another version gives no work and is listed with `terms_outdated: true` ([contributor-credits.md](contributor-credits.md), added 2026-11-23). Approving again replaces the limits and the level. `trust` (`private`, `trusted` or `public`, exact) is the node's trust level while the approval stands; without it the node gets `GATEWAY_NODE_TRUST` ([gateway-trust-levels.md](gateway-trust-levels.md)). |
| `DELETE /v1/admin/nodes/approved/{peer_id}` | none | 200 `{revoked:true}`; 404 when there is no approval. |

Errors: 401/403 without a valid admin key; 400 for a bad peer id (it must be 40 lowercase hex), limit or `trust`; 409 when approval is off; 503 when the approvals file cannot be written (nothing changes then); 404 "node attachment is off" when `GATEWAY_NODE_LISTEN` is not set; 400 for an unknown or admin `contributor_key` or a `terms_version` other than the one in force.

### Approvals file format
```json
{"approvals": [
  {"peer_id": "<40 lowercase hex>", "node_name": "alice-gpu-4ca169", "max_vram_gb": 24, "max_ram_gb": 64,
   "max_cpu_cores": 16, "approved_at": 1794700000, "approved_by": "admin-root", "trust": "public"}
]}
```
`trust` is optional; a record without it gives the node `GATEWAY_NODE_TRUST`. A value that is not exactly `private`,
`trusted` or `public` fails validation like a bad limit.
The gateway writes this file itself. Edit it only while the gateway is stopped; a record that fails validation stops the gateway from starting.

## 3. How it is secure
| Threat | Control | Reference |
|---|---|---|
| A token holder attaches a node and gets user prompts | Deny by default: no work until an admin approves the peer id; checked when routing and again on every dispatch | CWE-284, NIST SP 800-53 AC-3, IA-3 |
| A node claims a big GPU to attract apex-tier work | Claims above the approved limits are not believed; the over-claim is logged | CWE-345, CWE-807 |
| An approval is revoked but the node keeps getting work | Removed from routing on revoke; dispatch and the re-check after registering refuse it as well | CWE-367, NIST AC-3 |
| Unauthenticated changes to approvals | Admin key required on all three endpoints; peer id and limits validated (finite, at least 0, upper bounds) | CWE-306, CWE-20, ASVS V4, V5 |
| A tampered approvals file picks who gets prompts | Refused at start if group or others can write it (POSIX); written owner-only and atomically; an invalid record, bad JSON or a file over 4 MiB stops start-up instead of being skipped | CWE-732, CWE-367, CWE-636 |
| Memory exhaustion through approvals | At most 8 x 1024 approvals; the file is size-capped when read | CWE-770, CWE-400 |
| No record of who approved what | Approve, revoke and over-claim are logged with the admin key id and peer id, never tokens or prompts | NIST AU-2, AU-12, CWE-532 |

Following these controls does not make a deployment compliant with any standard by itself; that needs an assessment.

## 4. How to use it
1. On the gateway, set:
   ```
   GATEWAY_NODE_REQUIRE_APPROVAL=true
   GATEWAY_NODE_APPROVALS_FILE=/data/node-approvals.json   # on a persistent, gateway-only volume
   ```
   In the root `docker-compose.yml` both pass straight through from `.env`. The gateway refuses to start if `GATEWAY_NODE_REQUIRE_APPROVAL` is set without `GATEWAY_NODE_LISTEN`, or if the file is set without approval turned on.
2. When a node attaches, the gateway logs `peer <id> (<name>) is awaiting operator approval`. List what is waiting:
   ```bash
   curl -s -H "Authorization: Bearer $GATEWAY_ADMIN_KEY" https://gateway.example.org/v1/admin/nodes/attached
   ```
3. Check the peer id with the node's operator by another channel (the node shows it on its local status endpoint, `GET http://127.0.0.1:8081/status` from inside the node container, see `status_listen` in [NODE-SPEC](../../P2P-AI-Nodes/spec/NODE-SPEC.md)), then approve with the limits you believe:
   ```bash
   curl -s -H "Authorization: Bearer $GATEWAY_ADMIN_KEY" -H 'Content-Type: application/json' \
     -d '{"peer_id":"<40 hex>","max_vram_gb":24,"max_ram_gb":64,"max_cpu_cores":16}' \
     https://gateway.example.org/v1/admin/nodes/approve
   ```
   Pre-approve a node that has not attached yet the same way; all three limits are then required. For a CPU-only node, `max_vram_gb: 0` keeps it out of the GPU tiers whatever it claims later.
4. Revoke:
   ```bash
   curl -s -X DELETE -H "Authorization: Bearer $GATEWAY_ADMIN_KEY" https://gateway.example.org/v1/admin/nodes/approved/<40 hex>
   ```
5. Test it with the component stack: `GATEWAY_NODE_REQUIRE_APPROVAL=true docker compose -f deploy/compose.yml --env-file deploy/.env --profile test run --rm smoke`. The smoke then checks that the new node gets no work (503), approves it with small limits, checks that `/v1/status` shows those limits instead of the claim, runs a chat, and revokes the approval.

Node side: the node image reports real hardware now (cgroup limits or its own detection, or `P2P_NODE_CPU_CORES`, `P2P_NODE_RAM_GB`, `P2P_NODE_GPUS`; see [commands/node-entrypoint.md](../commands/node-entrypoint.md)). The `hardware` config block and the exact field names are in [files/node-hardware-claims.md](../files/node-hardware-claims.md); those values are self-reported and never a permission, and approval is what makes them safe to use — see [node-hardware-claims.md](node-hardware-claims.md) for the whole picture and what real attestation would need.

## 5. Dependencies
Go standard library only (`encoding/json`, `os`, `sync`, `math`). No new third-party package, so there was nothing new to check for CVEs. `govulncheck` was not run in this session.

## 6. Limitations and known risks
* **Not attestation.** Approval caps what a node can claim; it does not prove the node has that hardware. A node that has less than it claims will be slow or fail jobs, which the existing failure counting handles. Real attestation (signed GPU reports, TPM) is still on the roadmap.
* **Replicas.** Since 2026-11-23, with `GATEWAY_REDIS_URL` every replica shares the approvals (replicas phase 1, [gateway-replicas.md](gateway-replicas.md)): Redis is the source, `GATEWAY_NODE_APPROVALS_FILE` is imported once at the first start with Redis (Redis wins on conflict) and is then neither read nor written, and a change on one replica reaches the others within about 2 s. If Redis does not answer for 30 s, no node counts as approved until it does (fail closed). Attachment itself is still per replica (phase 2).
* **Peer id is the identity.** If a node loses its identity key (for example `docker compose down -v`), it gets a new peer id and needs a new approval. A stolen node key plus the enrollment token lets someone else use that node's approval; keep both secret and revoke on loss.
* **Models are still claims.** Approval limits hardware, not the model list. A node can only receive work for models it advertises, but the gateway cannot check what the model really is.
* On Windows (native gateway, not containers) the file mode check is skipped; protect the file with an ACL.

## 7. Troubleshooting
| Symptom | Cause and fix |
|---|---|
| Gateway exits: `GATEWAY_NODE_APPROVALS_FILE is set but GATEWAY_NODE_REQUIRE_APPROVAL is not true` | Set both, or neither. |
| Gateway exits: `... must not be writable by group or others (chmod 600)` | `chmod 600` the file (owned by the gateway user, UID 10001 in the images). |
| Gateway exits: `... holds an invalid approval record` or `is not valid JSON` | The file was edited by hand or damaged. Fix or remove the bad record; restore from backup. |
| A LAN server or split-model head gets no work after the update of 2026-12-26; its log or answer says `awaiting_approval` | Approval now covers servers registered over HTTP. List them (step 2) and approve the `approval_id` once. |
| `POST /v1/nodes/register` answers 409 `name_in_use` | A working node of that name has another address. Give the server its own name, or stop the other one first. |
| Node attached but gets no work, `routed: false` | It is awaiting approval. Approve it (step 3). |
| `POST /v1/admin/nodes/approve` answers 409 | Approval is off on this gateway. |
| Answers 400 `node is not attached: give max_vram_gb, max_ram_gb and max_cpu_cores` | Pre-approval needs all three limits. |
| Answers 503 `approval could not be stored` | The approvals file's directory is not writable (read-only volume, disk full), or with Redis: Redis did not answer or the shared table is full. Nothing was changed. |
| Gateway exits: `shared state ... loading the shared node approvals: shared approvals: an invalid record` | A record in `<prefix>:nodeappr` fails validation (edited by hand or tampered). Fix or delete it with `redis-cli HDEL`, then `INCR <prefix>:nodeappr:ver`. |
| Approved on one replica, another still shows `routed: false` | Wait about 2 s (the next check) and the node's next heartbeat. |
| Log line `claims more hardware than approved` | The node claims more than its limits. Expected if you approved lower limits on purpose; otherwise ask its operator. |
| Smoke: `approval is off unless configured` fails | The gateway runs with approval on but the smoke was not told; set `GATEWAY_NODE_REQUIRE_APPROVAL` for both (deploy/compose.yml does), or leave it off for `scripts/p2p.py docker-p2p`, whose later steps expect the node to stay routed. |
