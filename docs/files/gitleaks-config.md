# `.gitleaks.toml` (secret-scanner allowlist)

## What it is
The configuration for gitleaks, the secret scanner. It lives at the repository root and is read by the CI `secret-scan` job (`gitleaks git --config .gitleaks.toml`; it decides on the history of the commit under test and only warns about other branches, [ci-security-scanning.md](../features/ci-security-scanning.md#2-how-it-works)) and by anyone running gitleaks locally. It extends the upstream default rule set (`[extend] useDefault = true`), so every built-in rule stays active. The only thing this file adds is an allowlist.

## Format
TOML. The keys used:
```toml
[extend]
useDefault = true            # keep all upstream gitleaks rules

[allowlist]
description = "why these are safe"
paths = ['''regex-for-a-file-path''']        # files never reported
# regexes = ['''regex-for-a-value''']         # matched secrets never reported (not used)
# commits = ['commit-sha']                    # whole commits skipped (not used)
```
Path entries are Go regular expressions matched against the repo-relative path. Anchor and escape them (`\.`) so they cover exactly one file.

## Entries
| Entry | Why it is there | Requested by | Date added |
|---|---|---|---|
| `paths`: `decentralized/gateway-core/tests/fixtures/tls-test-key\.pem` | Deliberately public, self-signed TLS key used only by the gateway-core TLS test (moved from `P2P-AI-Gateways/Rust/tests/fixtures/` on 2026-11-17 when the Rust gateway was removed, ADR-031). It is never referenced by any config, `.env.example` or runtime code path. | Release-gate hardening for the Rust gateway TLS tests (commit 765c775) | 2026-11-01 (documented here 2026-11-02) |
| `.gitleaksignore`: five fingerprints `3a6d2fd0510a4b3d3b65b3e1f3ec9d3787c5335f:.env:generic-api-key:{1,2,3,5,6}` | The development `.env` committed in `3a6d2fd` (removed from the tree in `2d30100`; history is not rewritten). Every value in it was rotated on the owner's PC on 2026-11-17 (`GATEWAY_ADMIN_KEY`/`WEB_GATEWAY_API_KEY`, `GATEWAY_ENROLL_TOKEN`, `GATEWAY_SIGNING_KEY`, `WEB_ADMIN_PASSWORD`), so these are dead values. One finding per line, exact commit and line: a new secret anywhere, including a new `.env`, is still reported. | Pheonix ("rotate the env for me", 2026-11-17); rotation by the audit thread, entry by the housekeeping thread | 2026-11-17 |
| `.gitleaksignore`: one fingerprint `9a26ced3317c230e015b0ce7e6ccdaa552218932:P2P-AI-Gateways/Go/internal/gateway/pay_quotes_test.go:generic-api-key:25` | False positive: `testEVMToken` is the public USDC-on-Base ERC-20 contract address (`0x8335...2913`), a published on-chain identifier used as a test fixture for x402 price quotes (NSR-31), not a credential. gitleaks' entropy rule `generic-api-key` flags it. Exact commit and line only, so any later secret in this file is still reported. | CI replay thread "Sync repos and fix CI with local runs" (Secret scan job red on main 8de208e0) | 2026-12-19 |
| `.gitleaksignore`: one fingerprint `fa139ef0d274ffc64c2c48eb916545acbd1dfd63:P2P-AI-Gateways/Go/internal/gateway/pay_quotes_test.go:generic-api-key:25` | False positive, same value as the `9a26ced3` row: `testEVMToken` is the public USDC-on-Base ERC-20 contract address. Commit `fa139ef0` (NSR-36) re-aligned the line, and a fingerprint names the commit that last wrote the line, so the scan failed again. A later edit of that line needs one more row. | Coordinator relay to the roadmap-audit thread (security checks red on main) | 2026-12-22 |
| `.gitleaksignore`: one fingerprint `ccae910dca7688b4292cdf4080e80106a3273c4b:P2P-AI-Nodes/Go/cmd/p2pnode/fleet_test.go:generic-api-key:24` | False positive: `fleetTestKey` is the made-up string `p2p-test-key-` plus the digits 0 to 9. The fleet test sends it only to its own `httptest` server and checks that it is never printed; it appears nowhere else in the repository. | same | 2026-12-22 |
| `.gitleaksignore`: one fingerprint `4359934c7ad1471faa95ea686adf389bb536aec3:P2P-AI-Nodes/Go/internal/node/fleet_keep_test.go:generic-api-key:27` | False positive: `keepTestKey` is the made-up string `p2p-keep-test-key-` plus the digits 0 to 9. The fleet keeper test sends it only to its own `httptest` server; it appears nowhere else in the repository. | same (found while making image publishing wait for this scan) | 2026-12-22 |
| `.gitleaksignore`: nineteen fingerprints `5d7b7f9dc712883753728e3c1d9f102460b2be20:P2P-AI-Nodes/Go/sharepkg/testdata/bench-part-vectors.json:generic-api-key:{75,90,105,206,213,220,227,234,241,248,255,262,269,276,283,290,297,304,311}` | False positive: `key` is the public Ed25519 key of a throwaway test identity in the job-part vectors shared with nexus-bench (`benchpart_test.go` compares it with `key.Public()`); no private key is in the file. The commit is on a branch that is not merged yet, and the scan reads every branch. | same (the scan of another change turned red) | 2026-12-26 |
| `.gitleaksignore`: one fingerprint each `7500757cd3e7c16e0fa21ac5731bb9aa8c87f94f:P2P-AI-Nodes/Go/internal/peerhost/testdata/vectors.json:generic-api-key:2` and `b3048217562283dd2de3db2f7b3e5e122ff18a5a:P2P-AI-Nodes/Go/sharepkg/testdata/distil-claim.json:generic-api-key:1` | False positive: a public key made from the bytes 00 to 1f, and the content id and public key of a signed test claim. Also on branches that are not merged yet. | same | 2026-12-26 |
| `.gitleaksignore`: two fingerprints `28f292c8981bfe86564508ca4f02e05ec29f6709:P2P-AI-Nodes/Go/sharepkg/testdata/bench-queue-vectors.json:generic-api-key:{7,29}` | False positive: `key` is the signer's public Ed25519 key in the benchmark queue vector shared with nexus-bench (`benchqueue_test.go` compares it with `key.Public()`); the file holds signed records and public keys only. | same (found while re-running the scan after NBS-35 landed) | 2026-12-22 |
| `.gitleaksignore`: two fingerprints `a37cd7023ef9540fcb39a6afc68db3d8f908fe63:scripts/test_history_test.py:generic-api-key:{93,94}` | False positive: two made-up hex strings in the recorder's own test, the sample values it must blank. They exist only in the first push of this change, on the unmerged branch `claude/history-keylike-gate-17979390999245`; the merged test builds them from short pieces. Until 2026-12-26 the scan judged every branch, and the branch could not be deleted from the cloud session. Now the two lines only keep the warning about other branches quiet. Remove this row and the two lines once the branch is deleted. | roadmap-audit thread | 2026-12-22 |
| `.gitleaksignore`: four fingerprints in `HistoryTest/runs/2026-12-22_110013Z_gateway_8f152d6/logs/output.log` (commit `2ab247a4bd`, lines 114 to 117), rule `generic-api-key` | False positive, same as the next row: the `key=` key id in port-forward audit lines of a run recorded before the recorder change. | same (found when main was merged in) | 2026-12-22 |
| `.gitleaksignore`: twelve fingerprints, four in each of `HistoryTest/runs/2026-12-22_100151Z_reach_11c69fb/logs/output.log` (commit `466f467505`, lines 109 to 112), `2026-12-22_101544Z_reach_164e880/logs/output.log` (commit `48fdce256b`, lines 109 to 112) and `2026-12-22_102502Z_reach_5f03266/logs/output.log` (commit `6784193346`, lines 192 to 195), rule `generic-api-key` | False positive: the `key=` field of the port-forward audit lines (SHP-N15) is `reach.GatewayIDOf(pub)`, the first 20 bytes of SHA-256 of a public Ed25519 key that the test created for itself. It is a key id that the feature shows on purpose, not a credential, and the logs hold no private key. Runs are append-only, so the lines stay; the recorder now blanks such values at pack time and refuses a run gitleaks would flag (see [commands/history-test.md](../commands/history-test.md)). | Coordinator relay to the roadmap-audit thread (secret scan red on main again) | 2026-12-22 |
| `.gitleaksignore`: three entries `P2P-AI-Nodes/Go/embodiedpack/testdata/nxdb-network-vectors.json:generic-api-key:{17,362,376}` | False positive: `node_key` values are public Ed25519 keys of throwaway test identities in the vector shared with NXDB; no private key is in the file | Project owner (NXDB-58.W2/W5) | 2026-12-22 |
| `.gitleaksignore`: nineteen entries `P2P-AI-Nodes/Go/embodiedpack/testdata/nxdb-reputation-vector.json:generic-api-key:{5,18,32,42,46,71,96,136,161,211,267,287,303,329,349,365,385,410,453}` | False positive: every flagged line is a `node_key` (public Ed25519 key of a throwaway test identity) or the `log_key` (public key of the test receipt log) in the reputation vector shared with NXDB. The file holds public keys, digests and signatures only; no private key or seed is in it. One line each, so anything else added to the file is still reported. Copying the vector again can move the lines: scan the folder and update them | Embodied network thread (ENW-27, vector written by nexus-database `crates/nxdb/tests/embodied_network.rs`) | 2026-12-22 |

`.gitleaksignore` sits at the repository root; gitleaks reads it by itself. Each line is a finding's fingerprint
(`<commit>:<file>:<rule>:<line>`) from `gitleaks git --redact -f json`.

## Changing it safely
1. Prefer fixing the source. Use an obviously fake value in tests (for example `example-not-a-secret`), or generate fixtures at test time as `runtime/tests/test_mtls.cpp` and `P2P-AI-Nodes/CPP/tests/tls.cpp` do.
2. If an entry is truly needed, make it as narrow as possible: one anchored file path, or one value regex. Never use a directory wildcard such as `tests/.*` or a broad value regex.
3. Add a row to the table above with the reason, the requester and the date. Add a `docs/SECURITY-LOG.md` entry of type "accepted risk".
4. A maintainer other than the author approves the change in review.
5. If the finding was a real credential, **rotate it first**. An allowlist entry never makes a leaked secret safe, and the old commit stays in history.

## Risks of misconfiguring it
* An over-broad path or regex hides real secrets in the matched files. This is the main risk.
* Setting `useDefault = false`, or removing `[extend]`, silently drops the upstream rules.
* An allowlisted `commits` entry hides every secret in that commit, now and later. Avoid it.
