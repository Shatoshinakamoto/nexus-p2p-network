# RS-5: full-history secret scan of the public repositories (2026-12-05)

**Why.** MASTER-TODO RS-5 asked for a history and secrets scan "before P2P-AI goes public". Both P2P-AI and
P2P-AI-IDE are already public, so anything ever committed is readable by anyone; this scan finds what is there so it
can be rotated (NIST SP 800-53 IA-5(7), SC-28; CWE-312, CWE-540, CWE-798).

**How.** Full, non-shallow clones (the working clones in the cloud are shallow and would miss history). gitleaks 8.30.1
in `git` mode with `--redact`: P2P-AI with its own `.gitleaks.toml` (2,143 commits reachable from `main`),
P2P-AI-IDE with the default rules (159 commits). Every finding was read in context by hand; no secret value is
written here or in the archived run. Evidence: [`HistoryTest/runs/2026-12-05_152441Z_security-scan_3a59857`](../../HistoryTest/runs/2026-12-05_152441Z_security-scan_3a59857/RUN.md).

## Results

| Id | Repo | Where (first commit) | What it is | Severity | Status |
|---|---|---|---|---|---|
| HS-01 | P2P-AI | `.env` (3a6d2fd0, 2026-11-03) | Development gateway and web admin keys committed in a `.env` file | High when committed | Done: rotated on the maintainer's PC 2026-11-17 (MASTER-TODO "Where we are"); the values in history are dead |
| HS-02 | P2P-AI | `HistoryTest/runs/2026-11-10_003128Z_release_bc04073/logs/b2/b2-fed-*.log` (23c84899, 2026-11-11) | `FED_HUB_KEY` admin keys of the throwaway federation hubs that the PC batch test started in its own Compose projects; redacted in today's files but present in that commit | Low (test-only hubs, torn down after the run) | Done: the maintainer confirmed the hubs were throwaway (2026-12-05) |
| HS-03 | P2P-AI | the uploaded zip of the private master repository (bcbec64c) | Private master gateway source in the public repo; no secrets inside (audit AUD-P2P-06) | High (confidentiality of private code) | Done: removed from `main` on 2026-12-05 by the maintainer's decision (ab8b40632). It is still in the git history |
| HS-04 | P2P-AI | `pins-trivy-bridge.json` in a 2026-11-10 scan run | `GPG_KEY` = the public signing-key fingerprint baked into the upstream Python image | None (public value) | Done: false positive |
| HS-05 | P2P-AI | 60+ hits in `*_test.go`, `tests/`, `test_*.py`, fixtures, docs examples and the generated `DOCUMENTATION.md` | Fixed test keys (`test-key-...`, `AKIA...EXAMPLE`-style), placeholders, the public TLS test pair | None | Done: false positives (already allow-listed for the working tree) |
| HS-06 | P2P-AI-IDE | 9 hits in `core/tests/vectors`, `vscode-extension/tests`, `core/src/store.rs` | Test keys (`test-key-0123456789`, `sk-abcdefgh1234`) and a path-traversal test string | None | Done: false positives |

## Open findings

- [x] HS-02 Confirm the 2026-11-10 federation test hubs were throwaway; rotate any hub that reused those keys
- [x] HS-03 Decide on the uploaded zip of the private master repository (same as AUD-P2P-06)
- [x] HS-01 Dev `.env` keys of 2026-11-03 rotated (2026-11-17)
- [x] HS-04 / HS-05 / HS-06 triaged as false positives

## Refresh 2026-12-07 (adds nexus-engine)

Same method (gitleaks 8.30.1, `git` mode, `--log-opts=--all`, `--redact`, full clones), run again after two days of
work and extended to **nexus-engine**, which is also public. Evidence:
[`HistoryTest/runs/2026-12-07_231552Z_security-scan_b361c21`](../../HistoryTest/runs/2026-12-07_231552Z_security-scan_b361c21/RUN.md) (per-file counts only, no values).

| Id | Repo | Commits | Findings | Result |
|---|---|---:|---:|---|
| HS-07 | P2P-AI | 2,444 | 96 (23 new since 2026-12-05) | New ones are test vectors (`operator-vector.json`, master-grant/owner vectors, fit-card sample), fixed test keys in `*_test.go`, and the `123456789012345678` Discord id placeholder: false positives |
| HS-08 | nexus-engine | 1,780 | 66 (first scan) | Test tokens in `packages/mcp-gateway/tests`, redaction test strings, parity fixtures, SHA-256 hashes in HistoryTest artifacts and `UPSTREAM.json`, fake PEM blocks in tests, and the throwaway P2PG test PKI (`crates/nexus-runtime/tests/fixtures/p2pg/*.key`, loopback-only, protects nothing; removed from the tree in `72650827`, keys now made at test time): no real secret |
| HS-09 | P2P-AI-IDE | 161 | 9 | Same as HS-06: false positives |

No rotation is needed and no history rewrite is recommended. the private master repository and arena-nexus-engine are private and
were not part of this scan.

## Recommendations

- Keep `gitleaks protect --staged` as a pre-commit hook (CLAUDE.md section 3) so new secrets never reach history.
- History rewriting is **not** recommended for HS-01/HS-02: the values are rotated or throwaway, and a rewrite breaks
  every clone. HS-03 is the maintainer's call (decision card in the roadmap thread).

## Verify with

```sh
git clone https://github.com/Shatoshinakamoto/nexus-p2p-network.git && cd nexus-p2p-network
gitleaks git --config .gitleaks.toml --redact .
```
