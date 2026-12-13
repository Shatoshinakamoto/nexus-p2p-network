# `scripts/offline_lab_artex_e2e.py` — full-path end-to-end check of the ARTEX offline-lab engine

## Purpose and privileges

Proves, against a **running container stack**, that the whole ARTEX offline-lab path works (ADR-063): a lab job sent
to the gateway through `POST /v1/labs` with `engine: artex` is placed on a no-network lab runner carrying the ARTEX
engine, the runner's egress canaries pass, ARTEX runs inside the sealed container, and a **signed** report archive
(`findings.json` + `findings.sarif` + redacted `report.md`) comes back. This is the gateway → node → lab-runner
**container** slice the Go unit tests and the native-engine script (`offline_lab_e2e.py`) do not cover, so it needs a
real container host (a PC / server with Podman or Docker), not the cloud. Run it as an **ordinary user**; it only
talks to the gateway's loopback listener. TEST ONLY; not shipped.

## Synopsis

```text
python3 -I scripts/offline_lab_artex_e2e.py --gateway <url> --admin-key <key> \
    [--mode static|dynamic] [--wall-s <seconds>] [--max-findings <n>] [--ca-cert <pem>] \
    [--out <folder>] [--require-finding] [--allow-incomplete] [--gate findings|container-path] [--strip-comments]
```

The script assumes the stack is already up (a gateway with `GATEWAY_OFFLINE_LAB=on` and `GATEWAY_EXEC=admin`, and a
`lab-sandbox-artex` runner attached — see [configuration/volunteer-compose.md](../configuration/volunteer-compose.md),
profiles `offline-lab` + `offline-lab-artex`). Bring the stack up first, then run this.

## Options

| Option | Argument | Default | What it does | Security notes |
|---|---|---|---|---|
| `--gateway` | URL | `$GATEWAY_URL` or `http://127.0.0.1:8088` | The running gateway's base URL | Loopback only; TLS verification is never disabled |
| `--admin-key` | string | `$GATEWAY_ADMIN_KEY` | Admin key for `/v1/files` and `/v1/labs` | Sent only in the `Authorization` header, never logged; the run aborts if the key would be written into the captured report (CWE-532) |
| `--mode` | `static`/`dynamic` | `static` | Informational; the **runner** sets the real mode via `P2P_SANDBOX_LAB_ARTEX_MODE`. `static` reviews the uploaded source and needs no target-run command | `dynamic` runs the target app inside the seal |
| `--wall-s` | seconds | `600` | Lab wall-clock budget; the HTTP call waits this long plus a margin | Bounded run (CWE-400) |
| `--max-findings` | integer | `50` | Cap on findings kept | CWE-770 |
| `--ca-cert` | PEM file | `$GATEWAY_CA_CERT` or off | CA bundle to verify the gateway's https certificate (self-signed loopback stack) | Verification stays **on**; this adds a trusted CA, it never disables checking |
| `--out` | folder | off | Writes `report.zip` + `response.json` there (for a HistoryTest run folder) | Only written after the key-leak check passes |
| `--strip-comments` | none | off | Upload a comment- and docstring-free copy of the fixture so the run shows what ARTEX finds without the planted-flaw names in the prose | Edits the uploaded **copy** only (the on-disk fixture, which documents each flaw per CLAUDE.md, is unchanged); parses with `ast` and fails closed on a syntax error, so it can never silently upload the commented original |
| `--require-finding` | none | off | Also fail unless ARTEX recorded ≥ 1 finding | Model-dependent — a small local model can report nothing (see the feature page limitations); leave off for a path-only check |
| `--allow-incomplete` | none | off | Accept a **partial** run (ARTEX hit the budget but **did record ≥1 finding**) as a pass | A partial with **0 findings assessed nothing** and still FAILS even with this on; a run where ARTEX never started also still FAILS (fail-closed, CWE-754) |
| `--gate` | `findings`/`container-path` | `findings` | `findings`: require a complete run (or a partial with ≥1 finding + `--allow-incomplete`). `container-path`: pass once ARTEX **started** and a signed report returned over the full path, **regardless of finding count** | `container-path` verifies the gateway→node→lab container slice only — the security-critical envelope — and is for merging ARTEX experimental/off by default; it does **not** claim the model found anything. `not_started` still FAILS under both |

## What it does

1. Uploads the intentionally vulnerable fixture `scripts/testdata/offline-lab-target/app.py` to `POST /v1/files`.
2. Starts the lab with `POST /v1/labs {engine:"artex", inputs:[{name,file_id}], wall_s, max_findings,
   authorization:{statement:"own_code"}}` and waits for the synchronous result.
3. Asserts the response names `engine: artex` and carries a signed `attestation` (the gateway returns **no** report
   without a valid one, and the runner signs one **only** when the egress canaries passed — so a 200 with an
   attestation is the canary proof).
4. Downloads the report artifact and confirms it contains `findings.json`, `findings.sarif` and `report.md`; records
   the engine label, finding count, the `incomplete` flag and the SARIF `executionSuccessful`.
5. **Classifies the run honestly** (CLAUDE.md: never a false pass). A signed, well-formed report is **not** enough —
   the driver writes the three files even when it fails (fail-closed), so the script reads the report's `model_note`
   and the lab `status`:
   - **complete** — ARTEX finished and the target was assessed → PASS.
   - **partial** — ARTEX ran out of the budget. Only a pass if it **recorded ≥1 finding** (so it really did assess
     the target) **and** `--allow-incomplete` is set; a partial with **0 findings** assessed nothing and FAILS.
   - **not_started** — ARTEX never started / assessed nothing (server would not come up, login failed, workspace
     unreadable), or the lab `status` was `failed` → **always FAIL**, even though the archive looks complete.

## Exit codes

`0` the path verified (complete, or partial with `--allow-incomplete`) · `1` a check failed (incl. `not_started` or a
`failed` lab status) · `2` setup/usage error (missing key or fixture).

## Example

```text
# after `setup.sh --offline-lab` and `compose --profile offline-lab --profile offline-lab-artex up -d`:
python3 -I scripts/offline_lab_artex_e2e.py --gateway http://127.0.0.1:8088 \
    --admin-key "$GATEWAY_ADMIN_KEY" --mode static --wall-s 600 --out HistoryTest/tmp/artex-e2e
```

Related: the fixture is documented in [files/offline-lab-target.md](../files/offline-lab-target.md); the engine in
[features/offline-security-lab.md](../features/offline-security-lab.md) and
[commands/p2plab-artex.md](p2plab-artex.md).
