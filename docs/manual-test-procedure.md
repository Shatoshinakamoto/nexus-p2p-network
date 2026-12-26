# Manual test procedure (while CI is off)

## Why this page exists
GitHub Actions minutes for this repository ran out on 2026-11-02. Until they come back, nothing runs `.github/workflows/ci-cd.yml` automatically. This page is the procedure that replaces it. Every pull request is checked in two places, and the results are written into the PR and the docs before the PR is called ready.

1. **The development session**, a cloud container with Go, a C++ toolchain, Python, Node and the pinned scanners. It runs the fast checks, the same commands as the CI jobs listed below. It has no Docker daemon and cannot download models.
2. **The maintainer's PC** (Windows 11, Docker Desktop). It runs every Docker suite. Development sessions reach it through Remote Control, in a separate test folder. Those runs are queued one at a time.

A skipped check is not a pass. A check that could not run is named as "not run" in the PR, the CHANGELOG and the SECURITY-LOG.

## Fast checks (development session)

| CI job | Manual equivalent | Notes |
|---|---|---|
| `go` | In each of `P2P-AI-Gateways/Go` and `P2P-AI-Nodes/Go`: `test -z "$(gofmt -l .)"`, `go vet ./...`, `go test -race ./...`, `go build ./...` | Go 1.27. `go test` also runs the gateway's fuzz seed corpora. A PR that changes a gateway parser gets `go test -fuzz` for at least 60 s on each affected fuzz test ([features/fuzz-testing.md](features/fuzz-testing.md)). |
| `cpp` | `cmake -S P2P-AI-Distributed/CPP -B build-rt -G Ninja && cmake --build build-rt && ctest --test-dir build-rt --output-on-failure`, then the same for `P2P-AI-Nodes/CPP` | `P2PGPU_WERROR=ON` (the default). ctest includes the fuzz replays (`fuzz_*`). Real llama.cpp compute (`-DP2PGPU_WITH_LLAMA=ON`) needs a download, so it runs on the PC in `deploy/Dockerfile.stage`. |
| (no CI job yet) fuzzing | When a PR changes a C++ decoder: the Clang build with `-DP2PGPU_FUZZ=ON`, then each changed target's `_libfuzzer` binary for at least 3 minutes, as in [commands/runtime-fuzz-targets.md](commands/runtime-fuzz-targets.md) | Record the `Done N runs` line per target in the PR. A crash file is fixed and turned into a unit test before merge. |
| `rust` | For every `Cargo.toml`: `cargo fmt --all -- --check`, `cargo clippy --all-targets` (findings are warnings for now), `cargo test --all-targets`, `cargo build --all-targets` | |
| `typescript`, `web` | `npm ci && npm test` in `decentralized/gateway-core` and `P2P-AI-Nodes/TypeScript`; in `P2P-AI-Web/TypeScript`: `npm ci --no-fund`, `npm run lint`, `npm run typecheck`, `npm test`, `npm run build` | |
| `python` | In `P2P-AI-Nodes/Python`: install its `requirements.txt`, then `python -m compileall -q .` and its tests | |
| `test-all` | `bash scripts/test-all.sh` (Linux); `./scripts/test-all.ps1` on the PC (Windows) | |
| `scripts` | `bash -n scripts/*.sh`; `python3 -I scripts/test_p2p_network_check.py`; `python3 -I scripts/test_p2p_runner.py`; `python3 -I scripts/test_mock_ollama.py`; `docker compose config --quiet` for the root file (with `--profile p2p-node`, and with the direct overlay), `deploy/compose.yml`, `deploy/peer-node/compose.yml` and `deploy/sharded/compose.yml` | `docker compose config` needs only the client, not a daemon. |
| `secret-scan` | `gitleaks git --config .gitleaks.toml --redact --no-banner --exit-code 1 --log-opts="--full-history --diff-filter=tuxdb HEAD" .` (the history of the checked-out commit; pinned 8.30.1, [commands/ci-install-scanners.md](commands/ci-install-scanners.md)); for uncommitted work, `gitleaks dir` on a copy of the changed files | |
| `sast` | Bandit 1.9.4, gosec v2.31.0 in each of the three Go modules, without `-quiet` (on Windows also with `GOOS=linux`) and Semgrep 1.184.0 (`p/default`, through Docker on Windows), then `python3 scripts/sast_gate.py check ...` ([commands/sast-gate.md](commands/sast-gate.md)) | |
| `security-scans` | `govulncheck ./...`, `cargo audit`, `pip-audit -r requirements.txt`, `npm audit --omit=dev --audit-level=high`, `trivy config --severity HIGH,CRITICAL .` | They need the advisory databases. When the network policy blocks one, say so in the PR. Do not report it as clean. |
| `component-stack`, `compose-smoke`, `build-images` (with trivy image scans) | The PC suites below | |

Also run, for any change to Markdown, the relative-link check used in this project: every relative link must point to an existing file. For a security-relevant change, mutate the check (remove or weaken it) and confirm a test fails. Record the mutants that survive and why.

## Docker suites (maintainer's PC)

Which suites a change needs:

| Change touches | Suites | Expected today |
|---|---|---|
| Gateway (Go), node images, entrypoint, root or `deploy/` Compose files | A, B | A: 193 PASS / 0 FAIL per node language. B: 11/11 with approval off and 16/16 with approval on, per node image. |
| C++ stage runtime, `p2p_stage_head` / `p2p_stage_worker`, plan format | C | `SHARDED E2E: PASS` (not yet run for the first time). |
| Gateway scheduler or routing, node attach or identity, `deploy/compose.multi.yml` | D | 9/9, 6/6, 6/6 and 5/5 for the four phases. Mock Ollamas, so it may run in a cloud container; record where. |
| Node envelope verification or policy, the gateway's node port, `deploy/compose.negative.yml` | E | 37/37 per node language. Mock Ollama, so it may run in a cloud container; record where. |
| Gateway or node key files, sessions, `GATEWAY_STATE_FILE`, the node entrypoint, `deploy/compose.restart.yml` | F | 6, 7, 7, 6 and 8 checks for the five phases, per node language. Mock Ollama, so it may run in a cloud container; record where. |
| A feature with its own endpoint or file (for example plan signing) | A, B, plus a short scripted check of that feature in the built image | Listed in the PR. |
| Docs only | none | |

* **Suite A**, real Ollama, every node language: `python scripts/p2p.py docker-p2p --model llama3.2:1b --node-lang <lang>` for `python`, `go`, `rust`, `typescript` and `cpp`, one after another. It uses its own Compose project, secrets and ephemeral ports. See [commands/p2p-docker-smoke.md](commands/p2p-docker-smoke.md).
* **Suite B**, the component stack (`deploy/compose.yml`, mock Ollama): the smoke for each node image, with approval off and with `GATEWAY_NODE_REQUIRE_APPROVAL=true`. On the maintainer's PC the dev stack already holds `127.0.0.1:8080`, so the run uses a Compose override without host ports and runs the smoke inside the network. See [commands/compose-smoke.md](commands/compose-smoke.md).
* **Suite C**, two-container sharded inference with the real model: `python scripts/p2p.py docker-sharded`. See [commands/p2p-docker-sharded.md](commands/p2p-docker-sharded.md).
* **Suite D**, two nodes with their own mock Ollamas: `python scripts/p2p.py docker-multi`. It needs no host port, so it can run next to the maintainer's dev stack. See [commands/p2p-docker-multi.md](commands/p2p-docker-multi.md).
* **Suite E**, negative paths: `python scripts/p2p.py docker-negative --node-lang <lang>` for each node language. No host port either. See [commands/p2p-docker-negative.md](commands/p2p-docker-negative.md).
* **Suite F**, restarts and key rotations: `python scripts/p2p.py docker-restart --node-lang <lang>` for each node language. No host port. See [commands/p2p-docker-restart.md](commands/p2p-docker-restart.md).

Add `--report <logs folder>\<run>.json --logs <logs folder>\<run>` to every Suite A, C, D, E and F command. The
report records the commit, whether the checkout was clean, the host, the Docker version and backend, the model
digest and each step's exit code, with the run's secrets redacted. Quote its `result`, `source.commit` and
`model.weights_sha256` in the PR. See [commands/p2p-test-report.md](commands/p2p-test-report.md).

### Rules for every PC run
These protect the maintainer's own work and data. They are part of each Remote Control request.
* Work only in the separate test folder (on the maintainer's PC `D:\p2p-ai-ci`: the clone in `repo`, logs in `logs`). Never change the maintainer's own checkout or run git commands in it.
* Never stop, restart or rebuild the maintainer's running Compose project (`p2p-ai`, ports 8080 and 3000). Remove only containers, networks and volumes that the run created.
* No GitHub actions from the PC: no commit, push, merge or comment.
* Never print or save a secret (admin keys, tokens, seeds). Summaries and logs are redacted.
* One run at a time. Docker Desktop, CPU and disk are shared, and two suites at once would make timings and failures meaningless.

### Getting the commit onto the PC
The PC's test clone has no GitHub credentials, so the commit arrives as a git bundle:
1. The development session creates the bundle (`git bundle create <file> <base>..<branch>`) in the project's files and gives its size and SHA-256.
2. The maintainer saves it into the test folder.
3. The PC run checks it before anything else:
   * the SHA-256 matches (otherwise the bundle is refused);
   * `git bundle verify` passes;
   * `git fetch <bundle> <branch>:bundle/<name>` succeeds;
   * `git checkout --detach <commit>`, and `git rev-parse HEAD` must start with the expected commit.

If the maintainer signs the PC's git in to GitHub, fetching the branch from GitHub replaces the bundle.

### The queue
* The development session for distributed inference and the testing gates keeps the queue. Other sessions send it their requests.
* A request names:
  * the PR and commit;
  * the suites, and any extra feature check written as exact steps with expected results;
  * the bundle's file name and SHA-256.
* Requests run in the order they arrive. A request for a commit that has since been replaced is dropped and has to be asked for again.
* The PC run writes `logs/pr<N>-summary.txt` plus one log per suite and language. It reports:
  * the commit tested;
  * the counts per suite and language;
  * for each failure, the check name and the last 30 log lines, redacted.

## Recording results
For every run, record the following:
* **The PR body:** a Verification section with the counts and the commit.
* **`docs/CHANGELOG.md`:** the Verification list of the entry.
* **`docs/SECURITY-LOG.md`:** the Verification line, when the change is security-relevant.
* **The command or feature page:** when the run changes what it can claim.

Use the evidence fields of `NEXT_TODO.md` section 10: task, commit, test classification, host OS, Docker version, gateway and node language, model and digest, backend, command, result, counts and known limitations. Keep old results dated. Never move a result to a newer commit it did not run on.

## When CI comes back
1. Run the workflow once with `workflow_dispatch` on `main` and compare it with the latest manual results.
2. Fix any difference before trusting either one.
3. Turn the required status checks back on in the branch protection settings.
4. Keep this page as the procedure for the Docker suites that CI does not run (A with real Ollama, C with the real model).
