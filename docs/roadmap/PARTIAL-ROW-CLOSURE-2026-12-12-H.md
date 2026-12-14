# Partial-row closure and residual tracker, part H (2026-12-12)

Third closure pass over the rows still `[~]` (EMBODIED-NETWORK-PLAN excluded), after the day's builds: the skip gate
`scripts/check_required_tests.py`, the status schema test, JSON job logs in the Go and Python nodes, C++ caller cancel,
token streaming and stage-open version negotiation (PRC-F-09 to PRC-F-11), job failover (PRC-E-26), the tier prompt
check (PRC-G-08), node limits and caps, and the IDE I6/I7/X audit. A row is marked done only when the work the row
itself describes is built and evidenced; every missing piece is an unchecked item here or on pages A to G (reused ids).
Kinds: **PC** = owner's Windows PC or a real live run; **BUILD** = code not written; **HW** = hardware the project
lacks; **OWNER** = owner decision. No code was written in this pass; evidence is the files and tests cited on pages E, F and G.

## New items

- [x] PRC-H-01 (BUILD) Call `scripts/check_required_tests.py` from the maintainer's local CI (`docker-p2p` / `p2p.py` test runs) so an unexpected skip fails the local run today; GitHub gating stays PRC-A-25. Built 2026-12-14: `scripts/test-all.sh` and `scripts/test-all.ps1` capture a `go test -json`/JUnit report from each Go and Python run and pass every report to `check_required_tests.py --required scripts/required-tests.txt` before declaring success; a required test that is skipped, missing or failed exits 1 and the run stops. `scripts/required-tests.txt` holds 1102 ids (845 Go full import paths, 257 Python dotted functions), generated from real reports and excluding fuzz seeds and skip-only tests. Lab fixes that let the Windows runner be green and give the gate real tests: `inside()` and `relToTarget()` separator handling (`lab.go`, `external.go`), and the portable `testhelpers/main.go` fake tools with the POSIX skips removed (`catalog_test.go`, `b5_test.go`). Verification: gate on clean real reports exit 0 (1102/1102); forced Python skip, renamed Go test and removed Go test each exit 1; empty required list exit 2 (fail closed); gate unit tests 24/24 OK; the four lab tests and the full node Go suite pass. See the HistoryTest run for the full runner evidence.
- [ ] PRC-H-02 (BUILD) Full JSON job-log fields (`event_id`, `peer_id`, `job_id`, `stage_id`, `model_digest`, timings) in the Rust, TypeScript and C++ nodes; today they carry the request-id job lines and opt-in JSON only (Go and Python have all fields).
- [ ] PRC-H-03 (PC) C++ stage head caller cancel, token streaming and version negotiation across two real hosts with real GPU stages (loopback tests only so far); the gateway route is PRC-G-04, ROCm/CUDA builds PRC-D-05.
- [ ] PRC-H-04 (PC) IDE checks of IDE ROADMAP I8g: I6a live Open VSX install, I6b webview, I7 side-by-side TandemForge real-model run, X in a real VSCodium (I6, I7 and X are built, PRC-F-12 to PRC-F-14).
- [x] PRC-H-05 (BUILD) Tier prompt check: retry the tier once before stopping the climb, and a stronger check than the keyword heuristic (Jidoka "retry or escalate"). Built 2026-12-14: `prompt_check.go` gains `contentCoverage()` (the note must carry at least `contentWordRatio` 0.8 of the prompt's content words once the prompt has `contentWordsFloor` 12 of them, after a small closed stop-word list; short prompts keep the keyword rule alone), and `preStages` in `server.go` re-sends the same lower tier once before the climb stops. New tests `TestContentCoverage`, `TestTierPromptCheckRetriesOnce`, `TestTierPromptCheckRetryStillStops`, `TestTierPromptCheckShortPromptStillPasses`, `TestTierPromptCheckBoilerplateIsRefused`; the 5 ids were added to `scripts/required-tests.txt` (now 1107). Full gateway suite 21/21 packages ok, `go vet` clean, gofmt clean."
- [ ] PRC-H-06 (BUILD) Enrolment: attest a node's hardware claims (today they are self-reported).
- [x] PRC-H-07 (BUILD) Traceability matrix: checkable references for the 10 rows with none (R-004, R-022, R-023, R-035, R-052, R-060, R-062, R-064, R-065, R-067), and `scripts/audit_traceability.py` checks a cited test name sits in the cited file. Built 2026-12-12: `docs/REQUIREMENTS_TRACEABILITY.md`, `scripts/audit_traceability.py` (`path::TestName` syntax, run verdict must be pass or partial, so invalid and fail runs are flagged), `scripts/test_audit_traceability.py` 14/14 OK; `python3 -I scripts/audit_traceability.py --out docs/audits/traceability-audit-2026-12-12.md`: 54 rows, 138 references, 0 broken, 0 rows without a reference. Not built: nothing (PRC-H-13 closed 2026-12-14). R-023 has no implementation (design only), so it cites only the open items and stays 📄 (PRC-H-12).
- [x] PRC-H-08 (BUILD) Run `scripts/audit_traceability.py --check` from the local CI so a new broken reference fails the run. Built 2026-12-12: `scripts/local-ci.json` (P2P-AI `scripts` check now also runs `test_audit_traceability.py` and `audit_traceability.py --check`), `scripts/test_local_ci.py` (`test_shipped_config_runs_traceability_check`); `python3 -I -m unittest discover -s scripts -p test_local_ci.py` 26/26 OK; `--check` exit 0 on the current matrix, exit 1 on a broken reference (unit test `test_cli_check_and_out_inside_root`).
- [ ] PRC-H-12 (BUILD) R-023: a gateway-side tool executor (separately sandboxed) does not exist; the matrix row is design only and has no source or test to cite.
- [x] PRC-H-13 (BUILD) Audit check that a row's status symbol agrees with its cited run (for example a ✅ row citing only a `partial` run). Built 2026-12-14: `scripts/audit_traceability.py` gains `status_mismatch()`, which flags a ✅ row whose cited runs all have verdict `partial` as `symbol-verdict`; a row with no run, an unreadable manifest, or a mix including a `pass` is left alone, and a run that is missing or unverifiable still reports the existing missing-verdict problem rather than a new one. Negative control, committed tree: synthetic matrix with R-999 (✅ citing only a partial run) is flagged `symbol-verdict` and `--check` exits 1, while a ✅ row citing a pass run and a 🟡 row with mixed verdicts exit 0; the synthetic rows were removed afterwards. `python3 -I scripts/audit_traceability.py --out docs/audits/traceability-audit-2026-12-14.md`: 54 rows, 140 references, 0 broken, exit 0; re-run from a clean `git archive` of HEAD.
- [ ] PRC-H-09 (PC) Live chaos run on the owner's PC: `scripts/load-soak.sh --chaos daemon|disk|memory` with the `--allow-*` flags (dry-run first), archived in HistoryTest; also check `deploy/compose.chaos-disk.yml` with `docker compose config` and that the memory stress really gets node-b OOM-killed (the `head | tr` stress is untested on a real node image).
- [x] PRC-H-10 (BUILD) G-17: boards on the Develop tab (D25, D26, engine thread); the desktop "My boards" are local only. Built 2026-12-12 in nexus-engine f1ff7a60 (opt-in "Edit boards" on the Plan tab's four boards; claude-ui 479 pass, run bc6d7511). Remaining: PRC-H-15 (PC) screen check of Edit mode on Windows; D26 ADE/IDE app stays design-only (PRC-H-16).
- [ ] PRC-H-15 (PC) G-17: screen check of the Develop tab Edit boards mode on the owner's PC.
- [ ] PRC-H-16 (BUILD) G-17 / D26: the ADE/IDE app part of the Develop-tab design (design only today).
- [x] PRC-H-11 (BUILD) G-08: debug inside the dev stack. Built 2026-12-12: scripts/p2p.py (`dev debug`, `dev exec`), deploy/Dockerfile.debug.gateway, deploy/Dockerfile.debug.node-python, docs/commands/p2p-dev.md, 9 new tests in scripts/test_p2p_runner.py; `python3 -I scripts/test_p2p_runner.py` 77 OK (docker faked, images not built live).
- [ ] PRC-H-14 (PC) G-08: build and start `dev debug gateway`, attach from the IDE on the PC with the written launch.json, hit a breakpoint; same for `tools-node`.

## Rows closed (13): remaining work

(Fourth pass, 2026-12-12: NEXT_TODO 110 and NEXUS-NODES-RESTRUCTURE 13 closed; see the end of this page.)

- NEXT_TODO 95 (project/session APIs ... failover) and 101 (file-to-artifact tests ... cross-node recovery): job failover and the fake-node artifact test are built (PRC-E-26); remaining PRC-E-27 (PC), PRC-A-12 (PC), PRC-B-59 (HW).
- NEXT_TODO 285 (shared result format, skip gate): remaining PRC-A-25 (OWNER) only; PRC-H-01 is built (local runners wired, this page).
- NEXT_TODO 290 (Agentic IDE): I6, I7, X built in P2P-AI-IDE; remaining PRC-H-04.
- R-012 and brainstorm/01 Jidoka: tier prompt check built (PRC-G-08, PRC-H-05 2026-12-14: retry once + content coverage); remaining PRC-H-03 (C++ cancel/streaming), PRC-G-04, PRC-G-13.
- NEXT_TODO 313 and 410 (structured logs, status schema): `test_status_schema.py` and Go/Python node JSON fields built (PRC-E-10, PRC-E-11); remaining PRC-H-02.
- NEXT_TODO 367 (session cancellation): C++ caller cancel and bounded cleanup tests built (PRC-E-16); remaining PRC-H-03.
- MASTER-TODO 222 (negotiation, streaming, cancel): PRC-F-09 to PRC-F-11 built; remaining PRC-H-03, PRC-G-04, PRC-G-13.
- MASTER-TODO 290 (Agentic IDE): I6, I7, X built in P2P-AI-IDE; remaining PRC-H-04.
- R-012 and brainstorm/01 Jidoka: tier prompt check built (PRC-G-08, PRC-H-05 2026-12-14: retry once + content coverage); remaining PRC-H-03 (C++ cancel/streaming), PRC-G-04, PRC-G-13.
- production-readiness Limits (PRC-F-30), Enrolment (PRC-G-13, PRC-H-06), Ops (PRC-F-31, PRC-H-02): closed to done.

## Left partial (19), with the reason

- NEXT_TODO 110 and 137: per-row audit of REQUIREMENTS_TRACEABILITY not written (PRC-E-25).
- NEXT_TODO 388, R-067: ROCm/CUDA/Metal need hardware (PRC-A-10, PRC-D-05, PRC-G-17); native engine option not built (PRC-G-16).
- NEXT_TODO 414: Docker-daemon, disk and memory chaos not built (PRC-E-17).
- MASTER-TODO 86: the row is the two-host TLS run, stages 2 and 3 (PRC-A-12).
- brainstorm/04 nexus-native: parity gate failures open (PRC-G-31, PRC-G-32).
- production-readiness Build (CI off, PRC-A-25), Tests (no 24 h soak or two-machine run, PRC-F-03), AuthN/Z (apps not signing in through the account service), Transport (no WAN run with real certificates, PRC-A-12), Inference (sharded path not routed, PRC-G-04).
- NEXUS-NODES-RESTRUCTURE 13 and G-08: `p2p.py dev up` not built (PRC-G-26, PRC-G-27).
- G-01 (PRC-G-22, PRC-G-23), G-02 (D6 probe PRC-G-24), G-04 (PRC-G-25), G-17 (editable boards PRC-G-28), G-26 (replay harness PRC-G-29): the goal itself is not delivered.

## Fourth pass (2026-12-12): closed 2, left 5

Evidence: [scripts run](../../HistoryTest/runs/2026-12-12_160443Z_scripts_af72936/RUN.md), [sched-replay run](../../HistoryTest/runs/2026-12-12_160444Z_sched-replay_af72936/RUN.md), [desktop run](../../HistoryTest/runs/2026-12-12_160446Z_desktop_af72936/RUN.md).
- Closed: NEXT_TODO 110 (per-row audit built, `scripts/audit_traceability.py`; remaining PRC-H-07, PRC-H-08) and NEXUS-NODES-RESTRUCTURE 13 (`p2p.py dev up` built; remaining PRC-G-27).
- NEXT_TODO 137: closed in the fifth pass; every matrix row now has a reference; remaining PRC-H-12 (and PRC-H-13 closed in the sixth pass, 2026-12-14).
- NEXT_TODO 414: chaos modes built but never run live (PRC-H-09).
- G-08: live run PRC-G-27; debug path PRC-H-11. G-17: PC screen check PRC-G-28b; Develop-tab boards PRC-H-10. G-26: EV-1 built; EV-2 to EV-4 PRC-G-29a to PRC-G-29c.
