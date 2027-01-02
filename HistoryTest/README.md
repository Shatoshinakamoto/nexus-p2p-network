# HistoryTest: the record of every test run

This folder is the test history of the P2P-AI repository. Every test run made while working on the project is kept
here with its description, commands, environment, results, full logs, the test project it started from and the
finished project it ended with, so that anyone can later go back, read it, check it and run it again.

It covers **all** testing: unit, integration, end-to-end, evals and scorecards, smoke tests, security scans (SAST,
SCA, secret, container), performance, PC/Windows batch runs, cloud runs and manual checks, whether they passed,
failed, were aborted, were flaky or turned out invalid.

**This is a development record, not a product feature.** Nothing in the gateways, nodes, web app or installers reads
this folder, and it is kept out of shipped code, packages, container images and installers (`.dockerignore`).
`CLAUDE.md` Section 9 makes archiving part of every task; this page is the full rule set it points to.

## How to read it

- The table at the end of this page lists every run, newest first. `INDEX.csv` holds the same list for spreadsheets
  and scripts.
- Each run has one folder: `runs/<date>_<time>Z_<area>_<commit>/`. Open its `RUN.md` first.
- The commit in a run is the one the test ran on. Pull requests are squash-merged, so a run made on a work branch
  names a branch commit: find it through the branch or pull request named in `RUN.md`, not in the history of `main`.

| In a run folder | What it is |
|---|---|
| `RUN.md` | Plain-language description: what was tested and why, how it was run, results, failures and analysis, verdict, how to reproduce, and one line per file |
| `manifest.json` | The run facts in machine-readable form, the SHA-256 and size of every file in the folder, and the link to the run recorded before it |
| `command.txt` | The exact commands that were run (names of environment variables only, never their values) |
| `environment.md` | Machine type, OS, hardware, tool versions, model names, settings |
| `results/` | Machine-readable results; `summary.txt` always has the verdict, counts, exit code and duration |
| `logs/` | Full output and logs of the run (secrets and personal details blanked) |
| `projects/input/` | The test project exactly as it was given to the test |
| `projects/output/` | The finished project after the run |
| `projects/diff.patch` | Unified diff from input to output |
| `artifacts/` | Other evidence: screenshots, scan reports, SBOMs, timings |
| `NOTES.md` | Optional dated notes, follow-ups and corrections, added to and never rewritten |
| `INVALID.md` | Present only when the run was later found unreliable; says why. The run itself stays as recorded |

`<area>` in the folder name is a short tag such as `gateway`, `node-go`, `node-python`, `web`, `autopilot`,
`toolkits`, `sandbox`, `discovery`, `release`, `security-scan`.

`INDEX.csv` columns: `run_id,date_utc,area,commit,branch_or_pr,machine,verdict,passed,failed,skipped,summary`.

Verdicts: `pass`, `fail`, `partial` (some checks failed or part of the run is missing) and `invalid` (the result is
kept but must not be relied on, for example a run against a stale image).

Record types in `RUN.md`: **captured** (the recorder ran the command and saved its output), **imported** (raw logs of
a run made on another machine were copied in), **reported** (only a written report is available; the raw logs are
not in the folder, and `RUN.md` says so).

## How to check it

```
python3 scripts/history_test.py verify                    # every run, the index files and the chain
python3 scripts/history_test.py verify <run id>           # one run
python3 scripts/history_test.py verify --base origin/main # also: no earlier run was changed (append-only)
```

`verify` recomputes the SHA-256 of every file and compares it with `manifest.json`, reports missing and added files,
checks that `INDEX.csv` and the table below match the run folders, scans every stored file again for things that
look like secrets, and runs `gitleaks` when it is installed. Each manifest also names the run recorded before it
together with the checksum of that run's manifest, so rewriting an old run breaks the link kept by the next one. Two
branches may continue from the same earlier run, as Git commits do.

What this does and does not prove: the checksums and links show accidental or partial changes, and the Git history
of the repository shows who changed what and when. The records are not signed, so someone with write access to the
repository could rewrite a run together with every later manifest; compare against an older clone or a release tag
when that matters. To reproduce a result, follow "How to reproduce" in the run's `RUN.md`.

## How to add a run

Use the recorder; do not build folders by hand. Full reference: `docs/commands/history-test.md`.

```
# run a test and record it (output, exit code, counts, duration are captured)
python3 scripts/history_test.py run --area gateway --kind unit --title "Go gateway unit tests" \
    --what "..." --by "<task or thread>" --cwd P2P-AI-Gateways/Go -- go test ./...

# record a run made on another machine from its logs
python3 scripts/history_test.py add --area autopilot --kind e2e --machine pc --verdict pass --commit <sha> \
    --when 2026-11-11T08:45:00Z --title "..." --log <log file or folder> --source-path "<where the logs were>" \
    --input <test project> --output <finished project> --env model=<name>

# later: a note, or mark a run as unreliable (the run is kept)
python3 scripts/history_test.py note <run id> --text "..."
python3 scripts/history_test.py invalidate <run id> --reason "..."
```

## `RUN.md` template (required in every run folder)

The recorder writes it from the options you pass (`--title`, `--by`, `--what`, `--how`, `--results-text`,
`--failures`, `--reason`, `--reproduce`); fill them in so the description stands on its own.

```
# <run id> — <short title>

- **Date (UTC) / duration:**
- **Requested by / task or thread:**
- **Commit / branch / PR:**  (and the commit of the test harness if different)
- **Area / components under test:**
- **Machine:** cloud container | user PC (Windows) | CI runner | ...

## What was tested and why
## How it was run          (steps, commands, configuration, models, data)
## Results                 (passed / failed / skipped counts, scores, timings, resource use)
## Failures and analysis   (root cause; product fault vs. test-setup fault)
## Verdict: pass | fail | partial | invalid   — and the reason
## How to reproduce
## Files in this snapshot  (one line per file: what it is)
```

## Rules

- **Capture everything possible**, then redact. Full logs, inputs, outputs, configs, versions and timings are kept;
  nothing is summarized away.
- **Redact before committing** (CWE-532, CWE-200, NIST AU-9, SI-11): no secrets, tokens, API keys, private keys,
  passwords, enrollment tokens, cookies, personal data, private IPs/hostnames, or usernames in paths. They are
  replaced with `[REDACTED:<type>]`. The recorder does this for private keys, tokens, `NAME=value` secrets, cookies,
  passwords in URLs, e-mail addresses, user names in home folder paths and private IP addresses; pass
  `--redact <machine name>` for host names. Redaction is best effort: read what you commit and run
  `gitleaks detect --no-git --source HistoryTest/runs/<run>` before every commit. A run that cannot be safely
  redacted is stored as `RUN.md` + results only, with a note saying why.
- **Append-only:** never delete or rewrite past runs. Corrections go in `NOTES.md` (dated, `history_test.py note`)
  or a new run that links the old one.
- **Honesty:** results that are copied, stale, from a mismatched build, or otherwise unreliable are kept but marked
  `invalid`, with the reason: record them with `--verdict invalid --reason ...`, or mark an existing run with
  `history_test.py invalidate <run> --reason ...`, which adds `INVALID.md` and leaves every recorded file untouched.
  A run known only from a written report is recorded as **reported** and says that its raw logs are missing.
- **Integrity** (NIST AU-10): `manifest.json` lists the SHA-256 of every file recorded with the run; `NOTES.md` and
  `INVALID.md` are the two dated additions allowed afterwards. Each new manifest records the id and manifest SHA-256
  of the newest run present when it was packed, so the history forms a tamper-evident chain. Because many branches
  add runs at the same time, two runs may name the same earlier run, as Git commits do.
- **Index:** every run appears in `INDEX.csv` and in the table below. Both are generated by the recorder and never
  edited by hand. When two branches both add runs Git reports a conflict in them: take either side and run
  `python3 scripts/history_test.py index`. `verify` fails when they do not match the run folders.
- **Size:** never commit model weights, container images, `node_modules`, virtualenvs or build caches; record their
  name, version and digest instead (the recorder leaves such files out and lists their size and SHA-256 in
  `manifest.json`). Files over 50 MB go through Git LFS or external storage with their SHA-256 recorded; the
  recorder keeps the first and last part of a longer log and notes the checksum of the original. A run over 200 MB
  stops taking files.
- **Results from other machines** (for example PC batch runs) are copied in by whoever ran or collected them,
  noting the source path (`--source-path`) and the time they were collected.
- **Every report of test results** (PR description, chat reply, docs page) links its `HistoryTest/runs/...` folder.
- The archive uses the shared recorder `scripts/history_test.py`; do not build run folders by hand.

## What is not here yet

Runs made before this folder existed (2026-11-11) are only here when their logs could still be collected; earlier
results are described in `docs/CHANGELOG.md`, `docs/SECURITY-LOG.md` and the pull requests of the time.

## Runs

<!-- index:start (generated by scripts/history_test.py index) -->
| Date (UTC) | Area | Commit | Verdict | Run |
|---|---|---|---|---|
| 2027-01-02 18:28:14 | desktop | `3dc6ea1` | pass | [PR 818 after the label fix: desktop checks, browser smoke light and dark, keyboard walk, gateway race tests](runs/2027-01-02_182814Z_desktop_3dc6ea1/RUN.md) |
| 2027-01-02 17:51:35 | ci | `fa43eb1` | fail | [PR 818 after merging main (PR 891): test-all, desktop job, browser checks, gateway race tests](runs/2027-01-02_175135Z_ci_fa43eb1/RUN.md) |
| 2027-01-02 16:47:41 | ci | `fc786c0` | pass | [Joint merge: scripts/test-all on Linux](runs/2027-01-02_164741Z_ci_fc786c0/RUN.md) |
| 2027-01-02 15:41:23 | test-all | `62db12d` | pass | [P2P component suite on merged main](runs/2027-01-02_154123Z_test-all_62db12d/RUN.md) |
| 2027-01-02 15:25:42 | desktop | `62db12d` | fail | [Desktop and script checks on merged main](runs/2027-01-02_152542Z_desktop_62db12d/RUN.md) |
| 2027-01-02 14:29:15 | go | `5a3fcd7` | pass | [PR 821 after merging main with PR 884: gateway vet and tests, desktop app tests and type check](runs/2027-01-02_142915Z_go_5a3fcd7/RUN.md) |
| 2027-01-02 14:15:49 | ci | `0fc6459` | fail | [Windows test-all on PR 841: one priority test failed](runs/2027-01-02_141549Z_ci_0fc6459/RUN.md) |
| 2027-01-02 14:05:51 | directory-listing | `bc86421` | pass | [Directory: cached list and ETag](runs/2027-01-02_140551Z_directory-listing_bc86421/RUN.md) |
| 2027-01-02 13:52:55 | dsv-815-ci | `d01b160` | pass | [815: two failed checks repaired](runs/2027-01-02_135255Z_dsv-815-ci_d01b160/RUN.md) |
| 2027-01-02 13:44:51 | ci | `fb16371` | pass | [The allow-list relay test after its repair, 60 times with the race detector](runs/2027-01-02_134451Z_ci_fb16371/RUN.md) |
| 2027-01-02 13:44:32 | ci | `993b0f1` | fail | [The one failed gateway test again, 30 times with the race detector](runs/2027-01-02_134432Z_ci_993b0f1/RUN.md) |
| 2027-01-02 13:36:38 | peer-spaces | `28f2f58` | partial | [Workspace tools for models and package installs (PSB-16, PSB-10)](runs/2027-01-02_133638Z_peer-spaces_28f2f58/RUN.md) |
| 2027-01-02 13:28:07 | ci-replay | `b66356f` | pass | [Local replay of the CI workflow after merging main](runs/2027-01-02_132807Z_ci-replay_b66356f/RUN.md) |
| 2027-01-02 13:17:09 | ci | `993b0f1` | fail | [SHP-N8 and SHP-N9: workflow replay before the push](runs/2027-01-02_131709Z_ci_993b0f1/RUN.md) |
| 2027-01-02 13:11:36 | desktop | `7dd5356` | pass | [Setup file list and desktop core tests with the new p2preach test file](runs/2027-01-02_131136Z_desktop_7dd5356/RUN.md) |
| 2027-01-02 13:06:17 | sast | `b75693d` | pass | [SAST gate after the review of five findings in p2pwitness](runs/2027-01-02_130617Z_sast_b75693d/RUN.md) |
| 2027-01-02 12:57:54 | sast | `b75693d` | fail | [Static security scans with p2pwitness on new main](runs/2027-01-02_125754Z_sast_b75693d/RUN.md) |
| 2027-01-02 12:57:48 | ci-checks | `b75693d` | pass | [Light CI checks beside engine main, with p2pwitness](runs/2027-01-02_125748Z_ci-checks_b75693d/RUN.md) |
| 2027-01-02 12:54:39 | release | `c48336a` | pass | [Pre-release test build at 3c489751c](runs/2027-01-02_125439Z_release_c48336a/RUN.md) |
| 2027-01-02 12:54:03 | desktop | `656dca1` | pass | [Desktop app job after merging PR 884](runs/2027-01-02_125403Z_desktop_656dca1/RUN.md) |
| 2027-01-02 12:53:57 | gateway | `656dca1` | pass | [Gateway package added by PR 884, vet and race test](runs/2027-01-02_125357Z_gateway_656dca1/RUN.md) |
| 2027-01-02 12:52:11 | node-go | `656dca1` | pass | [Go node race suite after the resident head fix](runs/2027-01-02_125211Z_node-go_656dca1/RUN.md) |
| 2027-01-02 12:52:09 | workflow-replay | `02c7d25` | partial | [Local replay of the GitHub workflow after merging main](runs/2027-01-02_125209Z_workflow-replay_02c7d25/RUN.md) |
| 2027-01-02 12:32:24 | desktop | `cbafb75` | pass | [Desktop job after merging main bc864214](runs/2027-01-02_123224Z_desktop_cbafb75/RUN.md) |
| 2027-01-02 12:29:15 | go | `b75693d` | pass | [Go modules with p2pwitness on new main](runs/2027-01-02_122915Z_go_b75693d/RUN.md) |
| 2027-01-02 12:29:13 | ci-checks | `b75693d` | fail | [Script checks, API docs, licence mirrors and secret scan with p2pwitness on new main](runs/2027-01-02_122913Z_ci-checks_b75693d/RUN.md) |
| 2027-01-02 12:27:31 | ci-checks | `d807108` | fail | [Script checks, API docs, licence mirrors and secret scan with p2pwitness on new main](runs/2027-01-02_122731Z_ci-checks_d807108/RUN.md) |
| 2027-01-02 12:27:03 | ci-checks | `cbafb75` | pass | [Docs, DCO, contract and script checks after the merge with #884 and the p2preach fix](runs/2027-01-02_122703Z_ci-checks_cbafb75/RUN.md) |
| 2027-01-02 12:27:02 | node-go | `cbafb75` | pass | [Node: vet, build, all tests with race detection after the merge with #884 and the p2preach fix](runs/2027-01-02_122702Z_node-go_cbafb75/RUN.md) |
| 2027-01-02 12:27:01 | gateway-go | `cbafb75` | pass | [Gateway: vet, build, all tests with race detection after the merge with #884 and the p2preach fix](runs/2027-01-02_122701Z_gateway-go_cbafb75/RUN.md) |
| 2027-01-02 12:25:51 | media-music | `e935d93` | pass | [Media jobs end to end with music (MusicGen small, testing only)](runs/2027-01-02_122551Z_media-music_e935d93/RUN.md) |
| 2027-01-02 12:25:45 | remote-e2e | `cc89d46` | pass | [SHP-N9 headless Chrome pairing and approval](runs/2027-01-02_122545Z_remote-e2e_cc89d46/RUN.md) |
| 2027-01-02 12:24:58 | ci-replay | `c49939b` | partial | [Local checks after merging main (through #883) into the workspaces branch](runs/2027-01-02_122458Z_ci-replay_c49939b/RUN.md) |
| 2027-01-02 12:24:26 | gateway | `cc89d46` | pass | [SHP-N9 remote control tests with the race detector](runs/2027-01-02_122426Z_gateway_cc89d46/RUN.md) |
| 2027-01-02 12:24:24 | client-go | `cc89d46` | pass | [SHP-N9 Go client tests (p2pai remote)](runs/2027-01-02_122424Z_client-go_cc89d46/RUN.md) |
| 2027-01-02 12:21:17 | site | `d47589b` | pass | [Whole P2P site, built at publish time, on main of 2027-01-02](runs/2027-01-02_122117Z_site_d47589b/RUN.md) |
| 2027-01-02 12:19:54 | gateway | `cc89d46` | pass | [SHP-N9 gateway Go tests (whole module)](runs/2027-01-02_121954Z_gateway_cc89d46/RUN.md) |
| 2027-01-02 12:19:52 | fleet | `9871470` | pass | [SHP-N8 borrow a sandbox box: fleetci, fleetway, p2pnode, hostapi, sandbox, reach with race detector, vet, gosec](runs/2027-01-02_121952Z_fleet_9871470/RUN.md) |
| 2027-01-02 12:19:32 | node-go | `57cfac3` | pass | [Node: cmd/p2preach again, 3 times with race detection](runs/2027-01-02_121932Z_node-go_57cfac3/RUN.md) |
| 2027-01-02 12:19:28 | merge-815 | `cabfd6c` | pass | [Gateway and node Go tests after merging main into PR 815](runs/2027-01-02_121928Z_merge-815_cabfd6c/RUN.md) |
| 2027-01-02 12:18:21 | go | `d701c29` | pass | [PR 821 after a merge of main on 2027-01-02: Go vet and tests of nodes, gateway, clients; desktop format](runs/2027-01-02_121821Z_go_d701c29/RUN.md) |
| 2027-01-02 12:17:46 | desktop | `57cfac3` | pass | [Desktop job after merging main 3c489751](runs/2027-01-02_121746Z_desktop_57cfac3/RUN.md) |
| 2027-01-02 12:08:10 | gateway | `eb61a87` | pass | [Pull request 842 on today's main: shared cases and the two node packages](runs/2027-01-02_120810Z_gateway_eb61a87/RUN.md) |
| 2027-01-02 12:07:35 | ci-checks | `57cfac3` | pass | [Docs, DCO, contract and script checks after the merge with #840](runs/2027-01-02_120735Z_ci-checks_57cfac3/RUN.md) |
| 2027-01-02 12:07:34 | node-go | `57cfac3` | fail | [Node: vet, build, all tests with race detection after the merge with #840](runs/2027-01-02_120734Z_node-go_57cfac3/RUN.md) |
| 2027-01-02 12:07:33 | gateway-go | `57cfac3` | pass | [Gateway: vet, build, all tests with race detection after the merge with #840](runs/2027-01-02_120733Z_gateway-go_57cfac3/RUN.md) |
| 2026-12-27 01:39:28 | bench | `ac1a023` | pass | [Benchmark kit tests with the pack tests portable](runs/2026-12-27_013928Z_bench_ac1a023/RUN.md) |
| 2026-12-27 01:39:04 | node-go | `ac1a023` | pass | [Provider tests, all files on the stand-in program](runs/2026-12-27_013904Z_node-go_ac1a023/RUN.md) |
| 2026-12-27 01:34:53 | release | `ac22e79` | pass | [Test build for pre-release v0.1.0-alpha.6 from main ac22e790a (nothing published)](runs/2026-12-27_013453Z_release_ac22e79/RUN.md) |
| 2026-12-27 01:27:54 | node-go | `3b0972b` | pass | [CI job store and browser fetch after the Windows test fixes](runs/2026-12-27_012754Z_node-go_3b0972b/RUN.md) |
| 2026-12-27 01:17:26 | bench | `9775d40` | pass | [Benchmark kit tests](runs/2026-12-27_011726Z_bench_9775d40/RUN.md) |
| 2026-12-27 01:16:45 | node-go | `9775d40` | pass | [Provider tests with the stand-in runner program](runs/2026-12-27_011645Z_node-go_9775d40/RUN.md) |
| 2026-12-27 00:48:17 | ci | `9bcafbd` | pass | [Workflow replay: teleport batch on main after 826](runs/2026-12-27_004817Z_ci_9bcafbd/RUN.md) |
| 2026-12-27 00:39:06 | network | `1f3fb41` | pass | [PR 826 on main with 819: full test script, Go race tests, scans, desktop](runs/2026-12-27_003906Z_network_1f3fb41/RUN.md) |
| 2026-12-27 00:37:00 | fuzz-job | `0233b93` | pass | [Fuzz job time limit check](runs/2026-12-27_003700Z_fuzz-job_0233b93/RUN.md) |
| 2026-12-27 00:20:52 | go | `fb04ea6` | pass | [PR 821 after the third merge of main: gateway, nodes and clients with the race detector](runs/2026-12-27_002052Z_go_fb04ea6/RUN.md) |
| 2026-12-27 00:11:46 | embodied-network | `940910b` | pass | [Windows PC: ENW-PC-7 recheck and the shared API cases on both gateways (result as reported)](runs/2026-12-27_001146Z_embodied-network_940910b/RUN.md) |
| 2026-12-27 00:05:37 | ci | `cdbab59` | pass | [Workflow replay: teleport batch with the hang repair](runs/2026-12-27_000537Z_ci_cdbab59/RUN.md) |
| 2026-12-27 00:05:33 | peerhost | `fea6339` | pass | [Shared page leak check run 30 times](runs/2026-12-27_000533Z_peerhost_fea6339/RUN.md) |
| 2026-12-27 00:01:00 | gateway | `5c5106a` | pass | [Shared API cases: whole suite and every case picked alone](runs/2026-12-27_000100Z_gateway_5c5106a/RUN.md) |
| 2026-12-26 23:39:22 | gateway | `d3b6157` | pass | [Cause and repair of the unsteady TestContextPoolEmbeddings](runs/2026-12-26_233922Z_gateway_d3b6157/RUN.md) |
| 2026-12-26 23:37:16 | reach | `c169228` | pass | [The reach tests again after one timing failure in the workflow replay](runs/2026-12-26_233716Z_reach_c169228/RUN.md) |
| 2026-12-26 23:36:53 | release | `940910b` | pass | [Test build for pre-release v0.1.0-alpha.6, clean worktree (nothing published)](runs/2026-12-26_233653Z_release_940910b/RUN.md) |
| 2026-12-26 23:35:56 | release | `940910b` | invalid | [INVALID (The script built inside the checkout that the recorder was writing its own run folder into, so the build record said the source was changed. Not a fault of the commit; run again from a clean](runs/2026-12-26_233556Z_release_940910b/RUN.md) |
| 2026-12-26 23:11:53 | ci | `c169228` | fail | [Workflow replay: teleport and byte-order mark repairs](runs/2026-12-26_231153Z_ci_c169228/RUN.md) |
| 2026-12-26 23:05:47 | web-trim | `7c6d08d` | pass | [Web research trim and the gateway's web and bucket tests](runs/2026-12-26_230547Z_web-trim_7c6d08d/RUN.md) |
| 2026-12-26 23:05:39 | ci-replay | `d5436a7` | pass | [The workflow on the merged tree before the merge of pull request 819](runs/2026-12-26_230539Z_ci-replay_d5436a7/RUN.md) |
| 2026-12-26 23:03:51 | ci-checks | `6e7192b` | pass | [Docs, DCO, contract and script checks after the merge with #840](runs/2026-12-26_230351Z_ci-checks_6e7192b/RUN.md) |
| 2026-12-26 23:03:50 | node-go | `6e7192b` | pass | [Node: vet, build, all tests with race detection after the merge with #840](runs/2026-12-26_230350Z_node-go_6e7192b/RUN.md) |
| 2026-12-26 23:03:49 | gateway-go | `6e7192b` | pass | [Gateway: vet, build, all tests with race detection after the merge with #840](runs/2026-12-26_230349Z_gateway-go_6e7192b/RUN.md) |
| 2026-12-26 22:54:16 | bench | `fdd7d95` | fail | [Federation check: one run did not get the second shard](runs/2026-12-26_225416Z_bench_fdd7d95/RUN.md) |
| 2026-12-26 22:54:15 | bench | `fdd7d95` | pass | [One benchmark queue across a federation](runs/2026-12-26_225415Z_bench_fdd7d95/RUN.md) |
| 2026-12-26 22:54:14 | bench | `fdd7d95` | fail | [Desktop benchmark provider kit on a nearly full disk](runs/2026-12-26_225414Z_bench_fdd7d95/RUN.md) |
| 2026-12-26 22:54:12 | bench | `83854f9` | pass | [Desktop benchmark provider kit, whole path](runs/2026-12-26_225412Z_bench_83854f9/RUN.md) |
| 2026-12-26 22:54:11 | bench | `83854f9` | pass | [Hugging Face benchmark of one GGUF file, and a model split into three files](runs/2026-12-26_225411Z_bench_83854f9/RUN.md) |
| 2026-12-26 22:54:10 | bench | `fdd7d95` | pass | [Hugging Face benchmark, SmolLM2-135M](runs/2026-12-26_225410Z_bench_fdd7d95/RUN.md) |
| 2026-12-26 22:54:09 | bench | `fdd7d95` | pass | [A listed model offered to peers without a gateway](runs/2026-12-26_225409Z_bench_fdd7d95/RUN.md) |
| 2026-12-26 22:54:08 | bench | `fdd7d95` | pass | [Scoring a provider own model](runs/2026-12-26_225408Z_bench_fdd7d95/RUN.md) |
| 2026-12-26 22:54:07 | bench | `fdd7d95` | pass | [Provider end to end](runs/2026-12-26_225407Z_bench_fdd7d95/RUN.md) |
| 2026-12-26 22:54:06 | bench | `fdd7d95` | pass | [p2pbench swarm-work against the real runtime and model](runs/2026-12-26_225406Z_bench_fdd7d95/RUN.md) |
| 2026-12-26 22:54:05 | bench | `fdd7d95` | pass | [Swarm relay against the real runtime](runs/2026-12-26_225405Z_bench_fdd7d95/RUN.md) |
| 2026-12-26 22:54:04 | gateway | `83854f9` | pass | [Script checks, config scan and secret scan before the pull request](runs/2026-12-26_225404Z_gateway_83854f9/RUN.md) |
| 2026-12-26 22:54:02 | desktop | `83854f9` | pass | [Desktop app: core, shell and window checks before the pull request](runs/2026-12-26_225402Z_desktop_83854f9/RUN.md) |
| 2026-12-26 22:54:01 | sast | `83854f9` | pass | [SAST gate and vulnerability scan before the pull request](runs/2026-12-26_225401Z_sast_83854f9/RUN.md) |
| 2026-12-26 22:53:59 | bench | `83854f9` | pass | [Go race tests of gateway, nodes and clients before the pull request](runs/2026-12-26_225359Z_bench_83854f9/RUN.md) |
| 2026-12-26 22:53:49 | media-video | `3c1b40f` | pass | [All gateway and node Go tests with video jobs](runs/2026-12-26_225349Z_media-video_3c1b40f/RUN.md) |
| 2026-12-26 22:45:14 | media-video | `13cee75` | pass | [A video job through a real gateway, node and NEXUS Engine](runs/2026-12-26_224514Z_media-video_13cee75/RUN.md) |
| 2026-12-26 22:35:52 | ci-checks | `8ee7290` | pass | [Docs, DCO, contract and script checks after the merge with #838](runs/2026-12-26_223552Z_ci-checks_8ee7290/RUN.md) |
| 2026-12-26 22:35:51 | node-go | `8ee7290` | pass | [Node: vet, build, all tests with race detection after the merge with #838](runs/2026-12-26_223551Z_node-go_8ee7290/RUN.md) |
| 2026-12-26 22:35:50 | gateway-go | `8ee7290` | pass | [Gateway: vet, build, all tests with race detection after the merge with #838](runs/2026-12-26_223550Z_gateway-go_8ee7290/RUN.md) |
| 2026-12-26 22:33:26 | node-go | `c11837f` | pass | [internal/reach alone, three times](runs/2026-12-26_223326Z_node-go_c11837f/RUN.md) |
| 2026-12-26 22:33:25 | site | `383ffc3` | pass | [Whole P2P site after the full rebuild of 26 December, 22:40 UTC](runs/2026-12-26_223325Z_site_383ffc3/RUN.md) |
| 2026-12-26 22:31:41 | desktop | `f7b2a61` | pass | [Desktop with the payment receipts page](runs/2026-12-26_223141Z_desktop_f7b2a61/RUN.md) |
| 2026-12-26 22:30:22 | site | `243805f` | pass | [Page checks after the media jobs correction, main merged](runs/2026-12-26_223022Z_site_243805f/RUN.md) |
| 2026-12-26 22:25:22 | ci-checks | `c11837f` | pass | [Docs, DCO, contract and script checks after the merge with #837](runs/2026-12-26_222522Z_ci-checks_c11837f/RUN.md) |
| 2026-12-26 22:25:21 | node-go | `c11837f` | fail | [Node: vet, build, all tests with race detection after the merge with #837](runs/2026-12-26_222521Z_node-go_c11837f/RUN.md) |
| 2026-12-26 22:25:20 | gateway-go | `c11837f` | pass | [Gateway: vet, build, all tests with race detection after the merge with #837](runs/2026-12-26_222520Z_gateway-go_c11837f/RUN.md) |
| 2026-12-26 22:25:20 | desktop | `c11837f` | pass | [Desktop job of ci-cd.yml: view and Tauri shell after the merge with #837](runs/2026-12-26_222520Z_desktop_c11837f/RUN.md) |
| 2026-12-26 22:24:19 | media-flow | `2e90d65` | pass | [Tool, picture and speech jobs through real programs](runs/2026-12-26_222419Z_media-flow_2e90d65/RUN.md) |
| 2026-12-26 22:24:08 | ci | `9003c61` | pass | [Workflow replay: node folder repair merged with main](runs/2026-12-26_222408Z_ci_9003c61/RUN.md) |
| 2026-12-26 22:22:29 | gateway | `82e1325` | pass | [Gateway: full suite with the race detector after the executor limit fix and merge of main](runs/2026-12-26_222229Z_gateway_82e1325/RUN.md) |
| 2026-12-26 22:19:23 | train-board | `593fe71` | pass | [Training board up to the training, after merging main 9eac6e7c](runs/2026-12-26_221923Z_train-board_593fe71/RUN.md) |
| 2026-12-26 22:15:15 | media-flow | `69e264e` | pass | [Gateway and node tests after the reader test repair](runs/2026-12-26_221515Z_media-flow_69e264e/RUN.md) |
| 2026-12-26 22:10:36 | sast | `593fe71` | pass | [Code scan and its gate after merging main 9eac6e7c](runs/2026-12-26_221036Z_sast_593fe71/RUN.md) |
| 2026-12-26 22:10:25 | ci-checks | `593fe71` | pass | [Script checks, API docs, licence mirrors and secret scan for the training board repair](runs/2026-12-26_221025Z_ci-checks_593fe71/RUN.md) |
| 2026-12-26 22:09:10 | scripts | `34b5258` | partial | [Script tests after the access-list repair](runs/2026-12-26_220910Z_scripts_34b5258/RUN.md) |
| 2026-12-26 22:06:53 | node-go | `0fe2211` | partial | [Shard package and the PC report after the two-shell commands](runs/2026-12-26_220653Z_node-go_0fe2211/RUN.md) |
| 2026-12-26 22:03:14 | node-go | `ee29e62` | partial | [Shard package and syntax checks after the command text change](runs/2026-12-26_220314Z_node-go_ee29e62/RUN.md) |
| 2026-12-26 22:02:48 | fleet | `058f6f4` | fail | [Node: Windows repairs and shared folders on main with 837; changed packages, three systems, bundle, DCO, secrets, SAST g](runs/2026-12-26_220248Z_fleet_058f6f4/RUN.md) |
| 2026-12-26 22:01:40 | go | `593fe71` | pass | [All Go tests with the race detector after merging main 9eac6e7c](runs/2026-12-26_220140Z_go_593fe71/RUN.md) |
| 2026-12-26 21:57:37 | test-all | `43f552a` | partial | [Windows job of PR 837 on the owner's PC (report)](runs/2026-12-26_215737Z_test-all_43f552a/RUN.md) |
| 2026-12-26 21:46:27 | node-go | `166146a` | pass | [Lab package after the Windows path repair](runs/2026-12-26_214627Z_node-go_166146a/RUN.md) |
| 2026-12-26 21:45:30 | media-flow | `332bd20` | fail | [Gateway and node tests after the snapshot list fix](runs/2026-12-26_214530Z_media-flow_332bd20/RUN.md) |
| 2026-12-26 21:45:04 | media-flow | `029e9b3` | pass | [Media tool jobs through a real gateway, node and runtime](runs/2026-12-26_214504Z_media-flow_029e9b3/RUN.md) |
| 2026-12-26 21:41:10 | media-flow | `029e9b3` | fail | [Gateway and node tests with media tool jobs](runs/2026-12-26_214110Z_media-flow_029e9b3/RUN.md) |
| 2026-12-26 21:25:59 | gateway | `413c012` | pass | [Third fault branch on main 2d880ac4c](runs/2026-12-26_212559Z_gateway_413c012/RUN.md) |
| 2026-12-26 21:20:25 | gateway | `e6fca78` | pass | [Final tree of the second fault branch, main fdd4e6554 merged](runs/2026-12-26_212025Z_gateway_e6fca78/RUN.md) |
| 2026-12-26 21:20:24 | test-all | `ec506d6` | partial | [Windows job of PR 829 on the owner's PC (report)](runs/2026-12-26_212024Z_test-all_ec506d6/RUN.md) |
| 2026-12-26 21:15:49 | desktop | `fc1f0b8` | pass | [Desktop browser check with the keyboard walk (UIX-27)](runs/2026-12-26_211549Z_desktop_fc1f0b8/RUN.md) |
| 2026-12-26 21:00:26 | ci-checks | `cc68ddd` | pass | [Docs, DCO, contract and script checks after the merge with #836](runs/2026-12-26_210026Z_ci-checks_cc68ddd/RUN.md) |
| 2026-12-26 21:00:25 | node-go | `cc68ddd` | pass | [Node: vet, build, all tests with race detection after the merge with #836](runs/2026-12-26_210025Z_node-go_cc68ddd/RUN.md) |
| 2026-12-26 21:00:24 | gateway-go | `cc68ddd` | pass | [Gateway: vet, build, all tests with race detection after the merge with #836](runs/2026-12-26_210024Z_gateway-go_cc68ddd/RUN.md) |
| 2026-12-26 20:58:58 | fleet | `709f06d` | pass | [Shared folders keep away from what the machine runs: changed packages, three systems, bundle, DCO, secrets, SAST gate](runs/2026-12-26_205858Z_fleet_709f06d/RUN.md) |
| 2026-12-26 20:58:00 | go | `d8b823f` | pass | [The state file of p2pai train on Windows](runs/2026-12-26_205800Z_go_d8b823f/RUN.md) |
| 2026-12-26 20:56:49 | go | `1f3be89` | pass | [Go client: the state file of p2pai train without a hard link](runs/2026-12-26_205649Z_go_1f3be89/RUN.md) |
| 2026-12-26 20:38:30 | train-board | `fac2b22` | pass | [Training board: one provider trains two jobs with one data key](runs/2026-12-26_203830Z_train-board_fac2b22/RUN.md) |
| 2026-12-26 20:30:20 | gateway | `95a45be` | pass | [Check commands of a project, settings check, node messages, lab report](runs/2026-12-26_203020Z_gateway_95a45be/RUN.md) |
| 2026-12-26 20:30:15 | sast | `8388b18` | pass | [Static scan of the long text branch](runs/2026-12-26_203015Z_sast_8388b18/RUN.md) |
| 2026-12-26 20:30:14 | desktop | `8388b18` | pass | [File tool tests with the plain path form](runs/2026-12-26_203014Z_desktop_8388b18/RUN.md) |
| 2026-12-26 20:30:13 | gateway | `8388b18` | pass | [Gateway tests with the long text mode](runs/2026-12-26_203013Z_gateway_8388b18/RUN.md) |
| 2026-12-26 20:28:48 | ci-checks | `b8948b3` | pass | [Script checks, API docs, licence mirrors and secret scan for the training board repair](runs/2026-12-26_202848Z_ci-checks_b8948b3/RUN.md) |
| 2026-12-26 20:23:36 | fleet | `3d14fe2` | pass | [Fleet rows after joining main: Go packages with the race detector, bundle list, scanners](runs/2026-12-26_202336Z_fleet_3d14fe2/RUN.md) |
| 2026-12-26 20:23:29 | site | `6cfcd0e` | pass | [Whole P2P site after the comparison with main of 26 December, 20:30 UTC](runs/2026-12-26_202329Z_site_6cfcd0e/RUN.md) |
| 2026-12-26 20:22:57 | sast | `c30cba9` | pass | [Static analysis as in CI](runs/2026-12-26_202257Z_sast_c30cba9/RUN.md) |
| 2026-12-26 20:21:42 | ci-replay | `09cef36` | pass | [The affected CI steps with pull requests 825, 831 and 832 merged in](runs/2026-12-26_202142Z_ci-replay_09cef36/RUN.md) |
| 2026-12-26 20:15:18 | go | `c30cba9` | pass | [All Go tests with the race detector](runs/2026-12-26_201518Z_go_c30cba9/RUN.md) |
| 2026-12-26 20:14:45 | gateway | `a195a9d` | pass | [The second fault branch with main 52c2b70c3](runs/2026-12-26_201445Z_gateway_a195a9d/RUN.md) |
| 2026-12-26 20:11:44 | train-board | `1cbd66a` | pass | [Training board: two jobs, the same providers and data keys (part before the training)](runs/2026-12-26_201144Z_train-board_1cbd66a/RUN.md) |
| 2026-12-26 20:07:37 | gateway | `2eb600f` | pass | [The second fault branch with main 6b7836c25](runs/2026-12-26_200737Z_gateway_2eb600f/RUN.md) |
| 2026-12-26 20:07:20 | site | `0e4da15` | pass | [Whole P2P site after the comparison with main of 26 December, 20:00 UTC](runs/2026-12-26_200720Z_site_0e4da15/RUN.md) |
| 2026-12-26 20:04:12 | train-board | `e4438ed` | fail | [Training board: one provider, one data key, two jobs](runs/2026-12-26_200412Z_train-board_e4438ed/RUN.md) |
| 2026-12-26 20:03:14 | fleet | `115d4e3` | fail | [Fleet rows: the steps that failed in 2026-12-26_191633Z_fleet_020dea0, after the fixes](runs/2026-12-26_200314Z_fleet_115d4e3/RUN.md) |
| 2026-12-26 19:57:59 | ci-checks | `7b7dfcc` | pass | [SAST gate replay and script checks of the 9router sign-in branch](runs/2026-12-26_195759Z_ci-checks_7b7dfcc/RUN.md) |
| 2026-12-26 19:57:58 | go | `7b7dfcc` | pass | [Both Go modules of the 9router sign-in branch after merging main](runs/2026-12-26_195758Z_go_7b7dfcc/RUN.md) |
| 2026-12-26 19:47:42 | desktop | `7b7dfcc` | pass | [Desktop file tool for AI apps: core, page, real program](runs/2026-12-26_194742Z_desktop_7b7dfcc/RUN.md) |
| 2026-12-26 19:40:29 | go | `eda566d` | pass | [PR 821 after the second merge of main: gateway, nodes and clients with the race detector](runs/2026-12-26_194029Z_go_eda566d/RUN.md) |
| 2026-12-26 19:37:42 | client-go | `c1a33ff` | pass | [Go client: full suite with the race detector after merging main 825 and 831](runs/2026-12-26_193742Z_client-go_c1a33ff/RUN.md) |
| 2026-12-26 19:31:56 | gateway | `c1a33ff` | pass | [Gateway: full suite with the race detector after merging main 825 and 831](runs/2026-12-26_193156Z_gateway_c1a33ff/RUN.md) |
| 2026-12-26 19:27:35 | node-go | `c1a33ff` | pass | [Go node: full suite with the race detector after the p2preach test fix and merge of main](runs/2026-12-26_192735Z_node-go_c1a33ff/RUN.md) |
| 2026-12-26 19:24:29 | node-go | `c187cde` | pass | [Node: the reach package again, three times, alone](runs/2026-12-26_192429Z_node-go_c187cde/RUN.md) |
| 2026-12-26 19:17:00 | ci-checks | `c187cde` | pass | [Docs, DCO, contract and script checks after the merge with main](runs/2026-12-26_191700Z_ci-checks_c187cde/RUN.md) |
| 2026-12-26 19:16:59 | node-go | `c187cde` | fail | [Node: vet, build, all tests with race detection after the merge with main](runs/2026-12-26_191659Z_node-go_c187cde/RUN.md) |
| 2026-12-26 19:16:58 | gateway-go | `c187cde` | pass | [Gateway: vet, build, all tests with race detection after the merge with main](runs/2026-12-26_191658Z_gateway-go_c187cde/RUN.md) |
| 2026-12-26 19:16:33 | fleet | `020dea0` | fail | [Fleet rows SHP-N6, N7, N10 to N14 joined with main: full local replay](runs/2026-12-26_191633Z_fleet_020dea0/RUN.md) |
| 2026-12-26 18:57:09 | gateway | `68a9b5d` | pass | [The second fault branch with main 543e46957](runs/2026-12-26_185709Z_gateway_68a9b5d/RUN.md) |
| 2026-12-26 18:48:28 | gateway | `ae1b7ea` | fail | [GitHub's Windows job on PR 829, and the gateway suite with the fix](runs/2026-12-26_184828Z_gateway_ae1b7ea/RUN.md) |
| 2026-12-26 18:43:48 | node-go | `b6c7939` | partial | [Windows builds under Wine after the repairs](runs/2026-12-26_184348Z_node-go_b6c7939/RUN.md) |
| 2026-12-26 18:42:39 | security-scan | `b6c7939` | pass | [govulncheck after the repairs](runs/2026-12-26_184239Z_security-scan_b6c7939/RUN.md) |
| 2026-12-26 18:39:52 | sast | `62900df` | pass | [SAST gate for the training board batch](runs/2026-12-26_183952Z_sast_62900df/RUN.md) |
| 2026-12-26 18:39:43 | ci-checks | `62900df` | pass | [Script checks and secret scan of the training board batch](runs/2026-12-26_183943Z_ci-checks_62900df/RUN.md) |
| 2026-12-26 18:38:39 | security-scan | `b6c7939` | pass | [SAST gate after the repairs](runs/2026-12-26_183839Z_security-scan_b6c7939/RUN.md) |
| 2026-12-26 18:36:56 | desktop | `b6c7939` | pass | [Desktop interface in a browser after the repairs](runs/2026-12-26_183656Z_desktop_b6c7939/RUN.md) |
| 2026-12-26 18:36:38 | desktop | `b6c7939` | pass | [Desktop commands with the real program after the repairs](runs/2026-12-26_183638Z_desktop_b6c7939/RUN.md) |
| 2026-12-26 18:36:36 | desktop | `b6c7939` | pass | [Desktop interface logic after the repairs](runs/2026-12-26_183636Z_desktop_b6c7939/RUN.md) |
| 2026-12-26 18:31:08 | gateway | `b6c7939` | pass | [Gateway after the repairs](runs/2026-12-26_183108Z_gateway_b6c7939/RUN.md) |
| 2026-12-26 18:27:48 | node-go | `b6c7939` | pass | [Node programs after the repairs](runs/2026-12-26_182748Z_node-go_b6c7939/RUN.md) |
| 2026-12-26 18:24:19 | gateway | `dd8f0e1` | pass | [Gateway: full Go suite with the race detector after the community hub test fix](runs/2026-12-26_182419Z_gateway_dd8f0e1/RUN.md) |
| 2026-12-26 18:23:05 | train-board | `8d1ee0c` | pass | [Training board from the desktop's side with a real model (LTS-8): order, offers, release, carry, own check, credits](runs/2026-12-26_182305Z_train-board_8d1ee0c/RUN.md) |
| 2026-12-26 18:21:44 | ci-replay | `f236262` | pass | [The affected CI steps with the screen map check of the pack commons](runs/2026-12-26_182144Z_ci-replay_f236262/RUN.md) |
| 2026-12-26 18:13:41 | go | `8d1ee0c` | pass | [All three Go modules with the race detector: carry command, repeat and effect records](runs/2026-12-26_181341Z_go_8d1ee0c/RUN.md) |
| 2026-12-26 18:05:46 | node-go | `3654526` | pass | [Offline lab with main's coverage report and the audit catalogue together](runs/2026-12-26_180546Z_node-go_3654526/RUN.md) |
| 2026-12-26 18:05:45 | gateway | `3654526` | pass | [Audit plans after merging main of 26 December, evening](runs/2026-12-26_180545Z_gateway_3654526/RUN.md) |
| 2026-12-26 18:02:40 | node-go | `352eaea` | partial | [Windows builds under Wine: shared tables, forms, canvas](runs/2026-12-26_180240Z_node-go_352eaea/RUN.md) |
| 2026-12-26 18:01:47 | security-scan | `352eaea` | pass | [Known vulnerabilities in the node module](runs/2026-12-26_180147Z_security-scan_352eaea-2/RUN.md) |
| 2026-12-26 18:01:47 | security-scan | `352eaea` | pass | [SAST gate after shared tables and canvas](runs/2026-12-26_180147Z_security-scan_352eaea/RUN.md) |
| 2026-12-26 18:00:09 | desktop | `352eaea` | pass | [Desktop interface in a browser: tables, forms, canvas](runs/2026-12-26_180009Z_desktop_352eaea/RUN.md) |
| 2026-12-26 18:00:07 | desktop | `352eaea` | pass | [Desktop interface logic tests](runs/2026-12-26_180007Z_desktop_352eaea/RUN.md) |
| 2026-12-26 18:00:00 | desktop | `352eaea` | pass | [Desktop core tests](runs/2026-12-26_180000Z_desktop_352eaea/RUN.md) |
| 2026-12-26 17:59:52 | desktop | `352eaea` | pass | [Desktop commands with the real p2phost: table, form, canvas](runs/2026-12-26_175952Z_desktop_352eaea/RUN.md) |
| 2026-12-26 17:59:32 | node-go | `b6360ca` | pass | [Go nodes: all tests with the race detector](runs/2026-12-26_175932Z_node-go_b6360ca/RUN.md) |
| 2026-12-26 17:59:32 | docs | `b6360ca` | pass | [Script checks of the workflow, and the Go nodes build](runs/2026-12-26_175932Z_docs_b6360ca/RUN.md) |
| 2026-12-26 17:57:57 | web | `ffb12c7` | pass | [Website: tools in the chat, browser tests again after the heading was corrected](runs/2026-12-26_175757Z_web_ffb12c7/RUN.md) |
| 2026-12-26 17:57:02 | node-go | `352eaea` | pass | [Shared tables, sealed forms and canvas (DSV-31, 32, 35)](runs/2026-12-26_175702Z_node-go_352eaea/RUN.md) |
| 2026-12-26 17:56:33 | web | `97719ad` | fail | [Website: tools in the chat, with the choice of where they run](runs/2026-12-26_175633Z_web_97719ad/RUN.md) |
| 2026-12-26 17:52:37 | gateway | `b6360ca` | pass | [Go gateway: vet, build and all tests with the race detector](runs/2026-12-26_175237Z_gateway_b6360ca/RUN.md) |
| 2026-12-26 17:52:23 | docs | `b6360ca` | fail | [Script checks of the workflow, and the Go nodes build](runs/2026-12-26_175223Z_docs_b6360ca/RUN.md) |
| 2026-12-26 17:31:51 | gateway | `c309f57` | pass | [Hub accepts collections; packs take no votes](runs/2026-12-26_173151Z_gateway_c309f57/RUN.md) |
| 2026-12-26 17:28:39 | fleet | `09b59ed` | fail | [Fleet rows SHP-N6, N7, N11, N12, N14 joined with main: full local replay](runs/2026-12-26_172839Z_fleet_09b59ed/RUN.md) |
| 2026-12-26 17:05:41 | desktop-core | `7e97509` | pass | [Desktop core with the refreshed setup file list](runs/2026-12-26_170541Z_desktop-core_7e97509/RUN.md) |
| 2026-12-26 17:03:33 | desktop | `ab7755b` | pass | [Desktop app after merging main](runs/2026-12-26_170333Z_desktop_ab7755b/RUN.md) |
| 2026-12-26 16:59:41 | admin-page | `ab7755b` | pass | [Gateway admin pages used by picking and by typing](runs/2026-12-26_165941Z_admin-page_ab7755b/RUN.md) |
| 2026-12-26 16:59:39 | gateway-ts | `ab7755b` | pass | [TypeScript gateway and gateway conformance](runs/2026-12-26_165939Z_gateway-ts_ab7755b/RUN.md) |
| 2026-12-26 16:59:39 | gateway-go | `ab7755b` | pass | [Go gateway: lists in the config wizard, and main merged in](runs/2026-12-26_165939Z_gateway-go_ab7755b/RUN.md) |
| 2026-12-26 16:55:18 | gateway | `74c250e` | pass | [Context pool vectors after a passing read error, and the lab's gosec test](runs/2026-12-26_165518Z_gateway_74c250e/RUN.md) |
| 2026-12-26 16:48:49 | node-go | `65abad2` | pass | [Go node: lab package again without scanners on PATH, as in CI](runs/2026-12-26_164849Z_node-go_65abad2/RUN.md) |
| 2026-12-26 16:46:37 | sast | `65abad2` | pass | [SAST gate after merging main 817 and 827: 0 new findings](runs/2026-12-26_164637Z_sast_65abad2/RUN.md) |
| 2026-12-26 16:46:24 | gateway | `65abad2` | pass | [Gateway: full Go suite after merging main 817 and 827](runs/2026-12-26_164624Z_gateway_65abad2/RUN.md) |
| 2026-12-26 16:46:22 | client-go | `65abad2` | pass | [Go client: full suite after merging main 817 and 827](runs/2026-12-26_164622Z_client-go_65abad2/RUN.md) |
| 2026-12-26 16:45:02 | release-workflow | `9b3d917` | pass | [Rules of the release workflow, with the installer list](runs/2026-12-26_164502Z_release-workflow_9b3d917/RUN.md) |
| 2026-12-26 16:44:23 | gateway | `76a855a` | pass | [An error answer leaves a fully read request alone; main (817) merged](runs/2026-12-26_164423Z_gateway_76a855a/RUN.md) |
| 2026-12-26 16:44:11 | node-go | `65abad2` | fail | [Go node: full suite after merging main 817 and 827](runs/2026-12-26_164411Z_node-go_65abad2/RUN.md) |
| 2026-12-26 16:42:05 | gateway | `afd3dca` | pass | [All local checks of the second fault branch on main d1981e10a](runs/2026-12-26_164205Z_gateway_afd3dca/RUN.md) |
| 2026-12-26 16:42:05 | cpp-distributed | `65abad2` | pass | [C++ runtime, CI configuration on Linux: full ctest after the checkpoint and TicketLock test change](runs/2026-12-26_164205Z_cpp-distributed_65abad2/RUN.md) |
| 2026-12-26 16:40:47 | cpp-distributed-windows | `65abad2` | pass | [Windows (MinGW, msvcrt) build of the C++ runtime under Wine 9: full ctest](runs/2026-12-26_164047Z_cpp-distributed-windows_65abad2/RUN.md) |
| 2026-12-26 16:38:44 | fleet-ci | `e2d27f8` | pass | [My fleet as local CI runners (SHP-N14) and the dispatch client (SHP-N6), final code](runs/2026-12-26_163844Z_fleet-ci_e2d27f8/RUN.md) |
| 2026-12-26 16:30:24 | ci-replay | `9097911` | pass | [The affected CI steps with pull requests 817 and 827 merged in](runs/2026-12-26_163024Z_ci-replay_9097911/RUN.md) |
| 2026-12-26 16:30:20 | shared-api-windows | `ad3b94a` | partial | [Shared API cases against both gateways on Windows](runs/2026-12-26_163020Z_shared-api-windows_ad3b94a/RUN.md) |
| 2026-12-26 16:30:20 | fleet-signals-windows | `ad3b94a` | partial | [ENW-PC-7: signals between own machines, raw log](runs/2026-12-26_163020Z_fleet-signals-windows_ad3b94a/RUN.md) |
| 2026-12-26 16:26:49 | gateway | `4b7baed` | pass | [All local checks after merging main ec2e4480b (training board)](runs/2026-12-26_162649Z_gateway_4b7baed/RUN.md) |
| 2026-12-26 16:25:43 | fleet-ci | `bfef2ce` | pass | [My fleet as local CI runners (SHP-N14) and the dispatch client (SHP-N6)](runs/2026-12-26_162543Z_fleet-ci_bfef2ce/RUN.md) |
| 2026-12-26 16:22:54 | fuzz | `dd9ccf1` | pass | [All 36 Go fuzz tests, ten seconds each](runs/2026-12-26_162254Z_fuzz_dd9ccf1/RUN.md) |
| 2026-12-26 16:21:55 | gateway | `dd9ccf1` | pass | [All gateway tests with the sign-in route](runs/2026-12-26_162155Z_gateway_dd9ccf1/RUN.md) |
| 2026-12-26 16:14:29 | fleet-views | `3c4e4c2` | pass | [Layout, sessions and use between my machines (SHP-N12, SHP-N11): checks of the changed Go packages](runs/2026-12-26_161429Z_fleet-views_3c4e4c2/RUN.md) |
| 2026-12-26 16:14:28 | node-go | `ff2c40f` | partial | [Windows builds under Wine: shared pages, limits file, p2pshard, p2pegress](runs/2026-12-26_161428Z_node-go_ff2c40f/RUN.md) |
| 2026-12-26 16:14:02 | security-scan | `ff2c40f` | pass | [Known vulnerabilities in the node module](runs/2026-12-26_161402Z_security-scan_ff2c40f-2/RUN.md) |
| 2026-12-26 16:14:02 | security-scan | `ff2c40f` | pass | [SAST gate after shared pages](runs/2026-12-26_161402Z_security-scan_ff2c40f/RUN.md) |
| 2026-12-26 16:11:34 | desktop | `ff2c40f` | pass | [Desktop interface in a browser: shared pages and limits](runs/2026-12-26_161134Z_desktop_ff2c40f/RUN.md) |
| 2026-12-26 16:11:33 | desktop | `ff2c40f` | pass | [Desktop unit tests of the interface](runs/2026-12-26_161133Z_desktop_ff2c40f/RUN.md) |
| 2026-12-26 16:11:26 | desktop | `ff2c40f` | pass | [Desktop core tests](runs/2026-12-26_161126Z_desktop_ff2c40f/RUN.md) |
| 2026-12-26 16:11:19 | desktop | `ff2c40f` | pass | [Desktop commands with the real p2phost: shared pages and the limits file](runs/2026-12-26_161119Z_desktop_ff2c40f/RUN.md) |
| 2026-12-26 16:11:15 | node-go | `ff2c40f` | pass | [Offline lab package again, without the scanners on the PATH](runs/2026-12-26_161115Z_node-go_ff2c40f/RUN.md) |
| 2026-12-26 16:10:42 | spaces | `4726138` | pass | [Static analysis and Dockerfile pins](runs/2026-12-26_161042Z_spaces_4726138/RUN.md) |
| 2026-12-26 16:08:10 | node-go | `ff2c40f` | fail | [Shared pages, guests and the limits file in every lending program (DSV-30, 70, 72)](runs/2026-12-26_160810Z_node-go_ff2c40f/RUN.md) |
| 2026-12-26 16:06:45 | gateway | `4726138` | pass | [Go gateway: the full test suite](runs/2026-12-26_160645Z_gateway_4726138/RUN.md) |
| 2026-12-26 16:05:16 | ci-replay | `4726138` | pass | [Script and Compose validation steps of CI](runs/2026-12-26_160516Z_ci-replay_4726138/RUN.md) |
| 2026-12-26 16:02:38 | spaces | `4726138` | pass | [Compose broker and node: unit tests and workspaces on a real engine](runs/2026-12-26_160238Z_spaces_4726138/RUN.md) |
| 2026-12-26 16:01:02 | spaces | `4726138` | pass | [Workspaces on a real engine under gVisor](runs/2026-12-26_160102Z_spaces_4726138/RUN.md) |
| 2026-12-26 16:00:27 | spaces | `4726138` | pass | [Workspaces under gVisor, end to end](runs/2026-12-26_160027Z_spaces_4726138/RUN.md) |
| 2026-12-26 15:57:18 | sast | `1ae939f` | pass | [SAST gate as CI runs it: Bandit 1.9.4, gosec 2.31.0 for three systems, Semgrep 1.184.0](runs/2026-12-26_155718Z_sast_1ae939f/RUN.md) |
| 2026-12-26 15:54:03 | web | `53d5fe2` | pass | [Web app and desktop view: lint, types, tests, production build](runs/2026-12-26_155403Z_web_53d5fe2/RUN.md) |
| 2026-12-26 15:53:49 | go | `53d5fe2` | pass | [Go modules with the race detector: gateway, node, client, with the training board](runs/2026-12-26_155349Z_go_53d5fe2/RUN.md) |
| 2026-12-26 15:47:55 | web-easy | `541d9eb` | pass | [Web page: unit tests and phone check with the pick lists](runs/2026-12-26_154755Z_web-easy_541d9eb/RUN.md) |
| 2026-12-26 15:47:29 | gateway-embodied | `4092e21` | pass | [NXDB-68: the gap board and NXDB's own server agree, from a vector nexus-database writes](runs/2026-12-26_154729Z_gateway-embodied_4092e21/RUN.md) |
| 2026-12-26 15:45:44 | train-board | `9b5c8eb` | pass | [Training board end to end with a real model: job, choice, sealed data, training, own check, credits, ledger exchange](runs/2026-12-26_154544Z_train-board_9b5c8eb/RUN.md) |
| 2026-12-26 15:38:18 | ci-checks | `92b79ee` | pass | [Script checks and secret scan after merging main ee32cb1c5](runs/2026-12-26_153818Z_ci-checks_92b79ee/RUN.md) |
| 2026-12-26 15:30:31 | gateway | `b03f8c8` | pass | [Client selection: tiers, combos, peers, auto and the served record](runs/2026-12-26_153031Z_gateway_b03f8c8/RUN.md) |
| 2026-12-26 15:24:39 | node-go | `4a2783a` | partial | [Windows builds of the new packages, run with Wine 9](runs/2026-12-26_152439Z_node-go_4a2783a/RUN.md) |
| 2026-12-26 15:23:13 | security-scan | `4a2783a` | pass | [govulncheck of the gateway and the node module](runs/2026-12-26_152313Z_security-scan_4a2783a/RUN.md) |
| 2026-12-26 15:23:12 | security-scan | `4a2783a` | pass | [SAST gate: Bandit, gosec for three systems, Semgrep](runs/2026-12-26_152312Z_security-scan_4a2783a/RUN.md) |
| 2026-12-26 15:16:41 | node-go | `4a2783a` | pass | [Go node module: all packages, with the limits file, takedown and signed prices](runs/2026-12-26_151641Z_node-go_4a2783a/RUN.md) |
| 2026-12-26 15:11:43 | gateway | `4a2783a` | pass | [Go gateway: all packages, with unit prices, web research and the provider directory](runs/2026-12-26_151143Z_gateway_4a2783a/RUN.md) |
| 2026-12-26 15:02:05 | gateway | `1bfe773` | pass | [Policy file guard, package updates and test recorder: checks before the pull request](runs/2026-12-26_150205Z_gateway_1bfe773/RUN.md) |
| 2026-12-26 14:59:59 | gateway-gaps | `2eda616` | pass | [Gap rows have one order](runs/2026-12-26_145959Z_gateway-gaps_2eda616/RUN.md) |
| 2026-12-26 14:59:06 | gateway | `97d632b` | pass | [Gateway full suite with the race detector after the read deadline fix](runs/2026-12-26_145906Z_gateway_97d632b/RUN.md) |
| 2026-12-26 14:44:36 | gateway | `da87009` | fail | [CI on windows-latest: the audit catalogue lost its bytes in the checkout](runs/2026-12-26_144436Z_gateway_da87009/RUN.md) |
| 2026-12-26 14:43:10 | gateway | `8f94341` | pass | [Bucket and hosting tests as Windows programs](runs/2026-12-26_144310Z_gateway_8f94341/RUN.md) |
| 2026-12-26 14:39:34 | ci-checks | `8aa3518` | pass | [Code scan, script checks and container stack: sections B to E of the fault list](runs/2026-12-26_143934Z_ci-checks_8aa3518/RUN.md) |
| 2026-12-26 14:39:33 | nodes | `8aa3518` | pass | [Node, client, desktop and web suites: sections B to E of the fault list](runs/2026-12-26_143933Z_nodes_8aa3518/RUN.md) |
| 2026-12-26 14:39:33 | gateway | `9e07525` | pass | [Gateway and Go client race tests: sections B to E of the fault list](runs/2026-12-26_143933Z_gateway_9e07525/RUN.md) |
| 2026-12-26 14:37:48 | ci-replay | `a71dfdb` | pass | [Code scan and its gate with the owner-only device list file](runs/2026-12-26_143748Z_ci-replay_a71dfdb/RUN.md) |
| 2026-12-26 14:37:32 | embodied-signals-windows | `ad3b94a` | fail | [ENW-PC-7: signals between own machines on Windows; rights of the device list file](runs/2026-12-26_143732Z_embodied-signals-windows_ad3b94a/RUN.md) |
| 2026-12-26 14:36:37 | nodes-windows | `ccabe37` | fail | [Windows job of pull request 817: a test used a file name that Windows does not allow](runs/2026-12-26_143637Z_nodes-windows_ccabe37/RUN.md) |
| 2026-12-26 14:36:37 | node-go | `728d9d0` | pass | [Lab tests after the repair of the Windows file name](runs/2026-12-26_143637Z_node-go_728d9d0/RUN.md) |
| 2026-12-26 14:36:22 | fleet-file | `112b6c5` | pass | [Device list file: owner-only on Windows, older copies refused](runs/2026-12-26_143622Z_fleet-file_112b6c5/RUN.md) |
| 2026-12-26 14:35:28 | site | `b95c441` | pass | [Public site: site map, page heads and all pages in a browser](runs/2026-12-26_143528Z_site_b95c441/RUN.md) |
| 2026-12-26 14:34:59 | gateway | `1251931` | pass | [Exact money, run-to-run spread, node quantities and the network status report (OMS-N1 to N4)](runs/2026-12-26_143459Z_gateway_1251931/RUN.md) |
| 2026-12-26 14:31:40 | cpp-distributed | `52769f0` | pass | [C++ runtime suite with llama.cpp and a real model](runs/2026-12-26_143140Z_cpp-distributed_52769f0/RUN.md) |
| 2026-12-26 14:31:16 | split-sessions | `52769f0` | pass | [Three stages through the gateway after merging main](runs/2026-12-26_143116Z_split-sessions_52769f0/RUN.md) |
| 2026-12-26 14:30:27 | cpp-distributed | `52769f0` | pass | [C++ runtime suite, CI configuration, with p2p_stage_plan](runs/2026-12-26_143027Z_cpp-distributed_52769f0/RUN.md) |
| 2026-12-26 14:29:39 | cpp-distributed | `52769f0` | fail | [C++ runtime suite with the new stage planner command](runs/2026-12-26_142939Z_cpp-distributed_52769f0/RUN.md) |
| 2026-12-26 14:23:24 | ci-replay | `ba30c5c` | pass | [CI steps for the Go node, the scripts and the code scan with ENW-37 merged in](runs/2026-12-26_142324Z_ci-replay_ba30c5c/RUN.md) |
| 2026-12-26 14:21:46 | embodied-own-machines | `6fb645c` | pass | [Remote hands only for the owner's own machines (ENW-37)](runs/2026-12-26_142146Z_embodied-own-machines_6fb645c/RUN.md) |
| 2026-12-26 14:21:33 | sandbox-windows | `ad3b94a` | pass | [Windows job runner after the job-variable fix: Go and Rust halves, long paths, refusals (PC)](runs/2026-12-26_142133Z_sandbox-windows_ad3b94a/RUN.md) |
| 2026-12-26 14:20:19 | gateway | `13c1fef` | pass | [Audit plans: whole gateway suite with the race detector after merging main](runs/2026-12-26_142019Z_gateway_13c1fef/RUN.md) |
| 2026-12-26 14:19:35 | gateway | `aba6619` | pass | [All gateway packages after the merge with main](runs/2026-12-26_141935Z_gateway_aba6619/RUN.md) |
| 2026-12-26 14:19:15 | gateway | `66fa715` | pass | [Gateway full suite with the race detector after merging main (#773)](runs/2026-12-26_141915Z_gateway_66fa715/RUN.md) |
| 2026-12-26 14:16:38 | ci-replay | `12ac6df` | pass | [CI job 'Script and Compose validation', replayed before the push](runs/2026-12-26_141638Z_ci-replay_12ac6df/RUN.md) |
| 2026-12-26 14:14:17 | site | `12ac6df` | pass | [Public site: all 64 Visual Labs, page checks and a browser check of every lab](runs/2026-12-26_141417Z_site_12ac6df/RUN.md) |
| 2026-12-26 14:13:15 | gateway | `8c4f450` | pass | [Gateway race tests, code scan, script checks and secret scan after merging main 1c9a22df5](runs/2026-12-26_141315Z_gateway_8c4f450/RUN.md) |
| 2026-12-26 14:10:50 | security-scan | `03850ed` | pass | [Audit plans: SAST gate, secrets, known vulnerabilities](runs/2026-12-26_141050Z_security-scan_03850ed/RUN.md) |
| 2026-12-26 14:10:49 | node-go | `03850ed` | pass | [Audit planner and offline lab: whole node suite](runs/2026-12-26_141049Z_node-go_03850ed/RUN.md) |
| 2026-12-26 14:10:41 | gateway | `03850ed` | pass | [Audit plans: whole gateway suite](runs/2026-12-26_141041Z_gateway_03850ed/RUN.md) |
| 2026-12-26 14:09:18 | spaces | `34ba26e` | pass | [Static analysis and Dockerfile pins](runs/2026-12-26_140918Z_spaces_34ba26e/RUN.md) |
| 2026-12-26 14:04:22 | stage-bench | `c57ba5e` | pass | [Ring all-reduce and the tensor-parallel estimate](runs/2026-12-26_140422Z_stage-bench_c57ba5e/RUN.md) |
| 2026-12-26 14:03:37 | desktop | `3ca9080` | pass | [Every page of the desktop app in a browser](runs/2026-12-26_140337Z_desktop_3ca9080/RUN.md) |
| 2026-12-26 14:03:32 | desktop | `3ca9080` | pass | [Desktop hosting commands with the real p2phost](runs/2026-12-26_140332Z_desktop_3ca9080/RUN.md) |
| 2026-12-26 14:03:31 | ci-replay | `0bf3f7e` | pass | [The affected parts of the CI workflow once more after merging main (gateway stop and file locks, pull request 773)](runs/2026-12-26_140331Z_ci-replay_0bf3f7e/RUN.md) |
| 2026-12-26 14:02:45 | gateway | `3ca9080` | pass | [Bucket routes of the gateway with the race detector](runs/2026-12-26_140245Z_gateway_3ca9080/RUN.md) |
| 2026-12-26 14:02:31 | node-go | `3ca9080` | pass | [Buckets, hosting and p2phost with the race detector](runs/2026-12-26_140231Z_node-go_3ca9080/RUN.md) |
| 2026-12-26 14:01:26 | cpp-distributed | `c57ba5e` | pass | [C++ runtime: ctest as in CI (no llama.cpp), final sources](runs/2026-12-26_140126Z_cpp-distributed_c57ba5e/RUN.md) |
| 2026-12-26 14:00:49 | cpp-distributed-sanitizers | `c57ba5e` | pass | [C++ runtime under the sanitizers, after both lz4 empty-size fixes](runs/2026-12-26_140049Z_cpp-distributed-sanitizers_c57ba5e/RUN.md) |
| 2026-12-26 13:58:44 | gateway | `2b10267` | pass | [Gateway: the packages that failed in the full run, after the fixes](runs/2026-12-26_135844Z_gateway_2b10267/RUN.md) |
| 2026-12-26 13:58:07 | cpp-distributed-sanitizers | `2b10267` | fail | [C++ runtime under AddressSanitizer and UndefinedBehaviorSanitizer, after the lz4 empty-input fix](runs/2026-12-26_135807Z_cpp-distributed-sanitizers_2b10267/RUN.md) |
| 2026-12-26 13:57:00 | cpp-distributed-sanitizers | `23ab998` | fail | [C++ runtime under AddressSanitizer and UndefinedBehaviorSanitizer](runs/2026-12-26_135700Z_cpp-distributed-sanitizers_23ab998/RUN.md) |
| 2026-12-26 13:56:07 | gateway | `34ba26e` | pass | [Go gateway: the full test suite with workspaces and tool places](runs/2026-12-26_135607Z_gateway_34ba26e/RUN.md) |
| 2026-12-26 13:55:43 | ci-secret-scan | `bced16d` | pass | [The secret scan judges the change under test and warns about other branches](runs/2026-12-26_135543Z_ci-secret-scan_bced16d/RUN.md) |
| 2026-12-26 13:55:10 | spaces | `34ba26e` | pass | [Compose broker and node: unit tests and workspaces on a real engine](runs/2026-12-26_135510Z_spaces_34ba26e/RUN.md) |
| 2026-12-26 13:54:57 | spaces | `34ba26e` | pass | [Website: choose where tools run, before and during a run](runs/2026-12-26_135457Z_spaces_34ba26e/RUN.md) |
| 2026-12-26 13:54:31 | spaces | `34ba26e` | pass | [Website unit tests](runs/2026-12-26_135431Z_spaces_34ba26e/RUN.md) |
| 2026-12-26 13:54:00 | spaces | `34ba26e` | pass | [Workspaces end to end, with a kernel in a virtual machine and the website in a browser](runs/2026-12-26_135400Z_spaces_34ba26e/RUN.md) |
| 2026-12-26 13:53:44 | stage-bench | `bec0678` | pass | [Split pipeline and collectives benchmarks on one machine](runs/2026-12-26_135344Z_stage-bench_bec0678/RUN.md) |
| 2026-12-26 13:53:44 | split-sessions | `bec0678` | pass | [Split session end to end, two stages: 11 of 11](runs/2026-12-26_135344Z_split-sessions_bec0678/RUN.md) |
| 2026-12-26 13:53:44 | desktop-ui-smoke | `bec0678` | pass | [Desktop UI smoke after the host split: 84 of 84](runs/2026-12-26_135344Z_desktop-ui-smoke_bec0678/RUN.md) |
| 2026-12-26 13:53:44 | compression | `bec0678` | pass | [Go lz4 against zstd and gzip for node answers](runs/2026-12-26_135344Z_compression_bec0678/RUN.md) |
| 2026-12-26 13:53:43 | split-sessions | `bec0678` | pass | [Split session end to end, three stages plus a spare, f16 activations: 18 of 18](runs/2026-12-26_135343Z_split-sessions_bec0678/RUN.md) |
| 2026-12-26 13:53:43 | cpp-distributed | `bec0678` | pass | [C++ runtime: ctest 24 of 24 with a real model](runs/2026-12-26_135343Z_cpp-distributed_bec0678/RUN.md) |
| 2026-12-26 13:53:38 | desktop | `bec0678` | pass | [Desktop pages: type check, unit tests, both builds and the page package smoke test](runs/2026-12-26_135338Z_desktop_bec0678/RUN.md) |
| 2026-12-26 13:53:35 | sandbox-label | `303b039` | pass | [Windows job runner: a refused workspace label says which right is missing](runs/2026-12-26_135335Z_sandbox-label_303b039/RUN.md) |
| 2026-12-26 13:50:59 | node-go | `bec0678` | pass | [Go node: full suite with the race detector (p2pshard address book, codec, waiting line)](runs/2026-12-26_135059Z_node-go_bec0678/RUN.md) |
| 2026-12-26 13:45:57 | gateway | `bec0678` | fail | [Gateway: full Go suite with the race detector (shard checks, tool executor, home-less embeddings)](runs/2026-12-26_134557Z_gateway_bec0678/RUN.md) |
| 2026-12-26 13:34:42 | ci-checks | `23597fd` | pass | [Script job, web app, component stack, protocol and secret scan](runs/2026-12-26_133442Z_ci-checks_23597fd/RUN.md) |
| 2026-12-26 13:34:41 | sast | `b5771a7` | fail | [Code scan before the review of one new finding: the gate stops](runs/2026-12-26_133441Z_sast_b5771a7/RUN.md) |
| 2026-12-26 13:34:41 | sast | `23597fd` | pass | [Code scan after the review: no new finding](runs/2026-12-26_133441Z_sast_23597fd/RUN.md) |
| 2026-12-26 13:34:41 | nodes | `b5771a7` | pass | [All five node programs and the clients after the load limit and unload fixes](runs/2026-12-26_133441Z_nodes_b5771a7/RUN.md) |
| 2026-12-26 13:34:40 | gateway | `23597fd` | pass | [Whole gateway module with the race detector after the safety and trust fixes](runs/2026-12-26_133440Z_gateway_23597fd/RUN.md) |
| 2026-12-26 13:34:27 | ci-replay | `e2a4b95` | pass | [Token counts of nodes limited, monthly cap in the TypeScript gateway: the affected parts of the CI workflow, run before](runs/2026-12-26_133427Z_ci-replay_e2a4b95/RUN.md) |
| 2026-12-26 13:34:03 | desktop | `df00e5e` | pass | [Desktop app in Chromium: every page, pickers, search, simple view, light and dark](runs/2026-12-26_133403Z_desktop_df00e5e/RUN.md) |
| 2026-12-26 13:33:57 | desktop | `df00e5e` | pass | [Desktop app CI job replayed: view and Tauri shell](runs/2026-12-26_133357Z_desktop_df00e5e/RUN.md) |
| 2026-12-26 13:31:31 | gateway | `687b0be` | pass | [The test of the queue log no longer depends on how busy the computer is (pull request 773)](runs/2026-12-26_133131Z_gateway_687b0be/RUN.md) |
| 2026-12-26 13:28:46 | hub | `69cf454` | pass | [Gateway test suite with one score per pack (CSH-37)](runs/2026-12-26_132846Z_hub_69cf454/RUN.md) |
| 2026-12-26 13:26:01 | site | `5ab818c` | pass | [Documentation site: guides, tutorials, examples and API pages in a real browser](runs/2026-12-26_132601Z_site_5ab818c/RUN.md) |
| 2026-12-26 13:25:38 | ci-replay | `5ab818c` | pass | [GitHub job 'Script and Compose validation' run on a cloud machine](runs/2026-12-26_132538Z_ci-replay_5ab818c/RUN.md) |
| 2026-12-26 13:21:47 | site | `5ab818c` | fail | [Documentation site: every page opened in a real browser, page checks, site tools](runs/2026-12-26_132147Z_site_5ab818c/RUN.md) |
| 2026-12-26 13:15:00 | gateway | `d2ba2c1` | pass | [The gateway package on Linux after pull request 812 came in from main (pull request 773)](runs/2026-12-26_131500Z_gateway_d2ba2c1/RUN.md) |
| 2026-12-26 13:14:43 | hub | `c78fec6` | fail | [Gateway test suite with one score per pack (CSH-37)](runs/2026-12-26_131443Z_hub_c78fec6/RUN.md) |
| 2026-12-26 13:14:30 | sast | `d2ba2c1` | pass | [SAST gate after pull request 812 came in from main (pull request 773), with the workflow's own steps](runs/2026-12-26_131430Z_sast_d2ba2c1/RUN.md) |
| 2026-12-26 13:09:50 | gateway | `7500757` | pass | [A-10 routes: the API key decides the tenant](runs/2026-12-26_130950Z_gateway_7500757/RUN.md) |
| 2026-12-26 13:09:44 | node-go | `7500757` | pass | [Peer hosting: sites and private files, also through a relay](runs/2026-12-26_130944Z_node-go_7500757/RUN.md) |
| 2026-12-26 13:05:00 | gateway | `271869e` | pass | [Every old fault of the gateway's stop, ledger and queue makes a test fail (pull request 773)](runs/2026-12-26_130500Z_gateway_271869e/RUN.md) |
| 2026-12-26 13:02:14 | gateway | `271869e` | partial | [The gateway's Windows build under Wine, with main of 2026-12-26 merged in (pull request 773)](runs/2026-12-26_130214Z_gateway_271869e/RUN.md) |
| 2026-12-26 12:59:17 | gateway | `271869e` | pass | [Go gateway module on Linux with the race detector, with main of 2026-12-26 merged in (pull request 773)](runs/2026-12-26_125917Z_gateway_271869e/RUN.md) |
| 2026-12-26 12:54:37 | gateway | `a21f085` | pass | [Go gateway: all internal packages after the receipt lookup merge](runs/2026-12-26_125437Z_gateway_a21f085/RUN.md) |
| 2026-12-26 12:54:37 | desktop | `a21f085` | pass | [Desktop core library tests after the receipt, exec and loop merge](runs/2026-12-26_125437Z_desktop_a21f085/RUN.md) |
| 2026-12-26 12:53:00 | sast | `271869e` | pass | [SAST gate on pull request 773 (gateway stop, paid jobs, queue files), with the workflow's own steps](runs/2026-12-26_125300Z_sast_271869e/RUN.md) |
| 2026-12-26 12:50:16 | ci-replay | `6f8a978` | pass | [The parts of the CI workflow that this change can affect, run before the pull request, and the offline lab with its new](runs/2026-12-26_125016Z_ci-replay_6f8a978/RUN.md) |
| 2026-12-22 19:15:31 | gateway | `bec3b7e` | pass | [Go gateway module on Linux with the race detector, after the review of the Windows repair (pull request 773)](runs/2026-12-22_191531Z_gateway_bec3b7e/RUN.md) |
| 2026-12-22 19:10:30 | release-workflow | `8436541` | pass | [Release workflow: five programs built, and the cases in which a job must stop](runs/2026-12-22_191030Z_release-workflow_8436541/RUN.md) |
| 2026-12-22 19:00:52 | embodied-irreversible | `a4b1722` | pass | [Embodied commons: the rule for steps that send, pay, publish or delete (ENW-12), Go and the gateway](runs/2026-12-22_190052Z_embodied-irreversible_a4b1722/RUN.md) |
| 2026-12-22 18:47:36 | teleport | `314b1c0` | pass | [Teleport (SHP-N7), follow-up for other versions of git and for Windows: CI replay (Go, Python, scripts, DCO, SAST) and t](runs/2026-12-22_184736Z_teleport_314b1c0/RUN.md) |
| 2026-12-22 18:47:31 | sast | `be37089` | pass | [SAST gate: gosec for Linux, Windows and macOS, with the workflow's own steps](runs/2026-12-22_184731Z_sast_be37089/RUN.md) |
| 2026-12-22 18:42:20 | sandbox-job-env | `be37089` | pass | [Sandbox runner: a job's variables stay with its command (Go and Rust, Linux and Windows programs under Wine)](runs/2026-12-22_184220Z_sandbox-job-env_be37089/RUN.md) |
| 2026-12-22 17:51:08 | teleport | `cd28461` | pass | [Teleport a workspace between two machines (SHP-N7): CI replay (Go, Python, scripts, DCO, SAST) and the row's own checks](runs/2026-12-22_175108Z_teleport_cd28461/RUN.md) |
| 2026-12-22 17:48:52 | gateway | `c167669` | pass | [Decentralized gateway: the started program before and after the fix for broken requests](runs/2026-12-22_174852Z_gateway_c167669/RUN.md) |
| 2026-12-22 17:48:13 | gateway | `c167669` | pass | [TypeScript gateways: broken requests and all other tests](runs/2026-12-22_174813Z_gateway_c167669/RUN.md) |
| 2026-12-22 17:20:22 | teleport | `6f0a523` | fail | [Teleport a workspace between two machines (SHP-N7): CI replay (Go, Python, scripts, DCO, SAST) and the row's own checks](runs/2026-12-22_172022Z_teleport_6f0a523/RUN.md) |
| 2026-12-22 17:09:12 | gateway-conformance | `6726078` | partial | [Shared API test cases on both gateways after the node address change](runs/2026-12-22_170912Z_gateway-conformance_6726078/RUN.md) |
| 2026-12-22 17:08:47 | sast | `6726078` | pass | [SAST gate with gosec v2.31.0: complete scans of all three Go modules, no finding without a review](runs/2026-12-22_170847Z_sast_6726078/RUN.md) |
| 2026-12-22 17:08:41 | ci-reach-windows | `fef9381` | partial | [Post-quantum key exchange (SHP-N3): what GitHub's own CI showed, with the Go tests on a real Windows machine](runs/2026-12-22_170841Z_ci-reach-windows_fef9381/RUN.md) |
| 2026-12-22 17:05:48 | node-address-guard | `6726078` | pass | [Gateways and nodes judge the address of every connection; uploads leave no copies](runs/2026-12-22_170548Z_node-address-guard_6726078/RUN.md) |
| 2026-12-22 16:58:08 | gateway | `7666d32` | partial | [The gateway's Windows build under Wine: the 35 tests that were red on windows-latest](runs/2026-12-22_165808Z_gateway_7666d32/RUN.md) |
| 2026-12-22 16:56:30 | gateway | `7666d32` | pass | [Go gateway module on Linux with the race detector, after the stop, queue, ledger and file replacement fix](runs/2026-12-22_165630Z_gateway_7666d32/RUN.md) |
| 2026-12-22 16:52:13 | gateway | `7666d32` | invalid | [INVALID (The verdict is not usable: every test passed (2,200 passed, 0 failed, every part ended with exit code 0, no data race), but the recording script looked for the words 'exit' and a number anywh](runs/2026-12-22_165213Z_gateway_7666d32/RUN.md) |
| 2026-12-22 16:26:23 | embodied-hands | `276a52e` | partial | [ENW-PC-5 recheck without the mouse: long task, gateway restart, stop](runs/2026-12-22_162623Z_embodied-hands_276a52e/RUN.md) |
| 2026-12-22 16:26:20 | reach-tcp-punch | `276a52e` | pass | [internal/reach tests on Windows, recheck](runs/2026-12-22_162620Z_reach-tcp-punch_276a52e/RUN.md) |
| 2026-12-22 16:06:19 | bench | `aae0403` | pass | [p2pbench waits when Hugging Face answers too many requests: Go tests of the provider with the race detector](runs/2026-12-22_160619Z_bench_aae0403/RUN.md) |
| 2026-12-22 15:44:34 | site | `9b05e8a` | pass | [Documentation site: every diagram draws and keeps its signs](runs/2026-12-22_154434Z_site_9b05e8a/RUN.md) |
| 2026-12-22 15:38:01 | reach | `4b682df` | pass | [Post-quantum key exchange between two machines (SHP-N3): CI replay (Go, Python, scripts, DCO, SAST) and the row's own ch](runs/2026-12-22_153801Z_reach_4b682df/RUN.md) |
| 2026-12-22 15:35:00 | site | `b7d3eb9` | pass | [Documentation site: every diagram draws and keeps its signs](runs/2026-12-22_153500Z_site_b7d3eb9/RUN.md) |
| 2026-12-22 15:25:02 | embodied-signals-smoke | `64f0ae1` | pass | [ENW-26 signals between three machines with the real gateway, p2pnode and p2phands](runs/2026-12-22_152502Z_embodied-signals-smoke_64f0ae1/RUN.md) |
| 2026-12-22 15:22:41 | embodied-signals | `64f0ae1` | pass | [ENW-26 signals between the machines on one device list, and two relay faults fixed](runs/2026-12-22_152241Z_embodied-signals_64f0ae1/RUN.md) |
| 2026-12-22 15:14:40 | reach | `ad10588` | fail | [Post-quantum key exchange between two machines (SHP-N3): CI replay (Go, Python, scripts, DCO, SAST) and the row's own ch](runs/2026-12-22_151440Z_reach_ad10588/RUN.md) |
| 2026-12-22 14:39:42 | security-scan | `a80eedd` | pass | [All dependency lock files against npm audit, OSV and the CISA catalog of exploited faults](runs/2026-12-22_143942Z_security-scan_a80eedd/RUN.md) |
| 2026-12-22 14:38:42 | web | `a80eedd` | pass | [Web app after raising Vite to 8.3.8 and the other build tools: install, lint, types, unit tests, build](runs/2026-12-22_143842Z_web_a80eedd/RUN.md) |
| 2026-12-22 14:35:16 | embodied-gap-board | `90c3874` | pass | [ENW-29 gap board, ENW-36 one key is one voice, ENW-30 accessibility reports without reachability](runs/2026-12-22_143516Z_embodied-gap-board_90c3874/RUN.md) |
| 2026-12-22 14:34:22 | enw29-gap-board-sim | `90c3874` | pass | [ENW-29 gap board simulation, three settings](runs/2026-12-22_143422Z_enw29-gap-board-sim_90c3874/RUN.md) |
| 2026-12-22 14:19:02 | embodied-gap-board | `822e195` | fail | [ENW-29 gap board with reports about one intent, ENW-36 one key is one voice](runs/2026-12-22_141902Z_embodied-gap-board_822e195/RUN.md) |
| 2026-12-22 14:18:44 | site | `353749b` | pass | [Visual Lab batch 1: 26 specs, shared site rules and site checks](runs/2026-12-22_141844Z_site_353749b/RUN.md) |
| 2026-12-22 14:11:51 | security | `1d87e6a` | pass | [Secret scan of the whole history and SAST gate on main, as the two CI jobs run them](runs/2026-12-22_141151Z_security_1d87e6a/RUN.md) |
| 2026-12-22 14:11:50 | ci | `1d87e6a` | pass | [Publish gate in the CI workflow: images wait for the secret scan and the SAST gate](runs/2026-12-22_141150Z_ci_1d87e6a/RUN.md) |
| 2026-12-22 14:04:12 | docs | `2f5e46b` | pass | [Docs checks after the FocusQueue row correction (FQK-1)](runs/2026-12-22_140412Z_docs_2f5e46b/RUN.md) |
| 2026-12-22 13:49:57 | ci | `ff13c23` | pass | [CI cancel rule for main and job time limits: 9 checks](runs/2026-12-22_134957Z_ci_ff13c23/RUN.md) |
| 2026-12-22 13:35:36 | embodied-long-smoke | `0ab6358` | pass | [ENW-PC-5 fix with the real programs: 100 s task, 25 s pause, silent requester, gateway restart, 60 s offer](runs/2026-12-22_133536Z_embodied-long-smoke_0ab6358/RUN.md) |
| 2026-12-22 13:35:15 | reach | `c0d1d8a` | pass | [Reach test helpers step off an unusable port number (SHP-PC-N15 find): Go job and SAST gate replay](runs/2026-12-22_133515Z_reach_c0d1d8a/RUN.md) |
| 2026-12-22 13:31:39 | embodied-long-tasks | `0ab6358` | pass | [ENW-PC-5 fix: remote-hands tasks longer than 90 s and pauses longer than the lease; reconnect inside the offer](runs/2026-12-22_133139Z_embodied-long-tasks_0ab6358/RUN.md) |
| 2026-12-22 13:31:34 | bench | `db2b6cc` | pass | [p2pbench swarm-work against a real runtime and a real model, and no runtime left behind (NBS-36 fix)](runs/2026-12-22_133134Z_bench_db2b6cc/RUN.md) |
| 2026-12-22 13:31:19 | bench | `db2b6cc` | pass | [Benchmark swarm relay against a real runtime, and no runtime left behind (NBS-35 fix)](runs/2026-12-22_133119Z_bench_db2b6cc/RUN.md) |
| 2026-12-22 13:08:50 | site | `13be9d2` | pass | [Visual Lab spec engine: rule tests, page-file tests and site checks](runs/2026-12-22_130850Z_site_13be9d2/RUN.md) |
| 2026-12-22 12:55:04 | fleet | `b305603` | pass | [SHP-N1 node keeper: short check on the final commits after the second rebase (main gained no Go change)](runs/2026-12-22_125504Z_fleet_b305603/RUN.md) |
| 2026-12-22 12:50:58 | fleet | `60d51cc` | pass | [SHP-N1 node keeper after the rebase: node module tests again without gitleaks on PATH](runs/2026-12-22_125058Z_fleet_60d51cc/RUN.md) |
| 2026-12-22 12:42:40 | node | `d8df32e` | pass | [Whole node module at main d8df32e3, with the restored benchmark work (NBS-36) and the row-by-row answer gate (DST-14)](runs/2026-12-22_124240Z_node_d8df32e/RUN.md) |
| 2026-12-22 12:36:39 | fleet | `60d51cc` | fail | [SHP-N1 node keeper after rebasing onto main (ENW-27, NBS-36 restore): CI go job, SAST job, Windows cross-build, real-bin](runs/2026-12-22_123639Z_fleet_60d51cc/RUN.md) |
| 2026-12-22 12:30:32 | fleet | `7a1f6fa` | fail | [SHP-N1 node keeper: first full replay on the uncommitted tree, one new test wrong](runs/2026-12-22_123032Z_fleet_7a1f6fa/RUN.md) |
| 2026-12-22 12:26:54 | embodied-nxdb-reputation | `ed420c7` | pass | [ENW-27: gateway reputation replayed against NXDB's shared vector; receipt taken at the report](runs/2026-12-22_122654Z_embodied-nxdb-reputation_ed420c7/RUN.md) |
| 2026-12-22 12:26:08 | fleet | `995160a` | pass | [SHP-N1 node keeper: node module tests again after a port clash in an untouched reach test](runs/2026-12-22_122608Z_fleet_995160a/RUN.md) |
| 2026-12-22 12:19:40 | site | `c0c3180` | pass | [site-live workflow script tests and site checks](runs/2026-12-22_121940Z_site_c0c3180/RUN.md) |
| 2026-12-22 12:17:24 | bench | `9797cae` | pass | [NBS-36 swarm-work real end-to-end check after its restore on main (9797caee6)](runs/2026-12-22_121724Z_bench_9797cae/RUN.md) |
| 2026-12-22 12:16:58 | bench | `9797cae` | pass | [NBS-36 swarm-work after its restore on main (9797caee6): race tests of the three packages and Windows vet](runs/2026-12-22_121658Z_bench_9797cae/RUN.md) |
| 2026-12-22 12:08:32 | fleet | `995160a` | fail | [SHP-N1 node keeper: CI go job for both Go modules, SAST job, Windows cross-build, real-binary two-machine check](runs/2026-12-22_120832Z_fleet_995160a/RUN.md) |
| 2026-12-22 12:06:23 | security-scan | `42c5c3b` | pass | [Secret scan over full history after restoring NBS-36](runs/2026-12-22_120623Z_security-scan_42c5c3b/RUN.md) |
| 2026-12-22 12:01:41 | node-go | `42c5c3b` | pass | [Re-run of internal/lab without a gitleaks program on PATH (as in CI)](runs/2026-12-22_120141Z_node-go_42c5c3b/RUN.md) |
| 2026-12-22 11:58:58 | node-go | `42c5c3b` | fail | [Whole node module after restoring NBS-36: gofmt, vet, race tests, build (CI job replay)](runs/2026-12-22_115858Z_node-go_42c5c3b/RUN.md) |
| 2026-12-22 11:57:25 | node-go | `42c5c3b` | pass | [Restored NBS-36 code: sharepkg, benchprov and p2pbench tests, Windows vet](runs/2026-12-22_115725Z_node-go_42c5c3b/RUN.md) |
| 2026-12-22 11:50:15 | node | `3ca13bd` | pass | [Whole node module after the third merge of main, before landing the row-by-row answer gate (DST-14)](runs/2026-12-22_115015Z_node_3ca13bd/RUN.md) |
| 2026-12-22 11:47:38 | node | `a1d873f` | pass | [Whole node module after the second merge of main, before landing the row-by-row answer gate (DST-14)](runs/2026-12-22_114738Z_node_a1d873f/RUN.md) |
| 2026-12-22 11:47:17 | site | `96195fb` | pass | [Site checks after merging main into the site branch (site commands only)](runs/2026-12-22_114717Z_site_96195fb/RUN.md) |
| 2026-12-22 11:46:28 | site | `96195fb` | fail | [Site checks after merging main into the site branch](runs/2026-12-22_114628Z_site_96195fb/RUN.md) |
| 2026-12-22 11:42:39 | node | `26bb01c` | pass | [Whole node module after merging main, with the row-by-row answer gate in sharepkg (DST-14)](runs/2026-12-22_114239Z_node_26bb01c/RUN.md) |
| 2026-12-22 11:39:56 | security-scan | `3efa68c` | pass | [Secret scan over full history, all branches, after the last two fingerprints](runs/2026-12-22_113956Z_security-scan_3efa68c/RUN.md) |
| 2026-12-22 11:37:47 | security-scan | `3efa68c` | fail | [Secret scan over full history with all 16 key-id fingerprints, branch as one commit](runs/2026-12-22_113747Z_security-scan_3efa68c/RUN.md) |
| 2026-12-22 11:28:29 | security-scan | `34acd94` | pass | [Secret scan over full history after reviewing 12 key-id findings in archived reach runs](runs/2026-12-22_112829Z_security-scan_34acd94/RUN.md) |
| 2026-12-22 11:28:12 | history-test | `34acd94` | pass | [Recorder: key-like redaction and gitleaks gate before a run is recorded](runs/2026-12-22_112812Z_history-test_34acd94/RUN.md) |
| 2026-12-22 11:26:42 | bench | `34acd94` | pass | [p2pbench swarm-work against a real nexus-runtime and a real model (NBS-36)](runs/2026-12-22_112642Z_bench_34acd94/RUN.md) |
| 2026-12-22 11:25:18 | bench | `34acd94` | pass | [p2pbench swarm-work: claim rules shared with the engine, work loop, command (NBS-36)](runs/2026-12-22_112518Z_bench_34acd94/RUN.md) |
| 2026-12-22 11:22:48 | node | `eb40b4d` | pass | [sharepkg: distillation record reader with row-by-row answer counts (DST-14)](runs/2026-12-22_112248Z_node_eb40b4d/RUN.md) |
| 2026-12-22 11:15:53 | embodied-yield-resume | `9e09de8` | pass | [Remote hands yield and resume (ENW-31)](runs/2026-12-22_111553Z_embodied-yield-resume_9e09de8/RUN.md) |
| 2026-12-22 11:12:29 | site | `29a4403` | pass | [Site checks after linking the NEXUS sites from one list](runs/2026-12-22_111229Z_site_29a4403/RUN.md) |
| 2026-12-22 11:09:20 | embodied-hands-benchmark | `46a42c1` | pass | [ENW-23 hands benchmark measurement (217 items, Qwen2.5 1.5B and 3B)](runs/2026-12-22_110920Z_embodied-hands-benchmark_46a42c1/RUN.md) |
| 2026-12-22 11:00:13 | gateway | `8f152d6` | pass | [SHP-N6 fleet dispatch slice and SHP-N15 TLS follow-up: CI go job, SAST job and real-binary port forward check](runs/2026-12-22_110013Z_gateway_8f152d6/RUN.md) |
| 2026-12-22 10:35:49 | gateway | `5f03266` | pass | [Gateway Go module again after one timing failure in run 2026-12-22_102502Z_reach_5f03266](runs/2026-12-22_103549Z_gateway_5f03266/RUN.md) |
| 2026-12-22 10:35:14 | embodied-hub-bridge | `99262e2` | pass | [Embodied packs joined to the community hub (ENW-21)](runs/2026-12-22_103514Z_embodied-hub-bridge_99262e2/RUN.md) |
| 2026-12-22 10:29:41 | sharestore | `510eea7` | pass | [File id helper: read length checked before conversion (gosec G115)](runs/2026-12-22_102941Z_sharestore_510eea7/RUN.md) |
| 2026-12-22 10:28:56 | security-scan | `8a2c70a` | fail | [Secret scan and SAST gate replay after reviewed entries](runs/2026-12-22_102856Z_security-scan_8a2c70a/RUN.md) |
| 2026-12-22 10:25:02 | reach | `5f03266` | fail | [SHP-N15 port forwarding: CI replay and real-binary check on main with the remote-hands changes](runs/2026-12-22_102502Z_reach_5f03266/RUN.md) |
| 2026-12-22 10:18:16 | embodied-presence-poll | `ff23d6f` | pass | [Presence poll capped at 5 s (ENW-PC-4 finding)](runs/2026-12-22_101816Z_embodied-presence-poll_ff23d6f/RUN.md) |
| 2026-12-22 10:17:43 | bench | `27170f2` | pass | [Swarm job relay and Go job/witness reader, race detector, plus full gateway and node suites (NBS-35)](runs/2026-12-22_101743Z_bench_27170f2/RUN.md) |
| 2026-12-22 10:17:35 | bench | `27170f2` | pass | [Benchmark swarm relay with jobs against a real nexus-runtime and nexus-bench (NBS-35)](runs/2026-12-22_101735Z_bench_27170f2/RUN.md) |
| 2026-12-22 10:15:44 | reach | `164e880` | pass | [SHP-N15 port forwarding: CI replay and real-binary check again on newest main](runs/2026-12-22_101544Z_reach_164e880/RUN.md) |
| 2026-12-22 10:10:05 | embodied-scored-executors | `255b2d4` | pass | [Scored executors for remote hands (ENW-22)](runs/2026-12-22_101005Z_embodied-scored-executors_255b2d4/RUN.md) |
| 2026-12-22 10:01:51 | reach | `11c69fb` | pass | [SHP-N15 port forwarding: CI replay of both Go modules and the real-binary forward check](runs/2026-12-22_100151Z_reach_11c69fb/RUN.md) |
| 2026-12-22 09:59:18 | bench | `1290ad8` | pass | [Full gateway and node Go test suites after the swarm relay (NBS-35/36)](runs/2026-12-22_095918Z_bench_1290ad8/RUN.md) |
| 2026-12-22 09:58:19 | bench | `1290ad8` | pass | [Benchmark swarm relay and swarm-publish unit tests with the race detector (NBS-35/36)](runs/2026-12-22_095819Z_bench_1290ad8/RUN.md) |
| 2026-12-22 09:58:13 | bench | `1290ad8` | pass | [Benchmark swarm relay against a real nexus-runtime (NBS-35, NBS-36 first part)](runs/2026-12-22_095813Z_bench_1290ad8/RUN.md) |
| 2026-12-22 09:51:37 | embodied-people-first | `3bbcfc4` | pass | [People-first remote hands (ENW-20)](runs/2026-12-22_095137Z_embodied-people-first_3bbcfc4/RUN.md) |
| 2026-12-22 09:43:54 | node | `a9d6d06` | pass | [Go node module on the final merged code: all tests with the race detector](runs/2026-12-22_094354Z_node_a9d6d06/RUN.md) |
| 2026-12-22 09:42:02 | node | `a103687` | pass | [Go node module on the merged code: vet and all tests with the race detector](runs/2026-12-22_094202Z_node_a103687/RUN.md) |
| 2026-12-22 09:17:34 | reach | `dea5875` | pass | [SHP-N4 signed relay directory: CI replay of both Go modules on newest main](runs/2026-12-22_091734Z_reach_dea5875/RUN.md) |
| 2026-12-22 09:15:15 | reach | `548337d` | pass | [SHP-N4 signed relay directory: real p2preach binaries over loopback TLS relays](runs/2026-12-22_091515Z_reach_548337d/RUN.md) |
| 2026-12-22 09:10:10 | gateway | `548337d` | pass | [Agent guardrail data race: gateway package after the fix](runs/2026-12-22_091010Z_gateway_548337d/RUN.md) |
| 2026-12-22 09:06:24 | bench | `4a1bc9a` | pass | [Minimum-score routing and own-model scoring: all gateway and node tests](runs/2026-12-22_090624Z_bench_4a1bc9a/RUN.md) |
| 2026-12-22 09:04:14 | bench | `4a1bc9a` | pass | [Own-model scoring and minimum-score routing, end to end](runs/2026-12-22_090414Z_bench_4a1bc9a/RUN.md) |
| 2026-12-22 08:53:31 | reach | `ba5f99f` | fail | [SHP-N4 signed relay directory: CI replay of both Go modules](runs/2026-12-22_085331Z_reach_ba5f99f/RUN.md) |
| 2026-12-22 08:52:45 | node | `a222748` | pass | [sharepkg with the race detector after the test was shortened (DST-10a)](runs/2026-12-22_085245Z_node_a222748/RUN.md) |
| 2026-12-22 08:44:18 | node | `1a7a5fb` | pass | [Go reader for distillation ledger records (DST-10a)](runs/2026-12-22_084418Z_node_1a7a5fb/RUN.md) |
| 2026-12-22 08:41:06 | gateway | `db16a8d` | pass | [NXDB-58 network record fixes on newest main: affected Go packages](runs/2026-12-22_084106Z_gateway_db16a8d/RUN.md) |
| 2026-12-22 08:30:49 | bench | `421d221` | pass | [Hugging Face benchmark API, model with a known score](runs/2026-12-22_083049Z_bench_421d221/RUN.md) |
| 2026-12-22 08:30:18 | gateway | `8516de1` | pass | [NXDB-58 network record fixes rebased onto main: affected Go packages](runs/2026-12-22_083018Z_gateway_8516de1/RUN.md) |
| 2026-12-22 08:26:59 | fleet | `effb09a` | pass | [SHP-N1/N2 CI replay after rebase](runs/2026-12-22_082659Z_fleet_effb09a/RUN.md) |
| 2026-12-22 08:26:24 | bench | `421d221` | pass | [Hugging Face benchmark API with a real provider](runs/2026-12-22_082624Z_bench_421d221/RUN.md) |
| 2026-12-22 08:25:16 | fleet | `fa66789` | pass | [SHP-N1 live: real gateway and p2pnode --fleet-op over TLS](runs/2026-12-22_082516Z_fleet_fa66789/RUN.md) |
| 2026-12-22 08:22:22 | sast | `e6ec236` | pass | [SAST gate on current main plus the NXDB-58 network record fixes](runs/2026-12-22_082222Z_sast_e6ec236/RUN.md) |
| 2026-12-22 08:18:49 | fleet | `fa66789` | pass | [SHP-N1 node signer, SHP-N2 gateway dial allow-list: CI replay of both Go modules](runs/2026-12-22_081849Z_fleet_fa66789/RUN.md) |
| 2026-12-22 08:18:43 | bench | `f769321` | pass | [NBS-41 provider: refuse or release; record reader details](runs/2026-12-22_081843Z_bench_f769321/RUN.md) |
| 2026-12-22 08:17:51 | gateway | `f769321` | pass | [NBS-39/41 gateway: scores, stored model details, refusals](runs/2026-12-22_081751Z_gateway_f769321/RUN.md) |
| 2026-12-22 08:08:24 | gateway | `a97f09d` | pass | [NXDB-58 network records: gateway consensus and receipt fixes, CI replay of the Go jobs on current main](runs/2026-12-22_080824Z_gateway_a97f09d/RUN.md) |
| 2026-12-22 08:00:41 | gateway | `9e260e7` | fail | [NXDB-58 network records: gateway consensus and receipt fixes, CI replay of the Go jobs](runs/2026-12-22_080041Z_gateway_9e260e7/RUN.md) |
| 2026-12-22 07:54:51 | bench | `948f2ae` | pass | [Hugging Face fetch for benchmark providers (NBS-41), live download](runs/2026-12-22_075451Z_bench_948f2ae/RUN.md) |
| 2026-12-22 07:54:40 | bench | `948f2ae` | pass | [Hugging Face fetch for benchmark providers (NBS-41), unit tests](runs/2026-12-22_075440Z_bench_948f2ae/RUN.md) |
| 2026-12-22 07:49:11 | gateway | `e9812ab` | pass | [SHP-N1 fleet membership log: CI replay after rebase onto NBS-39 (gofmt 1.27.5, vet, race tests, build, API docs, DCO)](runs/2026-12-22_074911Z_gateway_e9812ab/RUN.md) |
| 2026-12-22 07:41:41 | gateway | `e2915ab` | pass | [SHP-N2: Go gateway module still builds and its relay/reach tests pass with the changed reach package](runs/2026-12-22_074141Z_gateway_e2915ab/RUN.md) |
| 2026-12-22 07:40:02 | gateway | `e0d2c34` | pass | [SHP-N1 fleet membership log: CI replay (gofmt 1.27.5, vet, race tests, build)](runs/2026-12-22_074002Z_gateway_e0d2c34/RUN.md) |
| 2026-12-22 07:39:28 | reach | `e2915ab` | pass | [SHP-N2 relay dial allow-list: Go node module CI replay (gofmt, vet, race tests, build) + API docs and DCO checks](runs/2026-12-22_073928Z_reach_e2915ab/RUN.md) |
| 2026-12-22 07:35:38 | hub | `f245ec6` | pass | [CSH-14 hub mirrors: slow uploads, full gateway suite after merge](runs/2026-12-22_073538Z_hub_f245ec6/RUN.md) |
| 2026-12-22 07:35:14 | gateway | `7bddb2c` | pass | [NBS-39 developer benchmark API for Hugging Face models (gateway bench tests)](runs/2026-12-22_073514Z_gateway_7bddb2c/RUN.md) |
| 2026-12-22 07:30:31 | hub | `b8d349b` | pass | [CSH-14 hub package mirrors](runs/2026-12-22_073031Z_hub_b8d349b/RUN.md) |
| 2026-12-22 07:18:12 | gateway | `ee0d000` | pass | [Shared benchmark queue across replicas over Redis (NBS-15)](runs/2026-12-22_071812Z_gateway_ee0d000/RUN.md) |
| 2026-12-22 07:11:10 | gateway | `14d11ca` | pass | [Benchmark queue log compaction (NBS-15)](runs/2026-12-22_071110Z_gateway_14d11ca/RUN.md) |
| 2026-12-22 07:04:56 | gateway | `8367098` | pass | [Benchmark credits into the contributor ledger (NBS-18)](runs/2026-12-22_070456Z_gateway_8367098/RUN.md) |
| 2026-12-22 06:59:02 | bench | `ef8b95f` | pass | [NBS-19 sealed vault provider side (p2pbench vault-key/vault-open)](runs/2026-12-22_065902Z_bench_ef8b95f/RUN.md) |
| 2026-12-22 06:49:42 | gateway | `d2a0f90` | pass | [NBS-19 bench log route + bench tests (race)](runs/2026-12-22_064942Z_gateway_d2a0f90/RUN.md) |
| 2026-12-22 06:24:59 | hub | `af35c00` | pass | [CSH-14/25 hub votes: sharepkg vote vectors + hub tests under -race, gofmt, API docs](runs/2026-12-22_062459Z_hub_af35c00/RUN.md) |
| 2026-12-22 06:04:03 | gateway | `15563c1` | pass | [NBS-27 benchmark federation: gateway and sharepkg tests with -race](runs/2026-12-22_060403Z_gateway_15563c1/RUN.md) |
| 2026-12-22 05:50:40 | gateway | `b36d731` | pass | [NBS-16 auto-sharding: gateway go test -race](runs/2026-12-22_055040Z_gateway_b36d731/RUN.md) |
| 2026-12-22 05:42:41 | hub | `6be36ac` | pass | [CSH-18 reader: hub revocation list (gateway hub tests)](runs/2026-12-22_054241Z_hub_6be36ac/RUN.md) |
| 2026-12-22 05:24:34 | hub | `d7a838b` | pass | [CSH-17 verified publisher badge](runs/2026-12-22_052434Z_hub_d7a838b/RUN.md) |
| 2026-12-22 05:13:41 | node-share | `99ceb29` | pass | [CSH-16 Go node seeding and leases, cross-language with nexus-share](runs/2026-12-22_051341Z_node-share_99ceb29/RUN.md) |
| 2026-12-22 05:05:45 | hub | `98c8bb4` | pass | [CSH-15 community hub federation between trusted members](runs/2026-12-22_050545Z_hub_98c8bb4/RUN.md) |
| 2026-12-22 04:50:23 | hub | `3c2383d` | pass | [CSH-14 community hub routes + Go nexus-share reader](runs/2026-12-22_045023Z_hub_3c2383d/RUN.md) |
| 2026-12-22 04:27:55 | embodiedpack-enw12 | `cbd03e2` | pass | [NXDB-58.W12: Go irreversible-step check agrees with the NXDB shared vector](runs/2026-12-22_042755Z_embodiedpack-enw12_cbd03e2/RUN.md) |
| 2026-12-22 04:23:22 | docs | `cbd03e2` | pass | [Docs job replay for the A2A desktop and IDE status row](runs/2026-12-22_042322Z_docs_cbd03e2/RUN.md) |
| 2026-12-22 04:10:19 | sast | `1b2945e` | pass | [SAST gate after NBS-18 and DHT G115 fix](runs/2026-12-22_041019Z_sast_1b2945e/RUN.md) |
| 2026-12-22 04:09:56 | gateway | `1b2945e` | pass | [NBS-18 race tests (gateway full run + changed packages)](runs/2026-12-22_040956Z_gateway_1b2945e/RUN.md) |
| 2026-12-22 04:03:09 | docs | `b52a785` | pass | [Docs job replay for the A2A-4c status row](runs/2026-12-22_040309Z_docs_b52a785/RUN.md) |
| 2026-12-22 04:02:43 | gateway-coord-priority | `a23c8d7` | pass | [Go gateway CI job replay after SHP-N5 person-first machine leases](runs/2026-12-22_040243Z_gateway-coord-priority_a23c8d7/RUN.md) |
| 2026-12-22 04:02:06 | bench | `1b2945e` | pass | [NBS-18 real two-provider verification end to end](runs/2026-12-22_040206Z_bench_1b2945e/RUN.md) |
| 2026-12-21 13:13:47 | node-python | `62a1258` | pass | [Python node suite with job attestation (NSR-33b port)](runs/2026-12-21_131347Z_node-python_62a1258/RUN.md) |
| 2026-12-21 13:08:28 | gateway | `62a1258` | pass | [Gateway race suite with federation co-signed paid jobs (NSR-33f)](runs/2026-12-21_130828Z_gateway_62a1258/RUN.md) |
| 2026-12-21 12:50:32 | gateway | `d2f63db` | pass | [Gateway race suite with X-P2P-Budget session cap (NSR-30)](runs/2026-12-21_125032Z_gateway_d2f63db/RUN.md) |
| 2026-12-21 12:32:11 | gateway | `6a5d4e0` | pass | [NSR-33c/d/e on merged main (with NBS-16)](runs/2026-12-21_123211Z_gateway_6a5d4e0/RUN.md) |
| 2026-12-21 12:25:43 | gateway | `f5eba60` | pass | [NSR-33c/d/e: payouts paid, prepaid sessions, co-signing across replicas](runs/2026-12-21_122543Z_gateway_f5eba60/RUN.md) |
| 2026-12-21 12:03:45 | node-go | `370e09e` | pass | [NSR-33b after merging main: node go test -race](runs/2026-12-21_120345Z_node-go_370e09e/RUN.md) |
| 2026-12-21 12:02:43 | bench | `6abb33e` | pass | [NBS-16 end to end: signed adverts required, random assignment, automatic Quick jobs, real model](runs/2026-12-21_120243Z_bench_6abb33e/RUN.md) |
| 2026-12-21 11:58:29 | gateway | `370e09e` | pass | [NSR-33b after merging main: gateway go test -race](runs/2026-12-21_115829Z_gateway_370e09e/RUN.md) |
| 2026-12-21 11:56:07 | gateway | `6abb33e` | fail | [NBS-16 scheduler: gateway + provider Go tests with -race](runs/2026-12-21_115607Z_gateway_6abb33e/RUN.md) |
| 2026-12-21 11:51:20 | gateway | `7197867` | pass | [NSR-33b node co-signed served records + payout split: gateway go test -race (all packages)](runs/2026-12-21_115120Z_gateway_7197867/RUN.md) |
| 2026-12-21 11:49:43 | node-go | `7197867` | pass | [NSR-33b node package re-run after updating the features assertion](runs/2026-12-21_114943Z_node-go_7197867/RUN.md) |
| 2026-12-21 11:47:58 | node-go | `7197867` | fail | [NSR-33b node job attestation: P2P-AI-Nodes Go go test -race (all packages)](runs/2026-12-21_114758Z_node-go_7197867/RUN.md) |
| 2026-12-21 11:37:29 | bench | `e074ef1` | pass | [NBS-15/17 provider end to end: real gateway queue + p2pbench + NEXUS adapters](runs/2026-12-21_113729Z_bench_e074ef1/RUN.md) |
| 2026-12-21 11:33:38 | gateway | `eb64f03` | pass | [NSR-37 after merging main: gateway go test -race (all packages)](runs/2026-12-21_113338Z_gateway_eb64f03/RUN.md) |
| 2026-12-21 11:32:02 | gateway | `14c1e23` | pass | [NSR-37 live read of the 12 exchange tickers (ETH)](runs/2026-12-21_113202Z_gateway_14c1e23/RUN.md) |
| 2026-12-21 11:26:56 | gateway | `14c1e23` | pass | [NSR-37 exchange price feeds: gateway go test -race (all packages)](runs/2026-12-21_112656Z_gateway_14c1e23/RUN.md) |
| 2026-12-21 11:20:27 | gateway | `a3b52ec` | pass | [NBS-15 benchmark queue tests (race) + Go job replay](runs/2026-12-21_112027Z_gateway_a3b52ec/RUN.md) |
| 2026-12-21 11:05:08 | gateway | `549c9bd` | pass | [NSR-36 Solana quote extras (feePayer, tokenProgram, decimals, memo)](runs/2026-12-21_110508Z_gateway_549c9bd/RUN.md) |
| 2026-12-21 10:41:45 | gateway | `a4c1042` | pass | [DHT (BEP-5) UDP transport, bootstrap, iterative lookup + token/peerstore](runs/2026-12-21_104145Z_gateway_a4c1042/RUN.md) |
| 2026-12-21 10:13:51 | docs | `4486acd` | pass | [Docs job replay for A2A-4b](runs/2026-12-21_101351Z_docs_4486acd/RUN.md) |
| 2026-12-21 10:09:05 | gateway | `af028fa` | pass | [Gateway Go job replay for A2A-4b push notifications](runs/2026-12-21_100905Z_gateway_af028fa/RUN.md) |
| 2026-12-21 09:52:45 | gateway | `0cf5e6b` | pass | [NR-9 real cached_tokens on Responses dialect](runs/2026-12-21_095245Z_gateway_0cf5e6b/RUN.md) |
| 2026-12-21 08:46:08 | gateway | `f1ccb8e` | pass | [Mainline DHT (BEP-5) codec + routing table](runs/2026-12-21_084608Z_gateway_f1ccb8e/RUN.md) |
| 2026-12-21 07:39:36 | gateway | `7989aff` | pass | [Measured diagnostics benchmark (P09 truth fix)](runs/2026-12-21_073936Z_gateway_7989aff/RUN.md) |
| 2026-12-21 04:35:09 | docs | `ffdadd6` | pass | [A2A-4a directory: scripts/docs job replay + gateway conformance](runs/2026-12-21_043509Z_docs_ffdadd6/RUN.md) |
| 2026-12-21 04:30:13 | gateway | `ffdadd6` | pass | [A2A-4a directory: Go job replay (gofmt, vet, go test -race ./..., build, govulncheck)](runs/2026-12-21_043013Z_gateway_ffdadd6/RUN.md) |
| 2026-12-21 04:22:06 | docs | `13ae81a` | pass | [A2A design record status rows: docs checks (rerun)](runs/2026-12-21_042206Z_docs_13ae81a/RUN.md) |
| 2026-12-21 04:21:58 | docs | `13ae81a` | invalid | [INVALID (wrong check_dco.py argument (needs --range); the docs checks themselves passed; rerun in the next run): A2A design record status rows: docs checks](runs/2026-12-21_042158Z_docs_13ae81a/RUN.md) |
| 2026-12-21 03:51:08 | gateway | `8be47e1` | pass | [Scripts/docs CI job checks + gateway conformance (A2A-1)](runs/2026-12-21_035108Z_gateway_8be47e1/RUN.md) |
| 2026-12-21 03:44:17 | gateway | `8be47e1` | pass | [Local replay of the CI go job + govulncheck for the gateway module (A2A-1)](runs/2026-12-21_034417Z_gateway_8be47e1/RUN.md) |
| 2026-12-21 03:43:30 | gateway | `8be47e1` | pass | [A2A 1.0 server tests (TestA2A*) with -race](runs/2026-12-21_034330Z_gateway_8be47e1/RUN.md) |
| 2026-12-20 22:49:00 | node-go | `d7acb37` | pass | [Node registry VRAM mapping + native-lane VRAM tests](runs/2026-12-20_224900Z_node-go_d7acb37/RUN.md) |
| 2026-12-20 22:48:39 | toolkits | `d7acb37` | pass | [Parity gate think-block strip + registry VRAM recheck](runs/2026-12-20_224839Z_toolkits_d7acb37/RUN.md) |
| 2026-12-20 22:38:18 | toolkits | `d645274` | pass | [NR-8 parity gate --think flag: Python gate tests](runs/2026-12-20_223818Z_toolkits_d645274/RUN.md) |
| 2026-12-20 22:36:47 | node-go | `d645274` | pass | [NR-8 native VRAM sizing + Windows registry VRAM: Go node tests](runs/2026-12-20_223647Z_node-go_d645274/RUN.md) |
| 2026-12-20 22:16:27 | gateway | `39d85fe` | pass | [Split-brain reconcile (P06/E12) unit tests](runs/2026-12-20_221627Z_gateway_39d85fe/RUN.md) |
| 2026-12-20 22:00:57 | gateway | `37f7db5` | pass | [Mutual opt-in handshake (P06/E12) unit tests](runs/2026-12-20_220057Z_gateway_37f7db5/RUN.md) |
| 2026-12-20 21:01:42 | gateway | `9f1de64` | pass | [failsafe discovery escalation engine: probe + policy-gated escalation, fail-closed (audit: 5-tier failsafe STUB)](runs/2026-12-20_210142Z_gateway_9f1de64/RUN.md) |
| 2026-12-20 11:16:53 | gateway | `fe6973e` | pass | [Owner-only gateway files on Windows (ENW-PC-1 CWE-732 fix)](runs/2026-12-20_111653Z_gateway_fe6973e/RUN.md) |
| 2026-12-20 11:07:19 | gateway | `adb7893` | pass | [Pay quotes EIP-712 domain + receipt vector (NSR-32 support)](runs/2026-12-20_110719Z_gateway_adb7893/RUN.md) |
| 2026-12-20 10:36:13 | gateway | `d8dec17` | pass | [Gateway paid chat jobs (NSR-33) + full Go CI job](runs/2026-12-20_103613Z_gateway_d8dec17/RUN.md) |
| 2026-12-20 04:10:22 | ci-windows-gate | `470b5af` | partial | [Windows skip-gate fix: 8.3 temp path + (windows-unelevated) tag (Linux-side checks)](runs/2026-12-20_041022Z_ci-windows-gate_470b5af/RUN.md) |
| 2026-12-20 03:38:32 | ci-local-nxdb5840 | `4949ac6` | pass | [Local CI replay of NXDB-58.40 merged with main (45a7fe00)](runs/2026-12-20_033832Z_ci-local-nxdb5840_4949ac6/RUN.md) |
| 2026-12-19 22:06:49 | image-scan | `8468761` | partial | [trivy: /usr/bin/pebble in ubuntu:26.04 base before and after removal](runs/2026-12-19_220649Z_image-scan_8468761/RUN.md) |
| 2026-12-19 21:48:29 | gateway | `806f9df` | pass | [#746 re-merge of green main (69cefdc4): dual-receipt/shared-vector pass vs LF'd vector; gofmt 1.27.5 clean](runs/2026-12-19_214829Z_gateway_806f9df/RUN.md) |
| 2026-12-19 21:31:28 | ci-local-main | `d26b676` | pass | [Local replay of the 5 red main checks (Go 1.27.5 gofmt, skip gate, Go tests, pytest, gitleaks full history)](runs/2026-12-19_213128Z_ci-local-main_d26b676/RUN.md) |
| 2026-12-19 21:23:42 | gateway | `881113e` | pass | [Post-merge #746: dual-ledger collision resolved to main's verifyDualReceipt; UACL confine + embodiedpack intact](runs/2026-12-19_212342Z_gateway_881113e/RUN.md) |
| 2026-12-19 20:20:55 | embodied-nxdb58-40-gateway | `54f5eea` | pass | [NXDB-58.40 on PR #746: NXDB packs (v1 + hybrid) in the Go reader and gateway; full gateway module, race](runs/2026-12-19_202055Z_embodied-nxdb58-40-gateway_54f5eea/RUN.md) |
| 2026-12-19 20:20:49 | embodied-nxdb58-40-nodes | `54f5eea` | fail | [NXDB-58.40 on PR #746: NXDB packs (v1 + hybrid) in the Go reader and gateway; full nodes module, race](runs/2026-12-19_202049Z_embodied-nxdb58-40-nodes_54f5eea/RUN.md) |
| 2026-12-19 20:09:05 | node-go | `62922cb` | pass | [embodiedpack: hybrid v2 (Ed25519 + ML-DSA-65) envelope reader](runs/2026-12-19_200905Z_node-go_62922cb/RUN.md) |
| 2026-12-19 19:00:00 | ci-local-compose | `664cbe5` | partial | [Local replay of component-stack and root compose-smoke jobs, P2P relay acceptance, Linux script/scan jobs](runs/2026-12-19_190000Z_ci-local-compose_664cbe5/RUN.md) |
| 2026-12-19 13:58:00 | ci-local-cpp-web | `e799711` | pass | [Node C++, Runtime C++ and Web CI steps with offline dependency sources](runs/2026-12-19_135800Z_ci-local-cpp-web_e799711/RUN.md) |
| 2026-12-19 13:42:00 | image-scan | `e799711` | partial | [trivy HIGH/CRITICAL scan of gateway, node and web images after the image fixes](runs/2026-12-19_134200Z_image-scan_e799711/RUN.md) |
| 2026-12-19 13:38:00 | ci-local | `09abe4c` | partial | [Local replay of CI test-all (Linux) before pushing](runs/2026-12-19_133800Z_ci-local_09abe4c/RUN.md) |
| 2026-12-19 12:50:18 | gateway | `9a26ced` | pass | [Gateway go vet + go test -race ./... with NSR-31 pay quotes](runs/2026-12-19_125018Z_gateway_9a26ced/RUN.md) |
| 2026-12-16 05:56:03 | node-dns-opt | `28ef77b` | pass | [node-dns-opt](runs/2026-12-16_055603Z_node-dns-opt_28ef77b/RUN.md) |
| 2026-12-16 05:07:26 | capacity-model | `3081b0d` | pass | [PRC-G-24: D6 eta probe in capacity_model.py (eta, error, budget, table, CLI)](runs/2026-12-16_050726Z_capacity-model_3081b0d/RUN.md) |
| 2026-12-16 04:33:25 | gateway | `6f0b9aa` | pass | [PRC-G-05 context-pool chunker: tiered chat with attachments, chunker unit tests, full gateway suite](runs/2026-12-16_043325Z_gateway_6f0b9aa/RUN.md) |
| 2026-12-16 04:31:39 | gateway | `6f0b9aa` | invalid | [INVALID (Recorder ran go test from repo root instead of P2P-AI-Gateways/Go; command failed to locate package (exit 1). The actual test command passed (see 2026-12-16_043139Z replacement run).): PRC-G-](runs/2026-12-16_043139Z_gateway_6f0b9aa/RUN.md) |
| 2026-12-15 21:55:53 | gateway | `52a2fe4` | pass | [PRC-A-22 placement, lease and re-placement tests](runs/2026-12-15_215553Z_gateway_52a2fe4/RUN.md) |
| 2026-12-15 19:27:03 | node-json-joblog | `c287d86` | pass | [PRC-H-02 structured JSON job-log fields in TypeScript, Rust and C++ nodes](runs/2026-12-15_192703Z_node-json-joblog_c287d86/RUN.md) |
| 2026-12-14 21:03:14 | traceability-audit | `a4312a6` | pass | [PRC-H-13 status-symbol vs run verdict: build, negative control, clean matrix re-run](runs/2026-12-14_210314Z_traceability-audit_a4312a6/RUN.md) |
| 2026-12-14 20:50:10 | gateway-tier-check | `4d97fda` | pass | [PRC-H-05 tier prompt check: retry once + content coverage](runs/2026-12-14_205010Z_gateway-tier-check_4d97fda/RUN.md) |
| 2026-12-14 20:24:59 | full-runner-gate | `8fcca5b` | pass | [Full scripts/test-all.ps1 end-to-end with the PRC-E-09 skip gate (PRC-H-01)](runs/2026-12-14_202459Z_full-runner-gate_8fcca5b/RUN.md) |
| 2026-12-14 17:06:53 | lab-skip-gate | `ded7cf9` | pass | [PRC-H-01 skip gate wired into local runners: gate controls on real reports](runs/2026-12-14_170653Z_lab-skip-gate_ded7cf9/RUN.md) |
| 2026-12-14 04:50:11 | merge-check | `ca01420` | pass | [After merging main with ARTEX PR 720, with the report wording fix: nodes lab packages + gateway](runs/2026-12-14_045011Z_merge-check_ca01420/RUN.md) |
| 2026-12-14 04:49:34 | merge-check | `e47f38d` | fail | [After merging main with ARTEX PR 720 (0a35079e): nodes lab/sandbox/labartex/labattest/labreplica + gateway package](runs/2026-12-14_044934Z_merge-check_e47f38d/RUN.md) |
| 2026-12-13 15:53:56 | labartex-grace-cwe | `473d5c2` | pass | [ARTEX static idle grace 120s + CWE name->id fallback](runs/2026-12-13_155356Z_labartex-grace-cwe_473d5c2/RUN.md) |
| 2026-12-13 15:07:53 | labartex-idle-activity | `d8458ba` | pass | [ARTEX idle-settle keyed on real model-call activity (regression fix)](runs/2026-12-13_150753Z_labartex-idle-activity_d8458ba/RUN.md) |
| 2026-12-13 14:42:08 | labartex-run-completion | `793c245` | pass | [ARTEX run-completion fixes: stop PostgreSQL before exit + idle-settle for static reviews](runs/2026-12-13_144208Z_labartex-run-completion_793c245/RUN.md) |
| 2026-12-13 13:53:27 | labartex-gate-fixes | `62c5c90` | pass | [ARTEX gate fixes (grantAgentRead group bits, num_ctx, PID-1 reaper, tool allow-list, ask_operator off, file:line, --stri](runs/2026-12-13_135327Z_labartex-gate-fixes_62c5c90/RUN.md) |
| 2026-12-13 12:25:11 | labartex-native-tools | `66cd4eb` | pass | [ARTEX offline-lab native tool-calling (opt-in, off by default)](runs/2026-12-13_122511Z_labartex-native-tools_66cd4eb/RUN.md) |
| 2026-12-13 11:26:54 | docs | `d2eddff` | pass | [API docs coverage check + its unit tests + docs bundle check](runs/2026-12-13_112654Z_docs_d2eddff/RUN.md) |
| 2026-12-13 11:14:30 | gateway | `2da7165` | pass | [Gateway suite after the connector scope split](runs/2026-12-13_111430Z_gateway_2da7165/RUN.md) |
| 2026-12-13 11:13:01 | connectors-live | `87ae754` | pass | [PC live: GitHub connector sign-in, tools and disconnect](runs/2026-12-13_111301Z_connectors-live_87ae754/RUN.md) |
| 2026-12-13 08:46:15 | labartex | `f2b96ed` | pass | [ARTEX report honesty + container-path e2e gate (cloud)](runs/2026-12-13_084615Z_labartex_f2b96ed/RUN.md) |
| 2026-12-13 08:09:04 | labartex | `e1bf9ff` | pass | [ARTEX bridge trim/cap fix (third-e2e): keep task context](runs/2026-12-13_080904Z_labartex_e1bf9ff/RUN.md) |
| 2026-12-13 06:55:33 | labartex | `7a1d1b5` | pass | [ARTEX second-e2e code fixes: cloud unit/vet/build + hardening](runs/2026-12-13_065533Z_labartex_7a1d1b5/RUN.md) |
| 2026-12-13 06:13:42 | labartex | `9e44104` | pass | [labartex](runs/2026-12-13_061342Z_labartex_9e44104/RUN.md) |
| 2026-12-12 23:46:35 | gateway | `84b8a27` | pass | [Gateway go test ./... with head-driver context-limit 400](runs/2026-12-12_234635Z_gateway_84b8a27/RUN.md) |
| 2026-12-12 22:32:28 | decentralized-gateway | `7b95bfe` | pass | [Decentralized gateway npm test incl. advert_send (private-range allow, send errors)](runs/2026-12-12_223228Z_decentralized-gateway_7b95bfe/RUN.md) |
| 2026-12-12 22:29:29 | gateway | `089816a` | pass | [PC-RS-1 mid-part kill rerun at 089816ac: short renewed writer lease](runs/2026-12-12_222929Z_gateway_089816a/RUN.md) |
| 2026-12-12 22:24:04 | local-ci | `f9777bd` | pass | [PC local-ci full pass on main f9777bd9 (4/4 green: test-all, desktop, volunteer-setup-ps1, scripts)](runs/2026-12-12_222404Z_local-ci_f9777bd/RUN.md) |
| 2026-12-12 21:39:51 | node-go | `43feb23` | pass | [reach punch TCP tests (reserved-port retry) + C++ verified-model test syntax check](runs/2026-12-12_213951Z_node-go_43feb23/RUN.md) |
| 2026-12-12 21:25:03 | desktop-core | `dd3f358` | pass | [Windows PC: desktop core + Tauri cargo test after the agents-test fix (pass)](runs/2026-12-12_212503Z_desktop-core_dd3f358/RUN.md) |
| 2026-12-12 21:21:00 | desktop-core | `7635694` | pass | [Desktop core cargo test after the Windows agents-test fix (Linux)](runs/2026-12-12_212100Z_desktop-core_7635694/RUN.md) |
| 2026-12-12 20:47:40 | gateway | `ecb0cbf` | pass | [PC-RS-3 at ecb0cbfe: shared VRAM reservations and relay trace joining across two replicas (mock model server)](runs/2026-12-12_204740Z_gateway_ecb0cbf/RUN.md) |
| 2026-12-12 20:43:07 | gateway | `ecb0cbf` | partial | [PC pass at ecb0cbfe: rejected POST sizes after the drain fix; PC-RS-1 shared uploads on one host](runs/2026-12-12_204307Z_gateway_ecb0cbf/RUN.md) |
| 2026-12-12 20:40:56 | scripts | `50b1e7e` | pass | [p2p.py --no-pull manifests-v2 lookup + smoke unknown-model check](runs/2026-12-12_204056Z_scripts_50b1e7e/RUN.md) |
| 2026-12-12 20:39:57 | gateway | `af32330` | pass | [Shared uploads short renewed writer lease (PC-RS-1 finding): race run of internal/uploads + whole gateway module](runs/2026-12-12_203957Z_gateway_af32330/RUN.md) |
| 2026-12-12 20:37:57 | labartex | `7db2e65` | pass | [labartex](runs/2026-12-12_203757Z_labartex_7db2e65/RUN.md) |
| 2026-12-12 20:35:12 | gateway-conformance | `030b86c` | pass | [Gateway conformance (Go profile) after the capped-key case update](runs/2026-12-12_203512Z_gateway-conformance_030b86c/RUN.md) |
| 2026-12-12 20:32:34 | desktop-fmt | `9c88e88` | pass | [Desktop Rust formatting: cargo fmt --check in core and app/src-tauri](runs/2026-12-12_203234Z_desktop-fmt_9c88e88/RUN.md) |
| 2026-12-12 20:21:58 | labartex | `761e338` | fail | [Mode A, unchanged increment 5 image, DYNAMIC, qwen2.5-coder:7b, 300 s](runs/2026-12-12_202158Z_labartex_761e338/RUN.md) |
| 2026-12-12 20:16:48 | labartex | `761e338` | pass | [Mode A, unchanged increment 5 image, static, qwen2.5-coder:7b, 300 s, second run](runs/2026-12-12_201648Z_labartex_761e338/RUN.md) |
| 2026-12-12 20:15:12 | labartex | `761e338` | pass | [Mode A, unchanged increment 5 image, SCRIPTED finding: is it exported after the time limit](runs/2026-12-12_201512Z_labartex_761e338/RUN.md) |
| 2026-12-12 20:12:47 | enw10-small-model | `5970811` | pass | [ENW-10 hybrid: replay commons skills, model only for steps an app update removed (Qwen2.5 1.5B, 3B)](runs/2026-12-12_201247Z_enw10-small-model_5970811/RUN.md) |
| 2026-12-12 20:09:49 | labartex | `761e338` | fail | [Mode A, unchanged increment 5 image, static, qwen2.5-coder:7b, 300 s](runs/2026-12-12_200949Z_labartex_761e338/RUN.md) |
| 2026-12-12 20:09:03 | labartex | `761e338` | pass | [ARTEX lab image build, increment 5](runs/2026-12-12_200903Z_labartex_761e338/RUN.md) |
| 2026-12-12 20:06:19 | labartex | `82c353e` | pass | [ARTEX lab engine increment 5: cloud checks (process-grace, broker-gate, fail-closed startup)](runs/2026-12-12_200619Z_labartex_82c353e/RUN.md) |
| 2026-12-12 19:55:54 | merge-check | `848eb73` | pass | [After merging main 5db63ea6 (incl. PR 727): nodes lab packages, gateway package, desktop check+tests](runs/2026-12-12_195554Z_merge-check_848eb73/RUN.md) |
| 2026-12-12 19:52:16 | labartex | `23cfb08` | fail | [Mode A, increment 4 plus password file fix, qwen2.5:3b](runs/2026-12-12_195216Z_labartex_23cfb08/RUN.md) |
| 2026-12-12 19:51:16 | gateway | `881746c` | pass | [Gateway package after GATEWAY_OFFLINE_LAB_REQUIRE_APPROVAL](runs/2026-12-12_195116Z_gateway_881746c/RUN.md) |
| 2026-12-12 19:51:03 | lab-require-approval | `881746c` | pass | [Lab: operator-required per-run approval (nodes: lab selector, runner, attestation, replica)](runs/2026-12-12_195103Z_lab-require-approval_881746c/RUN.md) |
| 2026-12-12 19:45:40 | enw10-small-model | `93958c4` | pass | [ENW-10: Qwen2.5 1.5B and 3B (Q4_K_M) on the native NEXUS runtime, alone vs commons skills, 24 simulated app tasks](runs/2026-12-12_194540Z_enw10-small-model_93958c4/RUN.md) |
| 2026-12-12 19:44:46 | labartex | `23cfb08` | fail | [Mode A, increment 4 plus password file fix, qwen2.5-coder:7b](runs/2026-12-12_194446Z_labartex_23cfb08/RUN.md) |
| 2026-12-12 19:44:11 | labartex | `23cfb08` | pass | [ARTEX lab image build, increment 4 plus password file fix (candidate)](runs/2026-12-12_194411Z_labartex_23cfb08/RUN.md) |
| 2026-12-12 19:43:22 | labartex | `5c60400` | fail | [Mode A, unchanged increment 4 image, qwen2.5-coder:7b](runs/2026-12-12_194322Z_labartex_5c60400/RUN.md) |
| 2026-12-12 19:42:40 | labartex | `5c60400` | pass | [ARTEX lab image build, increment 4](runs/2026-12-12_194240Z_labartex_5c60400/RUN.md) |
| 2026-12-12 19:39:55 | desktop | `bd833cc` | pass | [Desktop app: tsc --noEmit and unit tests after the LocalBoards checkbox fix](runs/2026-12-12_193955Z_desktop_bd833cc/RUN.md) |
| 2026-12-12 19:39:43 | labartex | `1cefc4f` | pass | [ARTEX lab engine increment 4: cloud checks (fail-closed reports + mode-A DB hardening)](runs/2026-12-12_193943Z_labartex_1cefc4f/RUN.md) |
| 2026-12-12 19:37:53 | trial-merge-720 | `90f7683` | pass | [Trial merge of PR 720 head 80c43c2a into PR 725 (90f76833): code conflicts resolved, lab packages pass](runs/2026-12-12_193753Z_trial-merge-720_90f7683/RUN.md) |
| 2026-12-12 19:33:39 | merge-check | `90f7683` | pass | [PR 725 after merging main f223af3b: gateway package + nodes lab/sandbox/labattest](runs/2026-12-12_193339Z_merge-check_90f7683/RUN.md) |
| 2026-12-12 19:32:50 | gateway | `8928ae0` | pass | [Gateway Go + desktop core/app checks after Windows local-ci fixes](runs/2026-12-12_193250Z_gateway_8928ae0/RUN.md) |
| 2026-12-12 19:29:43 | gateway | `785f745` | partial | [PC pass at 785f7454: rejected POSTs, relayed credits, shared-credit spend, replica e2e, PC-RS-2](runs/2026-12-12_192943Z_gateway_785f745/RUN.md) |
| 2026-12-12 19:28:07 | lab-toolbox-scan | `b0ab465` | pass | [Toolbox additions: Dockerfile pins, REA lock install + npm audit, licence review (npm), cross-OS builds](runs/2026-12-12_192807Z_lab-toolbox-scan_b0ab465/RUN.md) |
| 2026-12-12 19:27:53 | embodied-v2-consensus-body | `213e3e1` | pass | [Pack v2 reader + commons checks, consensus (ENW-3/EMB-45), owner bodies (ENW-9); full gateway suite](runs/2026-12-12_192753Z_embodied-v2-consensus-body_213e3e1/RUN.md) |
| 2026-12-12 19:27:34 | lab-b5 | `b0ab465` | pass | [Lab B5 part 2 after the REA rule-id fix (unit + real WhatWeb/Hadolint/REA)](runs/2026-12-12_192734Z_lab-b5_b0ab465/RUN.md) |
| 2026-12-12 19:26:38 | gateway | `d0a64ea` | pass | [Refused bodies drained up to the listener cap: whole gateway module](runs/2026-12-12_192638Z_gateway_d0a64ea/RUN.md) |
| 2026-12-12 19:24:20 | gateway | `4dcc5c6` | pass | [Gateway: /v1/labs approve_tools, GATEWAY_OFFLINE_LAB_APPROVABLE, attested approvals (whole package)](runs/2026-12-12_192420Z_gateway_4dcc5c6/RUN.md) |
| 2026-12-12 19:23:58 | lab-b5 | `4dcc5c6` | pass | [Lab B5 part 2: approvals, HAR passive checks, replica target, WhatWeb/REA/Hadolint (unit + real tools)](runs/2026-12-12_192358Z_lab-b5_4dcc5c6/RUN.md) |
| 2026-12-12 19:21:59 | labartex | `80c43c2` | partial | [DIAGNOSTIC mode A with scripted answers: tool loop past goal setting, and budget expiry](runs/2026-12-12_192159Z_labartex_80c43c2/RUN.md) |
| 2026-12-12 19:21:20 | labartex | `80c43c2` | partial | [DIAGNOSTIC mode A, socket folder 0700 and UTF-8 locale, qwen2.5-coder:7b](runs/2026-12-12_192120Z_labartex_80c43c2/RUN.md) |
| 2026-12-12 19:20:32 | labartex | `80c43c2` | pass | [DIAGNOSTIC mode A with PostgreSQL socket folder tightened to 0700, qwen2.5:3b](runs/2026-12-12_192032Z_labartex_80c43c2/RUN.md) |
| 2026-12-12 19:20:09 | labartex | `80c43c2` | fail | [Mode A bring-up, local model qwen2.5:3b](runs/2026-12-12_192009Z_labartex_80c43c2/RUN.md) |
| 2026-12-12 19:19:22 | labartex | `80c43c2` | pass | [ARTEX lab image build, increment 3 (mode A)](runs/2026-12-12_191922Z_labartex_80c43c2/RUN.md) |
| 2026-12-12 19:12:49 | gateway | `72e270e` | pass | [PC-RS-4: replica crash mid-chat with GATEWAY_NODE_SESSIONS=failover (owner's PC)](runs/2026-12-12_191249Z_gateway_72e270e/RUN.md) |
| 2026-12-12 19:12:14 | gateway | `1a77907` | pass | [admin_replicas_e2e.py with one shared node key per deployment](runs/2026-12-12_191214Z_gateway_1a77907/RUN.md) |
| 2026-12-12 19:11:58 | embodied-trust | `fcbc1cf` | pass | [ENW-13/5/15 trust signals: gateway full suite + node packages](runs/2026-12-12_191158Z_embodied-trust_fcbc1cf/RUN.md) |
| 2026-12-12 19:09:15 | gateway | `1a77907` | pass | [Rejected POSTs keep their connection + relayed credits: whole gateway module](runs/2026-12-12_190915Z_gateway_1a77907/RUN.md) |
| 2026-12-12 19:07:51 | embodied-trust | `202a040` | invalid | [INVALID (Ran during an unfinished git rebase: the tree held the ENW-13/5/15 changes on top of 202a040, so the commit in the folder name does not match the code tested. Re-run on the committed code fol](runs/2026-12-12_190751Z_embodied-trust_202a040/RUN.md) |
| 2026-12-12 19:02:38 | gateway | `4c6370c` | pass | [Relayed jobs earn contributor credits exactly once (PC-RS-4 finding): whole gateway module](runs/2026-12-12_190238Z_gateway_4c6370c/RUN.md) |
| 2026-12-12 19:01:46 | labartex | `215835a` | pass | [ARTEX lab engine increment 3: cloud checks (vet/test/cross-OS build/pins/hardening)](runs/2026-12-12_190146Z_labartex_215835a/RUN.md) |
| 2026-12-12 18:55:50 | embodied-hands-smoke | `dbce501` | pass | [Remote hands real-process smoke: local gateway + p2phands dry run to done, exec run stopped by the dead-man lease](runs/2026-12-12_185550Z_embodied-hands-smoke_dbce501/RUN.md) |
| 2026-12-12 18:44:16 | embodied-network | `71f013d` | pass | [Embodied network final cloud run (clean tree): EMB-43/44/47, ENW-1/2/4/6/7/8/12](runs/2026-12-12_184416Z_embodied-network_71f013d/RUN.md) |
| 2026-12-12 18:40:32 | embodied-network | `f1c003b` | pass | [Embodied network final cloud run: ENW-1, ENW-2, ENW-6, ENW-12, EMB-43, EMB-47 (gateway + node packages)](runs/2026-12-12_184032Z_embodied-network_f1c003b/RUN.md) |
| 2026-12-12 18:36:12 | embodied-federation | `0d39593` | pass | [ENW-1 commons federation: full gateway suite + embodied node packages](runs/2026-12-12_183612Z_embodied-federation_0d39593/RUN.md) |
| 2026-12-12 18:34:22 | gateway | `45796d6` | pass | [Gateway go test ./... after cap estimate template overhead](runs/2026-12-12_183422Z_gateway_45796d6/RUN.md) |
| 2026-12-12 18:34:20 | scripts | `45796d6` | pass | [p2p.py rootless Podman cgroup pre-check + e2e_check syntax](runs/2026-12-12_183420Z_scripts_45796d6/RUN.md) |
| 2026-12-12 18:26:37 | labartex | `1bd8883` | fail | [ARTEX lab bring-up smoke, static mode, with the bring-up fixes](runs/2026-12-12_182637Z_labartex_1bd8883/RUN.md) |
| 2026-12-12 18:26:16 | embodied-hands | `b823fc3` | pass | [Remote hands relay + provider helper (EMB-43, ENW-2, ENW-6, EMB-47): full gateway suite + node packages](runs/2026-12-12_182616Z_embodied-hands_b823fc3/RUN.md) |
| 2026-12-12 18:25:22 | labartex | `1bd8883` | pass | [Rebuild the ARTEX lab image with the bring-up fixes (Podman, rootless, cached)](runs/2026-12-12_182522Z_labartex_1bd8883/RUN.md) |
| 2026-12-12 18:25:15 | labartex | `1bd8883` | fail | [labartex, lab and sandbox unit tests after the bring-up fixes (Windows)](runs/2026-12-12_182515Z_labartex_1bd8883/RUN.md) |
| 2026-12-12 18:23:26 | labartex | `c69b129` | fail | [ARTEX lab bring-up smoke, static mode, unmodified image (baseline)](runs/2026-12-12_182326Z_labartex_c69b129/RUN.md) |
| 2026-12-12 18:23:10 | labartex | `c69b129` | invalid | [INVALID (Test harness fault: the stand-in broker binary lost its executable bit when copied from Windows; the lab image was never started.): ARTEX lab bring-up smoke, static mode, unmodified image (ba](runs/2026-12-12_182310Z_labartex_c69b129/RUN.md) |
| 2026-12-12 18:22:59 | gateway-race | `2f15e83` | pass | [Credits tests under the race detector (NEXUS-saved opt-in)](runs/2026-12-12_182259Z_gateway-race_2f15e83/RUN.md) |
| 2026-12-12 18:19:52 | gateway | `2f15e83` | pass | [Gateway package after NEXUS-saved credits opt-in](runs/2026-12-12_181952Z_gateway_2f15e83/RUN.md) |
| 2026-12-12 18:18:15 | scripts | `6ae68ec` | pass | [DCO check tests + local CI config tests + traceability --check](runs/2026-12-12_181815Z_scripts_6ae68ec/RUN.md) |
| 2026-12-12 18:15:04 | node-go | `8d253de` | pass | [Go node suite incl. TLS refusal log lines (PC finding)](runs/2026-12-12_181504Z_node-go_8d253de/RUN.md) |
| 2026-12-12 18:13:17 | labartex | `c69b129` | pass | [Build the ARTEX lab engine image (Podman, rootless)](runs/2026-12-12_181317Z_labartex_c69b129/RUN.md) |
| 2026-12-12 16:10:21 | sched-replay | `68a752d` | pass | [sched-replay EV-1..EV-4 + import boundaries](runs/2026-12-12_161021Z_sched-replay_68a752d/RUN.md) |
| 2026-12-12 16:10:19 | scripts | `68a752d` | pass | [audit_traceability tests + --check, p2p runner incl. dev debug/exec](runs/2026-12-12_161019Z_scripts_68a752d/RUN.md) |
| 2026-12-12 16:04:46 | desktop | `af72936` | pass | [desktop app npm test (local boards logic)](runs/2026-12-12_160446Z_desktop_af72936/RUN.md) |
| 2026-12-12 16:04:44 | sched-replay | `af72936` | pass | [sched-replay EV-1 + import boundaries](runs/2026-12-12_160444Z_sched-replay_af72936/RUN.md) |
| 2026-12-12 16:04:43 | scripts | `af72936` | pass | [traceability audit, load-soak chaos (docker faked), p2p runner incl. dev stack](runs/2026-12-12_160443Z_scripts_af72936/RUN.md) |
| 2026-12-12 16:03:16 | traceability-chaos | `2ac4c7e` | invalid | [INVALID (Recorded on uncommitted changes; re-recorded at the commit that adds the code.): audit_traceability and load-soak chaos tests](runs/2026-12-12_160316Z_traceability-chaos_2ac4c7e/RUN.md) |
| 2026-12-12 16:02:20 | labreplica-e2e | `5ca5db5` | pass | [Real browser records a live app; the replica serves it with no network](runs/2026-12-12_160220Z_labreplica-e2e_5ca5db5/RUN.md) |
| 2026-12-12 16:01:18 | labreplica-fuzz | `5ca5db5` | pass | [FuzzLoad for 60 s: any HAR input loads safely or fails cleanly](runs/2026-12-12_160118Z_labreplica-fuzz_5ca5db5/RUN.md) |
| 2026-12-12 16:01:04 | labreplica | `5ca5db5` | pass | [Recorded-capture replica unit tests, CLI tests and the existing lab packages](runs/2026-12-12_160104Z_labreplica_5ca5db5/RUN.md) |
| 2026-12-12 15:57:31 | gateway | `7104787` | pass | [gateway split: registry, api and agent leaf slices (R-3 steps 4-6)](runs/2026-12-12_155731Z_gateway_7104787/RUN.md) |
| 2026-12-12 15:46:43 | desktop | `64761af` | pass | [Desktop app type check, unit tests, build and ui-smoke with the Usage and Coding agents pages](runs/2026-12-12_154643Z_desktop_64761af/RUN.md) |
| 2026-12-12 15:46:30 | gateway-agent-clis | `64761af` | pass | [Real Claude Code and Codex CLI, configured by the desktop core, answer through a test gateway (re-run with variables set](runs/2026-12-12_154630Z_gateway-agent-clis_64761af/RUN.md) |
| 2026-12-12 15:46:14 | gateway-agent-clis | `64761af` | invalid | [INVALID (The recorder's --env flag only writes environment.md lines; it does not set environment variables, so P2P_AGENT_CLI_BIN was unset and TestAgentCLIsThroughGateway SKIPPED. The real CLIs did no](runs/2026-12-12_154614Z_gateway-agent-clis_64761af/RUN.md) |
| 2026-12-12 15:45:52 | desktop-core | `64761af` | pass | [Desktop core cargo test with the B4 usage and agents modules](runs/2026-12-12_154552Z_desktop-core_64761af/RUN.md) |
| 2026-12-12 15:42:44 | gateway | `64761af` | pass | [Go gateway full test suite with the B4 usage summary and tokens-saved ledger](runs/2026-12-12_154244Z_gateway_64761af/RUN.md) |
| 2026-12-12 15:18:48 | gateway | `c701fbb` | pass | [Gateway suite after R-3 steps 1-3 (sched, federation, master leaf packages, import-boundary test)](runs/2026-12-12_151848Z_gateway_c701fbb/RUN.md) |
| 2026-12-12 14:57:13 | gateway-reducers-fuzz | `18edd1d` | pass | [FuzzToolReducers for 45 s](runs/2026-12-12_145713Z_gateway-reducers-fuzz_18edd1d/RUN.md) |
| 2026-12-12 14:57:07 | gateway-reducers-tokens | `18edd1d` | pass | [Tool-output reducer corpus counted with a real tokenizer (o200k_base)](runs/2026-12-12_145707Z_gateway-reducers-tokens_18edd1d/RUN.md) |
| 2026-12-12 14:56:58 | gateway-reducers | `18edd1d` | pass | [Tool-output reducers: unit, agent-run and corpus gate tests](runs/2026-12-12_145658Z_gateway-reducers_18edd1d/RUN.md) |
| 2026-12-12 14:54:08 | gateway | `18edd1d` | pass | [Go gateway full test suite with the B3 tool-output reducers](runs/2026-12-12_145408Z_gateway_18edd1d/RUN.md) |
| 2026-12-12 14:48:29 | gateway | `07e2b10` | pass | [Gateway running-job failover (PRC-E-26/F-06): full go test ./...](runs/2026-12-12_144829Z_gateway_07e2b10/RUN.md) |
| 2026-12-12 14:27:58 | gateway | `fc02f96` | pass | [Go gateway full suite after merging main into batch 4](runs/2026-12-12_142758Z_gateway_fc02f96/RUN.md) |
| 2026-12-12 14:22:20 | distributed-cpp-sanitizers | `a0e1f03` | pass | [C++ runtime ASan+UBSan ctest](runs/2026-12-12_142220Z_distributed-cpp-sanitizers_a0e1f03/RUN.md) |
| 2026-12-12 14:20:50 | scripts | `a0e1f03` | pass | [skip gate + status schema tests](runs/2026-12-12_142050Z_scripts_a0e1f03/RUN.md) |
| 2026-12-12 14:20:50 | distributed-cpp | `a0e1f03` | pass | [C++ runtime Release ctest (shim configs, see run 124508Z)](runs/2026-12-12_142050Z_distributed-cpp_a0e1f03/RUN.md) |
| 2026-12-12 14:20:49 | node-python | `a0e1f03` | pass | [Python node tests](runs/2026-12-12_142049Z_node-python_a0e1f03/RUN.md) |
| 2026-12-12 14:19:53 | node-go | `a0e1f03` | pass | [Go node suite: zcodec, pull_on_assign, job-log fields](runs/2026-12-12_141953Z_node-go_a0e1f03/RUN.md) |
| 2026-12-12 14:18:17 | gateway | `08d93c5` | pass | [Post-merge gateway contributor + node attach tests](runs/2026-12-12_141817Z_gateway_08d93c5/RUN.md) |
| 2026-12-12 14:17:14 | gateway | `3994464` | pass | [Go gateway suite: caps, ETA, tier prompt check, zstd](runs/2026-12-12_141714Z_gateway_3994464/RUN.md) |
| 2026-12-12 14:17:07 | gateway-dialects | `8bb311c` | pass | [Gateway dialect conformance with the official anthropic 2.20.0 and openai 3.68.0 Python SDKs](runs/2026-12-12_141707Z_gateway-dialects_8bb311c/RUN.md) |
| 2026-12-12 14:15:51 | desktop-tauri | `aa93421` | pass | [Tauri shell cargo check with contributor commands](runs/2026-12-12_141551Z_desktop-tauri_aa93421/RUN.md) |
| 2026-12-12 14:15:11 | desktop-ui-smoke | `aa93421` | pass | [Desktop UI smoke with contributor panel](runs/2026-12-12_141511Z_desktop-ui-smoke_aa93421/RUN.md) |
| 2026-12-12 14:15:04 | desktop-core | `aa93421` | pass | [Desktop core contributor module tests](runs/2026-12-12_141504Z_desktop-core_aa93421/RUN.md) |
| 2026-12-12 14:14:54 | node-go | `aa93421` | pass | [Go node contributor action tests](runs/2026-12-12_141454Z_node-go_aa93421/RUN.md) |
| 2026-12-12 14:14:16 | gateway | `8bb311c` | pass | [Go gateway full test suite with the Anthropic Messages and OpenAI Responses dialects](runs/2026-12-12_141416Z_gateway_8bb311c/RUN.md) |
| 2026-12-12 14:14:00 | gateway | `aa93421` | pass | [Gateway contributor tests incl. node-port routes](runs/2026-12-12_141400Z_gateway_aa93421/RUN.md) |
| 2026-12-12 14:13:43 | contributor-e2e | `aa93421` | pass | [Desktop contributor path with real account service, gateway and p2pnode](runs/2026-12-12_141343Z_contributor-e2e_aa93421/RUN.md) |
| 2026-12-12 14:12:36 | gateway-caps | `9654735` | invalid | [INVALID (Recorded on uncommitted working-tree changes (commit 9654735 lacks the tested code); re-recorded at 3994464.): Gateway caps, tier prompt check, ETA (PRC-F-35, F-38, G-06, G-08)](runs/2026-12-12_141236Z_gateway-caps_9654735/RUN.md) |
| 2026-12-12 14:11:29 | node-cpp | `0000000` | invalid | [INVALID (Recorded without a commit id on uncommitted changes; re-recorded at 3994464.): P2P-AI-Nodes/CPP p2pnode_tests (hello protocol range and answer check)](runs/2026-12-12_141129Z_node-cpp_0000000/RUN.md) |
| 2026-12-12 14:10:52 | cpp-distributed-sanitizers | `0000000` | invalid | [INVALID (Recorded without a commit id on uncommitted changes; re-recorded at 3994464.): P2P-AI-Distributed/CPP ctest under ASan + UBSan (P2PGPU_SANITIZE=ON)](runs/2026-12-12_141052Z_cpp-distributed-sanitizers_0000000/RUN.md) |
| 2026-12-12 14:10:05 | cpp-distributed | `0000000` | invalid | [INVALID (Recorded without a commit id on uncommitted changes; re-recorded at 3994464.): P2P-AI-Distributed/CPP ctest, Release (cancel, streaming, version negotiation)](runs/2026-12-12_141005Z_cpp-distributed_0000000/RUN.md) |
| 2026-12-12 14:06:48 | gateway | `5b612d4` | pass | [PRC-B-01a after merging main: whole gateway module](runs/2026-12-12_140648Z_gateway_5b612d4/RUN.md) |
| 2026-12-12 14:04:05 | node-python | `9654735` | invalid | [INVALID (Recorded on uncommitted working-tree changes (commit 9654735 lacks the tested code); re-recorded at 3994464.): PRC-E-11 Python JSON job log fields](runs/2026-12-12_140405Z_node-python_9654735/RUN.md) |
| 2026-12-12 14:04:03 | gateway | `9654735` | invalid | [INVALID (Recorded on uncommitted working-tree changes (commit 9654735 lacks the tested code); re-recorded at 3994464.): PRC-G-12 gateway zstd negotiation and bounded decode](runs/2026-12-12_140403Z_gateway_9654735/RUN.md) |
| 2026-12-12 14:03:58 | node-go | `9654735` | invalid | [INVALID (Recorded on uncommitted working-tree changes (commit 9654735 lacks the tested code); re-recorded at 3994464.): PRC-G-12 zstd codec, PRC-G-02 pull_on_assign, PRC-E-11 job-log fields (Go node)](runs/2026-12-12_140358Z_node-go_9654735/RUN.md) |
| 2026-12-12 14:03:26 | node-go | `17b20d2` | pass | [PRC-B-01a: Go node module with numbered job events (event_seq_v1)](runs/2026-12-12_140326Z_node-go_17b20d2/RUN.md) |
| 2026-12-12 14:00:34 | gateway | `17b20d2` | pass | [PRC-B-01a: whole gateway module after failover node sessions](runs/2026-12-12_140034Z_gateway_17b20d2/RUN.md) |
| 2026-12-12 13:59:48 | gateway | `17b20d2` | pass | [PRC-B-01a failover node sessions: race run of replica-scaling tests](runs/2026-12-12_135948Z_gateway_17b20d2/RUN.md) |
| 2026-12-12 13:57:03 | accounts | `94afe16` | pass | [Account service smoke with real binary, now with email verification](runs/2026-12-12_135703Z_accounts_94afe16/RUN.md) |
| 2026-12-12 13:56:11 | accounts | `d41c19c` | pass | [Email verification: accounts package vet, tests and race detector](runs/2026-12-12_135611Z_accounts_d41c19c/RUN.md) |
| 2026-12-12 13:55:12 | status-schema | `9654735` | invalid | [INVALID (Recorded on uncommitted working-tree changes (commit 9654735 lacks the tested code); re-recorded at 3994464.): Cross-node status schema static test (PRC-E-10)](runs/2026-12-12_135512Z_status-schema_9654735/RUN.md) |
| 2026-12-12 13:55:12 | skip-gate | `9654735` | invalid | [INVALID (Recorded on uncommitted working-tree changes (commit 9654735 lacks the tested code); re-recorded at 3994464.): Skip gate script tests (PRC-E-09)](runs/2026-12-12_135512Z_skip-gate_9654735/RUN.md) |
| 2026-12-12 13:50:31 | gateway | `8768397` | pass | [PRC-C-01 and PRC-C-04: native TLS end to end on Windows](runs/2026-12-12_135031Z_gateway_8768397/RUN.md) |
| 2026-12-12 13:49:39 | deploy | `9fc1930` | pass | [node entrypoint + volunteer hardware (concurrency from Ollama)](runs/2026-12-12_134939Z_deploy_9fc1930/RUN.md) |
| 2026-12-12 13:49:38 | p2p-runner | `9fc1930` | pass | [p2p.py runner incl. --backend gpu (docker faked)](runs/2026-12-12_134938Z_p2p-runner_9fc1930/RUN.md) |
| 2026-12-12 13:48:50 | lab-toolbox-scan | `25eb672` | fail | [toolbox dependency scans after the rardecode fix: pip-audit (Python lock) and govulncheck (gosec, gitleaks)](runs/2026-12-12_134850Z_lab-toolbox-scan_25eb672/RUN.md) |
| 2026-12-12 13:48:30 | offline-lab | `25eb672` | pass | [offline lab e2e with no network (unshare -rn) and all six toolbox tools required](runs/2026-12-12_134830Z_offline-lab_25eb672/RUN.md) |
| 2026-12-12 13:48:12 | lab-catalog | `25eb672` | pass | [offline lab: tool catalogue, selector, runner health checks, redaction (go test ./internal/lab/) with real tools on PATH](runs/2026-12-12_134812Z_lab-catalog_25eb672/RUN.md) |
| 2026-12-12 13:48:00 | gateway | `21aeec0` | pass | [PRC-B-39 after merging main: gateway module vet and full tests](runs/2026-12-12_134800Z_gateway_21aeec0/RUN.md) |
| 2026-12-12 13:46:35 | p2p-runner | `64d722e` | invalid | [INVALID (Ran on uncommitted working-tree changes (commit 64d722e lacks the tested --backend code); re-recorded at the commit that adds it.): p2p.py --backend gpu compose override (docker faked), PRC-A](runs/2026-12-12_134635Z_p2p-runner_64d722e/RUN.md) |
| 2026-12-12 13:44:38 | gateway-race | `7497182` | pass | [PRC-B-39 race detector on accounts + feed/session tests](runs/2026-12-12_134438Z_gateway-race_7497182/RUN.md) |
| 2026-12-12 13:42:51 | lab-toolbox-scan | `ca484ba` | partial | [toolbox dependency scans: pip-audit (Python lock) and govulncheck (gosec, gitleaks)](runs/2026-12-12_134251Z_lab-toolbox-scan_ca484ba/RUN.md) |
| 2026-12-12 13:42:33 | offline-lab-main | `b74b3d0` | fail | [baseline: the new e2e checks against main before the fix (expected to fail)](runs/2026-12-12_134233Z_offline-lab-main_b74b3d0/RUN.md) |
| 2026-12-12 13:42:01 | gateway | `7497182` | pass | [PRC-B-39 rerun after the sid test fix: gateway module vet and full tests](runs/2026-12-12_134201Z_gateway_7497182/RUN.md) |
| 2026-12-12 13:41:52 | offline-lab | `ca484ba` | pass | [offline lab e2e with no network: catalogue, plan, scan with 6 toolbox tools, redaction, fail-closed guard](runs/2026-12-12_134152Z_offline-lab_ca484ba/RUN.md) |
| 2026-12-12 13:41:11 | lab-catalog | `ca484ba` | pass | [internal/lab unit tests with the toolbox's real tools on PATH](runs/2026-12-12_134111Z_lab-catalog_ca484ba/RUN.md) |
| 2026-12-12 13:41:05 | node-go | `e7ca9e2` | pass | [Go node suite: G3 readings in /status](runs/2026-12-12_134105Z_node-go_e7ca9e2/RUN.md) |
| 2026-12-12 13:38:47 | gateway | `c6873cf` | fail | [PRC-B-39 session revocation + revocation feed: gateway module vet and full tests](runs/2026-12-12_133847Z_gateway_c6873cf/RUN.md) |
| 2026-12-12 13:38:29 | gateway | `e7ca9e2` | pass | [Go gateway suite: G5 workspace versions](runs/2026-12-12_133829Z_gateway_e7ca9e2/RUN.md) |
| 2026-12-12 13:33:49 | gateway | `cb9204d` | pass | [Go gateway module after merging main into replica scaling work](runs/2026-12-12_133349Z_gateway_cb9204d/RUN.md) |
| 2026-12-12 13:28:12 | gateway | `8f3a91e` | pass | [Go gateway full suite after merging main into batch-3 work](runs/2026-12-12_132812Z_gateway_8f3a91e/RUN.md) |
| 2026-12-12 13:27:51 | gateway | `3ec0670` | pass | [Go gateway module full test run after the replica-scaling switches](runs/2026-12-12_132751Z_gateway_3ec0670/RUN.md) |
| 2026-12-12 13:27:14 | gateway | `3ec0670` | pass | [Gateway replicas: shared uploads, shared node sessions, shared attached VRAM, relayed trace join (race)](runs/2026-12-12_132714Z_gateway_3ec0670/RUN.md) |
| 2026-12-12 13:25:05 | gateway | `d5e4940` | pass | [Gateway Go suite after the heartbeat allowance change](runs/2026-12-12_132505Z_gateway_d5e4940/RUN.md) |
| 2026-12-12 13:25:00 | gateway | `bd38f02` | pass | [Go gateway full suite after PRC-B-11 run-output artifacts](runs/2026-12-12_132500Z_gateway_bd38f02/RUN.md) |
| 2026-12-12 13:22:24 | gateway | `bf3bc4f` | pass | [Gateway module suite after merging main into the contributor-accounts work](runs/2026-12-12_132224Z_gateway_bf3bc4f/RUN.md) |
| 2026-12-12 13:18:28 | node-go | `d65d36d` | pass | [Go node unit tests incl. contributor proof](runs/2026-12-12_131828Z_node-go_d65d36d/RUN.md) |
| 2026-12-12 13:17:44 | gateway-race | `d65d36d` | pass | [Race detector on contributor accounts, shared ledger and credits tests](runs/2026-12-12_131744Z_gateway-race_d65d36d/RUN.md) |
| 2026-12-12 13:17:12 | gateway | `9bfb8b0` | pass | [PC: go test, Go gateway, second full run after PR 723](runs/2026-12-12_131712Z_gateway_9bfb8b0/RUN.md) |
| 2026-12-12 13:15:47 | gateway | `9bfb8b0` | pass | [PC: TestWorkspaceToolsNodeAnswers 20 times, TestPlacementFiltersByTrust 20 times](runs/2026-12-12_131547Z_gateway_9bfb8b0/RUN.md) |
| 2026-12-12 13:14:49 | toolkits | `4eb6be7` | pass | [Jazzer.js coverage-guided fuzz, 5 toolkit parsers, 60 s each](runs/2026-12-12_131449Z_toolkits_4eb6be7/RUN.md) |
| 2026-12-12 13:14:48 | backup | `4eb6be7` | pass | [Backup -> seal -> open -> restore -> verify runbook test](runs/2026-12-12_131448Z_backup_4eb6be7/RUN.md) |
| 2026-12-12 13:14:41 | node-cpp | `4eb6be7` | pass | [C++ node logjson standalone (protocol edit not built: full CMake needs GitHub)](runs/2026-12-12_131441Z_node-cpp_4eb6be7/RUN.md) |
| 2026-12-12 13:14:25 | node-ts | `4eb6be7` | pass | [TS node npm test](runs/2026-12-12_131425Z_node-ts_4eb6be7/RUN.md) |
| 2026-12-12 13:14:24 | node-python | `4eb6be7` | pass | [Python node unit tests](runs/2026-12-12_131424Z_node-python_4eb6be7/RUN.md) |
| 2026-12-12 13:14:04 | node-rust | `4eb6be7` | pass | [Rust node cargo test: protocol range](runs/2026-12-12_131404Z_node-rust_4eb6be7/RUN.md) |
| 2026-12-12 13:13:48 | gateway | `d65d36d` | pass | [Go gateway + account service full unit suite with contributor accounts and shared ledger](runs/2026-12-12_131348Z_gateway_d65d36d/RUN.md) |
| 2026-12-12 13:13:06 | node-go | `4eb6be7` | pass | [Go node full suite: protocol range](runs/2026-12-12_131306Z_node-go_4eb6be7/RUN.md) |
| 2026-12-12 13:11:19 | gateway | `9bfb8b0` | fail | [PC: go test, Go gateway, after PR 723](runs/2026-12-12_131119Z_gateway_9bfb8b0/RUN.md) |
| 2026-12-12 13:10:34 | gateway | `4eb6be7` | pass | [Go gateway full suite: head driver, node enrol/limits, job artifacts, backupcrypt](runs/2026-12-12_131034Z_gateway_4eb6be7/RUN.md) |
| 2026-12-12 13:09:42 | desktop | `c7c4fd1` | pass | [Desktop ui-smoke: Connectivity LAN badge and reach mode row (PRC-B-38)](runs/2026-12-12_130942Z_desktop_c7c4fd1/RUN.md) |
| 2026-12-12 13:09:37 | desktop | `c7c4fd1` | pass | [Desktop core cargo tests: connectivity LAN links and reach_ops reach mode (PRC-B-38)](runs/2026-12-12_130937Z_desktop_c7c4fd1/RUN.md) |
| 2026-12-12 13:09:16 | gateway | `0ca2516` | invalid | [INVALID (Ran on uncommitted working-tree changes (recorded commit 0ca2516 lacks the tested code); re-recorded at the commit that adds it.): Slice D job outputs, backupcrypt, backup runbook](runs/2026-12-12_130916Z_gateway_0ca2516/RUN.md) |
| 2026-12-12 13:08:12 | gateway | `993c35e` | pass | [Gateway Go suite after plan journal close fix](runs/2026-12-12_130812Z_gateway_993c35e/RUN.md) |
| 2026-12-12 13:07:31 | node-go | `c7c4fd1` | pass | [Go node, reach dialer and p2preach suites with reach_mode and net=lan\|wan (PRC-B-38)](runs/2026-12-12_130731Z_node-go_c7c4fd1/RUN.md) |
| 2026-12-12 13:07:31 | gateway | `c7c4fd1` | pass | [Gateway full unit suite with GATEWAY_REACH_MODE (PRC-B-38)](runs/2026-12-12_130731Z_gateway_c7c4fd1/RUN.md) |
| 2026-12-12 13:04:29 | gateway | `032ccd4` | fail | [PC: TestPlacementFiltersByTrust, 20 times](runs/2026-12-12_130429Z_gateway_032ccd4/RUN.md) |
| 2026-12-12 13:04:13 | docs | `032ccd4` | pass | [PC: API docs check, after PR 722](runs/2026-12-12_130413Z_docs_032ccd4/RUN.md) |
| 2026-12-12 13:02:29 | node | `032ccd4` | pass | [PC: go test, Go node, after PR 722](runs/2026-12-12_130229Z_node_032ccd4/RUN.md) |
| 2026-12-12 12:58:51 | gateway | `032ccd4` | fail | [PC: go test, Go gateway, after PR 721](runs/2026-12-12_125851Z_gateway_032ccd4/RUN.md) |
| 2026-12-12 12:55:15 | node-ts | `bb5f4e8` | pass | [TS node: npm test (tsc + node --test, all suites incl. logjson)](runs/2026-12-12_125515Z_node-ts_bb5f4e8/RUN.md) |
| 2026-12-12 12:54:52 | toolkits | `0a7055b` | pass | [Toolkit property fuzz (fixed seed, not coverage-guided)](runs/2026-12-12_125452Z_toolkits_0a7055b/RUN.md) |
| 2026-12-12 12:54:28 | web | `0a7055b` | pass | [Web: vitest + tsc incl. structured log](runs/2026-12-12_125428Z_web_0a7055b/RUN.md) |
| 2026-12-12 12:54:25 | node-ts | `0a7055b` | invalid | [INVALID (Wrong command: 'node --test dist/test/' passed a directory, which node reports as one failing test; no node tests ran. Re-recorded with the package's own npm test.): TS node: tsc + node --tes](runs/2026-12-12_125425Z_node-ts_0a7055b/RUN.md) |
| 2026-12-12 12:54:24 | node-python | `0a7055b` | pass | [Python node unit tests incl. logjson](runs/2026-12-12_125424Z_node-python_0a7055b/RUN.md) |
| 2026-12-12 12:54:05 | node-rust | `0a7055b` | pass | [Rust node: full cargo test incl. logjson](runs/2026-12-12_125405Z_node-rust_0a7055b/RUN.md) |
| 2026-12-12 12:54:00 | node-cpp | `0a7055b` | pass | [C++ node logjson tests (standalone g++ build, hardening flags)](runs/2026-12-12_125400Z_node-cpp_0a7055b/RUN.md) |
| 2026-12-12 12:53:51 | docs | `6a2a3f4` | pass | [API docs check after documenting 7 routes](runs/2026-12-12_125351Z_docs_6a2a3f4/RUN.md) |
| 2026-12-12 12:53:37 | node-cpp | `7cad817` | invalid | [INVALID (Ran on uncommitted working-tree changes, so the recorded commit 7cad817 does not contain the tested code; re-recorded at the commit that adds it.): C++ node logjson tests (standalone g++ buil](runs/2026-12-12_125337Z_node-cpp_7cad817/RUN.md) |
| 2026-12-12 12:53:04 | gateway | `7de44d2` | pass | [Gateway + node Go after merging main into the Windows-fix branch](runs/2026-12-12_125304Z_gateway_7de44d2/RUN.md) |
| 2026-12-12 12:52:50 | node | `6a2a3f4` | pass | [Node Go suite after lab t.Chdir fix](runs/2026-12-12_125250Z_node_6a2a3f4/RUN.md) |
| 2026-12-12 12:50:28 | node-go | `0aac111` | pass | [Go node module + real codex-linux helper tests after the installed-CLI opt-in](runs/2026-12-12_125028Z_node-go_0aac111/RUN.md) |
| 2026-12-12 12:50:15 | gateway | `6a2a3f4` | pass | [Gateway Go suite after Windows test fixes](runs/2026-12-12_125015Z_gateway_6a2a3f4/RUN.md) |
| 2026-12-12 12:50:15 | codexbox-linux | `0aac111` | pass | [Installed Codex CLI 0.177.3 as the codex-linux stage, non-root e2e](runs/2026-12-12_125015Z_codexbox-linux_0aac111/RUN.md) |
| 2026-12-12 12:50:14 | codexbox-linux | `0aac111` | pass | [p2p-codexbox-linux unit tests + clippy with --codex-cli](runs/2026-12-12_125014Z_codexbox-linux_0aac111/RUN.md) |
| 2026-12-12 12:48:59 | labartex | `0b0d196` | pass | [ARTEX engine increment 2: driver/client/converter/env unit tests](runs/2026-12-12_124859Z_labartex_0b0d196/RUN.md) |
| 2026-12-12 12:45:08 | distributed-cpp | `b74b3d0` | pass | [C++ runtime ctest (rerun with lz4/sodium CMake config shims for Debian packages)](runs/2026-12-12_124508Z_distributed-cpp_b74b3d0/RUN.md) |
| 2026-12-12 12:43:56 | node | `b2e46d6` | fail | [PC: rerun of the two failed Go node tests, 5 times each](runs/2026-12-12_124356Z_node_b2e46d6/RUN.md) |
| 2026-12-12 12:43:44 | docs | `b2e46d6` | fail | [PC: API docs check](runs/2026-12-12_124344Z_docs_b2e46d6/RUN.md) |
| 2026-12-12 12:42:27 | node | `b2e46d6` | fail | [PC: go test, Go node](runs/2026-12-12_124227Z_node_b2e46d6/RUN.md) |
| 2026-12-12 12:42:20 | node | `b2e46d6` | pass | [PC: go vet, Go node](runs/2026-12-12_124220Z_node_b2e46d6/RUN.md) |
| 2026-12-12 12:41:45 | scripts | `b74b3d0` | pass | [p2p runner + setup image presets](runs/2026-12-12_124145Z_scripts_b74b3d0/RUN.md) |
| 2026-12-12 12:41:45 | distributed-cpp | `b74b3d0` | fail | [C++ runtime: verified_model TOCTOU, cluster_runtime, compression](runs/2026-12-12_124145Z_distributed-cpp_b74b3d0/RUN.md) |
| 2026-12-12 12:38:59 | gateway | `b74b3d0` | pass | [Go gateway: trust-level stages, plan re-place, fuzz seeds, assist-by-score](runs/2026-12-12_123859Z_gateway_b74b3d0/RUN.md) |
| 2026-12-12 12:38:59 | gateway | `b2e46d6` | fail | [PC: go test, Go gateway](runs/2026-12-12_123859Z_gateway_b2e46d6/RUN.md) |
| 2026-12-12 12:38:38 | gateway | `b2e46d6` | pass | [PC: go vet, Go gateway](runs/2026-12-12_123838Z_gateway_b2e46d6/RUN.md) |
| 2026-12-12 12:38:00 | node-go | `b74b3d0` | pass | [Go node: fuzz seeds, JSON logs](runs/2026-12-12_123800Z_node-go_b74b3d0/RUN.md) |
| 2026-12-12 12:36:35 | gateway | `1735f04` | pass | [Gateway Go package after Windows-only test fixes](runs/2026-12-12_123635Z_gateway_1735f04/RUN.md) |
| 2026-12-12 12:21:33 | node-go | `51d839f` | pass | [Nodes cross-OS build after ARTEX engine increment 1](runs/2026-12-12_122133Z_node-go_51d839f/RUN.md) |
| 2026-12-12 12:21:11 | labartex | `51d839f` | pass | [ARTEX engine increment 1: labartex bridge + sandbox mode plumbing](runs/2026-12-12_122111Z_labartex_51d839f/RUN.md) |
| 2026-12-12 12:07:17 | embodied-interop | `48189ae` | pass | [Rust nexus-embodb pack-verify accepts the Go commons' skills-only subset](runs/2026-12-12_120717Z_embodied-interop_48189ae/RUN.md) |
| 2026-12-12 12:04:05 | gateway | `48189ae` | pass | [Embodied network: gateway full suite + node embodied packages](runs/2026-12-12_120405Z_gateway_48189ae/RUN.md) |
| 2026-12-09 01:57:04 | gateway | `730613a` | pass | [Offline lab: gateway /v1/labs + config schema](runs/2026-12-09_015704Z_gateway_730613a/RUN.md) |
| 2026-12-09 01:56:04 | node-go | `730613a` | pass | [Offline lab: nodes sandbox/node/lab packages](runs/2026-12-09_015604Z_node-go_730613a/RUN.md) |
| 2026-12-09 01:55:51 | offline-lab | `730613a` | pass | [Offline security lab (ADR-063): native engine + fail-closed guard](runs/2026-12-09_015551Z_offline-lab_730613a/RUN.md) |
| 2026-12-08 22:33:47 | desktop | `11796a1` | pass | [Desktop cargo test (core) at PR 718 head, Linux](runs/2026-12-08_223347Z_desktop_11796a1/RUN.md) |
| 2026-12-08 22:33:46 | desktop | `11796a1` | pass | [Desktop cargo test (app/src-tauri) at PR 718 head, Linux](runs/2026-12-08_223346Z_desktop_11796a1/RUN.md) |
| 2026-12-08 22:16:47 | desktop | `1d15e1d` | pass | [setup-bundle.list check after refresh](runs/2026-12-08_221647Z_desktop_1d15e1d/RUN.md) |
| 2026-12-08 21:09:10 | docs | `2f5ab39` | pass | [Offline security lab design docs checks (ADR-063 accepted)](runs/2026-12-08_210910Z_docs_2f5ab39/RUN.md) |
| 2026-12-08 20:58:08 | docs | `e5b6152` | pass | [Offline security lab design docs checks](runs/2026-12-08_205808Z_docs_e5b6152/RUN.md) |
| 2026-12-08 20:19:15 | node | `7fe9c03` | pass | [Go node: nxm_slices capability (NR-21)](runs/2026-12-08_201915Z_node_7fe9c03/RUN.md) |
| 2026-12-08 20:16:10 | gateway | `7fe9c03` | pass | [Go gateway: N6 tool shares, node state by peer_id, NR-21 .nxm auto plans](runs/2026-12-08_201610Z_gateway_7fe9c03/RUN.md) |
| 2026-12-08 11:00:41 | clients | `58df9f7` | pass | [p2pai mission command (G-19)](runs/2026-12-08_110041Z_clients_58df9f7/RUN.md) |
| 2026-12-08 10:58:11 | gateway | `58df9f7` | pass | [served_model_engine on chat answers (HX-12/I8a)](runs/2026-12-08_105811Z_gateway_58df9f7/RUN.md) |
| 2026-12-08 08:14:37 | node | `0e18d69` | pass | [Foreman guardrail in the Go node (NR-20)](runs/2026-12-08_081437Z_node_0e18d69/RUN.md) |
| 2026-12-08 08:11:57 | gateway | `0e18d69` | pass | [Agent guardrail (NR-20) and project licence view](runs/2026-12-08_081157Z_gateway_0e18d69/RUN.md) |
| 2026-12-08 07:38:52 | rust-deps | `1301589` | pass | [serde_json 1.0.157 (RUSTSEC-2026-0649/0650) in five Rust projects](runs/2026-12-08_073852Z_rust-deps_1301589/RUN.md) |
| 2026-12-08 04:59:15 | gateway | `b7c5a42` | pass | [ADR-051 R-1/R-2/RS-1: Reg.View, routing snapshot, ext packages](runs/2026-12-08_045915Z_gateway_b7c5a42/RUN.md) |
| 2026-12-08 04:26:21 | licence | `64d7fc1` | pass | [ADR-056 licence mirrors, facts generator, --commercial-only](runs/2026-12-08_042621Z_licence_64d7fc1/RUN.md) |
| 2026-12-08 04:23:46 | gateway | `64d7fc1` | pass | [ADR-056 licence registry flags, L0 serving rule, facts file, receipts: gateway + licence packages](runs/2026-12-08_042346Z_gateway_64d7fc1/RUN.md) |
| 2026-12-08 03:02:11 | gateway | `8fcbc6c` | pass | [Gateway: ADR-049 bandwidth score + explain on demand, ADR-052 climb-best, ADR-051 Rank1024 + ratchet, tool score gate](runs/2026-12-08_030211Z_gateway_8fcbc6c/RUN.md) |
| 2026-12-08 03:02:07 | scripts | `8fcbc6c` | pass | [toolcall_scorecard.py --save-score (tool-capability item 12)](runs/2026-12-08_030207Z_scripts_8fcbc6c/RUN.md) |
| 2026-12-07 23:15:52 | security-scan | `b361c21` | pass | [RS-5 refresh: full-history secret scan of the three public repos](runs/2026-12-07_231552Z_security-scan_b361c21/RUN.md) |
| 2026-12-07 23:03:11 | gateway | `a68925e` | pass | [NR-15 signed card model-hash match](runs/2026-12-07_230311Z_gateway_a68925e/RUN.md) |
| 2026-12-07 22:55:56 | gateway | `0016d9b` | pass | [NR-15 signed fit cards (gateway + Go node)](runs/2026-12-07_225556Z_gateway_0016d9b/RUN.md) |
| 2026-12-07 20:37:35 | desktop-ui | `0d317bb` | pass | [Desktop UI smoke with operator statistics (ADR-026 5b)](runs/2026-12-07_203735Z_desktop-ui_0d317bb/RUN.md) |
| 2026-12-07 20:36:59 | desktop | `2b4d86a` | pass | [Desktop operator statistics panel (ADR-026 5b)](runs/2026-12-07_203659Z_desktop_2b4d86a/RUN.md) |
| 2026-12-07 20:36:53 | gateway | `2b4d86a` | pass | [Gateway reach operator statistics (ADR-026 5b)](runs/2026-12-07_203653Z_gateway_2b4d86a/RUN.md) |
| 2026-12-07 20:28:51 | node-go | `d266dc6` | pass | [Go node opt-in runtime hints (ADR-048 A6/A7/D2/D32)](runs/2026-12-07_202851Z_node-go_d266dc6/RUN.md) |
| 2026-12-07 20:26:07 | gateway | `d266dc6` | pass | [Gateway opt-in runtime routing (ADR-048/049/050)](runs/2026-12-07_202607Z_gateway_d266dc6/RUN.md) |
| 2026-12-07 20:04:13 | gateway | `1c5b78e` | pass | [Gateway Go suite after chat channels bridge and browser bundle (PRV-23m)](runs/2026-12-07_200413Z_gateway_1c5b78e/RUN.md) |
| 2026-12-07 19:50:52 | gateway | `ed37e02` | pass | [Gateway Go suite after open hub joins with operator identity (NR-18 follow-up)](runs/2026-12-07_195052Z_gateway_ed37e02/RUN.md) |
| 2026-12-07 19:33:03 | volunteer | `75e9657` | pass | [NR-18 setup options + options catalogue (re-run after setup-bundle.list refresh)](runs/2026-12-07_193303Z_volunteer_75e9657/RUN.md) |
| 2026-12-07 19:32:50 | volunteer | `6c644e1` | fail | [NR-18 setup options --operator-issuer/--operator-audience + options catalogue](runs/2026-12-07_193250Z_volunteer_6c644e1/RUN.md) |
| 2026-12-07 19:32:23 | desktop | `6c644e1` | pass | [NR-18 Sign this gateway in: desktop core tests + clippy (core and Tauri app) + app type check](runs/2026-12-07_193223Z_desktop_6c644e1/RUN.md) |
| 2026-12-07 19:32:22 | gateway | `6c644e1` | pass | [NR-18 Sign this gateway in: gateway module full suite](runs/2026-12-07_193222Z_gateway_6c644e1/RUN.md) |
| 2026-12-07 19:19:27 | node-go | `739524a` | pass | [ADR-053 step 4: reach rendezvous connect budget (node reach package)](runs/2026-12-07_191927Z_node-go_739524a/RUN.md) |
| 2026-12-07 19:15:36 | gateway | `739524a` | pass | [ADR-053 step 4: Go gateway + accounts bounded security state (full suites)](runs/2026-12-07_191536Z_gateway_739524a/RUN.md) |
| 2026-12-07 13:11:54 | docs | `e71e673` | pass | [API docs check after media jobs](runs/2026-12-07_131154Z_docs_e71e673/RUN.md) |
| 2026-12-07 13:10:14 | node | `e71e673` | pass | [Go node suite with ADR-062 media jobs](runs/2026-12-07_131014Z_node_e71e673/RUN.md) |
| 2026-12-07 13:07:20 | gateway | `e71e673` | pass | [Go gateway suite with ADR-062 media jobs](runs/2026-12-07_130720Z_gateway_e71e673/RUN.md) |
| 2026-12-07 12:28:19 | gateway | `c96b101` | pass | [Go gateway after merging main (PR 707): ADR-061](runs/2026-12-07_122819Z_gateway_c96b101/RUN.md) |
| 2026-12-07 12:25:35 | node | `59cb2b7` | pass | [Go node: NEXUS receipt (ADR-061 NI1)](runs/2026-12-07_122535Z_node_59cb2b7/RUN.md) |
| 2026-12-07 12:22:57 | gateway | `59cb2b7` | pass | [Go gateway: NEXUS receipts + chat memory (ADR-061)](runs/2026-12-07_122257Z_gateway_59cb2b7/RUN.md) |
| 2026-12-07 12:16:55 | gateway | `4d84a3a` | pass | [M6 option B after main (705, 706) merged in](runs/2026-12-07_121655Z_gateway_4d84a3a/RUN.md) |
| 2026-12-07 12:16:34 | volunteer | `b29571b` | pass | [Setup bundle list check after refresh](runs/2026-12-07_121634Z_volunteer_b29571b/RUN.md) |
| 2026-12-07 12:15:50 | volunteer | `d5de86c` | fail | [M6 option B: volunteer compose env](runs/2026-12-07_121550Z_volunteer_d5de86c/RUN.md) |
| 2026-12-07 12:13:12 | gateway | `d5de86c` | pass | [M6 option B: head-only swarm runs (re-run)](runs/2026-12-07_121312Z_gateway_d5de86c/RUN.md) |
| 2026-12-07 12:11:40 | node-go | `ccde12a` | pass | [M6 option B: node own_peering](runs/2026-12-07_121140Z_node-go_ccde12a/RUN.md) |
| 2026-12-07 12:08:18 | gateway | `ccde12a` | fail | [M6 option B: head-only swarm runs](runs/2026-12-07_120818Z_gateway_ccde12a/RUN.md) |
| 2026-12-07 12:01:30 | gateway | `98ab348` | pass | [Go gateway: run.child_waiting](runs/2026-12-07_120130Z_gateway_98ab348/RUN.md) |
| 2026-12-07 11:54:00 | gateway | `8f647b7` | pass | [Go gateway: vet, full test suite, API docs (ADR-060 BW1+BW2)](runs/2026-12-07_115400Z_gateway_8f647b7/RUN.md) |
| 2026-12-07 11:27:36 | gateway-schedules | `be721d2` | pass | [Post-merge (after PR 702): Go gateway full suite + API docs check](runs/2026-12-07_112736Z_gateway-schedules_be721d2/RUN.md) |
| 2026-12-07 11:26:21 | nexus-swarm-live | `ca138bc` | partial | [E10 live: Go gateway + 2 Go nodes + 2 nexus-runtimes, swarm grants](runs/2026-12-07_112621Z_nexus-swarm-live_ca138bc/RUN.md) |
| 2026-12-07 11:26:09 | node-go | `ca138bc` | pass | [Go node swarm tests after the layers fix](runs/2026-12-07_112609Z_node-go_ca138bc/RUN.md) |
| 2026-12-07 11:23:40 | gateway | `ad33bc2` | pass | [ADR-039 M6: swarm places and grant gate](runs/2026-12-07_112340Z_gateway_ad33bc2/RUN.md) |
| 2026-12-07 11:23:38 | gateway-schedules | `9ee13aa` | pass | [Post-merge: Go gateway full suite + API docs check (schedules + ratings on top of main 124d7419)](runs/2026-12-07_112338Z_gateway-schedules_9ee13aa/RUN.md) |
| 2026-12-07 11:21:35 | gateway-schedules | `63bde32` | invalid | [INVALID (govulncheck binary was built with Go 1.26 (the toolchain of 'go install' here) and cannot load the module, which needs Go 1.27; no packages were analysed. Re-run with govulncheck built by Go](runs/2026-12-07_112135Z_gateway-schedules_63bde32/RUN.md) |
| 2026-12-07 11:19:53 | gateway-schedules | `63bde32` | fail | [Schedules + ratings targeted tests, cron fuzz 20 s, govulncheck, API docs check](runs/2026-12-07_111953Z_gateway-schedules_63bde32/RUN.md) |
| 2026-12-07 11:18:20 | gateway | `64f7e89` | pass | [ADR-039 M6 groundwork: swarm places](runs/2026-12-07_111820Z_gateway_64f7e89/RUN.md) |
| 2026-12-07 11:18:07 | scripts-py | `0d6a9f0` | fail | [main verification: every scripts/test_*.py after the fixes](runs/2026-12-07_111807Z_scripts-py_0d6a9f0/RUN.md) |
| 2026-12-07 11:14:58 | scripts-py | `04375d3` | fail | [main verification: every scripts/test_*.py run as python3 -I <file>](runs/2026-12-07_111458Z_scripts-py_04375d3/RUN.md) |
| 2026-12-07 11:14:40 | node-go | `a3f6ff4` | pass | [Go node full suite with E10 swarm grant commands](runs/2026-12-07_111440Z_node-go_a3f6ff4/RUN.md) |
| 2026-12-07 11:14:21 | desktop-core | `04375d3` | pass | [main verification: P2P-AI-Desktop/core cargo test](runs/2026-12-07_111421Z_desktop-core_04375d3/RUN.md) |
| 2026-12-07 11:14:15 | decentralized-protocol | `04375d3` | pass | [main verification: decentralized/protocol npm test](runs/2026-12-07_111415Z_decentralized-protocol_04375d3/RUN.md) |
| 2026-12-07 11:14:10 | decentralized-directory | `04375d3` | pass | [main verification: decentralized/directory npm test](runs/2026-12-07_111410Z_decentralized-directory_04375d3/RUN.md) |
| 2026-12-07 11:13:50 | web | `04375d3` | pass | [main verification: P2P-AI-Web/TypeScript npm test](runs/2026-12-07_111350Z_web_04375d3/RUN.md) |
| 2026-12-07 11:13:50 | desktop-app | `04375d3` | pass | [main verification: P2P-AI-Desktop/app npm test](runs/2026-12-07_111350Z_desktop-app_04375d3/RUN.md) |
| 2026-12-07 11:13:22 | gateway-schedules | `63bde32` | pass | [Go gateway full test suite with scheduled prompts + ratings (ADR-059 SF1/SF2)](runs/2026-12-07_111322Z_gateway-schedules_63bde32/RUN.md) |
| 2026-12-07 11:12:13 | gateway | `a3f6ff4` | pass | [Go gateway full suite with E10 swarm grants](runs/2026-12-07_111213Z_gateway_a3f6ff4/RUN.md) |
| 2026-12-07 11:05:51 | client-go | `59e3346` | pass | [main verification: P2P-AI-Clients/Go go test ./...](runs/2026-12-07_110551Z_client-go_59e3346/RUN.md) |
| 2026-12-07 11:04:50 | node-go | `59e3346` | pass | [main verification: P2P-AI-Nodes/Go go test ./...](runs/2026-12-07_110450Z_node-go_59e3346/RUN.md) |
| 2026-12-07 11:02:10 | gateway | `59e3346` | pass | [main verification: P2P-AI-Gateways/Go go test ./...](runs/2026-12-07_110210Z_gateway_59e3346/RUN.md) |
| 2026-12-07 10:55:16 | gateway | `2242a2e` | pass | [Post-merge check of main (gateway + accounts)](runs/2026-12-07_105516Z_gateway_2242a2e/RUN.md) |
| 2026-12-07 10:49:48 | gateway-go | `d78009c` | pass | [Gateway suite after restoring #676 losses + council test fix](runs/2026-12-07_104948Z_gateway-go_d78009c/RUN.md) |
| 2026-12-07 10:46:43 | gateway-go | `dd9db9e` | fail | [Restore CWF-17 and settings-share disk copy lost in squash merge #676](runs/2026-12-07_104643Z_gateway-go_dd9db9e/RUN.md) |
| 2026-12-07 10:12:09 | gateway-connectors | `5e0307d` | pass | [CN3 connector tests after merging main (PR 697)](runs/2026-12-07_101209Z_gateway-connectors_5e0307d/RUN.md) |
| 2026-12-07 10:09:06 | gateway-connectors | `23c75ec` | pass | [CN3 GitHub example + all connector tests](runs/2026-12-07_100906Z_gateway-connectors_23c75ec/RUN.md) |
| 2026-12-07 10:08:39 | gateway | `09125e2` | pass | [E9b+E9c gateway tests after merging main (696)](runs/2026-12-07_100839Z_gateway_09125e2/RUN.md) |
| 2026-12-07 10:06:56 | node-go | `2284ce0` | pass | [E9b+E9c node tests after merging main (694, 695)](runs/2026-12-07_100656Z_node-go_2284ce0/RUN.md) |
| 2026-12-07 10:05:56 | gateway-connectors | `1e80df7` | pass | [check_api_docs after merging main](runs/2026-12-07_100556Z_gateway-connectors_1e80df7/RUN.md) |
| 2026-12-07 10:04:25 | gateway | `2284ce0` | pass | [E9b+E9c gateway tests after merging main (694, 695)](runs/2026-12-07_100425Z_gateway_2284ce0/RUN.md) |
| 2026-12-07 10:03:07 | gateway-connectors | `1e80df7` | pass | [Go gateway module after merging main (PR 695) into CN2](runs/2026-12-07_100307Z_gateway-connectors_1e80df7/RUN.md) |
| 2026-12-07 10:01:42 | gateway | `ca201f6` | pass | [E9c councils: Go gateway package tests](runs/2026-12-07_100142Z_gateway_ca201f6/RUN.md) |
| 2026-12-07 10:00:29 | gateway-connectors | `7e7595e` | pass | [check_api_docs after CN2 routes](runs/2026-12-07_100029Z_gateway-connectors_7e7595e/RUN.md) |
| 2026-12-07 10:00:21 | volunteer | `347a3a9` | pass | [All volunteer setup suites after the NAT-ed upstreams change](runs/2026-12-07_100021Z_volunteer_347a3a9/RUN.md) |
| 2026-12-07 10:00:07 | nexus-council-live | `ca201f6` | pass | [E9c live councils: real gateway + real nexus-runtime (qwen2.5 0.5B q8_0)](runs/2026-12-07_100007Z_nexus-council-live_ca201f6/RUN.md) |
| 2026-12-07 10:00:04 | volunteer | `347a3a9` | pass | [Setup: NAT-ed extra upstreams (ADR-039 follow-up)](runs/2026-12-07_100004Z_volunteer_347a3a9/RUN.md) |
| 2026-12-07 09:59:09 | node-go | `347a3a9` | pass | [Go node + p2pegress: NAT-ed hubs as extra upstreams (ADR-039 follow-up)](runs/2026-12-07_095909Z_node-go_347a3a9/RUN.md) |
| 2026-12-07 09:57:46 | gateway-connectors | `7e7595e` | pass | [Go gateway module, full suite with CN2](runs/2026-12-07_095746Z_gateway-connectors_7e7595e/RUN.md) |
| 2026-12-07 09:57:25 | gateway-connectors | `7e7595e` | pass | [CN2 connector tests (MCP client, settings, runs) + approvals/missions/schema](runs/2026-12-07_095725Z_gateway-connectors_7e7595e/RUN.md) |
| 2026-12-07 09:52:08 | gateway | `cf1debd` | pass | [E9b native embeddings: Go gateway package tests](runs/2026-12-07_095208Z_gateway_cf1debd/RUN.md) |
| 2026-12-07 09:51:42 | volunteer | `2273c03` | pass | [Setup after main was merged in](runs/2026-12-07_095142Z_volunteer_2273c03/RUN.md) |
| 2026-12-07 09:51:15 | node-go | `cf1debd` | pass | [E9b native embeddings: Go node package tests](runs/2026-12-07_095115Z_node-go_cf1debd/RUN.md) |
| 2026-12-07 09:50:48 | node-go | `2273c03` | pass | [Go node after main (cf1debdc) was merged in](runs/2026-12-07_095048Z_node-go_2273c03/RUN.md) |
| 2026-12-07 09:50:37 | nexus-native-live | `cf1debd` | pass | [E9b: Go node native lane against a real nexus-runtime, incl. embeddings (rerun)](runs/2026-12-07_095037Z_nexus-native-live_cf1debd/RUN.md) |
| 2026-12-07 09:50:30 | nexus-native-live | `cf1debd` | invalid | [INVALID (The live test skipped: --env only records variables, it did not pass them to the test, so nothing ran against the runtime. Rerun with the variables exported.): E9b: Go node native lane agains](runs/2026-12-07_095030Z_nexus-native-live_cf1debd/RUN.md) |
| 2026-12-07 09:50:24 | api-docs | `4e1c03c` | pass | [API docs check after the master-signed verified list (re-run on the commit)](runs/2026-12-07_095024Z_api-docs_4e1c03c/RUN.md) |
| 2026-12-07 09:49:36 | api-docs | `1ea7925` | invalid | [INVALID (Ran with the check_api_docs.py client_only change not yet committed, so 1ea7925 is not the tested code; re-run on 4e1c03cf follows.): API docs check after the master-signed verified list](runs/2026-12-07_094936Z_api-docs_1ea7925/RUN.md) |
| 2026-12-07 09:47:35 | volunteer | `1ea7925` | pass | [Setup: --master-root-keys and the options catalogue (re-run)](runs/2026-12-07_094735Z_volunteer_1ea7925/RUN.md) |
| 2026-12-07 09:47:14 | volunteer | `4096583` | fail | [Setup: --master-root-keys and the options catalogue (re-run)](runs/2026-12-07_094714Z_volunteer_4096583/RUN.md) |
| 2026-12-07 09:46:54 | volunteer | `4c4af4f` | fail | [Setup: --master-root-keys and the options catalogue (ADR-039 follow-up)](runs/2026-12-07_094654Z_volunteer_4c4af4f/RUN.md) |
| 2026-12-07 09:45:50 | node-go | `4c4af4f` | pass | [Go node: master-signed verified-hub list (ADR-039 follow-up)](runs/2026-12-07_094550Z_node-go_4c4af4f/RUN.md) |
| 2026-12-07 09:44:22 | gateway | `47c3d0c` | pass | [E9a gateway tests after merging main (688-692)](runs/2026-12-07_094422Z_gateway_47c3d0c/RUN.md) |
| 2026-12-07 09:40:30 | gateway-connectors | `3e22c2b` | pass | [CN1 after merging main: Go gateway full suite](runs/2026-12-07_094030Z_gateway-connectors_3e22c2b/RUN.md) |
| 2026-12-07 09:40:08 | gateway-connectors | `3e22c2b` | pass | [CN1 after merging main: connector + schema tests](runs/2026-12-07_094008Z_gateway-connectors_3e22c2b/RUN.md) |
| 2026-12-07 09:39:06 | gateway | `4e8d90c` | pass | [E9a sweep jobs: Go gateway package tests](runs/2026-12-07_093906Z_gateway_4e8d90c/RUN.md) |
| 2026-12-07 09:36:53 | gateway-connectors | `60fd358` | fail | [CN1 API docs check](runs/2026-12-07_093653Z_gateway-connectors_60fd358/RUN.md) |
| 2026-12-07 09:36:50 | gateway-connectors | `60fd358` | pass | [CN1 connector tests, verbose](runs/2026-12-07_093650Z_gateway-connectors_60fd358/RUN.md) |
| 2026-12-07 09:36:01 | nexus-sweep-live | `4e8d90c` | pass | [E9a live sweep (final build: candidate from the most likely slice): real gateway + real nexus-runtime (qwen2.5 0.5B q8_0](runs/2026-12-07_093601Z_nexus-sweep-live_4e8d90c/RUN.md) |
| 2026-12-07 09:35:57 | desktop | `01ab6ed` | pass | [ADR-039 follow-up after main 0f7a1131 merged in: desktop core, app, Tauri](runs/2026-12-07_093557Z_desktop_01ab6ed/RUN.md) |
| 2026-12-07 09:33:42 | nexus-sweep-live | `4e8d90c` | pass | [E9a live sweep (rerun with the answer-in-evidence build): real gateway + real nexus-runtime (qwen2.5 0.5B q8_0)](runs/2026-12-07_093342Z_nexus-sweep-live_4e8d90c/RUN.md) |
| 2026-12-07 09:33:02 | gateway | `01ab6ed` | pass | [ADR-039 follow-up after main 0f7a1131 merged in: Go gateway vet + all tests](runs/2026-12-07_093302Z_gateway_01ab6ed/RUN.md) |
| 2026-12-07 09:32:56 | nexus-sweep-live | `4e8d90c` | invalid | [INVALID (The gateway that answered was the earlier build without the answer-in-evidence rule: the rebuilt gateway could not bind port 18080 because the old process was still running (pkill pattern did](runs/2026-12-07_093256Z_nexus-sweep-live_4e8d90c/RUN.md) |
| 2026-12-07 09:32:37 | volunteer | `01ab6ed` | pass | [ADR-039 follow-up after main 0f7a1131 merged in: volunteer setup suites](runs/2026-12-07_093237Z_volunteer_01ab6ed/RUN.md) |
| 2026-12-07 09:32:03 | directory | `b66f953` | pass | [Directory rendezvous with phase 7 TURN fields](runs/2026-12-07_093203Z_directory_b66f953/RUN.md) |
| 2026-12-07 09:31:33 | api-docs | `fd166c9` | pass | [check_api_docs and volunteer options after documenting node-port discovery routes](runs/2026-12-07_093133Z_api-docs_fd166c9/RUN.md) |
| 2026-12-07 09:30:40 | gateway-connectors | `60fd358` | pass | [CN1 connectors: Go gateway full suite](runs/2026-12-07_093040Z_gateway-connectors_60fd358/RUN.md) |
| 2026-12-07 09:30:27 | volunteer | `781193c` | fail | [ADR-039 follow-up: volunteer setup suites (compose GATEWAY_ORCH_BLOCKS_FILE)](runs/2026-12-07_093027Z_volunteer_781193c/RUN.md) |
| 2026-12-07 09:29:09 | desktop | `781193c` | pass | [ADR-039 follow-up: slot board Release/Unblock (desktop core, app, Tauri)](runs/2026-12-07_092909Z_desktop_781193c/RUN.md) |
| 2026-12-07 09:26:29 | gateway | `781193c` | pass | [ADR-039 follow-up: Dev-Orchestrator kept blocks, unblock and release (Go gateway vet + all tests)](runs/2026-12-07_092629Z_gateway_781193c/RUN.md) |
| 2026-12-07 09:25:55 | turn-merged | `daa64a6` | pass | [Operator-run TURN on main 4e8d90cc (after PR 687): node, gateway and desktop tests](runs/2026-12-07_092555Z_turn-merged_daa64a6/RUN.md) |
| 2026-12-07 09:24:23 | node-go | `c82132f` | pass | [NR-7 node tests after merging main (685, 686)](runs/2026-12-07_092423Z_node-go_c82132f/RUN.md) |
| 2026-12-07 09:22:09 | gateway | `c82132f` | pass | [NR-7 gateway tests after merging main (685, 686)](runs/2026-12-07_092209Z_gateway_c82132f/RUN.md) |
| 2026-12-07 09:21:17 | turn-merged | `ea84097` | pass | [Operator-run TURN after merging main (PR 686 and NR-8): node, gateway and desktop tests](runs/2026-12-07_092117Z_turn-merged_ea84097/RUN.md) |
| 2026-12-07 09:14:27 | turn | `97fd410` | pass | [Operator-run TURN (ADR-026 phase 7): node, gateway and desktop tests](runs/2026-12-07_091427Z_turn_97fd410/RUN.md) |
| 2026-12-07 09:11:56 | reach-c-setup-merged | `84e3834` | pass | [Type C setup follow-up after merging main: Go node package and setup reach/join tests](runs/2026-12-07_091156Z_reach-c-setup-merged_84e3834/RUN.md) |
| 2026-12-07 09:11:25 | node-go | `9fc70df` | pass | [NR-7 node: full Go node suite with the dual-engine slot split](runs/2026-12-07_091125Z_node-go_9fc70df/RUN.md) |
| 2026-12-07 09:08:52 | gateway | `9fc70df` | pass | [NR-7 gateway: full Go gateway suite with per-engine slot caps and demand shares](runs/2026-12-07_090852Z_gateway_9fc70df/RUN.md) |
| 2026-12-07 09:08:44 | reach-c-setup | `0517f1a` | pass | [Rendezvous-only gateways: setup.sh, p2pnode pick, desktop core and UI smoke](runs/2026-12-07_090844Z_reach-c-setup_0517f1a/RUN.md) |
| 2026-12-07 09:00:59 | desktop-ui-smoke | `0cea859` | pass | [Desktop UI smoke on main + NR-8 (re-check of the E5 Split page Engine tile)](runs/2026-12-07_090059Z_desktop-ui-smoke_0cea859/RUN.md) |
| 2026-12-07 08:57:13 | nexus-parity | `42967e2` | pass | [NR-8 parity gate script: native pin (runtime_model + runtime_digest)](runs/2026-12-07_085713Z_nexus-parity_42967e2/RUN.md) |
| 2026-12-07 08:57:04 | nexus-native-live | `42967e2` | pass | [NR-8 live: Go node native lane against a real nexus-runtime (qwen2.5 0.5B q8_0 .nexus)](runs/2026-12-07_085704Z_nexus-native-live_42967e2/RUN.md) |
| 2026-12-07 08:56:10 | node-go | `42967e2` | pass | [NR-8 node: full Go node suite with the native NEXUS lane](runs/2026-12-07_085610Z_node-go_42967e2/RUN.md) |
| 2026-12-07 08:53:49 | gateway | `42967e2` | pass | [NR-8 gateway: full Go gateway suite with native-lane routing and /v1/models engine](runs/2026-12-07_085349Z_gateway_42967e2/RUN.md) |
| 2026-12-07 08:44:38 | reach-abc-merged | `22832f6` | pass | [A+B+C after merging main: Go node, lanfind, gateway packages](runs/2026-12-07_084438Z_reach-abc-merged_22832f6/RUN.md) |
| 2026-12-07 08:43:40 | docs | `7e1e539` | pass | [check_api_docs 409 routes 0 missing + its 15 unit tests](runs/2026-12-07_084340Z_docs_7e1e539/RUN.md) |
| 2026-12-07 08:41:13 | node-go-answer-options | `47a3704` | pass | [Go node suite after merging main (PR 681)](runs/2026-12-07_084113Z_node-go-answer-options_47a3704/RUN.md) |
| 2026-12-07 08:38:30 | gateway-answer-options | `47a3704` | pass | [Go gateway suite after merging main (PR 681)](runs/2026-12-07_083830Z_gateway-answer-options_47a3704/RUN.md) |
| 2026-12-07 08:36:52 | desktop | `fecc8ae` | pass | [Desktop UI smoke after merging main (PR 679) into PR 680](runs/2026-12-07_083652Z_desktop_fecc8ae/RUN.md) |
| 2026-12-07 08:33:53 | reach-rendezvous-only | `838db46` | pass | [Rendezvous-only adverts: TS protocol + directory, Go node and gateway packages](runs/2026-12-07_083353Z_reach-rendezvous-only_838db46/RUN.md) |
| 2026-12-07 08:31:21 | gateway-answer-options | `14137dd` | pass | [Go gateway full suite after merging main (ADR-039 M9 inject + PRV-23b answer options)](runs/2026-12-07_083121Z_gateway-answer-options_14137dd/RUN.md) |
| 2026-12-07 08:30:33 | desktop | `00dcfa1` | pass | [Desktop ui-smoke after the mock and locator fixes (cloud, headless Chromium)](runs/2026-12-07_083033Z_desktop_00dcfa1/RUN.md) |
| 2026-12-07 08:30:18 | native-web | `6bbdb9c` | pass | [NB7 unit and component checks after merging main with PRs 677-678 (cloud)](runs/2026-12-07_083018Z_native-web_6bbdb9c/RUN.md) |
| 2026-12-07 08:29:18 | native-web | `96a668c` | pass | [Native web tools e2e, --web brokered, after merging main (Linux, cloud)](runs/2026-12-07_082918Z_native-web_96a668c/RUN.md) |
| 2026-12-07 08:26:40 | node-go-answer-options | `9c14b6f` | pass | [Go node full suite with PRV-23b sampling pass-through and reasoning events](runs/2026-12-07_082640Z_node-go-answer-options_9c14b6f/RUN.md) |
| 2026-12-07 08:25:43 | native-web | `96a668c` | pass | [NB7 unit and component checks after merging main, re-run (cloud)](runs/2026-12-07_082543Z_native-web_96a668c/RUN.md) |
| 2026-12-07 08:25:11 | desktop-ui-smoke | `6cf0685` | fail | [ADR-038 E5: desktop UI smoke (fails on main too before the Split check)](runs/2026-12-07_082511Z_desktop-ui-smoke_6cf0685/RUN.md) |
| 2026-12-07 08:25:10 | split-nexus-interop | `6cf0685` | pass | [ADR-038 E5: p2psplit helper PKI (no URI constraint) with NEXUS and C++ stages, qwen2.5 0.5B](runs/2026-12-07_082510Z_split-nexus-interop_6cf0685/RUN.md) |
| 2026-12-07 08:24:54 | desktop | `6cf0685` | pass | [ADR-038 E5: desktop core split_info tests + app typecheck](runs/2026-12-07_082454Z_desktop_6cf0685/RUN.md) |
| 2026-12-07 08:24:21 | gateway-answer-options | `9c14b6f` | pass | [Go gateway full suite with PRV-23b answer options](runs/2026-12-07_082421Z_gateway-answer-options_9c14b6f/RUN.md) |
| 2026-12-07 08:23:58 | node-go | `6cf0685` | pass | [ADR-038 E5: Go node shard, splitlocal and cmd tests](runs/2026-12-07_082358Z_node-go_6cf0685/RUN.md) |
| 2026-12-07 08:23:15 | gateway | `c596d21` | pass | [PR 677 after merging main 725ec9cc: full gateway package (cloud)](runs/2026-12-07_082315Z_gateway_c596d21/RUN.md) |
| 2026-12-07 08:21:27 | native-web | `0d55b5c` | fail | [NB7 unit and component checks after merging main (cloud)](runs/2026-12-07_082127Z_native-web_0d55b5c/RUN.md) |
| 2026-12-07 08:21:19 | gateway | `6cf0685` | pass | [ADR-038 E5: Go gateway full package tests](runs/2026-12-07_082119Z_gateway_6cf0685/RUN.md) |
| 2026-12-07 08:19:44 | gateway | `d4042de` | pass | [W2 PR head on main 905cf08a: gateway, Go node, desktop core suites + tsc (cloud)](runs/2026-12-07_081944Z_gateway_d4042de/RUN.md) |
| 2026-12-07 08:18:55 | lan-discovery | `c1fa68c` | pass | [lan-discovery](runs/2026-12-07_081855Z_lan-discovery_c1fa68c/RUN.md) |
| 2026-12-07 08:16:58 | node-go | `a98ce5c` | pass | [Go node vet + tests with the codex-linux runner backend](runs/2026-12-07_081658Z_node-go_a98ce5c/RUN.md) |
| 2026-12-07 08:14:22 | gateway | `a98ce5c` | pass | [Go gateway vet + tests with the codex-linux backend name](runs/2026-12-07_081422Z_gateway_a98ce5c/RUN.md) |
| 2026-12-07 08:14:15 | codexbox-linux | `a98ce5c` | partial | [OSV.dev scan of p2p-codexbox-linux Cargo.lock](runs/2026-12-07_081415Z_codexbox-linux_a98ce5c/RUN.md) |
| 2026-12-07 08:14:10 | codexbox-linux | `a98ce5c` | pass | [codex-linux end to end as non-root after lock updates (release helper)](runs/2026-12-07_081410Z_codexbox-linux_a98ce5c/RUN.md) |
| 2026-12-07 08:13:21 | native-web | `f21b8fc` | pass | [NB7 unit and component checks (cloud, re-run)](runs/2026-12-07_081321Z_native-web_f21b8fc/RUN.md) |
| 2026-12-07 08:13:19 | gateway | `f2dc16b` | pass | [W2 batch: full gateway suite + desktop core suite (cloud)](runs/2026-12-07_081319Z_gateway_f2dc16b/RUN.md) |
| 2026-12-07 08:13:19 | desktop | `f2dc16b` | partial | [Desktop app view: tsc, vite build, ui-smoke vs main (cloud)](runs/2026-12-07_081319Z_desktop_f2dc16b/RUN.md) |
| 2026-12-07 08:09:32 | native-web | `f4ea4a3` | fail | [NB7 unit and component checks (cloud)](runs/2026-12-07_080932Z_native-web_f4ea4a3/RUN.md) |
| 2026-12-07 08:09:12 | native-web | `f4ea4a3` | pass | [Native web tools e2e, --web unsandboxed (Linux, cloud)](runs/2026-12-07_080912Z_native-web_f4ea4a3/RUN.md) |
| 2026-12-07 08:08:57 | native-web | `f4ea4a3` | pass | [Native web tools e2e, --web brokered (Linux, cloud)](runs/2026-12-07_080857Z_native-web_f4ea4a3/RUN.md) |
| 2026-12-07 08:08:57 | codexbox-linux | `47549fc` | pass | [codex-linux backend end to end as a non-root user (release helper, Ubuntu bubblewrap 0.9.0 with the opt-in)](runs/2026-12-07_080857Z_codexbox-linux_47549fc/RUN.md) |
| 2026-12-07 08:08:52 | codexbox-linux | `47549fc` | pass | [p2p-codexbox-linux unit tests + clippy](runs/2026-12-07_080852Z_codexbox-linux_47549fc/RUN.md) |
| 2026-12-07 08:08:15 | reach-relay | `3ec5974` | pass | [reach-relay](runs/2026-12-07_080815Z_reach-relay_3ec5974/RUN.md) |
| 2026-12-07 08:04:26 | gateway-coord-federation | `f8bce26` | pass | [CWF-17 hub queues across members + full gateway suite](runs/2026-12-07_080426Z_gateway-coord-federation_f8bce26/RUN.md) |
| 2026-12-07 08:00:57 | gateway-go | `91b1e5e` | pass | [Gateway Go suite with settings-share disk persistence](runs/2026-12-07_080057Z_gateway-go_91b1e5e/RUN.md) |
| 2026-12-07 08:00:20 | gateway | `dff3320` | pass | [Go gateway vet + tests, PR 675 after main (CWF-16) merged in](runs/2026-12-07_080020Z_gateway_dff3320/RUN.md) |
| 2026-12-07 07:58:11 | node-go | `320219c` | pass | [Go node vet + tests, PR 675 after main merged in](runs/2026-12-07_075811Z_node-go_320219c/RUN.md) |
| 2026-12-07 07:56:18 | gateway-coord-file | `aa6f947` | pass | [CWF-16 coordinator queue file: restart, deleted keys, fail closed + full gateway suite](runs/2026-12-07_075618Z_gateway-coord-file_aa6f947/RUN.md) |
| 2026-12-07 07:55:32 | gateway | `320219c` | pass | [Go gateway vet + tests, PR 675 after main (671-674) merged in](runs/2026-12-07_075532Z_gateway_320219c/RUN.md) |
| 2026-12-07 07:51:00 | gateway | `774ccd0` | pass | [RS-6 PR 674 after merging main (673): go vet + full gateway module](runs/2026-12-07_075100Z_gateway_774ccd0/RUN.md) |
| 2026-12-07 07:48:46 | native-sandbox | `98a4a25` | pass | [PR 673 re-check after merging main (PRs 669-672): packs, runner wiring, desktop, setup bundle](runs/2026-12-07_074846Z_native-sandbox_98a4a25/RUN.md) |
| 2026-12-07 07:47:06 | reach-native | `782aedf` | pass | [reach-native](runs/2026-12-07_074706Z_reach-native_782aedf/RUN.md) |
| 2026-12-07 07:40:38 | node-go | `8e76f55` | pass | [Go node + gateway suites after merging main (PR 670) into PR 671](runs/2026-12-07_074038Z_node-go_8e76f55/RUN.md) |
| 2026-12-07 07:38:11 | node-go | `58e4b06` | pass | [Go node vet + tests, M9/M10 branch after main merged in](runs/2026-12-07_073811Z_node-go_58e4b06/RUN.md) |
| 2026-12-07 07:36:51 | volunteer | `88ff6f9` | pass | [ADR-039 M5 after 669 merged in: volunteer setup suites](runs/2026-12-07_073651Z_volunteer_88ff6f9/RUN.md) |
| 2026-12-07 07:36:44 | gateway | `85e3ea0` | pass | [Go gateway + Go node unit suites after merging main into PR 671](runs/2026-12-07_073644Z_gateway_85e3ea0/RUN.md) |
| 2026-12-07 07:35:56 | node-go | `88ff6f9` | pass | [ADR-039 M5 after 669 merged in: Go node vet + tests](runs/2026-12-07_073556Z_node-go_88ff6f9/RUN.md) |
| 2026-12-07 07:35:51 | directory | `88ff6f9` | pass | [ADR-039 M5 after 669 merged in: directory npm test](runs/2026-12-07_073551Z_directory_88ff6f9/RUN.md) |
| 2026-12-07 07:35:37 | gateway | `58e4b06` | pass | [Go gateway vet + tests, M9/M10 branch after main (667, 668) merged in](runs/2026-12-07_073537Z_gateway_58e4b06/RUN.md) |
| 2026-12-07 07:35:06 | gateway | `b4d3f44` | pass | [PR 669 after merging main b4d9557c: full gateway package + Go node package (cloud)](runs/2026-12-07_073506Z_gateway_b4d3f44/RUN.md) |
| 2026-12-07 07:34:12 | scripts | `285df0e` | pass | [CLI licence mirror sync check + CLI Go tests after licence fix](runs/2026-12-07_073412Z_scripts_285df0e/RUN.md) |
| 2026-12-07 07:32:11 | gateway | `23033c6` | pass | [RS-6 master owner opt-in + released verify; go vet + full gateway suite](runs/2026-12-07_073211Z_gateway_23033c6/RUN.md) |
| 2026-12-07 07:31:39 | gateway | `285df0e` | pass | [Go gateway full unit suite after licence OR/unknown fix](runs/2026-12-07_073139Z_gateway_285df0e/RUN.md) |
| 2026-12-07 07:31:35 | node-go | `df0a588` | pass | [Go node vet + tests with the NEXUS inject relay](runs/2026-12-07_073135Z_node-go_df0a588/RUN.md) |
| 2026-12-07 07:29:54 | gateway | `c4d139c` | pass | [W2 NR-10 follow-ups: foreman test runs + shard pairing; full gateway and Go node suites (cloud)](runs/2026-12-07_072954Z_gateway_c4d139c/RUN.md) |
| 2026-12-07 07:29:20 | gateway | `df0a588` | pass | [Go gateway vet + tests with M9/M10 routing setup and inject relay](runs/2026-12-07_072920Z_gateway_df0a588/RUN.md) |
| 2026-12-07 07:28:51 | native-sandbox | `ab1732a` | pass | [NB5 toolchain packs end to end on Linux: real Node.js 26.14.0 pack installed by p2psandbox and run inside linux-native](runs/2026-12-07_072851Z_native-sandbox_ab1732a/RUN.md) |
| 2026-12-07 07:28:27 | native-sandbox | `ab1732a` | fail | [NB5 toolchain packs end to end on Linux: real Node.js 26.14.0 pack installed by p2psandbox and run inside linux-native](runs/2026-12-07_072827Z_native-sandbox_ab1732a/RUN.md) |
| 2026-12-07 07:28:15 | gateway | `6770fab` | pass | [Before merge: full accounts + gateway suites on main 11455cc8 + PR 668](runs/2026-12-07_072815Z_gateway_6770fab/RUN.md) |
| 2026-12-07 07:23:03 | reach-native | `7a589f7` | pass | [Native reach after merging main (M4, P11): Go node + gateway suites, desktop builtin tests](runs/2026-12-07_072303Z_reach-native_7a589f7/RUN.md) |
| 2026-12-07 07:20:05 | scripts | `482f1e0` | pass | [API docs coverage, licence mirror sync check, setup bundle list check](runs/2026-12-07_072005Z_scripts_482f1e0/RUN.md) |
| 2026-12-07 07:19:31 | web | `482f1e0` | pass | [Web app Playwright browser suite incl. passkey sign-in with a Chromium virtual authenticator (re-run)](runs/2026-12-07_071931Z_web_482f1e0/RUN.md) |
| 2026-12-07 07:19:11 | web | `482f1e0` | invalid | [INVALID (Harness fault: PW_CHROMIUM_PATH was not set in the test's environment (the recorder's --env did not export it), so Playwright looked for a browser that is not installed and 9 browser tests ne](runs/2026-12-07_071911Z_web_482f1e0/RUN.md) |
| 2026-12-07 07:18:44 | web | `482f1e0` | pass | [Web app typecheck, lint, unit suite incl. passkeys (webauthn.ts, passkeys.ts)](runs/2026-12-07_071844Z_web_482f1e0/RUN.md) |
| 2026-12-07 07:17:15 | reach-native | `dc8f86f` | pass | [Native reach (ADR-026 phase 6): Go node + gateway suites, desktop builtin tests](runs/2026-12-07_071715Z_reach-native_dc8f86f/RUN.md) |
| 2026-12-07 07:15:38 | node-go | `482f1e0` | pass | [Go node sandbox package + Windows vet, Go client tests](runs/2026-12-07_071538Z_node-go_482f1e0/RUN.md) |
| 2026-12-07 07:15:38 | gateway | `482f1e0` | pass | [Go gateway full unit suite after gofmt (AUD-P2P-11) and routing_presets comment change](runs/2026-12-07_071538Z_gateway_482f1e0/RUN.md) |
| 2026-12-07 07:15:23 | winbox-codex | `482f1e0` | pass | [winbox-codex memguard + contract: cargo test and clippy (Linux)](runs/2026-12-07_071523Z_winbox-codex_482f1e0/RUN.md) |
| 2026-12-07 07:15:03 | volunteer | `ddb6f13` | pass | [ADR-039 M5: volunteer setup suites (incl. --also-join auto-orch)](runs/2026-12-07_071503Z_volunteer_ddb6f13/RUN.md) |
| 2026-12-07 07:14:15 | node-go | `ddb6f13` | pass | [ADR-039 M5: Go node vet + tests (DiscoverOrchestrators, --join-pick-orch, help_dev_allow_unverified)](runs/2026-12-07_071415Z_node-go_ddb6f13/RUN.md) |
| 2026-12-07 07:14:08 | gateway | `ec1c740` | pass | [Phase routing P11-5/P11-7 on main 447cd169: full gateway + Go node packages (cloud)](runs/2026-12-07_071408Z_gateway_ec1c740/RUN.md) |
| 2026-12-07 07:14:03 | directory | `ddb6f13` | pass | [ADR-039 M5: directory npm test (operator required for Dev-Orchestrators, operator_verified list)](runs/2026-12-07_071403Z_directory_ddb6f13/RUN.md) |
| 2026-12-07 07:12:25 | native-sandbox | `eb8d42f` | pass | [PR 667 re-check after merging main (PRs 665, 666): gateway flow+gateway, p2psandbox, desktop core+shell, release scripts](runs/2026-12-07_071225Z_native-sandbox_eb8d42f/RUN.md) |
| 2026-12-07 07:08:51 | native-sandbox | `c20119e` | pass | [NB5 toolchain packs: Go packs package + runner wiring (as non-root), desktop core/shell/UI checks, setup bundle](runs/2026-12-07_070851Z_native-sandbox_c20119e/RUN.md) |
| 2026-12-07 07:08:33 | gateway | `9b798aa` | pass | [PR 666 after merging main 911513e3 (M4 + NR-15): full gateway package (cloud)](runs/2026-12-07_070833Z_gateway_9b798aa/RUN.md) |
| 2026-12-07 07:05:36 | gateway | `d0a42dd` | pass | [After merging main 911513e3 (PR 665): full accounts + gateway suites](runs/2026-12-07_070536Z_gateway_d0a42dd/RUN.md) |
| 2026-12-07 07:04:12 | gateway | `2b64b14` | pass | [Phase routing P11-5/P11-7: gateway + Go node tests (cloud)](runs/2026-12-07_070412Z_gateway_2b64b14/RUN.md) |
| 2026-12-07 07:03:05 | node-go | `e5c0f28` | pass | [Go node vet + tests on 665 after NR-15 merged in](runs/2026-12-07_070305Z_node-go_e5c0f28/RUN.md) |
| 2026-12-07 07:01:46 | gateway | `52c1d7d` | pass | [After merging main: vet (linux+windows) and the fixed tests](runs/2026-12-07_070146Z_gateway_52c1d7d/RUN.md) |
| 2026-12-07 07:00:26 | gateway | `e5c0f28` | pass | [Go gateway vet + tests on 665 after NR-15 merged in](runs/2026-12-07_070026Z_gateway_e5c0f28/RUN.md) |
| 2026-12-07 06:59:36 | volunteer | `2ff602f` | pass | [Volunteer setup suites on 665 merged with main](runs/2026-12-07_065936Z_volunteer_2ff602f/RUN.md) |
| 2026-12-07 06:56:48 | desktop | `2ff602f` | pass | [Desktop core + app (tsc, node tests, Tauri) on 665 merged with main](runs/2026-12-07_065648Z_desktop_2ff602f/RUN.md) |
| 2026-12-07 06:56:33 | gateway | `a6696d6` | pass | [Go accounts + gateway suites after Windows test fixes](runs/2026-12-07_065633Z_gateway_a6696d6/RUN.md) |
| 2026-12-07 06:55:54 | node-go | `2ff602f` | pass | [Go node vet + tests on 665 merged with main](runs/2026-12-07_065554Z_node-go_2ff602f/RUN.md) |
| 2026-12-07 06:54:51 | gateway | `311338f` | pass | [NR-15 host bandwidth budget (fit_host.go) + Go node fit_host](runs/2026-12-07_065451Z_gateway_311338f/RUN.md) |
| 2026-12-07 06:53:11 | gateway | `2ff602f` | pass | [Go gateway vet + tests on 665 merged with main](runs/2026-12-07_065311Z_gateway_2ff602f/RUN.md) |
| 2026-12-07 06:53:04 | native-sandbox | `bb7164b` | pass | [Follow-up batch on main after PR 663: gateway flow+gateway, node p2psandbox, desktop core+shell, release scripts, setup](runs/2026-12-07_065304Z_native-sandbox_bb7164b/RUN.md) |
| 2026-12-07 06:51:01 | accounts | `258de49` | pass | [operate scope needs a multi-factor sign-in (passkey or password+TOTP)](runs/2026-12-07_065101Z_accounts_258de49/RUN.md) |
| 2026-12-07 06:50:50 | gateway | `cc0306c` | pass | [P11-4 + P11-8 rebased on main after PR 662](runs/2026-12-07_065050Z_gateway_cc0306c/RUN.md) |
| 2026-12-07 06:50:10 | gateway | `58665f0` | pass | [Go gateway vet + tests after Windows test fixes](runs/2026-12-07_065010Z_gateway_58665f0/RUN.md) |
| 2026-12-07 06:46:54 | gateway | `3f3740e` | pass | [Gateway package after merging main (CWF-11) into PR 662](runs/2026-12-07_064654Z_gateway_3f3740e/RUN.md) |
| 2026-12-07 06:41:32 | local-ci | `6fc0ac5` | fail | [PC local-ci test-all on PR 665 head 6fc0ac51 (fail: 2 Windows-only gateway tests from main)](runs/2026-12-07_064132Z_local-ci_6fc0ac5/RUN.md) |
| 2026-12-07 06:34:40 | coord-queues | `b2cb323` | pass | [CWF-11 coordinator queues: go vet + coord tests + full gateway package](runs/2026-12-07_063440Z_coord-queues_b2cb323/RUN.md) |
| 2026-12-07 06:26:51 | gateway | `de69a6c` | pass | [Gateway package after merging main (NR-16..18) into PR 662](runs/2026-12-07_062651Z_gateway_de69a6c/RUN.md) |
| 2026-12-07 06:18:45 | gateway | `b2cb323` | fail | [PC local-ci test-all on main b2cb323: 4 Go failures on Windows (baseline for the fix)](runs/2026-12-07_061845Z_gateway_b2cb323/RUN.md) |
| 2026-12-07 05:36:55 | gateway | `9aa43b0` | pass | [Go gateway suite with the settings-share relay](runs/2026-12-07_053655Z_gateway_9aa43b0/RUN.md) |
| 2026-12-07 05:22:44 | gateway | `54e0327` | pass | [Account scope operate + gateway operator token on adverts (NR-16, NR-18)](runs/2026-12-07_052244Z_gateway_54e0327/RUN.md) |
| 2026-12-07 05:22:39 | directory | `54e0327` | pass | [Directory operator identity, per-person caps and rate-limit switch (NR-16, NR-17)](runs/2026-12-07_052239Z_directory_54e0327/RUN.md) |
| 2026-12-07 05:01:34 | gateway | `d512f1c` | pass | [Gateway package after merging main (661, 664) into PR 662](runs/2026-12-07_050134Z_gateway_d512f1c/RUN.md) |
| 2026-12-07 05:00:11 | gateway | `4d7b434` | pass | [Master grant vector from the Private master verified by the Go gateway](runs/2026-12-07_050011Z_gateway_4d7b434/RUN.md) |
| 2026-12-07 04:51:27 | gateway | `4067a45` | pass | [NR-13 RS-2b: master-signed observe/propose scope grants (GATEWAY_MASTER_GRANTS=on), full gateway suite](runs/2026-12-07_045127Z_gateway_4067a45/RUN.md) |
| 2026-12-07 04:50:46 | desktop | `021248a` | pass | [PR 661 after merging main 4067a45c: bundle check, core cargo test, app tests + ui-smoke](runs/2026-12-07_045046Z_desktop_021248a/RUN.md) |
| 2026-12-07 04:41:56 | gateway | `47026a9` | pass | [NR-13 RS-2a: scoped admin keys admin_observe / admin_propose (GATEWAY_ADMIN_SCOPES=on), full gateway suite](runs/2026-12-07_044156Z_gateway_47026a9/RUN.md) |
| 2026-12-07 04:37:54 | project-memory | `cbc3ad1` | pass | [Project memory snapshot: sync tool security tests, check, gitleaks](runs/2026-12-07_043754Z_project-memory_cbc3ad1/RUN.md) |
| 2026-12-07 04:35:32 | gateway | `b9478a1` | pass | [NR-13 RS-2d: gateway checks and stores routing studio presets (GATEWAY_ROUTING_PROFILES=on), full gateway suite](runs/2026-12-07_043532Z_gateway_b9478a1/RUN.md) |
| 2026-12-07 04:20:11 | gateway | `fa54edc` | pass | [NR-11: is bucket-level Merkle anti-entropy worth it for member to hub/master inventories?](runs/2026-12-07_042011Z_gateway_fa54edc/RUN.md) |
| 2026-12-07 04:17:36 | gateway | `fa54edc` | pass | [NR-11: shared boards past the eighth now sync (rotating window), full gateway suite](runs/2026-12-07_041736Z_gateway_fa54edc/RUN.md) |
| 2026-12-07 04:13:41 | node-go | `4708935` | pass | [NR-15 follow-up: Go node fit card from a real nexus-fit report, plus full node suite](runs/2026-12-07_041341Z_node-go_4708935/RUN.md) |
| 2026-12-07 03:59:50 | gateway | `2c54223` | pass | [NR-15: fit-card routing (opt-in) and the fit policy in engine-replay](runs/2026-12-07_035950Z_gateway_2c54223/RUN.md) |
| 2026-12-07 03:49:24 | volunteer | `25ad5a0` | pass | [Volunteer setup scripts (ADR-039 M4)](runs/2026-12-07_034924Z_volunteer_25ad5a0/RUN.md) |
| 2026-12-07 03:49:18 | desktop | `25ad5a0` | pass | [Desktop app: tsc, node tests, Tauri fmt/clippy/tests (ADR-039 M4)](runs/2026-12-07_034918Z_desktop_25ad5a0/RUN.md) |
| 2026-12-07 03:49:03 | desktop | `25ad5a0` | pass | [Desktop core fmt, clippy, tests (ADR-039 M4)](runs/2026-12-07_034903Z_desktop_25ad5a0/RUN.md) |
| 2026-12-07 03:48:19 | gateway | `5670c1a` | pass | [NR-14: engine routing shadow mode and offline replay](runs/2026-12-07_034819Z_gateway_5670c1a/RUN.md) |
| 2026-12-07 03:48:12 | node-go | `25ad5a0` | pass | [Go node vet + tests (ADR-039 M4: join-file role, upstream states)](runs/2026-12-07_034812Z_node-go_25ad5a0/RUN.md) |
| 2026-12-07 03:41:57 | desktop | `890900b` | pass | [PR 661 after merging main cb67e5bd: setup bundle check + core cargo test](runs/2026-12-07_034157Z_desktop_890900b/RUN.md) |
| 2026-12-07 03:37:59 | gateway | `cb67e5b` | pass | [NR-11 step 3: foreman grants claim and release board tasks](runs/2026-12-07_033759Z_gateway_cb67e5b/RUN.md) |
| 2026-12-07 03:32:02 | gateway | `11f298d` | pass | [NR-11 step 2: shared CRDT task boards over the federation link](runs/2026-12-07_033202Z_gateway_11f298d/RUN.md) |
| 2026-12-07 02:55:14 | desktop | `7ef24c0` | pass | [PR 661 after merging main: desktop unit tests + ui-smoke](runs/2026-12-07_025514Z_desktop_7ef24c0/RUN.md) |
| 2026-12-07 00:39:03 | local-ci | `8eb89d2` | pass | [PC local-ci on PR 664 after merging main: 4/4 pass](runs/2026-12-07_003903Z_local-ci_8eb89d2/RUN.md) |
| 2026-12-06 23:51:52 | node-go | `eaeeed3` | pass | [Go node tests after merging main into PR 664](runs/2026-12-06_235152Z_node-go_eaeeed3/RUN.md) |
| 2026-12-06 23:49:17 | gateway | `eaeeed3` | pass | [Gateway Go tests after merging main into PR 664](runs/2026-12-06_234917Z_gateway_eaeeed3/RUN.md) |
| 2026-12-06 23:04:46 | local-ci | `f2f2917` | pass | [PC local-ci re-run on PR 664 (M3b-M3d): test-all pass](runs/2026-12-06_230446Z_local-ci_f2f2917/RUN.md) |
| 2026-12-06 21:19:07 | desktop | `c0456b6` | pass | [Desktop ui-smoke rerun on main after the smoke fix, with the per-project licence store](runs/2026-12-06_211907Z_desktop_c0456b6/RUN.md) |
| 2026-12-06 21:17:04 | local-ci | `f2f2917` | fail | [PC local-ci on PR 664 (M3b-M3d): test-all timing failures under load](runs/2026-12-06_211704Z_local-ci_f2f2917/RUN.md) |
| 2026-12-06 21:16:32 | desktop | `595b27d` | pass | [Desktop ui-smoke brought up to date with the bundled setup files and ADR-037 P1 defaults](runs/2026-12-06_211632Z_desktop_595b27d/RUN.md) |
| 2026-12-06 20:45:24 | desktop | `749f675` | fail | [Desktop ui-smoke: fails at its first test, same with and without the licence-store change](runs/2026-12-06_204524Z_desktop_749f675/RUN.md) |
| 2026-12-06 20:45:08 | licence | `749f675` | pass | [Desktop licence panel in headless Chromium: per-project store (13 checks)](runs/2026-12-06_204508Z_licence_749f675/RUN.md) |
| 2026-12-06 20:45:05 | licence | `749f675` | pass | [Desktop per-project licence store: node --test (38) + tsc + vite build](runs/2026-12-06_204505Z_licence_749f675/RUN.md) |
| 2026-12-06 20:30:25 | licence | `400846d` | pass | [LIC-7b: gateway licence attestations + full gateway Go suite (race on the new tests)](runs/2026-12-06_203025Z_licence_400846d/RUN.md) |
| 2026-12-06 20:20:11 | licence | `a640061` | pass | [LIC-10b node: licence pool check, readiness, pass-through to NEXUS proxy, full node Go suite](runs/2026-12-06_202011Z_licence_a640061/RUN.md) |
| 2026-12-06 20:18:39 | gateway | `c9c23a1` | pass | [P11-4 until-solved-index and P11-8 solved-run bonus](runs/2026-12-06_201839Z_gateway_c9c23a1/RUN.md) |
| 2026-12-06 20:17:46 | desktop | `ab1f199` | pass | [Tauri shell cargo check + clippy](runs/2026-12-06_201746Z_desktop_ab1f199/RUN.md) |
| 2026-12-06 20:17:42 | release | `ab1f199` | pass | [native_bin.py and release_app.py tests](runs/2026-12-06_201742Z_release_ab1f199/RUN.md) |
| 2026-12-06 20:17:37 | desktop | `ab1f199` | pass | [Desktop core builtin tests incl. install_bundled](runs/2026-12-06_201737Z_desktop_ab1f199/RUN.md) |
| 2026-12-06 20:15:31 | gateway | `ab1f199` | pass | [Go gateway full suite with linux.backends](runs/2026-12-06_201531Z_gateway_ab1f199/RUN.md) |
| 2026-12-06 20:12:17 | gateway | `b172e9c` | pass | [NR-10 part 2: foreman goal, project copy and report, full gateway suite and go vet](runs/2026-12-06_201217Z_gateway_b172e9c/RUN.md) |
| 2026-12-06 20:11:22 | node-go | `b172e9c` | pass | [NR-10 part 2: Go node foreman loop, full node suite and go vet](runs/2026-12-06_201122Z_node-go_b172e9c/RUN.md) |
| 2026-12-06 20:10:07 | gateway | `9001357` | pass | [Gateway package after merging main (M3a) into PR 662](runs/2026-12-06_201007Z_gateway_9001357/RUN.md) |
| 2026-12-06 15:09:04 | local-ci | `35bd220` | pass | [PC local-ci on PR 663: 4/4 checks pass](runs/2026-12-06_150904Z_local-ci_35bd220/RUN.md) |
| 2026-12-06 14:58:43 | gateway | `4272f38` | pass | [PC local-ci 4/4 on PR 662 (agent-run affinity, heaviness fix)](runs/2026-12-06_145843Z_gateway_4272f38/RUN.md) |
| 2026-12-06 13:54:19 | desktop | `6cde799` | pass | [setup-bundle.list is current after the native sandbox files](runs/2026-12-06_135419Z_desktop_6cde799/RUN.md) |
| 2026-12-06 13:05:00 | nativebox | `f193298` | fail | [Which programs start inside windows-mxc with Win32k disabled (MXC default UI policy)](runs/2026-12-06_130500Z_nativebox_f193298/RUN.md) |
| 2026-12-06 13:01:55 | nativebox | `edf8354` | pass | [Programs start inside windows-mxc with Win32k allowed](runs/2026-12-06_130155Z_nativebox_edf8354/RUN.md) |
| 2026-12-06 13:01:07 | native-sandbox | `edf8354` | pass | [Built-in native sandbox e2e on the Windows PC (windows-mxc): 10/10](runs/2026-12-06_130107Z_native-sandbox_edf8354/RUN.md) |
| 2026-12-06 12:58:00 | native-sandbox | `f193298` | fail | [Built-in native sandbox e2e on the Windows PC (windows-mxc), second run](runs/2026-12-06_125800Z_native-sandbox_f193298/RUN.md) |
| 2026-12-06 12:54:10 | native-sandbox | `9a7d2ea` | fail | [Built-in native sandbox e2e on the Windows PC (windows-mxc), first run](runs/2026-12-06_125410Z_native-sandbox_9a7d2ea/RUN.md) |
| 2026-12-06 12:49:21 | gateway | `f082615` | pass | [Gateway flow + gateway packages with linux-native / windows-mxc backends](runs/2026-12-06_124921Z_gateway_f082615/RUN.md) |
| 2026-12-06 12:49:06 | node-go | `f082615` | pass | [Go sandbox package + p2psandbox tests through p2p-nativebox (non-root)](runs/2026-12-06_124906Z_node-go_f082615/RUN.md) |
| 2026-12-06 12:49:06 | nativebox | `f082615` | pass | [p2p-nativebox Rust unit tests on Linux](runs/2026-12-06_124906Z_nativebox_f082615/RUN.md) |
| 2026-12-06 12:48:52 | native-sandbox | `f082615` | pass | [Built-in native sandbox e2e on Linux: gateway + Go node + p2psandbox linux-native](runs/2026-12-06_124852Z_native-sandbox_f082615/RUN.md) |
| 2026-12-06 12:48:37 | native-sandbox | `f082615` | invalid | [INVALID (Harness error: the su wrapper passed --helper to su itself, so the check never started (exit 1 from su). Re-run in the next folder.): Built-in native sandbox e2e on Linux: gateway + Go node +](runs/2026-12-06_124837Z_native-sandbox_f082615/RUN.md) |
| 2026-12-06 12:34:16 | nativebox | `ab7ec5b` | pass | [NB3 on the Windows PC: p2p-nativebox windows-mxc tests, Go MXC confinement tests, runner --check](runs/2026-12-06_123416Z_nativebox_ab7ec5b/RUN.md) |
| 2026-12-06 12:27:02 | nativebox | `f082615` | pass | [NB0 spike: Microsoft MXC ProcessContainer (mxc-sdk 1.2.0) confinement on the Windows PC](runs/2026-12-06_122702Z_nativebox_f082615/RUN.md) |
| 2026-12-06 11:43:46 | desktop | `304fc6c` | pass | [PC click-through: hardware gating and Show anyway (PR 661)](runs/2026-12-06_114346Z_desktop_304fc6c/RUN.md) |
| 2026-12-06 11:31:56 | local-ci | `58215d0` | pass | [PC local-ci test-all re-run on PR 660 (M3a): pass](runs/2026-12-06_113156Z_local-ci_58215d0/RUN.md) |
| 2026-12-06 11:24:15 | gateway | `1d4cc42` | pass | [Go gateway package after P11-1/P11-2 (run affinity, long-context heaviness)](runs/2026-12-06_112415Z_gateway_1d4cc42/RUN.md) |
| 2026-12-06 11:16:28 | desktop | `010dcc5` | pass | [Hardware probe script on the Windows PC](runs/2026-12-06_111628Z_desktop_010dcc5/RUN.md) |
| 2026-12-06 11:13:51 | desktop | `ef0e716` | pass | [Hardware gating of setup options (cloud)](runs/2026-12-06_111351Z_desktop_ef0e716/RUN.md) |
| 2026-12-06 11:01:09 | local-ci | `58215d0` | fail | [PC local-ci on PR 660 (M3a): test-all timed out under load](runs/2026-12-06_110109Z_local-ci_58215d0/RUN.md) |
| 2026-12-06 10:54:18 | gateway | `c7e28cd` | pass | [Go gateway vet + tests with node-reported sizes (ADR-039 M3b-M3d)](runs/2026-12-06_105418Z_gateway_c7e28cd/RUN.md) |
| 2026-12-06 10:53:32 | node-go | `c7e28cd` | pass | [Go node vet + tests with self-measured model class (ADR-039 M3)](runs/2026-12-06_105332Z_node-go_c7e28cd/RUN.md) |
| 2026-12-06 10:39:54 | gateway | `37132f6` | pass | [Go gateway vet + tests with Dev-Orchestrator slots (ADR-039 M3b-M3d)](runs/2026-12-06_103954Z_gateway_37132f6/RUN.md) |
| 2026-12-06 09:18:10 | local-ci | `c0d2a9c` | pass | [PC local-ci on PR 659 (M2) head c0d2a9cb](runs/2026-12-06_091810Z_local-ci_c0d2a9c/RUN.md) |
| 2026-12-06 09:15:24 | gateway | `05ee391` | pass | [Go gateway tests after ADR-039 M3a Dev-Orchestrator mode](runs/2026-12-06_091524Z_gateway_05ee391/RUN.md) |
| 2026-12-06 06:49:06 | desktop | `80466e6` | pass | [Desktop core options_list after teaching it 'not' requires rules](runs/2026-12-06_064906Z_desktop_80466e6/RUN.md) |
| 2026-12-06 05:29:55 | gateway | `0919e88` | pass | [Go gateway tests after ADR-039 M2 upstream load](runs/2026-12-06_052955Z_gateway_0919e88/RUN.md) |
| 2026-12-05 20:25:36 | licence | `bc5e0b1` | pass | [Desktop node tests + tsc after LIC-11](runs/2026-12-05_202536Z_licence_bc5e0b1/RUN.md) |
| 2026-12-05 20:25:33 | licence | `bc5e0b1` | pass | [Web tsc after LIC-11](runs/2026-12-05_202533Z_licence_bc5e0b1/RUN.md) |
| 2026-12-05 20:25:13 | licence | `bc5e0b1` | pass | [Web vitest after LIC-11 mirror](runs/2026-12-05_202513Z_licence_bc5e0b1/RUN.md) |
| 2026-12-05 20:22:48 | licence | `bc5e0b1` | pass | [Gateway licence + gateway packages after the schema fix](runs/2026-12-05_202248Z_licence_bc5e0b1/RUN.md) |
| 2026-12-05 20:22:17 | licence | `2c6ec26` | pass | [Licence mirror + fingerprint sync-check after LIC-11](runs/2026-12-05_202217Z_licence_2c6ec26/RUN.md) |
| 2026-12-05 20:22:15 | licence | `2c6ec26` | pass | [CLI tests after LIC-11 mirror](runs/2026-12-05_202215Z_licence_2c6ec26/RUN.md) |
| 2026-12-05 20:21:23 | licence | `2c6ec26` | pass | [Node tests after LIC-7 licence_hint and LIC-10 pool refusal](runs/2026-12-05_202123Z_licence_2c6ec26/RUN.md) |
| 2026-12-05 20:18:48 | licence | `2c6ec26` | fail | [Gateway licence + gateway packages after LIC-7/LIC-10/LIC-11](runs/2026-12-05_201848Z_licence_2c6ec26/RUN.md) |
| 2026-12-05 20:17:34 | local-ci | `d70c848` | invalid | [PC local-ci on PR 656 head d70c848f (all failures are timeouts)](runs/2026-12-05_201734Z_local-ci_d70c848/RUN.md) |
| 2026-12-05 20:04:00 | gateway | `717cc2f` | pass | [NR-10 part 1: foreman run grants, full gateway suite and go vet](runs/2026-12-05_200400Z_gateway_717cc2f/RUN.md) |
| 2026-12-05 19:59:23 | node-cpp | `50c0b20` | invalid | [INVALID (The C++ build never compiled: the cloud container's network policy answers 403 for the pinned nlohmann/json source archive on github.com (CMake FetchContent). It says nothing about the code;](runs/2026-12-05_195923Z_node-cpp_50c0b20/RUN.md) |
| 2026-12-05 19:59:01 | node-rust | `50c0b20` | pass | [NR-9: Rust node advertises engines](runs/2026-12-05_195901Z_node-rust_50c0b20/RUN.md) |
| 2026-12-05 19:58:39 | node-ts | `50c0b20` | pass | [NR-9: TypeScript node advertises engines](runs/2026-12-05_195839Z_node-ts_50c0b20/RUN.md) |
| 2026-12-05 19:58:09 | node-python | `50c0b20` | pass | [NR-9: Python node advertises engines](runs/2026-12-05_195809Z_node-python_50c0b20/RUN.md) |
| 2026-12-05 19:53:24 | gateway | `35ec616` | pass | [NR-11 wiring step 1: federation inventory digests, full gateway suite and go vet](runs/2026-12-05_195324Z_gateway_35ec616/RUN.md) |
| 2026-12-05 19:14:03 | pr658-merge | `8f9727a` | pass | [PR 658 squashed onto main 8f9727a8 without the private mirror: Go node+gateway, directory, scripts, repo checks](runs/2026-12-05_191403Z_pr658-merge_8f9727a/RUN.md) |
| 2026-12-05 18:56:44 | pr656-merge | `58247b2` | pass | [PR 656 after merging main 98f2c75b: Go node vet+tests, script tests, config parse](runs/2026-12-05_185644Z_pr656-merge_58247b2/RUN.md) |
| 2026-12-05 18:52:31 | deps-bump | `3c8a238` | pass | [Dependabot PRs 650-652 merged onto main ab8b4063: pins, hashes, QUIC tests, pip-audit](runs/2026-12-05_185231Z_deps-bump_3c8a238/RUN.md) |
| 2026-12-05 18:26:36 | local-ci | `93257f2` | fail | [PC local-ci desktop on PR 656 head 93257f2c](runs/2026-12-05_182636Z_local-ci_93257f2/RUN.md) |
| 2026-12-05 15:24:41 | security-scan | `3a59857` | partial | [RS-5 full-history secret scan of public P2P-AI and P2P-AI-IDE](runs/2026-12-05_152441Z_security-scan_3a59857/RUN.md) |
| 2026-12-05 15:06:47 | node-python | `ee83d37` | pass | [pip-audit of pinned Python node requirements (AUD-P2P-09)](runs/2026-12-05_150647Z_node-python_ee83d37/RUN.md) |
| 2026-12-05 15:05:52 | gateway-core | `ee83d37` | pass | [gateway-core LRU rate limiter (AUD-P2P-13)](runs/2026-12-05_150552Z_gateway-core_ee83d37/RUN.md) |
| 2026-12-05 14:53:08 | gateway | `267c79b` | pass | [NR-6 part 2: tools pairing by shard + federation shard adverts, full gateway suite and go vet](runs/2026-12-05_145308Z_gateway_267c79b/RUN.md) |
| 2026-12-05 14:51:59 | directory | `f9cf0c5` | pass | [Directory limiter LRU eviction (AUD-P2P-12 / AUD-PRV-01)](runs/2026-12-05_145159Z_directory_f9cf0c5/RUN.md) |
| 2026-12-05 14:46:56 | roadmap | `ab83b28` | pass | [Universal roadmap census tests and --check](runs/2026-12-05_144656Z_roadmap_ab83b28/RUN.md) |
| 2026-12-05 14:40:10 | gateway | `5086c2c` | pass | [Gateway go vet + full suite after NR-6 run shard stickiness](runs/2026-12-05_144010Z_gateway_5086c2c/RUN.md) |
| 2026-12-05 14:35:16 | licence | `4b17855` | pass | [LIC-8 licence mirror + fingerprint sync-check tests](runs/2026-12-05_143516Z_licence_4b17855-2/RUN.md) |
| 2026-12-05 14:35:16 | licence | `4b17855` | pass | [LIC-8 desktop: typecheck](runs/2026-12-05_143516Z_licence_4b17855/RUN.md) |
| 2026-12-05 14:35:15 | licence | `4b17855` | pass | [LIC-8 desktop: node --test incl. licence-detect](runs/2026-12-05_143515Z_licence_4b17855/RUN.md) |
| 2026-12-05 14:35:10 | licence | `4b17855` | pass | [LIC-8/LIC-9 web: eslint](runs/2026-12-05_143510Z_licence_4b17855/RUN.md) |
| 2026-12-05 14:35:08 | licence | `4b17855` | pass | [LIC-8/LIC-9 web: typecheck](runs/2026-12-05_143508Z_licence_4b17855/RUN.md) |
| 2026-12-05 14:34:53 | gateway | `3f67e96` | pass | [Gateway go vet + full suite after the route.climbed event fix (NR-5)](runs/2026-12-05_143453Z_gateway_3f67e96/RUN.md) |
| 2026-12-05 14:34:50 | licence | `4b17855` | pass | [LIC-8/LIC-9 web: vitest full suite](runs/2026-12-05_143450Z_licence_4b17855/RUN.md) |
| 2026-12-05 14:34:48 | licence | `4b17855` | pass | [LIC-8 CLI: p2pai Go tests incl. --licence-from-project](runs/2026-12-05_143448Z_licence_4b17855/RUN.md) |
| 2026-12-05 14:32:07 | gateway | `f9408e9` | fail | [Gateway suite + go vet after NR-5 (until-solved / ladder-bounce on agent runs)](runs/2026-12-05_143207Z_gateway_f9408e9/RUN.md) |
| 2026-12-05 14:31:30 | security-scan | `7521cce` | partial | [Full dependency, secret and hidden-character scan (security audit 2026-12-05)](runs/2026-12-05_143130Z_security-scan_7521cce/RUN.md) |
| 2026-12-05 14:30:49 | security-audit | `7521cce` | pass | [Tests for the 2026-12-05 security audit fixes](runs/2026-12-05_143049Z_security-audit_7521cce/RUN.md) |
| 2026-12-05 14:29:01 | gateway | `7a50405` | pass | [syncfabric package tests (NR-11): HLC, CRDT convergence fuzz, Merkle diff, signed envelopes](runs/2026-12-05_142901Z_gateway_7a50405/RUN.md) |
| 2026-12-05 14:24:38 | gateway | `37f62c3` | pass | [govulncheck symbol scan of the gateway module after NR-1..NR-4](runs/2026-12-05_142438Z_gateway_37f62c3/RUN.md) |
| 2026-12-05 14:23:55 | node-go | `37f62c3` | pass | [Go node full suite with the engines capability list (NR-1)](runs/2026-12-05_142355Z_node-go_37f62c3/RUN.md) |
| 2026-12-05 14:21:22 | gateway | `37f62c3` | pass | [Gateway Go module full suite with NR-1..NR-4 (engine lanes, engine routing, routes, auto clusters)](runs/2026-12-05_142122Z_gateway_37f62c3/RUN.md) |
| 2026-12-05 13:54:02 | desktop | `52e0b53` | pass | [Tauri shell cargo fmt check after reformatting main.rs import](runs/2026-12-05_135402Z_desktop_52e0b53/RUN.md) |
| 2026-12-05 13:52:06 | local-ci | `8c27026` | fail | [PC local-ci test-all on PR 656 head 8c270260](runs/2026-12-05_135206Z_local-ci_8c27026/RUN.md) |
| 2026-12-05 13:51:50 | web | `8c27026` | pass | [Web typecheck + lint after licence-panel apostrophe fix](runs/2026-12-05_135150Z_web_8c27026/RUN.md) |
| 2026-12-05 12:06:48 | node-go | `1b65b52` | pass | [PR 656 merged with main: Go node module, volunteer setup and entrypoint tests](runs/2026-12-05_120648Z_node-go_1b65b52/RUN.md) |
| 2026-12-04 03:29:53 | license-policy | `3a0bcdd` | pass | [license_policy reference rules: restriction bits, project policy, multi-stage jobs, SPDX parser, detection (Pass 10, ADR](runs/2026-12-04_032953Z_license-policy_3a0bcdd/RUN.md) |
| 2026-12-04 01:07:23 | capacity-model | `fea64e6` | pass | [capacity_model sections 18-23 (agent Amdahl, KV migration, queueing, sketches, energy, Hedge)](runs/2026-12-04_010723Z_capacity-model_fea64e6/RUN.md) |
| 2026-12-04 01:05:11 | gateway-go | `fea64e6` | pass | [Go gateway full suite after Pass 9 (64 KiB node event body floor)](runs/2026-12-04_010511Z_gateway-go_fea64e6/RUN.md) |
| 2026-12-04 01:04:15 | node-go | `fea64e6` | pass | [Go node full suite after Pass 9 (A1 per-job sender, A9 cancel reaches prefill)](runs/2026-12-04_010415Z_node-go_fea64e6/RUN.md) |
| 2026-12-04 00:25:43 | entrypoint | `3ec25b6` | pass | [Node entrypoint tests incl. P2P_NODE_NEXUS_MAX_TOKENS](runs/2026-12-04_002543Z_entrypoint_3ec25b6/RUN.md) |
| 2026-12-04 00:25:29 | nexus-contract | `87674d6` | pass | [NEXUS profile contract checker: unit tests and two-sided check against nexus-engine a8fd0d7](runs/2026-12-04_002529Z_nexus-contract_87674d6/RUN.md) |
| 2026-12-04 00:22:49 | gateway-go | `87674d6` | pass | [Go gateway full suite after Pass 8 (tool-safe routing, token ledger)](runs/2026-12-04_002249Z_gateway-go_87674d6/RUN.md) |
| 2026-12-04 00:21:49 | node-go | `87674d6` | pass | [Go node full suite after Pass 8 (NEXUS limits, ledger, freshness)](runs/2026-12-04_002149Z_node-go_87674d6/RUN.md) |
| 2026-12-03 23:30:18 | docs | `df710fd` | pass | [capacity_model section 17 (ladder Markov chains) unit tests](runs/2026-12-03_233018Z_docs_df710fd/RUN.md) |
| 2026-12-03 23:30:11 | directory | `df710fd` | pass | [Directory: P7-S1 trusted-proxy client address, P7-S3 rendezvous budget and IPv6 /64](runs/2026-12-03_233011Z_directory_df710fd/RUN.md) |
| 2026-12-03 22:57:01 | docs | `d48eb1e` | pass | [Pass 6 capacity model tests (stream, kvfmt, tensor, prefix)](runs/2026-12-03_225701Z_docs_d48eb1e/RUN.md) |
| 2026-12-03 22:28:09 | docs | `ddb6783` | pass | [capacity_model.py unit tests and calculations.md currency (Pass 5 brainstorm)](runs/2026-12-03_222809Z_docs_ddb6783/RUN.md) |
| 2026-12-03 09:25:09 | site | `960f50e` | pass | [site](runs/2026-12-03_092509Z_site_960f50e/RUN.md) |
| 2026-12-03 09:22:40 | nexus-tool-savings | `960f50e` | pass | [nexus-tool-savings](runs/2026-12-03_092240Z_nexus-tool-savings_960f50e/RUN.md) |
| 2026-12-03 09:22:39 | node-go | `960f50e` | pass | [node-go](runs/2026-12-03_092239Z_node-go_960f50e/RUN.md) |
| 2026-12-03 09:18:54 | gateway-go | `960f50e` | pass | [gateway-go](runs/2026-12-03_091854Z_gateway-go_960f50e/RUN.md) |
| 2026-12-03 03:00:51 | site | `38466eb` | pass | [P2P-AI site build and link/privacy check after Pass 3 M# reconciliation (2026-12-02)](runs/2026-12-03_030051Z_site_38466eb/RUN.md) |
| 2026-12-02 20:46:06 | node-go | `38466eb` | fail | [Go node full internal unit test suite (Windows pc, 2026-12-02)](runs/2026-12-02_204606Z_node-go_38466eb/RUN.md) |
| 2026-12-02 20:41:38 | gateway | `38466eb` | pass | [Go gateway full internal unit test suite (Windows pc, 2026-12-02)](runs/2026-12-02_204138Z_gateway_38466eb/RUN.md) |
| 2026-12-02 07:56:32 | node-go | `b802deb` | pass | [Go node: fixed upstreams_file and reselect tests, full module](runs/2026-12-02_075632Z_node-go_b802deb/RUN.md) |
| 2026-12-02 03:34:36 | node-go | `3452118` | pass | [Go node full suite after merging main (ADR-039 M1b) into the E3 branch](runs/2026-12-02_033436Z_node-go_3452118/RUN.md) |
| 2026-12-02 02:19:11 | local-ci | `9f2d0ee` | pass | [PR 654 PC local-ci: test-all re-run passes](runs/2026-12-02_021911Z_local-ci_9f2d0ee/RUN.md) |
| 2026-12-02 01:39:04 | local-ci | `9f2d0ee` | fail | [PR 654 PC local-ci: 3 of 4 (gcc internal compiler error in untouched zstd C code)](runs/2026-12-02_013904Z_local-ci_9f2d0ee/RUN.md) |
| 2026-12-02 01:09:02 | volunteer | `f0550e1` | pass | [Compose renders a setup.sh --also-join stack (ADR-039 M1c)](runs/2026-12-02_010902Z_volunteer_f0550e1/RUN.md) |
| 2026-12-02 01:08:31 | volunteer | `f0550e1` | pass | [Volunteer setup --also-join, entrypoint upstream settings, options list (ADR-039 M1c)](runs/2026-12-02_010831Z_volunteer_f0550e1/RUN.md) |
| 2026-12-02 01:07:20 | node-go | `f0550e1` | pass | [Go node: join-file check, upstreams_file, full module tests (ADR-039 M1c)](runs/2026-12-02_010720Z_node-go_f0550e1/RUN.md) |
| 2026-12-02 00:59:58 | gateway-go | `1220d1a` | pass | [Go gateway full suite with the Nexus parity pass list (ADR-038 E3)](runs/2026-12-02_005958Z_gateway-go_1220d1a/RUN.md) |
| 2026-12-02 00:55:59 | node-go | `7e8a570` | pass | [Go node full suite with the Nexus parity pass list reader (ADR-038 E3)](runs/2026-12-02_005559Z_node-go_7e8a570/RUN.md) |
| 2026-12-02 00:55:49 | nexus-parity-script | `7e8a570` | pass | [nexus_parity_gate.py unit tests (fake engines, pass list rules)](runs/2026-12-02_005549Z_nexus-parity-script_7e8a570/RUN.md) |
| 2026-12-02 00:52:34 | node-go | `75c3a9e` | pass | [ADR-039 M1b full Go node module + vet](runs/2026-12-02_005234Z_node-go_75c3a9e/RUN.md) |
| 2026-12-02 00:52:32 | node-go | `75c3a9e` | pass | [ADR-039 M1b upstream session + scheduler tests (race, x3)](runs/2026-12-02_005232Z_node-go_75c3a9e/RUN.md) |
| 2026-12-02 00:14:30 | local-ci | `0ffec26` | pass | [PC local-ci PR 653 (M1a): test-all re-run pass](runs/2026-12-02_001430Z_local-ci_0ffec26/RUN.md) |
| 2026-12-02 00:09:04 | local-ci | `0ffec26` | fail | [PC local-ci PR 653 (M1a): 3/4, test-all hit go vet toolchain panic](runs/2026-12-02_000904Z_local-ci_0ffec26/RUN.md) |
| 2026-12-02 00:00:05 | node-go | `4a9ddce` | pass | [ADR-039 M1a full Go node suite + vet](runs/2026-12-02_000005Z_node-go_4a9ddce/RUN.md) |
| 2026-12-02 00:00:01 | node-go | `4a9ddce` | pass | [ADR-039 M1a scheduler tests (race, x3)](runs/2026-12-02_000001Z_node-go_4a9ddce/RUN.md) |
| 2026-12-01 15:24:05 | local-ci | `08dd58a` | pass | [PC local-ci for PR 649 (ADR-039 M0) at 08dd58ad](runs/2026-12-01_152405Z_local-ci_08dd58a/RUN.md) |
| 2026-12-01 15:01:51 | node-go | `c3f9a12` | pass | [PC: TestJobLimitsHold x60 with the live-children probe fix](runs/2026-12-01_150151Z_node-go_c3f9a12/RUN.md) |
| 2026-12-01 14:54:04 | local-ci | `5723a50` | fail | [PC local-ci on PR 649 head 5723a50c](runs/2026-12-01_145404Z_local-ci_5723a50/RUN.md) |
| 2026-12-01 14:45:15 | gateway | `9916eb1` | pass | [Go gateway full suite after TestWorkspaceSyncNodeRestart fix](runs/2026-12-01_144515Z_gateway_9916eb1/RUN.md) |
| 2026-12-01 11:36:05 | local-ci | `ee396db` | fail | [PC local-ci on PR 649 head ee396db5](runs/2026-12-01_113605Z_local-ci_ee396db/RUN.md) |
| 2026-12-01 08:31:53 | node-go | `ec1fbbb` | pass | [Go node full suite at 649 merge head](runs/2026-12-01_083153Z_node-go_ec1fbbb/RUN.md) |
| 2026-12-01 08:29:09 | gateway | `ec1fbbb` | pass | [Go gateway full suite at 649 merge head](runs/2026-12-01_082909Z_gateway_ec1fbbb/RUN.md) |
| 2026-12-01 08:28:27 | protocol | `ec1fbbb` | pass | [decentralized protocol + gateway + directory at 649 merge head](runs/2026-12-01_082827Z_protocol_ec1fbbb/RUN.md) |
| 2026-12-01 07:12:37 | desktop-core | `3946d1b` | pass | [E1b desktop core tests (options.json with the nexus option, bundled setup list)](runs/2026-12-01_071237Z_desktop-core_3946d1b/RUN.md) |
| 2026-12-01 07:11:58 | volunteer-setup | `3946d1b` | pass | [E1b volunteer setup tests incl. --nexus](runs/2026-12-01_071158Z_volunteer-setup_3946d1b/RUN.md) |
| 2026-12-01 07:11:48 | nexus-live | `3946d1b` | pass | [E1b Go node against a real nexus-proxy (P2P-AI profile, mock upstream)](runs/2026-12-01_071148Z_nexus-live_3946d1b/RUN.md) |
| 2026-12-01 07:07:21 | node-compat | `ba4a8cc` | pass | [Deprecated node parsers (TS, Python, Rust discovery) after ADR-039 M0](runs/2026-12-01_070721Z_node-compat_ba4a8cc/RUN.md) |
| 2026-12-01 07:06:36 | node-go | `ba4a8cc` | pass | [Go node full suite after ADR-039 M0](runs/2026-12-01_070636Z_node-go_ba4a8cc/RUN.md) |
| 2026-12-01 07:04:18 | gateway | `ba4a8cc` | pass | [Go gateway full suite after ADR-039 M0](runs/2026-12-01_070418Z_gateway_ba4a8cc/RUN.md) |
| 2026-12-01 07:04:15 | entrypoint | `04ba90c` | pass | [E1a node entrypoint tests incl. ModelEngine](runs/2026-12-01_070415Z_entrypoint_04ba90c/RUN.md) |
| 2026-12-01 07:03:35 | protocol | `ba4a8cc` | pass | [decentralized protocol + gateway + directory tests after ADR-039 M0 advert fields](runs/2026-12-01_070335Z_protocol_ba4a8cc/RUN.md) |
| 2026-12-01 07:02:09 | gateway-go | `04ba90c` | pass | [E1a Go gateway suite incl. model_engine parsing](runs/2026-12-01_070209Z_gateway-go_04ba90c/RUN.md) |
| 2026-12-01 07:01:17 | node-go | `04ba90c` | pass | [E1a Go node suite incl. Nexus model engine](runs/2026-12-01_070117Z_node-go_04ba90c/RUN.md) |
| 2026-12-01 04:45:36 | p4-pc-manual-rerun | `217e48f` | invalid | [INVALID: manual test-all re-runs on 217e48f2 and main 5a129d54 with a wrong PATH](runs/2026-12-01_044536Z_p4-pc-manual-rerun_217e48f/RUN.md) |
| 2026-12-01 04:45:34 | p4-pc-local-ci | `217e48f` | pass | [PC local-ci on PR 644 head: 4 of 4 (test-all after a clean re-run)](runs/2026-12-01_044534Z_p4-pc-local-ci_217e48f/RUN.md) |
| 2026-12-01 03:32:14 | p4-rust-fix | `bf0df04` | pass | [Rust node compiles again after the P4 compat edit](runs/2026-12-01_033214Z_p4-rust-fix_bf0df04/RUN.md) |
| 2026-12-01 03:31:46 | p4-pc-local-ci | `58206b7` | fail | [PC local-ci test-all on PR 644: Rust node failed to compile](runs/2026-12-01_033146Z_p4-pc-local-ci_58206b7/RUN.md) |
| 2026-12-01 03:10:11 | p4-cloud | `69a4244` | pass | [ADR-037 P4 auto-join and public-network switch: cloud unit checks](runs/2026-12-01_031011Z_p4-cloud_69a4244/RUN.md) |
| 2026-12-01 02:10:05 | p3-pc-local-ci | `2d462eb` | pass | [local-ci on the owner's PC for PR 643 head 2d462eba: 4/4](runs/2026-12-01_021005Z_p3-pc-local-ci_2d462eb/RUN.md) |
| 2026-12-01 02:00:00 | p3-pc-go-suites | `8afc66f` | partial | [Go node and gateway suites on the PC (Windows) at 8afc66f6](runs/2026-12-01_020000Z_p3-pc-go-suites_8afc66f/RUN.md) |
| 2026-12-01 01:45:14 | p3-pc-local-ci | `11562a9` | invalid | [local-ci desktop check on 11562a9b: rustc crash](runs/2026-12-01_014514Z_p3-pc-local-ci_11562a9/RUN.md) |
| 2026-12-01 01:45:08 | node-go-windows-fix | `162a513` | pass | [Go node suite after the Windows key-mode test fix](runs/2026-12-01_014508Z_node-go-windows-fix_162a513/RUN.md) |
| 2026-12-01 01:44:23 | p3-pc-local-ci | `11562a9` | fail | [local-ci on the owner's PC for PR 643 head 11562a9b](runs/2026-12-01_014423Z_p3-pc-local-ci_11562a9/RUN.md) |
| 2026-12-01 01:29:28 | p3b-windows-fix | `9781b68` | pass | [Go gateway suite after the Windows socket-path fix](runs/2026-12-01_012928Z_p3b-windows-fix_9781b68/RUN.md) |
| 2026-12-01 01:27:35 | p3-pc-local-ci | `f0f7d1b` | fail | [local-ci on the owner's PC for PR 643 head f0f7d1bc](runs/2026-12-01_012735Z_p3-pc-local-ci_f0f7d1b/RUN.md) |
| 2026-12-01 01:08:39 | desktop-options-fix | `573b6ea` | pass | [Desktop model/view tests after moving node-role to the models group](runs/2026-12-01_010839Z_desktop-options-fix_573b6ea/RUN.md) |
| 2026-12-01 01:05:03 | p3b-pc-stack | `b568d43` | pass | [Built-in gateway sandbox on the PC, pass 3: 10/10](runs/2026-12-01_010503Z_p3b-pc-stack_b568d43/RUN.md) |
| 2026-12-01 01:04:31 | p3-pc-local-ci | `ee7b6ca` | fail | [local-ci on the owner's PC for PR 643 head ee7b6ca0](runs/2026-12-01_010431Z_p3-pc-local-ci_ee7b6ca/RUN.md) |
| 2026-12-01 01:04:18 | p3b-pc-stack | `b568d43` | invalid | [Built-in gateway sandbox on the PC, pass 2 (harness bug)](runs/2026-12-01_010418Z_p3b-pc-stack_b568d43/RUN.md) |
| 2026-12-01 00:58:12 | p3b-pc-stack | `b568d43` | invalid | [Built-in gateway sandbox on the PC, pass 1 (harness bug)](runs/2026-12-01_005812Z_p3b-pc-stack_b568d43/RUN.md) |
| 2026-12-01 00:34:28 | p3c-offers-sandbox | `535e8b4` | pass | [ADR-037 P3c: offers.sandbox advert field (cloud)](runs/2026-12-01_003428Z_p3c-offers-sandbox_535e8b4/RUN.md) |
| 2026-12-01 00:26:33 | p3b-gateway-sandbox | `3de32af` | pass | [ADR-037 P3b: built-in tools node in the gateway (cloud, re-run after bundle list fix)](runs/2026-12-01_002633Z_p3b-gateway-sandbox_3de32af/RUN.md) |
| 2026-12-01 00:22:47 | p3b-gateway-sandbox | `3971da4` | fail | [ADR-037 P3b: built-in tools node in the gateway (cloud)](runs/2026-12-01_002247Z_p3b-gateway-sandbox_3971da4/RUN.md) |
| 2026-12-01 00:05:17 | p3a-node-roles | `5f6fe4c` | pass | [ADR-037 P3a: node roles, tool host, gateway tools node (cloud)](runs/2026-12-01_000517Z_p3a-node-roles_5f6fe4c/RUN.md) |
| 2026-11-30 23:15:32 | p2-click-through | `b023622` | pass | [Desktop app click-through: Windows jobs on this computer (Codex sandbox), job end to end](runs/2026-11-30_231532Z_p2-click-through_b023622/RUN.md) |
| 2026-11-30 23:14:33 | p2-runner-key | `b023622` | pass | [Runner key copy + panel check kept: unit tests](runs/2026-11-30_231433Z_p2-runner-key_b023622/RUN.md) |
| 2026-11-30 21:05:19 | local-ci-pr641 | `fab44c4` | pass | [PC local-ci on PR 641 (ADR-037 P2)](runs/2026-11-30_210519Z_local-ci-pr641_fab44c4/RUN.md) |
| 2026-11-30 20:05:28 | p2-pickers | `5825737` | pass | [ADR-037 P2: engine and Windows jobs pickers, Codex runner panel (cloud)](runs/2026-11-30_200528Z_p2-pickers_5825737/RUN.md) |
| 2026-11-30 19:47:22 | local-ci-pr640 | `0fcddd2` | pass | [PC local-ci on PR 640 (ADR-037 P1)](runs/2026-11-30_194722Z_local-ci-pr640_0fcddd2/RUN.md) |
| 2026-11-30 18:56:53 | p1-stun-master | `76545c5` | pass | [ADR-037 P1: public STUN default and master opt in, cloud suites](runs/2026-11-30_185653Z_p1-stun-master_76545c5/RUN.md) |
| 2026-11-30 12:55:36 | local-ci-pr639 | `199c57a` | pass | [PC local-ci on PR 639 after merging main (PR 638)](runs/2026-11-30_125536Z_local-ci-pr639_199c57a/RUN.md) |
| 2026-11-30 12:08:16 | universal-image | `592323a` | pass | [Universal image rebuilt with the gitleaks version fix](runs/2026-11-30_120816Z_universal-image_592323a/RUN.md) |
| 2026-11-30 11:49:47 | universal-image | `afefefe` | pass | [Universal sandbox image built on the PC and its tools checked](runs/2026-11-30_114947Z_universal-image_afefefe/RUN.md) |
| 2026-11-30 11:18:53 | winbox-codex | `de98a60` | pass | [Docker Desktop bridge to the host Codex runner (compose.windows-host.yml path) 6/6](runs/2026-11-30_111853Z_winbox-codex_de98a60/RUN.md) |
| 2026-11-30 11:18:52 | winbox-codex | `de98a60` | pass | [Codex Windows: loopback block after setup, native e2e 9/9, Windows unit tests](runs/2026-11-30_111852Z_winbox-codex_de98a60/RUN.md) |
| 2026-11-30 10:36:05 | winbox-codex | `5c0a7ee` | fail | [Codex Windows e2e: runner refused to start (loopback reachable); network check of the sandbox account](runs/2026-11-30_103605Z_winbox-codex_5c0a7ee/RUN.md) |
| 2026-11-30 09:27:59 | local-ci-pr637 | `4c12185` | pass | [PC local-ci on PR 637 head 4c121858: 4 of 4 checks passed](runs/2026-11-30_092759Z_local-ci-pr637_4c12185/RUN.md) |
| 2026-11-30 08:51:17 | local-ci-other | `69adafd` | pass | [PC local-ci desktop, volunteer-setup-ps1 and scripts on PR 637 head 69adafdd](runs/2026-11-30_085117Z_local-ci-other_69adafd/RUN.md) |
| 2026-11-30 08:27:36 | codex-joint | `0150275` | pass | [Gateway parses the real codex-elevated record](runs/2026-11-30_082736Z_codex-joint_0150275/RUN.md) |
| 2026-11-30 08:27:35 | codex-joint | `0150275` | pass | [p2psandbox.exe --check in codex-elevated mode on the PC (record for the joint check)](runs/2026-11-30_082735Z_codex-joint_0150275/RUN.md) |
| 2026-11-30 08:24:25 | winbox-codex | `84f1947` | pass | [PC elevated escape probes of codex-elevated + p2psandbox codex-mode start-up checks](runs/2026-11-30_082425Z_winbox-codex_84f1947/RUN.md) |
| 2026-11-30 08:21:47 | local-ci-test-all | `69adafd` | pass | [PC rerun of the two real-tool tests that failed in local-ci](runs/2026-11-30_082147Z_local-ci-test-all_69adafd/RUN.md) |
| 2026-11-30 08:21:40 | local-ci-test-all | `69adafd` | fail | [PC local-ci test-all on PR 637 head 69adafdd](runs/2026-11-30_082140Z_local-ci-test-all_69adafd/RUN.md) |
| 2026-11-30 08:19:47 | winbox-codex | `a903e98` | pass | [PC rebuild of p2p-winbox-codex (thin LTO, strip) + probes without setup + p2psandbox codex refusal](runs/2026-11-30_081947Z_winbox-codex_a903e98/RUN.md) |
| 2026-11-30 07:55:06 | winbox-codex | `5fe7f96` | pass | [PC probes of p2p-winbox-codex without elevated setup (refusals, codex-restricted writes)](runs/2026-11-30_075506Z_winbox-codex_5fe7f96/RUN.md) |
| 2026-11-30 07:47:45 | universal-container | `2572afb` | pass | [Universal sandbox container: setup, compose, pins and dependency scans](runs/2026-11-30_074745Z_universal-container_2572afb/RUN.md) |
| 2026-11-30 07:37:15 | gateway-universal-copy | `8bac7db` | pass | [Gateway module and p2psandbox tests after the universal copy kind](runs/2026-11-30_073715Z_gateway-universal-copy_8bac7db/RUN.md) |
| 2026-11-30 07:27:53 | winbox-codex | `6934743` | pass | [Cloud unit tests: p2p-winbox-codex contract + p2psandbox Codex backend (Linux)](runs/2026-11-30_072753Z_winbox-codex_6934743/RUN.md) |
| 2026-11-30 07:26:15 | gateway-tool-names | `efe3a8f` | pass | [Go gateway full module after OS-named tools](runs/2026-11-30_072615Z_gateway-tool-names_efe3a8f/RUN.md) |
| 2026-11-30 07:13:07 | gateway-windows-backends | `58938d1` | pass | [Flow package and gateway tests for Windows sandbox backends](runs/2026-11-30_071307Z_gateway-windows-backends_58938d1/RUN.md) |
| 2026-11-24 06:39:04 | gateway-drafts | `1edafc5` | pass | [PC local-ci 4/4 on the U4a head (incl. C++ re-build)](runs/2026-11-24_063904Z_gateway-drafts_1edafc5/RUN.md) |
| 2026-11-24 06:09:04 | gateway-drafts | `489eec1` | fail | [PC local-ci test-all on the U4a head](runs/2026-11-24_060904Z_gateway-drafts_489eec1/RUN.md) |
| 2026-11-24 05:59:27 | gateway-drafts | `c0e3755` | pass | [Go gateway full module after U4a sync through drafts](runs/2026-11-24_055927Z_gateway-drafts_c0e3755/RUN.md) |
| 2026-11-24 05:39:04 | gateway-copies | `5d0b647` | pass | [PC local-ci test-all on the U1b head (one copy per kind)](runs/2026-11-24_053904Z_gateway-copies_5d0b647/RUN.md) |
| 2026-11-24 05:31:11 | gateway-drafts | `36b009b` | pass | [PC local-ci on PR 636 head 36b009bd: 4 of 4 checks passed](runs/2026-11-24_053111Z_gateway-drafts_36b009b/RUN.md) |
| 2026-11-24 05:24:20 | gateway-copies | `36b009b` | pass | [full gateway module with one copy per kind (U1b), cloud](runs/2026-11-24_052420Z_gateway-copies_36b009b/RUN.md) |
| 2026-11-24 05:07:21 | gateway-drafts | `c667225` | pass | [full gateway module, cloud, after adding GATEWAY_FLOW_* to the admin schema](runs/2026-11-24_050721Z_gateway-drafts_c667225/RUN.md) |
| 2026-11-24 05:07:20 | gateway-drafts | `c667225` | fail | [full gateway module, cloud, before the fix (reproduces the PC local-ci test-all failure)](runs/2026-11-24_050720Z_gateway-drafts_c667225/RUN.md) |
| 2026-11-24 04:58:46 | gateway-drafts | `c667225` | fail | [PC local-ci on PR 636 head c6672258: test-all failed in Gateway Go](runs/2026-11-24_045846Z_gateway-drafts_c667225/RUN.md) |
| 2026-11-24 04:41:11 | gateway-flow | `4e0012f` | pass | [flow routes (U5b) and flow package, cloud container run](runs/2026-11-24_044111Z_gateway-flow_4e0012f/RUN.md) |
| 2026-11-24 04:20:18 | gateway-flow | `ddfbd7f` | pass | [flow package: re-run of the 2 failed tests after the fix](runs/2026-11-24_042018Z_gateway-flow_ddfbd7f/RUN.md) |
| 2026-11-24 04:18:23 | gateway-flow | `78baa76` | fail | [flow package unit tests on the PC (first run)](runs/2026-11-24_041823Z_gateway-flow_78baa76/RUN.md) |
| 2026-11-23 21:59:30 | docs | `145e22f` | pass | [Docs checks after recording S1-S6 answers (ADR-035)](runs/2026-11-23_215930Z_docs_145e22f/RUN.md) |
| 2026-11-23 21:50:32 | docs | `bab6845` | pass | [Docs checks for the universal sandbox and flow file design (ADR-035)](runs/2026-11-23_215032Z_docs_bab6845/RUN.md) |
| 2026-11-23 17:00:23 | container-engine | `579217d` | pass | [volunteer_stack_e2e.sh on the PC's Docker Desktop with the Windows-podman mode test change](runs/2026-11-23_170023Z_container-engine_579217d/RUN.md) |
| 2026-11-23 16:56:00 | container-engine | `579217d` | pass | [volunteer_stack_e2e.sh on the PC's Hyper-V podman machine with the Windows-podman mode test (run 3)](runs/2026-11-23_165600Z_container-engine_579217d/RUN.md) |
| 2026-11-23 16:33:43 | container-engine | `6e67f74` | fail | [volunteer_stack_e2e.sh on the PC's Hyper-V podman machine at main (runs 1-2) + file-mode probe](runs/2026-11-23_163343Z_container-engine_6e67f74/RUN.md) |
| 2026-11-23 15:03:31 | supply-chain | `618470f` | pass | [cargo audit of the desktop app lockfile after the cookie bump](runs/2026-11-23_150331Z_supply-chain_618470f/RUN.md) |
| 2026-11-23 13:58:17 | tandemforge-python-win | `3810b76` | pass | [TandemForge PR #174 at 3810b76 on the PC: whole Python suite](runs/2026-11-23_135817Z_tandemforge-python-win_3810b76/RUN.md) |
| 2026-11-23 13:26:16 | tandemforge-pr174 | `e646b00` | fail | [TandemForge PR #174 at e646b00 on the PC: sandbox mkdir shim, acl probe, whole Python suite](runs/2026-11-23_132616Z_tandemforge-pr174_e646b00/RUN.md) |
| 2026-11-23 13:00:00 | tandemforge-check-sandbox-win | `948951d` | fail | [Diagnosis: Python 3.13+ owner-only folders in the Windows check sandbox](runs/2026-11-23_130000Z_tandemforge-check-sandbox-win_948951d/RUN.md) |
| 2026-11-23 12:56:00 | tandemforge-pr174 | `948951d` | pass | [TandemForge PR #174 on the PC: desktop tsc, check tests, Find checks recheck](runs/2026-11-23_125600Z_tandemforge-pr174_948951d/RUN.md) |
| 2026-11-23 12:31:08 | tandemforge-click | `e4b85f6` | fail | [TandemForge desktop click-through on main (e4b85f6, includes PR #172)](runs/2026-11-23_123108Z_tandemforge-click_e4b85f6/RUN.md) |
| 2026-11-23 11:43:06 | desktop-bundle | `c0fee8e` | pass | [Pre-merge checks of PR 632 on top of main with PR 625](runs/2026-11-23_114306Z_desktop-bundle_c0fee8e/RUN.md) |
| 2026-11-23 11:39:39 | volunteer-options | `bb86b6e` | pass | [Peer-node and bundle checks after renumbering to ADR-034](runs/2026-11-23_113939Z_volunteer-options_bb86b6e/RUN.md) |
| 2026-11-23 11:15:02 | container-engine | `8450e14` | pass | [W4: volunteer stack on the rootless Hyper-V podman machine (PC, runs 3 and 4): pass](runs/2026-11-23_111502Z_container-engine_8450e14/RUN.md) |
| 2026-11-23 11:06:42 | sharded | `c685296` | pass | [PC: session slots (2 sessions per tail worker) on the RX 7900 XT with qwen2.5:3b, plus test_mtls on Windows](runs/2026-11-23_110642Z_sharded_c685296/RUN.md) |
| 2026-11-23 11:02:30 | sharded | `c685296` | pass | [Cloud sanity: session slots in the stage worker under ThreadSanitizer (no llama.cpp)](runs/2026-11-23_110230Z_sharded_c685296/RUN.md) |
| 2026-11-23 10:51:07 | desktop-bundle | `794fcd7` | pass | [Core tests and bundle list check after merging main](runs/2026-11-23_105107Z_desktop-bundle_794fcd7/RUN.md) |
| 2026-11-23 10:38:17 | desktop-bundle-pc | `0d57332` | pass | [PC: Tauri shell checks and Windows release build with the embedded setup files](runs/2026-11-23_103817Z_desktop-bundle-pc_0d57332/RUN.md) |
| 2026-11-23 10:30:00 | desktop-bundle-pc | `0d57332` | partial | [PC re-run after the Windows fixes: core tests and bundled setup live test](runs/2026-11-23_103000Z_desktop-bundle-pc_0d57332/RUN.md) |
| 2026-11-23 10:12:53 | desktop-bundle-pc | `b043ee2` | partial | [PC: core tests, bundled setup extracted and run with Docker Desktop, Windows app build](runs/2026-11-23_101253Z_desktop-bundle-pc_b043ee2/RUN.md) |
| 2026-11-23 09:59:51 | dependency-scan | `14259fc` | pass | [OSV lookup for rfd 0.15.4 and windows-sys 0.59.0](runs/2026-11-23_095951Z_dependency-scan_14259fc/RUN.md) |
| 2026-11-23 09:59:50 | desktop-bundle-live | `14259fc` | invalid | [Extracted setup runs setup.sh --no-start (cloud)](runs/2026-11-23_095950Z_desktop-bundle-live_14259fc/RUN.md) |
| 2026-11-23 09:59:32 | volunteer-options | `14259fc` | pass | [Options list, setup bundle list and peer-node deprecation tests](runs/2026-11-23_095932Z_volunteer-options_14259fc/RUN.md) |
| 2026-11-23 09:59:30 | desktop-view | `14259fc` | pass | [Desktop view type check and tests](runs/2026-11-23_095930Z_desktop-view_14259fc/RUN.md) |
| 2026-11-23 09:59:14 | desktop-shell | `14259fc` | pass | [Tauri shell clippy and tests](runs/2026-11-23_095914Z_desktop-shell_14259fc/RUN.md) |
| 2026-11-23 09:59:09 | desktop-bundle | `14259fc` | pass | [Desktop core tests incl. bundle and virt](runs/2026-11-23_095909Z_desktop-bundle_14259fc/RUN.md) |
| 2026-11-23 09:38:02 | docs | `1b683da` | pass | [Docs checks for the Nexus Engine integration design (ADR-033), third run](runs/2026-11-23_093802Z_docs_1b683da/RUN.md) |
| 2026-11-23 09:37:51 | docs | `1b683da` | invalid | [INVALID (Harness bug: with pipefail the script still failed on check_api_docs' exit code (the known web routes), so it never reached the bundle and link checks. Superseded by the next docs run.): Docs](runs/2026-11-23_093751Z_docs_1b683da/RUN.md) |
| 2026-11-23 09:37:25 | docs | `1b683da` | fail | [Docs checks for the Nexus Engine integration design (ADR-033)](runs/2026-11-23_093725Z_docs_1b683da/RUN.md) |
| 2026-11-23 08:30:00 | split-sessions | `0b11c66` | pass | [Maintainer PC, both GPUs: resident head, 32B second answer 1.2 s (was about 55 s); all suites and both paths pass](runs/2026-11-23_083000Z_split-sessions_0b11c66/RUN.md) |
| 2026-11-23 08:23:54 | split-sessions | `4e1fb82` | pass | [Gateway-path split session e2e with the default resident head (lazy load), 0.5B on CPU](runs/2026-11-23_082354Z_split-sessions_4e1fb82/RUN.md) |
| 2026-11-23 08:23:54 | split-helper | `4e1fb82` | pass | [Helper e2e with the resident head, native, Qwen2.5-0.5B on CPU](runs/2026-11-23_082354Z_split-helper_4e1fb82/RUN.md) |
| 2026-11-23 08:23:54 | sharded | `4e1fb82` | pass | [Unit tests for the resident head: C++ serve protocol and flags, Go resident runner](runs/2026-11-23_082354Z_sharded_4e1fb82/RUN.md) |
| 2026-11-23 08:12:25 | reach | `4cbc3cc` | pass | [PC r8h: Go reach and p2preach tests pass on Windows (TCP path RTT fix and port harness fixes)](runs/2026-11-23_081225Z_reach_4cbc3cc/RUN.md) |
| 2026-11-23 08:10:59 | reach | `7a7b171` | fail | [PC r8g: reach harness still hits Windows reserved ports (TCP this time); p2preach relay test too](runs/2026-11-23_081059Z_reach_7a7b171/RUN.md) |
| 2026-11-23 08:08:07 | reach | `f9fbc5a` | partial | [PC r8f: reach TCP path RTT fix confirmed; 2 punch tests still hit Windows reserved UDP ports](runs/2026-11-23_080807Z_reach_f9fbc5a/RUN.md) |
| 2026-11-23 08:05:11 | reach-gateway | `4a6d41d` | fail | [PC r8e: gateway 9c credits and terms pass; reach punch tests blocked by Windows reserved UDP ports](runs/2026-11-23_080511Z_reach-gateway_4a6d41d/RUN.md) |
| 2026-11-23 07:52:05 | reach-gateway | `d22563d` | partial | [PC r8d: reach 5b, gateway 9a/9b/9c-limits, desktop connectivity, NAT e2e all scenarios](runs/2026-11-23_075205Z_reach-gateway_d22563d/RUN.md) |
| 2026-11-23 07:35:00 | split-helper | `ad50b30` | pass | [Maintainer PC, Docker Desktop + both GPUs: desktop split helper path, 0.5B and 32B, 6/6 each](runs/2026-11-23_073500Z_split-helper_ad50b30/RUN.md) |
| 2026-11-23 07:29:16 | container-engine | `e8e3aa2` | partial | [W4 fix: Dockerfiles with the apt-installer stage build on Docker 29.10 and Podman 4.9.3](runs/2026-11-23_072916Z_container-engine_e8e3aa2/RUN.md) |
| 2026-11-23 07:29:14 | container-engine | `671afd5` | fail | [W4: volunteer setup on the rootless Hyper-V podman machine (PC, 2 runs)](runs/2026-11-23_072914Z_container-engine_671afd5/RUN.md) |
| 2026-11-23 07:14:39 | node-go | `d04654a` | partial | [PC run 2 of reach 4b + IPv6: Go and desktop tests pass; punch NAT e2e not run (Docker Desktop engine down)](runs/2026-11-23_071439Z_node-go_d04654a/RUN.md) |
| 2026-11-23 07:05:13 | desktop | `c89214f` | pass | [Desktop UI smoke with the split model panel, light and dark](runs/2026-11-23_070513Z_desktop_c89214f/RUN.md) |
| 2026-11-23 07:01:22 | gateway | `b5f07f5` | fail | [PC before-fix run: format_check rust checker fails on Windows at PR 626 head](runs/2026-11-23_070122Z_gateway_b5f07f5/RUN.md) |
| 2026-11-23 07:01:22 | gateway | `3f1621c` | pass | [PC after-fix run: format_check tests pass on Windows with the rustfmt path fix](runs/2026-11-23_070122Z_gateway_3f1621c/RUN.md) |
| 2026-11-23 07:01:09 | node-go | `0c8451e` | fail | [PC run 1 of reach phase 4b (TLS-over-TCP direct path): Go tests, desktop connectivity tests, punch NAT e2e](runs/2026-11-23_070109Z_node-go_0c8451e/RUN.md) |
| 2026-11-23 07:00:00 | split-sessions | `1a085e5` | partial | [Maintainer PC, Windows Vulkan, fixed head: 0.5B and 32B split sessions 11/11 each; compose step blocked by Docker](runs/2026-11-23_070000Z_split-sessions_1a085e5/RUN.md) |
| 2026-11-23 06:59:13 | split-sessions | `d6d61cd` | partial | [Maintainer PC, Windows Vulkan: split sessions through the gateway, 0.5B pass with a workaround, 32B refused by the 8 GiB](runs/2026-11-23_065913Z_split-sessions_d6d61cd/RUN.md) |
| 2026-11-23 06:59:01 | split-helper | `73f55e5` | pass | [Go unit tests: splitlocal and shard, plus Windows and macOS vet and build](runs/2026-11-23_065901Z_split-helper_73f55e5/RUN.md) |
| 2026-11-23 06:59:01 | sharded | `73f55e5` | pass | [C++ stage programs: test_mtls and ctest on Linux, clean Windows cross-build](runs/2026-11-23_065901Z_sharded_73f55e5/RUN.md) |
| 2026-11-23 06:58:59 | split-helper | `73f55e5` | pass | [p2psplit helper end to end, native mode, Qwen2.5-0.5B split 12:24 on CPU](runs/2026-11-23_065859Z_split-helper_73f55e5/RUN.md) |
| 2026-11-23 05:43:39 | tandemforge-python-win | `005c455` | pass | [Check trial tests on Windows, round 4](runs/2026-11-23_054339Z_tandemforge-python-win_005c455/RUN.md) |
| 2026-11-23 05:35:08 | tandemforge-python-win | `86ee9fe` | fail | [TandemForge Python suite on Windows, round 3](runs/2026-11-23_053508Z_tandemforge-python-win_86ee9fe/RUN.md) |
| 2026-11-23 05:32:26 | tandemforge-check-sandbox-win | `86ee9fe` | pass | [Windows check sandbox tests, round 3](runs/2026-11-23_053226Z_tandemforge-check-sandbox-win_86ee9fe/RUN.md) |
| 2026-11-23 05:28:16 | tandemforge-model-bench | `71c73b3` | pass | [Model speed qwen2.5-coder:7b, round 2](runs/2026-11-23_052816Z_tandemforge-model-bench_71c73b3/RUN.md) |
| 2026-11-23 05:17:32 | security | `3a1e4e0` | pass | [PC run 2 of the rank 7 security leftovers: fixed federation trace test, tracing e2e with Jaeger, C++ node TLS tests on W](runs/2026-11-23_051732Z_security_3a1e4e0/RUN.md) |
| 2026-11-23 05:12:08 | tandemforge-python-win | `71c73b3` | fail | [TandemForge Python suite on Windows, round 2](runs/2026-11-23_051208Z_tandemforge-python-win_71c73b3/RUN.md) |
| 2026-11-23 05:08:38 | tandemforge-check-sandbox-win | `71c73b3` | pass | [Windows check sandbox tests, round 2](runs/2026-11-23_050838Z_tandemforge-check-sandbox-win_71c73b3/RUN.md) |
| 2026-11-23 05:07:28 | security | `2f057d8` | fail | [PC run 1 of the rank 7 security leftovers: Go gateway, web unit tests, C++ node with TLS on Windows, tracing with Jaeger](runs/2026-11-23_050728Z_security_2f057d8/RUN.md) |
| 2026-11-23 05:02:09 | tandemforge-model-bench | `ee29473` | invalid | [Model speed qwen2.5-coder:7b, round 1](runs/2026-11-23_050209Z_tandemforge-model-bench_ee29473/RUN.md) |
| 2026-11-23 04:44:00 | gateway | `9a5fc47` | pass | [PC Go gateway suite with the replica relay, run 2, plus real Redis tests](runs/2026-11-23_044400Z_gateway_9a5fc47/RUN.md) |
| 2026-11-23 04:42:52 | split-sessions | `d6d61cd` | pass | [Go unit tests: p2pshard (16) and gateway pipelines (6), plus the full gateway suite](runs/2026-11-23_044252Z_split-sessions_d6d61cd-2/RUN.md) |
| 2026-11-23 04:42:52 | split-sessions | `d6d61cd` | pass | [Split session end to end on Linux CPU: gateway, p2pshard, head and tail, Qwen2.5-0.5B 12:24](runs/2026-11-23_044252Z_split-sessions_d6d61cd/RUN.md) |
| 2026-11-23 04:42:52 | sharded | `d6d61cd` | pass | [Windows cross-build of the whole C++ runtime with mTLS (MinGW-w64 13, OpenSSL 4.1.0): all 17 programs link](runs/2026-11-23_044252Z_sharded_d6d61cd-2/RUN.md) |
| 2026-11-23 04:42:52 | sharded | `d6d61cd` | pass | [C++ runtime on Linux after the Windows port and ChatML prompts: test_mtls 317/0, test_sharded 141/0 (real 0.5B), ctest 1](runs/2026-11-23_044252Z_sharded_d6d61cd/RUN.md) |
| 2026-11-23 04:39:00 | gateway | `53fa5d8` | fail | [PC Go gateway suite with the replica relay (replicas phase 2), run 1](runs/2026-11-23_043900Z_gateway_53fa5d8/RUN.md) |
| 2026-11-23 04:32:54 | tandemforge-python-win | `ee29473` | fail | [TandemForge Python suite on Windows, round 1](runs/2026-11-23_043254Z_tandemforge-python-win_ee29473/RUN.md) |
| 2026-11-23 04:29:04 | tandemforge-check-sandbox-win | `ee29473` | fail | [Windows check sandbox tests, round 1](runs/2026-11-23_042904Z_tandemforge-check-sandbox-win_ee29473/RUN.md) |
| 2026-11-23 04:21:19 | desktop | `c662931` | pass | [PC desktop account sign-in live test against the real p2p-accounts: pass (7 steps)](runs/2026-11-23_042119Z_desktop_c662931/RUN.md) |
| 2026-11-23 04:17:14 | gateway | `8b023c9` | pass | [PC full Go gateway suite, third run: pass (git_commit, replicas phase 1, rerun_failures, format_check)](runs/2026-11-23_041714Z_gateway_8b023c9/RUN.md) |
| 2026-11-23 04:11:24 | gateway | `fe4a607` | fail | [PC full Go gateway suite, second run: 1 failure (git_commit on a read-only node)](runs/2026-11-23_041124Z_gateway_fe4a607/RUN.md) |
| 2026-11-23 04:04:04 | gateway | `760fed0` | fail | [PC full Go gateway suite: git_commit patch, replicas phase 1, rerun_failures, format_check (6 failures)](runs/2026-11-23_040404Z_gateway_760fed0/RUN.md) |
| 2026-11-23 03:53:00 | sharded | `901474c` | pass | [PC S3: real qwen3-coder:30b MoE split 36:12 on RX 7900 XT + RX 580 equals single-node llama.cpp](runs/2026-11-23_035300Z_sharded_901474c/RUN.md) |
| 2026-11-23 03:50:00 | sharded | `901474c` | pass | [PC S2: Qwen2.5-32B split 46:18 across RX 7900 XT and RX 580 (Vulkan), 4.92 tokens/s](runs/2026-11-23_035000Z_sharded_901474c/RUN.md) |
| 2026-11-23 03:48:00 | sharded | `901474c` | fail | [PC S2: Qwen2.5-32B split 42:22 refused, RX 580 tail short of memory](runs/2026-11-23_034800Z_sharded_901474c/RUN.md) |
| 2026-11-23 03:46:00 | sharded | `901474c` | pass | [PC smoke: Qwen2.5-0.5B split 12:12, head on RX 7900 XT, tail on RX 580 (Vulkan)](runs/2026-11-23_034600Z_sharded_901474c/RUN.md) |
| 2026-11-23 03:45:34 | tandemforge-node-ui | `261eb38` | pass | [TandemForge P2P-AI node page: master gateway switch](runs/2026-11-23_034534Z_tandemforge-node-ui_261eb38/RUN.md) |
| 2026-11-23 03:43:34 | gateway | `11b3f9b` | pass | [Go gateway: full suite with -race after replicas phase 1 and the new agent tools, plus real Redis](runs/2026-11-23_034334Z_gateway_11b3f9b/RUN.md) |
| 2026-11-23 03:43:30 | tandemforge-python | `261eb38` | pass | [TandemForge Python tests after the p2pnode sync to c78b9fd and the serve_master switch](runs/2026-11-23_034330Z_tandemforge-python_261eb38/RUN.md) |
| 2026-11-23 03:39:10 | tandemforge-smoke | `1b72ce1` | pass | [TandemForge desktop build and 16-page browser smoke with the Serve the P2P-AI master toggle](runs/2026-11-23_033910Z_tandemforge-smoke_1b72ce1/RUN.md) |
| 2026-11-23 03:38:02 | tandemforge-accounts-e2e | `2afa99f` | pass | [TandemForge P2P-AI account sign-in through the real UI, account service and Go gateway](runs/2026-11-23_033802Z_tandemforge-accounts-e2e_2afa99f/RUN.md) |
| 2026-11-23 03:37:59 | tandemforge-python | `1b72ce1` | pass | [TandemForge Python tests after the serve_master opt-out and the master origin rule](runs/2026-11-23_033759Z_tandemforge-python_1b72ce1/RUN.md) |
| 2026-11-23 03:37:36 | tandemforge-static | `2afa99f` | pass | [TandemForge static checks for P2P-AI account sign-in (A3)](runs/2026-11-23_033736Z_tandemforge-static_2afa99f/RUN.md) |
| 2026-11-23 03:35:22 | toolkits | `06b9c7f` | pass | [format_check and rerun_failures steps in the node module's real runner code](runs/2026-11-23_033522Z_toolkits_06b9c7f/RUN.md) |
| 2026-11-23 03:35:04 | tandemforge-python | `2afa99f` | pass | [TandemForge Python tests with P2P-AI account sign-in (A3)](runs/2026-11-23_033504Z_tandemforge-python_2afa99f/RUN.md) |
| 2026-11-23 03:33:43 | gateway | `06b9c7f` | pass | [Go gateway: re-run of the one failed test plus the new tool tests, with -race](runs/2026-11-23_033343Z_gateway_06b9c7f/RUN.md) |
| 2026-11-23 03:33:00 | sharded | `901474c` | pass | [PC Vulkan build of the stage runtime (7900 XT + RX 580) and test_inference](runs/2026-11-23_033300Z_sharded_901474c/RUN.md) |
| 2026-11-23 03:29:41 | gateway | `856530f` | fail | [Go gateway: full unit tests with -race after rerun_failures and format_check](runs/2026-11-23_032941Z_gateway_856530f/RUN.md) |
| 2026-11-23 03:20:33 | desktop | `901474c` | pass | [Files and history: real agent run on the PC, node history read the way the app reads it](runs/2026-11-23_032033Z_desktop_901474c/RUN.md) |
| 2026-11-23 03:17:34 | desktop | `32f7a22` | pass | [Desktop view tests, typecheck, build and UI smoke with the Account page](runs/2026-11-23_031734Z_desktop_32f7a22/RUN.md) |
| 2026-11-23 03:17:21 | desktop | `32f7a22` | pass | [Desktop account sign-in live test against the real p2p-accounts (re-run, variable set)](runs/2026-11-23_031721Z_desktop_32f7a22/RUN.md) |
| 2026-11-23 03:16:36 | container-engine | `82ee42d` | partial | [W5: smoke and e2e scripts on Podman 4.9.3 and Docker 29.10 (cloud)](runs/2026-11-23_031636Z_container-engine_82ee42d/RUN.md) |
| 2026-11-23 03:16:05 | container-engine | `82ee42d` | pass | [W5: engine helpers (Python tmpfs_owner, shell container-engine.sh) and related script tests](runs/2026-11-23_031605Z_container-engine_82ee42d/RUN.md) |
| 2026-11-23 03:15:48 | desktop-stuns | `fb48f8e` | pass | [Desktop app: master's signed P2P-AI-Stuns list (ADR-032 phase 5)](runs/2026-11-23_031548Z_desktop-stuns_fb48f8e/RUN.md) |
| 2026-11-23 03:15:41 | desktop | `32f7a22` | pass | [Desktop Tauri shell tests and clippy with the account commands](runs/2026-11-23_031541Z_desktop_32f7a22-2/RUN.md) |
| 2026-11-23 03:15:41 | desktop | `32f7a22` | invalid | [INVALID (Not a real run: --env only records the variable, it does not set it, so P2P_LIVE_ACCOUNTS was unset and the ignored test returned at once (1 passed in 0.00 s, no PASS lines). Re-run with the](runs/2026-11-23_031541Z_desktop_32f7a22/RUN.md) |
| 2026-11-23 03:15:37 | desktop | `32f7a22` | pass | [Desktop core cargo test incl. account module](runs/2026-11-23_031537Z_desktop_32f7a22/RUN.md) |
| 2026-11-23 03:12:00 | desktop | `32f7a22` | pass | [OSV check of the desktop shell's crates after adding keyring 4.2.0](runs/2026-11-23_031200Z_desktop_32f7a22/RUN.md) |
| 2026-11-23 01:58:39 | load | `f873d32` | pass | [PC real-model load, Go nodes, PR 622 (one status read in flight, guard GET pool): 150/150 answered, 0 guard refusals](runs/2026-11-23_015839Z_load_f873d32/RUN.md) |
| 2026-11-22 23:20:00 | load | `445c8c1` | pass | [Chaos run on the Windows PC: --chaos delay, Go nodes, 180 s](runs/2026-11-22_232000Z_load_445c8c1/RUN.md) |
| 2026-11-22 23:16:36 | load | `445c8c1` | pass | [Chaos run on the Windows PC: --chaos partition, Go nodes, 180 s](runs/2026-11-22_231636Z_load_445c8c1/RUN.md) |
| 2026-11-22 23:13:16 | load | `445c8c1` | pass | [Chaos run on the Windows PC: --chaos gateway, Go nodes, 180 s](runs/2026-11-22_231316Z_load_445c8c1/RUN.md) |
| 2026-11-22 23:09:43 | load | `445c8c1` | pass | [Chaos run on the Windows PC: --chaos backend, Go nodes, 180 s](runs/2026-11-22_230943Z_load_445c8c1/RUN.md) |
| 2026-11-22 23:06:00 | load | `445c8c1` | pass | [Chaos run on the Windows PC: --chaos node, Go nodes, 180 s](runs/2026-11-22_230600Z_load_445c8c1/RUN.md) |
| 2026-11-22 23:03:07 | load | `7fe2826` | pass | [load_test.py unit tests (partial report, keep-awake, refusals)](runs/2026-11-22_230307Z_load_7fe2826/RUN.md) |
| 2026-11-22 23:00:00 | pc-host | `7fe2826` | partial | [Crash diagnosis of the soak host (25 unexpected shutdowns in 60 days)](runs/2026-11-22_230000Z_pc-host_7fe2826/RUN.md) |
| 2026-11-22 20:51:12 | release-app | `680f313` | pass | [Real Linux installer build on the PC with the PR 603 Docker volumes (cargo off the Windows drive)](runs/2026-11-22_205112Z_release-app_680f313/RUN.md) |
| 2026-11-22 20:06:19 | busy-heartbeat | `e986e7a` | pass | [Busy-model mock (stalling status reads): go nodes](runs/2026-11-22_200619Z_busy-heartbeat_e986e7a/RUN.md) |
| 2026-11-22 20:05:18 | busy-heartbeat | `e986e7a` | pass | [Slow-tags mock through ollama-guard: python nodes](runs/2026-11-22_200518Z_busy-heartbeat_e986e7a/RUN.md) |
| 2026-11-22 20:04:33 | busy-heartbeat | `e986e7a` | pass | [Slow-tags mock through ollama-guard: go nodes](runs/2026-11-22_200433Z_busy-heartbeat_e986e7a/RUN.md) |
| 2026-11-22 20:04:24 | ollama-guard | `e986e7a` | pass | [ollama-guard tests with the separate status-read pool](runs/2026-11-22_200424Z_ollama-guard_e986e7a/RUN.md) |
| 2026-11-22 20:03:25 | node-go | `e986e7a` | fail | [Go node unit tests with one status read in flight per path (race)](runs/2026-11-22_200325Z_node-go_e986e7a/RUN.md) |
| 2026-11-22 19:58:00 | container-engine | `78d5d2e` | fail | [Volunteer setup on Podman's Windows WSL machine (Podman 5.8.10, rootless): two fixes found, stops at missing cgroup cont](runs/2026-11-22_195800Z_container-engine_78d5d2e/RUN.md) |
| 2026-11-22 19:48:38 | load | `680f313` | partial | [PC real-model load, Go nodes, main 680f313 (PR 605): pass verdict, 73 answered, guard in-flight refusals remain](runs/2026-11-22_194838Z_load_680f313/RUN.md) |
| 2026-11-22 11:26:39 | local-ci | `5f9558f` | pass | [New local-ci vscode-extension check steps on IDE PR #24 head](runs/2026-11-22_112639Z_local-ci_5f9558f/RUN.md) |
| 2026-11-22 10:34:59 | node-rust | `69136f1` | pass | [Rust node tests after url 2.5.9 bump](runs/2026-11-22_103459Z_node-rust_69136f1/RUN.md) |
| 2026-11-22 01:56:51 | web | `c4c9408` | pass | [Website account sign-in e2e against real account service + gateway](runs/2026-11-22_015651Z_web_c4c9408/RUN.md) |
| 2026-11-22 01:56:40 | accounts | `c4c9408` | pass | [Account service Go tests (loopback web client redirect)](runs/2026-11-22_015640Z_accounts_c4c9408/RUN.md) |
| 2026-11-22 01:56:22 | web | `c4c9408` | pass | [Website unit suite incl. universal account sign-in](runs/2026-11-22_015622Z_web_c4c9408/RUN.md) |
| 2026-11-22 01:53:00 | web | `c4c9408` | fail | [Website account sign-in e2e, first attempt (harness issues)](runs/2026-11-22_015300Z_web_c4c9408/RUN.md) |
| 2026-11-22 01:43:57 | desktop | `fe64748` | pass | [Desktop app core and view with the new accounts-homes option](runs/2026-11-22_014357Z_desktop_fe64748/RUN.md) |
| 2026-11-22 01:43:53 | volunteer | `fe64748` | pass | [Volunteer setup roles and options with --accounts-homes](runs/2026-11-22_014353Z_volunteer_fe64748/RUN.md) |
| 2026-11-22 00:38:05 | tandemforge-static | `100a645` | fail | [TandemForge ruff on the Windows test fix](runs/2026-11-22_003805Z_tandemforge-static_100a645/RUN.md) |
| 2026-11-22 00:35:54 | tandemforge-python | `100a645` | pass | [TandemForge Python tests after the Windows fix for the mission check sandbox tests](runs/2026-11-22_003554Z_tandemforge-python_100a645/RUN.md) |
| 2026-11-21 21:25:15 | stuns | `309f4de` | partial | [p2preach stuns tests after the Windows key-mode fix](runs/2026-11-21_212515Z_stuns_309f4de/RUN.md) |
| 2026-11-21 21:24:51 | tandemforge-cluster-designer-ui | `833c85f` | pass | [TandemForge cluster designer click-through after R1 policies (re-run on a fresh backend)](runs/2026-11-21_212451Z_tandemforge-cluster-designer-ui_833c85f/RUN.md) |
| 2026-11-21 21:22:29 | tandemforge-python | `833c85f` | pass | [TandemForge Python suite with R1 owner-written policies](runs/2026-11-21_212229Z_tandemforge-python_833c85f/RUN.md) |
| 2026-11-21 21:21:09 | tandemforge-a11y | `833c85f` | pass | [TandemForge accessibility scan after R1 policies](runs/2026-11-21_212109Z_tandemforge-a11y_833c85f/RUN.md) |
| 2026-11-21 21:20:28 | tandemforge-smoke | `833c85f` | pass | [TandemForge UI smoke after R1 policies](runs/2026-11-21_212028Z_tandemforge-smoke_833c85f/RUN.md) |
| 2026-11-21 21:20:06 | tandemforge-cluster-designer-ui | `833c85f` | fail | [TandemForge cluster designer click-through after R1 policies (regression)](runs/2026-11-21_212006Z_tandemforge-cluster-designer-ui_833c85f/RUN.md) |
| 2026-11-21 21:19:57 | tandemforge-policies-ui | `833c85f` | pass | [TandemForge R1 policies click-through and WCAG scan](runs/2026-11-21_211957Z_tandemforge-policies-ui_833c85f/RUN.md) |
| 2026-11-21 21:19:39 | tandemforge-static | `833c85f` | pass | [TandemForge R1 policies static checks: ruff, tsc, eslint, i18n, npm audit](runs/2026-11-21_211939Z_tandemforge-static_833c85f/RUN.md) |
| 2026-11-21 21:04:01 | tandemforge-static | `0a89a60` | pass | [TandemForge I7 static checks (re-run): ruff, tsc, eslint, i18n, npm audit](runs/2026-11-21_210401Z_tandemforge-static_0a89a60/RUN.md) |
| 2026-11-21 21:03:07 | node-rust | `706ac5b` | fail | [PC local-ci test-all on PR 614: Rust status_timeout fails on Windows](runs/2026-11-21_210307Z_node-rust_706ac5b/RUN.md) |
| 2026-11-21 21:02:20 | node-rust | `20652bb` | pass | [Rust node full suite after the Windows read time-out fix](runs/2026-11-21_210220Z_node-rust_20652bb/RUN.md) |
| 2026-11-21 21:01:44 | tandemforge-python | `0a89a60` | pass | [TandemForge Python suite with I7 connected apps and engine API](runs/2026-11-21_210144Z_tandemforge-python_0a89a60/RUN.md) |
| 2026-11-21 21:00:25 | tandemforge-a11y | `0a89a60` | pass | [TandemForge accessibility scan after I7](runs/2026-11-21_210025Z_tandemforge-a11y_0a89a60/RUN.md) |
| 2026-11-21 20:59:44 | tandemforge-smoke | `0a89a60` | pass | [TandemForge UI smoke after I7](runs/2026-11-21_205944Z_tandemforge-smoke_0a89a60/RUN.md) |
| 2026-11-21 20:59:39 | tandemforge-connected-apps-ui | `0a89a60` | pass | [TandemForge I7 Connected apps click-through and WCAG scan](runs/2026-11-21_205939Z_tandemforge-connected-apps-ui_0a89a60/RUN.md) |
| 2026-11-21 20:59:27 | tandemforge-static | `0a89a60` | fail | [TandemForge I7 static checks: ruff, tsc, eslint, i18n, npm audit](runs/2026-11-21_205927Z_tandemforge-static_0a89a60/RUN.md) |
| 2026-11-21 20:37:46 | tandemforge-python | `94f7574` | pass | [TandemForge Python suite with R1c templates and versions](runs/2026-11-21_203746Z_tandemforge-python_94f7574/RUN.md) |
| 2026-11-21 20:36:27 | tandemforge-a11y | `94f7574` | pass | [TandemForge accessibility scan after R1c](runs/2026-11-21_203627Z_tandemforge-a11y_94f7574/RUN.md) |
| 2026-11-21 20:35:46 | tandemforge-smoke | `94f7574` | pass | [TandemForge UI smoke after R1c](runs/2026-11-21_203546Z_tandemforge-smoke_94f7574/RUN.md) |
| 2026-11-21 20:35:31 | tandemforge-cluster-templates-ui | `94f7574` | pass | [TandemForge R1c templates and saved versions click-through and WCAG scan](runs/2026-11-21_203531Z_tandemforge-cluster-templates-ui_94f7574/RUN.md) |
| 2026-11-21 20:35:09 | tandemforge-cluster-designer-ui | `94f7574` | pass | [TandemForge cluster designer click-through after R1c (regression)](runs/2026-11-21_203509Z_tandemforge-cluster-designer-ui_94f7574/RUN.md) |
| 2026-11-21 20:34:57 | tandemforge-cluster-dry-run-ui | `94f7574` | pass | [TandemForge dry run click-through after R1c (regression)](runs/2026-11-21_203457Z_tandemforge-cluster-dry-run-ui_94f7574/RUN.md) |
| 2026-11-21 20:34:45 | tandemforge-static | `94f7574` | pass | [TandemForge R1c static checks: ruff, tsc, eslint, i18n, npm audit](runs/2026-11-21_203445Z_tandemforge-static_94f7574/RUN.md) |
| 2026-11-21 20:29:35 | tandemforge-python | `3baa65f` | pass | [TandemForge Python suite with R1b dry run](runs/2026-11-21_202935Z_tandemforge-python_3baa65f/RUN.md) |
| 2026-11-21 20:28:15 | tandemforge-a11y | `3baa65f` | pass | [TandemForge accessibility scan after R1b](runs/2026-11-21_202815Z_tandemforge-a11y_3baa65f/RUN.md) |
| 2026-11-21 20:27:34 | tandemforge-smoke | `3baa65f` | pass | [TandemForge UI smoke after R1b](runs/2026-11-21_202734Z_tandemforge-smoke_3baa65f/RUN.md) |
| 2026-11-21 20:27:12 | tandemforge-cluster-designer-ui | `3baa65f` | pass | [TandemForge cluster designer click-through after R1b (regression)](runs/2026-11-21_202712Z_tandemforge-cluster-designer-ui_3baa65f/RUN.md) |
| 2026-11-21 20:27:00 | tandemforge-cluster-dry-run-ui | `3baa65f` | pass | [TandemForge R1b dry run click-through and WCAG scan](runs/2026-11-21_202700Z_tandemforge-cluster-dry-run-ui_3baa65f/RUN.md) |
| 2026-11-21 20:26:46 | tandemforge-static | `3baa65f` | pass | [TandemForge R1b static checks: ruff, tsc, eslint, i18n, npm audit](runs/2026-11-21_202646Z_tandemforge-static_3baa65f/RUN.md) |
| 2026-11-21 20:18:28 | tandemforge-python | `2f93914` | pass | [TandemForge Python suite with R1a cluster graph](runs/2026-11-21_201828Z_tandemforge-python_2f93914/RUN.md) |
| 2026-11-21 20:17:08 | tandemforge-a11y | `2f93914` | pass | [TandemForge accessibility scan after R1a](runs/2026-11-21_201708Z_tandemforge-a11y_2f93914/RUN.md) |
| 2026-11-21 20:16:27 | tandemforge-smoke | `2f93914` | pass | [TandemForge UI smoke after R1a](runs/2026-11-21_201627Z_tandemforge-smoke_2f93914/RUN.md) |
| 2026-11-21 20:16:05 | tandemforge-cluster-designer-ui | `2f93914` | pass | [TandemForge R1a cluster designer click-through and WCAG scan](runs/2026-11-21_201605Z_tandemforge-cluster-designer-ui_2f93914/RUN.md) |
| 2026-11-21 20:15:51 | tandemforge-static | `2f93914` | pass | [TandemForge R1a static checks: ruff, tsc, eslint, i18n, npm audit](runs/2026-11-21_201551Z_tandemforge-static_2f93914/RUN.md) |
| 2026-11-21 20:00:08 | tandemforge-static | `61646df` | pass | [Static checks after R2](runs/2026-11-21_200008Z_tandemforge-static_61646df/RUN.md) |
| 2026-11-21 19:58:48 | tandemforge-a11y | `61646df` | pass | [Accessibility audit of every page after R2](runs/2026-11-21_195848Z_tandemforge-a11y_61646df/RUN.md) |
| 2026-11-21 19:58:07 | tandemforge-smoke | `61646df` | pass | [TandemForge browser smoke after R2](runs/2026-11-21_195807Z_tandemforge-smoke_61646df/RUN.md) |
| 2026-11-21 19:57:58 | tandemforge-sandbox-ui | `61646df` | pass | [R2 mission-check sandbox line and switch, with WCAG scan](runs/2026-11-21_195758Z_tandemforge-sandbox-ui_61646df/RUN.md) |
| 2026-11-21 19:55:30 | tandemforge-check-sandbox | `7b74f03` | pass | [R2: mission checks confined in the OS sandbox (ordinary user, Linux)](runs/2026-11-21_195530Z_tandemforge-check-sandbox_7b74f03/RUN.md) |
| 2026-11-21 19:53:16 | tandemforge-python | `7b74f03` | pass | [TandemForge Python suite with R2 mission-check sandbox (as root: process limits path)](runs/2026-11-21_195316Z_tandemforge-python_7b74f03/RUN.md) |
| 2026-11-21 19:48:27 | node-cpp | `ee0c5fd` | pass | [C++ node full suite with the bounded status reads](runs/2026-11-21_194827Z_node-cpp_ee0c5fd/RUN.md) |
| 2026-11-21 19:47:50 | node-ts | `ee0c5fd` | pass | [TypeScript node full suite with the bounded status reads](runs/2026-11-21_194750Z_node-ts_ee0c5fd/RUN.md) |
| 2026-11-21 19:47:50 | node-rust | `ee0c5fd` | pass | [Rust node full suite with the bounded status reads](runs/2026-11-21_194750Z_node-rust_ee0c5fd/RUN.md) |
| 2026-11-21 19:14:56 | node-cpp | `f87fc76` | pass | [C++ node tests after the vectors() lifetime fix](runs/2026-11-21_191456Z_node-cpp_f87fc76/RUN.md) |
| 2026-11-21 19:12:00 | node-cpp | `f87fc76` | pass | [C++ node tests on Windows (MinGW) after the vectors() lifetime fix](runs/2026-11-21_191200Z_node-cpp_f87fc76/RUN.md) |
| 2026-11-21 18:51:13 | tandemforge-static | `d8bfb69` | pass | [Static checks after R4](runs/2026-11-21_185113Z_tandemforge-static_d8bfb69/RUN.md) |
| 2026-11-21 18:49:47 | tandemforge-a11y | `d8bfb69` | pass | [Accessibility audit of every page after R4](runs/2026-11-21_184947Z_tandemforge-a11y_d8bfb69/RUN.md) |
| 2026-11-21 18:49:36 | tandemforge-slots-ui | `d8bfb69` | pass | [R4 missions-at-once control click-through and WCAG scan](runs/2026-11-21_184936Z_tandemforge-slots-ui_d8bfb69/RUN.md) |
| 2026-11-21 18:48:55 | tandemforge-smoke | `d8bfb69` | pass | [TandemForge browser smoke after R4](runs/2026-11-21_184855Z_tandemforge-smoke_d8bfb69/RUN.md) |
| 2026-11-21 18:46:31 | tandemforge-python | `d8bfb69` | pass | [TandemForge Python suite with R4 missions-at-once limit](runs/2026-11-21_184631Z_tandemforge-python_d8bfb69/RUN.md) |
| 2026-11-21 18:28:44 | docker-p2p | `d372a09` | pass | [Compose stack e2e: docker-p2p with e2e_check and a real browser through the P2P route (navigation probes)](runs/2026-11-21_182844Z_docker-p2p_d372a09/RUN.md) |
| 2026-11-21 18:25:24 | docker-p2p | `8c52841` | fail | [Compose stack e2e: docker-p2p with e2e_check and a real browser through the P2P route (with the web data key)](runs/2026-11-21_182524Z_docker-p2p_8c52841/RUN.md) |
| 2026-11-21 18:24:28 | dockerfile-pins | `fdd0b28` | pass | [PC build of the pinned netem and punch-test images](runs/2026-11-21_182428Z_dockerfile-pins_fdd0b28/RUN.md) |
| 2026-11-21 18:24:14 | dockerfile-pins | `fdd0b28` | pass | [Dockerfile pin check after skipping HistoryTest and pinning the two TEST ONLY images](runs/2026-11-21_182414Z_dockerfile-pins_fdd0b28/RUN.md) |
| 2026-11-21 18:20:17 | stuns | `e365c82` | pass | [P2P-AI-Stuns packaging (ADR-032 phase 4): p2preach stuns, image, Compose, master registry interop](runs/2026-11-21_182017Z_stuns_e365c82/RUN.md) |
| 2026-11-21 18:19:30 | docker-p2p | `feadb7c` | fail | [Compose stack e2e: docker-p2p with e2e_check and a real browser through the P2P route (rerun after the stage-order fix)](runs/2026-11-21_181930Z_docker-p2p_feadb7c/RUN.md) |
| 2026-11-21 18:16:38 | nodes | `0793bb1` | pass | [Node suites after merging main into #610 (activity list + master gate)](runs/2026-11-21_181638Z_nodes_0793bb1/RUN.md) |
| 2026-11-21 18:15:50 | docker-p2p | `ecf8cbd` | fail | [Compose stack e2e: docker-p2p with e2e_check and a real browser through the P2P route](runs/2026-11-21_181550Z_docker-p2p_ecf8cbd/RUN.md) |
| 2026-11-21 18:15:40 | p2p-runner | `ecf8cbd` | pass | [p2p.py runner unit tests with the docker-p2p --no-pull, --e2e-check and --browser helpers](runs/2026-11-21_181540Z_p2p-runner_ecf8cbd/RUN.md) |
| 2026-11-21 18:11:37 | tandemforge-static | `762056e` | pass | [TandemForge static checks for R3 and R5](runs/2026-11-21_181137Z_tandemforge-static_762056e/RUN.md) |
| 2026-11-21 18:09:49 | tandemforge-bench | `762056e` | pass | [TandemForge engine benchmarks (R5), cloud container](runs/2026-11-21_180949Z_tandemforge-bench_762056e/RUN.md) |
| 2026-11-21 18:08:55 | desktop | `c945cf1` | pass | [Desktop core tests after merging main into #609 (engine + master/STUN keys)](runs/2026-11-21_180855Z_desktop_c945cf1/RUN.md) |
| 2026-11-21 18:07:13 | tandemforge-bench | `200dc7c` | invalid | [INVALID (Stopped again with HTTP 429: the pacing cleared its own count after one wait while the server's sliding window still held the earlier requests. Fixed in bench.py (true sliding window); see th](runs/2026-11-21_180713Z_tandemforge-bench_200dc7c/RUN.md) |
| 2026-11-21 18:06:28 | tandemforge-bench | `d75d0df` | invalid | [INVALID (The benchmark stopped with HTTP 429: it sent more than the backend's 600 requests per minute (server.py rate limiter), so no results were produced; the verdict 'pass' was given before the run](runs/2026-11-21_180628Z_tandemforge-bench_d75d0df/RUN.md) |
| 2026-11-21 18:04:28 | tandemforge-python | `d75d0df` | pass | [TandemForge Python suite with project notes (R3) and R5](runs/2026-11-21_180428Z_tandemforge-python_d75d0df/RUN.md) |
| 2026-11-21 18:04:12 | tandemforge-notes-ui | `d75d0df` | pass | [Project notes click-through after R5 UI changes](runs/2026-11-21_180412Z_tandemforge-notes-ui_d75d0df/RUN.md) |
| 2026-11-21 18:03:50 | tandemforge-notes-ui | `d75d0df` | invalid | [INVALID (Recorded with the whole scratch folder as projects/input, which pulled in unrelated logs from the earlier R3 work (pytest, smoke, eslint, backend). The test result itself (9 passed) is correc](runs/2026-11-21_180350Z_tandemforge-notes-ui_d75d0df/RUN.md) |
| 2026-11-21 18:03:09 | tandemforge-smoke | `d75d0df` | pass | [TandemForge browser smoke test after R5 UI changes](runs/2026-11-21_180309Z_tandemforge-smoke_d75d0df/RUN.md) |
| 2026-11-21 18:01:49 | tandemforge-a11y | `d75d0df` | pass | [TandemForge accessibility audit after fixes (R5)](runs/2026-11-21_180149Z_tandemforge-a11y_d75d0df/RUN.md) |
| 2026-11-21 17:55:43 | e2e-tiers | `b40fcbf` | pass | [Tier routing e2e + web live Playwright suite, Go node port, real Ollama](runs/2026-11-21_175543Z_e2e-tiers_b40fcbf/RUN.md) |
| 2026-11-21 17:48:59 | desktop | `7548d96` | pass | [Desktop app follows the container engine: core, shell and webview checks](runs/2026-11-21_174859Z_desktop_7548d96/RUN.md) |
| 2026-11-21 17:38:59 | tandemforge-a11y | `381bdc5` | fail | [TandemForge accessibility audit, baseline before fixes (R5)](runs/2026-11-21_173859Z_tandemforge-a11y_381bdc5/RUN.md) |
| 2026-11-21 17:37:41 | e2e-tiers | `14344f0` | pass | [Tier routing e2e on the Go node port, real Ollama](runs/2026-11-21_173741Z_e2e-tiers_14344f0/RUN.md) |
| 2026-11-21 17:36:27 | container-engine | `003c9ed` | fail | [Unit tests for the engine setting (container_engine, p2p.py, release scripts, volunteer, Dockerfile pins)](runs/2026-11-21_173627Z_container-engine_003c9ed/RUN.md) |
| 2026-11-21 17:29:52 | licence-notices | `46e91a7` | pass | [third_party_notices: app stand-in packages skipped, unsafe keys still refused](runs/2026-11-21_172952Z_licence-notices_46e91a7/RUN.md) |
| 2026-11-21 17:05:01 | node-go | `ed416b1` | pass | [Go node package with job log lines (no test cache)](runs/2026-11-21_170501Z_node-go_ed416b1/RUN.md) |
| 2026-11-21 17:04:02 | node-cpp | `ed416b1` | pass | [C++ node full suite with job log lines](runs/2026-11-21_170402Z_node-cpp_ed416b1/RUN.md) |
| 2026-11-21 17:03:43 | node-rust | `ed416b1` | pass | [Rust node full suite with job log lines](runs/2026-11-21_170343Z_node-rust_ed416b1/RUN.md) |
| 2026-11-21 17:03:27 | node-ts | `ed416b1` | pass | [TypeScript node full suite with job log lines](runs/2026-11-21_170327Z_node-ts_ed416b1/RUN.md) |
| 2026-11-21 17:03:27 | node-go | `ed416b1` | pass | [Go node package with job log lines](runs/2026-11-21_170327Z_node-go_ed416b1/RUN.md) |
| 2026-11-21 17:00:21 | node-cpp | `46e91a7` | pass | [C++ node suite with the widened instant-pickup timing test](runs/2026-11-21_170021Z_node-cpp_46e91a7/RUN.md) |
| 2026-11-21 17:00:17 | node-python | `ed416b1` | pass | [Python node full suite with job log lines](runs/2026-11-21_170017Z_node-python_ed416b1/RUN.md) |
| 2026-11-21 17:00:17 | gateway | `ed416b1` | pass | [Go gateway package with gateway_request_id](runs/2026-11-21_170017Z_gateway_ed416b1/RUN.md) |
| 2026-11-21 16:50:08 | node-go | `c9fdcb1` | pass | [Go node package incl. file history vectors](runs/2026-11-21_165008Z_node-go_c9fdcb1/RUN.md) |
| 2026-11-21 16:50:00 | container-engine | `003c9ed` | pass | [Volunteer stack on Podman 5.6: rootful stops at the network check, rootless passes with isolation probes](runs/2026-11-21_165000Z_container-engine_003c9ed/RUN.md) |
| 2026-11-21 16:47:00 | node-python | `c9fdcb1` | pass | [Python node full suite with file history](runs/2026-11-21_164700Z_node-python_c9fdcb1/RUN.md) |
| 2026-11-21 16:40:51 | node-cpp | `bbc3b5c` | pass | [C++ node full suite with /activity](runs/2026-11-21_164051Z_node-cpp_bbc3b5c/RUN.md) |
| 2026-11-21 16:40:31 | node-rust | `bbc3b5c` | pass | [Rust node full suite with /activity](runs/2026-11-21_164031Z_node-rust_bbc3b5c/RUN.md) |
| 2026-11-21 16:40:16 | node-ts | `bbc3b5c` | pass | [TypeScript node full suite with /activity](runs/2026-11-21_164016Z_node-ts_bbc3b5c/RUN.md) |
| 2026-11-21 16:39:31 | node-go | `bbc3b5c` | pass | [Go node package incl. activity vectors](runs/2026-11-21_163931Z_node-go_bbc3b5c/RUN.md) |
| 2026-11-21 16:36:23 | node-python | `bbc3b5c` | pass | [Python node full suite with /activity](runs/2026-11-21_163623Z_node-python_bbc3b5c/RUN.md) |
| 2026-11-21 16:23:57 | tandemforge | `4aa08fd` | pass | [TandemForge Python suite before the roadmap audit](runs/2026-11-21_162357Z_tandemforge_4aa08fd/RUN.md) |
| 2026-11-21 16:18:33 | docs | `390e707` | pass | [API route coverage, its unit tests and the docs bundle check after the status refresh](runs/2026-11-21_161833Z_docs_390e707/RUN.md) |
| 2026-11-21 16:11:20 | gateway | `119c002` | pass | [Go gateway: client address behind trusted proxies (GATEWAY_TRUSTED_PROXIES)](runs/2026-11-21_161120Z_gateway_119c002/RUN.md) |
| 2026-11-21 16:03:41 | busy-heartbeat | `e2a46c4` | pass | [Go node /api/ps reads through ollama-guard, before (96933140) and after (e2a46c4) sharing status reads](runs/2026-11-21_160341Z_busy-heartbeat_e2a46c4/RUN.md) |
| 2026-11-21 16:00:43 | busy-heartbeat | `e2a46c4` | pass | [Busy-model mock (stalling status reads): python nodes](runs/2026-11-21_160043Z_busy-heartbeat_e2a46c4/RUN.md) |
| 2026-11-21 16:00:14 | busy-heartbeat | `e2a46c4` | pass | [Busy-model mock (stalling status reads): go nodes](runs/2026-11-21_160014Z_busy-heartbeat_e2a46c4/RUN.md) |
| 2026-11-21 15:58:25 | busy-heartbeat | `e2a46c4` | pass | [PC-like mock through ollama-guard: python nodes](runs/2026-11-21_155825Z_busy-heartbeat_e2a46c4/RUN.md) |
| 2026-11-21 15:57:00 | busy-heartbeat | `e2a46c4` | pass | [PC-like mock through ollama-guard: go nodes](runs/2026-11-21_155700Z_busy-heartbeat_e2a46c4/RUN.md) |
| 2026-11-21 15:56:56 | mock-ollama | `e2a46c4` | pass | [Mock drift check after MOCK_OLLAMA_TAGS_MS / BUSY_STALL](runs/2026-11-21_155656Z_mock-ollama_e2a46c4/RUN.md) |
| 2026-11-21 15:56:49 | ollama-guard | `e2a46c4` | pass | [ollama-guard tests after logging the refusal reason](runs/2026-11-21_155649Z_ollama-guard_e2a46c4/RUN.md) |
| 2026-11-21 15:55:54 | node-go | `e2a46c4` | pass | [Go node unit tests with shared status reads (race)](runs/2026-11-21_155554Z_node-go_e2a46c4/RUN.md) |
| 2026-11-21 15:43:04 | load | `29eced7` | invalid | [24 h soak rerun on the Windows PC (mock backends): aborted after 13 h 37 min by a Windows bugcheck](runs/2026-11-21_154304Z_load_29eced7/RUN.md) |
| 2026-11-21 15:43:02 | release | `e5d8da1` | pass | [release.py + release_app.py unit tests: build caches in Docker volumes on Windows](runs/2026-11-21_154302Z_release_e5d8da1/RUN.md) |
| 2026-11-21 15:34:01 | load | `9693314` | fail | [PC real-model load, Go nodes, with the cold-read bound: 105 of 131, 26 x 502 from guard rate limit](runs/2026-11-21_153401Z_load_9693314/RUN.md) |
| 2026-11-21 15:28:28 | load | `9693314` | pass | [PC real-model load, Python nodes, with the cold-read bound: 110 of 110 answered](runs/2026-11-21_152828Z_load_9693314/RUN.md) |
| 2026-11-21 15:26:18 | busy-heartbeat | `9a1fd95` | pass | [Busy-model mock after the cold-read bound: go nodes](runs/2026-11-21_152618Z_busy-heartbeat_9a1fd95/RUN.md) |
| 2026-11-21 15:25:21 | busy-heartbeat | `9a1fd95` | pass | [Busy-model mock after the cold-read bound: python nodes](runs/2026-11-21_152521Z_busy-heartbeat_9a1fd95/RUN.md) |
| 2026-11-21 15:22:03 | node-python | `9a1fd95` | pass | [Python node unit tests after the cold-read bound](runs/2026-11-21_152203Z_node-python_9a1fd95/RUN.md) |
| 2026-11-21 15:20:43 | node-go | `9a1fd95` | pass | [Go node unit tests after the cold-read bound](runs/2026-11-21_152043Z_node-go_9a1fd95/RUN.md) |
| 2026-11-21 15:13:30 | master | `9ef70b0` | pass | [ADR-032 phase 2: master opt-out switches on gateway, five nodes, setup and desktop](runs/2026-11-21_151330Z_master_9ef70b0/RUN.md) |
| 2026-11-21 15:10:17 | load | `29eced7` | fail | [PC real-model load, Go nodes, main 29eced7: 0 answered (status-read bound)](runs/2026-11-21_151017Z_load_29eced7/RUN.md) |
| 2026-11-21 15:02:52 | load | `29eced7` | fail | [PC real-model load, Python nodes, main 29eced7: 0 answered (status-read bound)](runs/2026-11-21_150252Z_load_29eced7/RUN.md) |
| 2026-11-21 12:15:00 | stun | `e2b05f6` | pass | [ADR-032 phase 1: setup STUN servers and Use TandemForge template](runs/2026-11-21_121500Z_stun_e2b05f6/RUN.md) |
| 2026-11-21 12:11:35 | release-app | `15441e7` | pass | [release_app.py unit tests: Linux build keeps cargo in Docker volumes](runs/2026-11-21_121135Z_release-app_15441e7/RUN.md) |
| 2026-11-18 04:12:00 | installers | `14b630b` | pass | [v0.1.0 draft upload of the desktop app and the IDE](runs/2026-11-18_041200Z_installers_14b630b/RUN.md) |
| 2026-11-18 01:16:00 | node-python | `14b630b` | pass | [Node Python tests after the Windows fixes](runs/2026-11-18_011600Z_node-python_14b630b/RUN.md) |
| 2026-11-18 01:15:37 | installers | `14b630b` | pass | [v0.1.0 release build and sign of desktop app and IDE (upload pending tag push)](runs/2026-11-18_011537Z_installers_14b630b/RUN.md) |
| 2026-11-18 01:14:44 | tandemforge-security-scan | `dff7e87` | pass | [TandemForge npm audit gate and its unit tests before merging PR 166](runs/2026-11-18_011444Z_tandemforge-security-scan_dff7e87/RUN.md) |
| 2026-11-18 01:10:30 | docs | `f1f17a8` | pass | [Docs bundle and link checks after merging main into PR 597](runs/2026-11-18_011030Z_docs_f1f17a8/RUN.md) |
| 2026-11-17 23:33:05 | node-go | `858ff7d` | pass | [p2preach and node tests after the Windows test fixes](runs/2026-11-17_233305Z_node-go_858ff7d/RUN.md) |
| 2026-11-17 22:53:58 | tandemforge-docs-shots | `7bd3cd1` | pass | [TandemForge documentation screenshots (18) from the demo backend](runs/2026-11-17_225358Z_tandemforge-docs-shots_7bd3cd1/RUN.md) |
| 2026-11-17 22:49:09 | docs-shots | `858ff7d` | pass | [Website documentation screenshots (13) from the production build in simulation mode](runs/2026-11-17_224909Z_docs-shots_858ff7d/RUN.md) |
| 2026-11-17 22:48:37 | docs-shots | `858ff7d` | pass | [Desktop app documentation screenshots (27) from the built view with the ui-smoke mock](runs/2026-11-17_224837Z_docs-shots_858ff7d/RUN.md) |
| 2026-11-17 21:05:10 | release | `fa61298` | pass | [release.py tests after merging main into PR 594](runs/2026-11-17_210510Z_release_fa61298/RUN.md) |
| 2026-11-17 20:16:58 | node-go | `787ab81` | pass | [Windows PC round 4: AppContainer isolation, final](runs/2026-11-17_201658Z_node-go_787ab81/RUN.md) |
| 2026-11-17 20:16:51 | node-go | `787ab81` | pass | [Go node internal/node on Linux plus Windows vet, after the AppContainer launcher](runs/2026-11-17_201651Z_node-go_787ab81/RUN.md) |
| 2026-11-17 20:13:48 | node-go | `93d41c3` | partial | [Windows PC round 3: --preserve-symlinks fix](runs/2026-11-17_201348Z_node-go_93d41c3/RUN.md) |
| 2026-11-17 20:12:00 | release | `32ae35c` | pass | [PC: verify --images of the multi-arch GHCR test release passes](runs/2026-11-17_201200Z_release_32ae35c/RUN.md) |
| 2026-11-17 20:09:09 | release | `325d395` | pass | [release.py tests: multi-arch verify checks SBOM per platform, not on the index](runs/2026-11-17_200909Z_release_325d395/RUN.md) |
| 2026-11-17 20:06:27 | release | `3017a96` | pass | [release.py tests after verify --images gets registry pull credentials](runs/2026-11-17_200627Z_release_3017a96/RUN.md) |
| 2026-11-17 20:05:00 | node-go | `c45565d` | fail | [Windows PC round 2: AppContainer tests after the error 203 fix](runs/2026-11-17_200500Z_node-go_c45565d/RUN.md) |
| 2026-11-17 19:56:00 | node-go | `ed5ecfe` | fail | [Windows PC round 1: AppContainer launcher, go test ./...](runs/2026-11-17_195600Z_node-go_ed5ecfe/RUN.md) |
| 2026-11-17 19:42:23 | accounts | `76ed3dd` | pass | [Account service smoke test after the passkey change](runs/2026-11-17_194223Z_accounts_76ed3dd/RUN.md) |
| 2026-11-17 19:42:19 | accounts | `76ed3dd` | pass | [Passkey sign-in in headless Chromium with a virtual authenticator, real p2p-accounts binary](runs/2026-11-17_194219Z_accounts_76ed3dd/RUN.md) |
| 2026-11-17 19:41:42 | installers | `3017a96` | partial | [PC release run 2: all installers built and signed; images published, registry verify failed on auth](runs/2026-11-17_194142Z_installers_3017a96/RUN.md) |
| 2026-11-17 19:41:16 | accounts | `76ed3dd` | pass | [Account service unit and attack tests with passkeys, race detector, 30 s CBOR fuzz](runs/2026-11-17_194116Z_accounts_76ed3dd/RUN.md) |
| 2026-11-17 19:28:05 | installers | `728f134` | partial | [PC unattended release run: key rotated, test image deleted, desktop installers built, IDE stopped at licence gate](runs/2026-11-17_192805Z_installers_728f134/RUN.md) |
| 2026-11-17 18:50:41 | node-python | `7d1c3e0` | pass | [Windows PC: Python node tools_v1 + delta against the real Go gateway](runs/2026-11-17_185041Z_node-python_7d1c3e0/RUN.md) |
| 2026-11-17 18:50:18 | node-python | `7d1c3e0` | pass | [Windows PC: Python node tool tests (tools_v1)](runs/2026-11-17_185018Z_node-python_7d1c3e0/RUN.md) |
| 2026-11-17 18:38:04 | busy-heartbeat | `f036dc6` | pass | [Busy-model mock e2e, Python nodes, after merging main](runs/2026-11-17_183804Z_busy-heartbeat_f036dc6/RUN.md) |
| 2026-11-17 18:36:54 | busy-heartbeat | `f036dc6` | pass | [Busy-model mock e2e, Go nodes, after merging main](runs/2026-11-17_183654Z_busy-heartbeat_f036dc6/RUN.md) |
| 2026-11-17 18:33:30 | gateway | `f036dc6` | pass | [Go gateway tests after merging main into PR 592](runs/2026-11-17_183330Z_gateway_f036dc6/RUN.md) |
| 2026-11-17 18:30:16 | admin-gui | `d07970b` | pass | [Admin GUI B/C/D after merging main into PR 586](runs/2026-11-17_183016Z_admin-gui_d07970b/RUN.md) |
| 2026-11-17 15:11:55 | busy-heartbeat | `75bd1b3` | pass | [AFTER the fix: go nodes, real Ollama qwen2.5:0.5b on CPU (re-run)](runs/2026-11-17_151155Z_busy-heartbeat_75bd1b3/RUN.md) |
| 2026-11-17 15:10:30 | busy-heartbeat | `75bd1b3` | pass | [AFTER the fix: python nodes, real Ollama qwen2.5:0.5b on CPU (re-run)](runs/2026-11-17_151030Z_busy-heartbeat_75bd1b3/RUN.md) |
| 2026-11-17 14:17:35 | busy-heartbeat | `75bd1b3` | invalid | [INVALID (Environment fault, not the code under test: the cloud's Ollama 0.40.16 (CPU, llama-server runner) stopped answering every /api/chat from the start of the run (each request ended after the nod](runs/2026-11-17_141735Z_busy-heartbeat_75bd1b3/RUN.md) |
| 2026-11-17 14:16:45 | busy-heartbeat | `75bd1b3` | pass | [AFTER the fix: go nodes, busy-model mock (8 s answers, status reads stall)](runs/2026-11-17_141645Z_busy-heartbeat_75bd1b3/RUN.md) |
| 2026-11-17 14:15:53 | busy-heartbeat | `bf6c7c3` | fail | [BEFORE the fix: go nodes, busy-model mock (8 s answers, status reads stall)](runs/2026-11-17_141553Z_busy-heartbeat_bf6c7c3/RUN.md) |
| 2026-11-17 14:15:10 | busy-heartbeat | `75bd1b3` | pass | [AFTER the fix: python nodes, busy-model mock (8 s answers, status reads stall)](runs/2026-11-17_141510Z_busy-heartbeat_75bd1b3/RUN.md) |
| 2026-11-17 14:14:28 | busy-heartbeat | `bf6c7c3` | fail | [BEFORE the fix: python nodes, busy-model mock (8 s answers, status reads stall)](runs/2026-11-17_141428Z_busy-heartbeat_bf6c7c3/RUN.md) |
| 2026-11-17 14:14:24 | mock-ollama | `75bd1b3` | pass | [Mock Ollama drift check with the busy-model mode](runs/2026-11-17_141424Z_mock-ollama_75bd1b3/RUN.md) |
| 2026-11-17 14:11:17 | node-python | `75bd1b3` | pass | [Python node unit tests with bounded Ollama status reads](runs/2026-11-17_141117Z_node-python_75bd1b3/RUN.md) |
| 2026-11-17 14:10:39 | node-go | `75bd1b3` | pass | [Go node unit tests with bounded Ollama status reads](runs/2026-11-17_141039Z_node-go_75bd1b3/RUN.md) |
| 2026-11-17 14:08:35 | gateway | `75bd1b3` | pass | [Go gateway unit tests with the busy keep-alive](runs/2026-11-17_140835Z_gateway_75bd1b3/RUN.md) |
| 2026-11-17 13:55:13 | gateway | `a5688df` | pass | [Go module full suite after the Windows temp-file fix](runs/2026-11-17_135513Z_gateway_a5688df/RUN.md) |
| 2026-11-17 13:55:12 | accounts | `a5688df` | pass | [Windows cross-check: go vet and test build of internal/accounts and cmd/p2p-accounts](runs/2026-11-17_135512Z_accounts_a5688df/RUN.md) |
| 2026-11-17 13:55:04 | accounts | `a5688df` | pass | [Account service unit tests (Linux, race) after the Windows temp-file fix](runs/2026-11-17_135504Z_accounts_a5688df/RUN.md) |
| 2026-11-17 13:31:39 | docker-build | `1ca136d` | fail | [Dependabot 587: docker build P2P-AI-Web/TypeScript/Dockerfile (node 26 alpine)](runs/2026-11-17_133139Z_docker-build_1ca136d/RUN.md) |
| 2026-11-17 13:31:36 | docker-build | `1ca136d` | pass | [Dependabot 587: docker build deploy/Dockerfile.directory](runs/2026-11-17_133136Z_docker-build_1ca136d/RUN.md) |
| 2026-11-17 13:31:16 | docker-build | `1ca136d` | pass | [Dependabot 587: docker build deploy/Dockerfile.node.go](runs/2026-11-17_133116Z_docker-build_1ca136d/RUN.md) |
| 2026-11-17 13:30:05 | docker-build | `1ca136d` | fail | [Dependabot 587: docker build deploy/Dockerfile.node.typescript](runs/2026-11-17_133005Z_docker-build_1ca136d/RUN.md) |
| 2026-11-17 13:29:50 | docker-build | `1ca136d` | pass | [Dependabot 587: docker build deploy/Dockerfile.site](runs/2026-11-17_132950Z_docker-build_1ca136d/RUN.md) |
| 2026-11-17 13:29:49 | docker-pins | `1ca136d` | fail | [Dependabot 587: Dockerfile pin checks](runs/2026-11-17_132949Z_docker-pins_1ca136d/RUN.md) |
| 2026-11-17 13:27:10 | tandemforge | `d410dc6` | pass | [TandemForge desktop: npm audit, lint and build (re-run)](runs/2026-11-17_132710Z_tandemforge_d410dc6/RUN.md) |
| 2026-11-17 13:26:44 | tandemforge | `b279d97` | pass | [TandemForge cargo fmt --check](runs/2026-11-17_132644Z_tandemforge_b279d97/RUN.md) |
| 2026-11-17 13:26:35 | tandemforge | `b279d97` | fail | [TandemForge desktop: npm audit, lint and build with typescript-eslint 8 and vite 6](runs/2026-11-17_132635Z_tandemforge_b279d97/RUN.md) |
| 2026-11-17 13:25:29 | sharded | `8bd0142` | fail | [S3b Qwen3 MoE stages, Vulkan (llvmpipe): split vs llama.cpp on Qwen3 dense and tiny qwen3moe](runs/2026-11-17_132529Z_sharded_8bd0142/RUN.md) |
| 2026-11-17 13:24:38 | tandemforge | `b279d97` | pass | [TandemForge Python suite after the no-AF_UNIX fix](runs/2026-11-17_132438Z_tandemforge_b279d97/RUN.md) |
| 2026-11-17 13:23:13 | sharded | `8bd0142` | pass | [S3b diagnostic: Q8_0 MoE fixtures vs llama.cpp with an f32 KV cache baseline (temporary patch)](runs/2026-11-17_132313Z_sharded_8bd0142/RUN.md) |
| 2026-11-17 13:19:42 | licence-review | `e04fd85` | pass | [PR 559: licence_review unit tests after the merge fix](runs/2026-11-17_131942Z_licence-review_e04fd85/RUN.md) |
| 2026-11-17 13:19:26 | licence-review | `e04fd85` | fail | [PR 559: licence report after merging the punch requirements](runs/2026-11-17_131926Z_licence-review_e04fd85/RUN.md) |
| 2026-11-17 13:18:53 | load | `119d06e` | invalid | [24 h soak on the Windows PC (mock backends): aborted after 14 h 43 min by a Windows Update restart](runs/2026-11-17_131853Z_load_119d06e/RUN.md) |
| 2026-11-17 13:18:28 | sharded | `8bd0142` | fail | [S3b Qwen3 MoE stages, CPU: full ctest + split vs llama.cpp on Qwen3 dense and tiny qwen3moe](runs/2026-11-17_131828Z_sharded_8bd0142/RUN.md) |
| 2026-11-17 13:17:55 | accounts | `8482f97` | pass | [PR 559 final: hub accounts end-to-end with the moved TLS pair](runs/2026-11-17_131755Z_accounts_8482f97/RUN.md) |
| 2026-11-17 13:17:11 | licences | `1194595` | fail | [Licence review with the node-punch lockfile](runs/2026-11-17_131711Z_licences_1194595/RUN.md) |
| 2026-11-17 13:16:03 | gateway | `8482f97` | pass | [PR 559 final: Go module tests after merging A2b](runs/2026-11-17_131603Z_gateway_8482f97/RUN.md) |
| 2026-11-17 13:14:18 | site-image | `d971823` | pass | [PR 559 (re-run 2): docker build of deploy/Dockerfile.site with the build CA secret](runs/2026-11-17_131418Z_site-image_d971823/RUN.md) |
| 2026-11-17 13:13:38 | decentralized-gateway | `d971823` | pass | [PR 559 (re-run): decentralized gateway tests with protocol built](runs/2026-11-17_131338Z_decentralized-gateway_d971823/RUN.md) |
| 2026-11-17 13:13:33 | docs | `d971823` | fail | [PR 559 (re-run): docs bundle and API docs checks](runs/2026-11-17_131333Z_docs_d971823/RUN.md) |
| 2026-11-17 13:12:46 | reach | `dc65c3c` | pass | [Two-NAT punch test, all seven scenarios incl. the Python node's dialer (python-cone, python-symmetric)](runs/2026-11-17_131246Z_reach_dc65c3c/RUN.md) |
| 2026-11-17 13:12:20 | site-image | `d971823` | fail | [PR 559 (re-run): docker build of deploy/Dockerfile.site (gateway-core moved)](runs/2026-11-17_131220Z_site-image_d971823/RUN.md) |
| 2026-11-17 13:12:15 | decentralized-gateway | `d971823` | fail | [PR 559 (re-run): gateway-core and decentralized gateway tests](runs/2026-11-17_131215Z_decentralized-gateway_d971823/RUN.md) |
| 2026-11-17 13:12:02 | release | `2cf072d` | pass | [release tests with SETUP_ONLY_SANDBOXES](runs/2026-11-17_131202Z_release_2cf072d/RUN.md) |
| 2026-11-17 13:11:58 | accounts | `2cf072d` | pass | [Account service tests with platform-aware owner-only checks; Windows build of the tests](runs/2026-11-17_131158Z_accounts_2cf072d/RUN.md) |
| 2026-11-17 13:10:34 | gateway | `d971823` | pass | [PR 559 (re-run) with main merged: Go module tests](runs/2026-11-17_131034Z_gateway_d971823/RUN.md) |
| 2026-11-17 13:08:39 | docs | `b721890` | fail | [PR 559: docs bundle and API docs checks](runs/2026-11-17_130839Z_docs_b721890/RUN.md) |
| 2026-11-17 13:08:34 | licence-review | `b721890` | fail | [PR 559: licence report without the retired gateways](runs/2026-11-17_130834Z_licence-review_b721890/RUN.md) |
| 2026-11-17 13:08:31 | site-image | `b721890` | fail | [PR 559: docker build of deploy/Dockerfile.site (gateway-core moved)](runs/2026-11-17_130831Z_site-image_b721890/RUN.md) |
| 2026-11-17 13:08:27 | decentralized-gateway | `b721890` | fail | [PR 559: gateway-core and decentralized gateway tests](runs/2026-11-17_130827Z_decentralized-gateway_b721890/RUN.md) |
| 2026-11-17 13:08:17 | reach | `dc65c3c` | pass | [Python node direct QUIC path: Go interop test, Go reach package, Python suites with and without aioquic](runs/2026-11-17_130817Z_reach_dc65c3c/RUN.md) |
| 2026-11-17 13:07:56 | reach | `31c6d19` | fail | [Two-NAT punch test with the Python node's dialer (python-cone, python-symmetric), first try](runs/2026-11-17_130756Z_reach_31c6d19/RUN.md) |
| 2026-11-17 13:07:30 | load | `119d06e` | fail | [Real-model load run 2: two Go nodes, qwen2.5-coder:7b on the host Ollama, 5 minutes](runs/2026-11-17_130730Z_load_119d06e/RUN.md) |
| 2026-11-17 13:06:45 | gateway | `b721890` | fail | [PR 559 (Go-only gateway) with main merged: Go module tests](runs/2026-11-17_130645Z_gateway_b721890/RUN.md) |
| 2026-11-17 13:05:50 | desktop | `ac6eb53` | pass | [Files and history page: core file_history.rs, file_history command, page and UI smoke](runs/2026-11-17_130550Z_desktop_ac6eb53/RUN.md) |
| 2026-11-17 13:04:39 | accounts | `4cfc1f1` | pass | [Hub carries accounts e2e on the merged tree (13 checks)](runs/2026-11-17_130439Z_accounts_4cfc1f1/RUN.md) |
| 2026-11-17 13:03:55 | distributed-cpp | `7d4f082` | invalid | [INVALID (Environment, not code: this cloud container's proxy answers 403 for github.com archive downloads, so CMake FetchContent (zstd, lz4, libsodium) could not fetch and nothing was compiled. The C+](runs/2026-11-17_130355Z_distributed-cpp_7d4f082/RUN.md) |
| 2026-11-17 13:02:49 | gateway | `4cfc1f1` | pass | [Go module full suite after merging main (tracing) into the A2b branch](runs/2026-11-17_130249Z_gateway_4cfc1f1/RUN.md) |
| 2026-11-17 13:02:05 | release | `2052686` | fail | [PR 564 (installers) with main merged: release tests](runs/2026-11-17_130205Z_release_2052686/RUN.md) |
| 2026-11-17 13:01:51 | docs | `3e5004c` | pass | [Relative links in the A2b docs](runs/2026-11-17_130151Z_docs_3e5004c/RUN.md) |
| 2026-11-17 13:00:05 | node-go | `b21c1a0` | pass | [Go node file history (GET /changes): new tests and every Go package](runs/2026-11-17_130005Z_node-go_b21c1a0/RUN.md) |
| 2026-11-17 12:59:36 | gateway | `d17b0e0` | pass | [go vet and govulncheck v1.9.0 on the Go module after A2b](runs/2026-11-17_125936Z_gateway_d17b0e0/RUN.md) |
| 2026-11-17 12:59:27 | accounts | `d17b0e0` | pass | [Account service smoke after the hub API (25 checks)](runs/2026-11-17_125927Z_accounts_d17b0e0/RUN.md) |
| 2026-11-17 12:59:24 | accounts | `d17b0e0` | pass | [A2a regression: gateway with pinned homes accepts account tokens (14 checks)](runs/2026-11-17_125924Z_accounts_d17b0e0/RUN.md) |
| 2026-11-17 12:59:05 | accounts | `d17b0e0` | pass | [Hub carries accounts to a member: real account service, hub and member (13 checks)](runs/2026-11-17_125905Z_accounts_d17b0e0/RUN.md) |
| 2026-11-17 12:58:59 | sharded | `9ff9c55` | pass | [S3a: Qwen3 dense split, Vulkan build, both stages on Vulkan (llvmpipe), plus full ctest with Qwen2](runs/2026-11-17_125859Z_sharded_9ff9c55/RUN.md) |
| 2026-11-17 12:57:29 | gateway | `69f8999` | pass | [PR 563 (tracing) with main merged: Go module tests with -race](runs/2026-11-17_125729Z_gateway_69f8999/RUN.md) |
| 2026-11-17 12:57:20 | sharded | `9ff9c55` | pass | [S3a: Qwen3 dense split, CPU build (plus full ctest with Qwen2)](runs/2026-11-17_125720Z_sharded_9ff9c55/RUN.md) |
| 2026-11-17 12:57:00 | gateway | `d17b0e0` | pass | [Go gateway module, full test suite, after A2b (hub carries accounts)](runs/2026-11-17_125700Z_gateway_d17b0e0/RUN.md) |
| 2026-11-17 12:56:39 | node-go | `8018c5b` | pass | [p2psandbox: go vet for Windows after replacing its stale TODO(security) comment](runs/2026-11-17_125639Z_node-go_8018c5b/RUN.md) |
| 2026-11-17 12:56:32 | node-go | `b0c1ac0` | invalid | [INVALID (Recorded before the comment change was committed, so the recorded commit b0c1ac0 does not hold the code that was checked. Re-run after the commit.): p2psandbox: go vet for Windows after repla](runs/2026-11-17_125632Z_node-go_b0c1ac0/RUN.md) |
| 2026-11-17 12:52:47 | desktop | `f6b2b81` | pass | [Network page live: node link read from a .env setup.sh wrote on the PC](runs/2026-11-17_125247Z_desktop_f6b2b81/RUN.md) |
| 2026-11-17 12:51:53 | node-python | `ddcfc2b` | pass | [Python node relay dial after merging main (tools_v1): reach tests with Go interop and the whole suite](runs/2026-11-17_125153Z_node-python_ddcfc2b/RUN.md) |
| 2026-11-17 12:51:34 | gateway | `e64f39d` | pass | [Go gateway and contextpool after merging main (key_issuer role)](runs/2026-11-17_125134Z_gateway_e64f39d/RUN.md) |
| 2026-11-17 12:51:23 | desktop | `f6b2b81` | pass | [Network page: core network.rs, node_link command, page and UI smoke](runs/2026-11-17_125123Z_desktop_f6b2b81/RUN.md) |
| 2026-11-17 12:50:10 | sharded | `620d6a9` | pass | [S2 prep: Vulkan build ctest after freeing the first stage pair before the tamper check (llvmpipe)](runs/2026-11-17_125010Z_sharded_620d6a9/RUN.md) |
| 2026-11-17 12:49:15 | tracing | `644074c` | pass | [Go gateway after the race fix: tracing tests x30 with -race, full suite](runs/2026-11-17_124915Z_tracing_644074c/RUN.md) |
| 2026-11-17 12:48:31 | gateway | `3aaf665` | pass | [Go gateway and contextpool after merging main (A2a account tokens)](runs/2026-11-17_124831Z_gateway_3aaf665/RUN.md) |
| 2026-11-17 12:47:54 | gateway | `529e5fa` | pass | [Go gateway suite after merging main (account tokens) into the key_issuer branch](runs/2026-11-17_124754Z_gateway_529e5fa/RUN.md) |
| 2026-11-17 12:47:17 | node-python | `8703dd3` | pass | [Python node in-process relay dial (reach.relays), with interop against the real Go relay and gateway agent](runs/2026-11-17_124717Z_node-python_8703dd3/RUN.md) |
| 2026-11-17 12:46:21 | sharded | `b0085b4` | pass | [S2 prep: Vulkan build ctest with an unequal split (16:8) and the new test knobs (llvmpipe)](runs/2026-11-17_124621Z_sharded_b0085b4/RUN.md) |
| 2026-11-17 12:46:05 | local-ci | `dcf890c` | pass | [local_ci.py tests after the PC-pass fixes (if_file, opt-in cargo target, missing requirements)](runs/2026-11-17_124605Z_local-ci_dcf890c/RUN.md) |
| 2026-11-17 12:45:56 | tandemforge | `1f81834` | pass | [TandemForge suite after syncing p2pnode 51d52b3 (tools_v1)](runs/2026-11-17_124556Z_tandemforge_1f81834/RUN.md) |
| 2026-11-17 12:44:15 | load | `119d06e` | fail | [First load run with a real model: two Python nodes, qwen2.5-coder:7b on the host Ollama (AMD GPU) through ollama-guard](runs/2026-11-17_124415Z_load_119d06e/RUN.md) |
| 2026-11-17 12:44:11 | installers | `db30056` | fail | [First PC run: installer build (Windows ok, Linux builder failed) and GHCR test publish (pushed, signing failed)](runs/2026-11-17_124411Z_installers_db30056/RUN.md) |
| 2026-11-17 12:44:09 | contextpool | `1f024b5` | pass | [Context pool unit tests and large-repo build after the rebuild fix](runs/2026-11-17_124409Z_contextpool_1f024b5/RUN.md) |
| 2026-11-17 12:43:44 | release | `479c891` | partial | [release.py, release_app.py and local_ci unit tests after the PC-run fixes](runs/2026-11-17_124344Z_release_479c891/RUN.md) |
| 2026-11-17 12:43:43 | desktop | `2c13468` | pass | [Security page live: real isolation probes and egress log from a PC stack, parsed by core security.rs](runs/2026-11-17_124343Z_desktop_2c13468/RUN.md) |
| 2026-11-17 12:41:46 | docs | `d9b3222` | pass | [Link check of the A2a docs](runs/2026-11-17_124146Z_docs_d9b3222/RUN.md) |
| 2026-11-17 09:17:16 | gateway | `babbfc1` | pass | [govulncheck of the whole Go gateway module with the pinned toolchain](runs/2026-11-17_091716Z_gateway_babbfc1/RUN.md) |
| 2026-11-17 09:17:14 | accounts | `babbfc1` | pass | [Account service smoke test after the shared helper change](runs/2026-11-17_091714Z_accounts_babbfc1/RUN.md) |
| 2026-11-17 09:17:05 | accounts | `babbfc1` | pass | [Real Go gateway accepts tokens from the real account service](runs/2026-11-17_091705Z_accounts_babbfc1/RUN.md) |
| 2026-11-17 09:16:32 | secrets | `bee8953` | fail | [gitleaks 8.30.1 full-history scan with .gitleaksignore](runs/2026-11-17_091632Z_secrets_bee8953/RUN.md) |
| 2026-11-17 09:16:29 | licence-review | `bee8953` | fail | [Dependency licence report regenerated after Next.js 16.4.6](runs/2026-11-17_091629Z_licence-review_bee8953/RUN.md) |
| 2026-11-17 09:16:28 | licence-review | `bee8953` | pass | [licence_review unit tests](runs/2026-11-17_091628Z_licence-review_bee8953/RUN.md) |
| 2026-11-17 09:16:21 | node-python | `5bb4573` | pass | [bandit + semgrep on the tools_v1 change](runs/2026-11-17_091621Z_node-python_5bb4573/RUN.md) |
| 2026-11-17 09:16:15 | node-python | `5bb4573` | pass | [Python node delta against the real Go gateway (no tools, regression)](runs/2026-11-17_091615Z_node-python_5bb4573/RUN.md) |
| 2026-11-17 09:16:08 | node-python | `5bb4573` | pass | [Python node tools_v1 + delta against the real Go gateway](runs/2026-11-17_091608Z_node-python_5bb4573/RUN.md) |
| 2026-11-17 09:16:00 | admin-gui | `ac649a2` | partial | [Admin page at 390 px on Windows (D) in headless Edge: layout and tabs pass, one browser-level 404 each](runs/2026-11-17_091600Z_admin-gui_ac649a2/RUN.md) |
| 2026-11-17 09:15:24 | gateway | `babbfc1` | pass | [Go gateway module, full suite after the schema fix (Go 1.27.4)](runs/2026-11-17_091524Z_gateway_babbfc1/RUN.md) |
| 2026-11-17 09:15:12 | contextpool | `bee8953` | fail | [Context pool large-repo build (Go stdlib + cargo registry sources)](runs/2026-11-17_091512Z_contextpool_bee8953/RUN.md) |
| 2026-11-17 09:14:27 | admin-gui | `3a5ed45` | fail | [Admin page at 390 px on Windows (D), attempt 2: Edge closed at launch](runs/2026-11-17_091427Z_admin-gui_3a5ed45/RUN.md) |
| 2026-11-17 09:13:31 | gateway | `bee8953` | pass | [Go gateway and contextpool unit tests (web_search, docs_lookup, large-repo test skipped)](runs/2026-11-17_091331Z_gateway_bee8953/RUN.md) |
| 2026-11-17 09:13:21 | web | `36a3944` | pass | [Web unit tests with GATEWAY_KEY_ISSUER_KEY](runs/2026-11-17_091321Z_web_36a3944/RUN.md) |
| 2026-11-17 09:13:17 | test-matrix | `bee8953` | pass | [test_matrix real stack on the three dev-core images (re-run)](runs/2026-11-17_091317Z_test-matrix_bee8953/RUN.md) |
| 2026-11-17 09:13:17 | gateway | `36a3944` | pass | [Go gateway full test suite with the key_issuer role](runs/2026-11-17_091317Z_gateway_36a3944/RUN.md) |
| 2026-11-17 09:13:10 | node-python | `5bb4573` | pass | [Python node suite with workspace tools (tools_v1)](runs/2026-11-17_091310Z_node-python_5bb4573/RUN.md) |
| 2026-11-17 09:12:51 | sandbox-images | `bee8953` | pass | [Cloud build of sandbox dev-core-ubi9 (re-run 3, gcc 11.5.0-17.el9_9)](runs/2026-11-17_091251Z_sandbox-images_bee8953/RUN.md) |
| 2026-11-17 09:12:33 | gateway | `7435590` | fail | [Go gateway module, full test suite with account tokens (Go 1.27.4)](runs/2026-11-17_091233Z_gateway_7435590/RUN.md) |
| 2026-11-17 09:12:32 | desktop | `e58ac0e` | pass | [Connectivity page after merging main's Security page: core, shell, UI tests and smoke (rerun 2)](runs/2026-11-17_091232Z_desktop_e58ac0e/RUN.md) |
| 2026-11-17 09:12:08 | desktop | `25e6672` | fail | [Connectivity page after merging main's Security page: core, shell, UI tests and smoke (rerun)](runs/2026-11-17_091208Z_desktop_25e6672/RUN.md) |
| 2026-11-17 09:11:51 | desktop | `b26bdac` | fail | [Connectivity page after merging main's Security page: core, shell, UI tests and smoke](runs/2026-11-17_091151Z_desktop_b26bdac/RUN.md) |
| 2026-11-17 09:10:53 | sharded | `8639108` | pass | [S1 re-run: C++ runtime ctest, Vulkan build, both stages on Vulkan (llvmpipe software driver), plus whole-model Vulkan sm](runs/2026-11-17_091053Z_sharded_8639108/RUN.md) |
| 2026-11-17 09:10:06 | sharded | `8639108` | pass | [S1 re-run: C++ runtime ctest, CPU build, real model](runs/2026-11-17_091006Z_sharded_8639108/RUN.md) |
| 2026-11-17 09:09:23 | test-matrix | `cc11aa0` | fail | [test_matrix real stack on the three dev-core images](runs/2026-11-17_090923Z_test-matrix_cc11aa0/RUN.md) |
| 2026-11-17 09:09:20 | sandbox-images | `cc11aa0` | fail | [Cloud build of sandbox dev-core-ubi9 (re-run 2)](runs/2026-11-17_090920Z_sandbox-images_cc11aa0/RUN.md) |
| 2026-11-17 09:08:54 | desktop | `412d9d9` | pass | [Security page: core security.rs, two Tauri commands, page and UI smoke](runs/2026-11-17_090854Z_desktop_412d9d9/RUN.md) |
| 2026-11-17 09:08:32 | sharded | `b2cf6ca` | fail | [S1: C++ runtime ctest, Vulkan build, both stages on Vulkan (Mesa llvmpipe software driver)](runs/2026-11-17_090832Z_sharded_b2cf6ca/RUN.md) |
| 2026-11-17 09:07:44 | sharded | `b2cf6ca` | pass | [S1: C++ runtime ctest, CPU build, real model, stages through the new scheduler path](runs/2026-11-17_090744Z_sharded_b2cf6ca/RUN.md) |
| 2026-11-17 09:07:36 | desktop | `dc53265` | pass | [Connectivity NAT check live with Docker and the real reach image (PC)](runs/2026-11-17_090736Z_desktop_dc53265/RUN.md) |
| 2026-11-17 09:06:55 | desktop | `dc53265` | pass | [Connectivity page: core, shell, UI tests and smoke (ADR-026 phase 5)](runs/2026-11-17_090655Z_desktop_dc53265/RUN.md) |
| 2026-11-17 09:05:00 | admin-gui | `119d06e` | partial | [Admin GUI B+C on Windows: two Go gateways on real Redis, allow-list on Go and Rust (D failed to launch Edge)](runs/2026-11-17_090500Z_admin-gui_119d06e/RUN.md) |
| 2026-11-17 09:04:00 | web | `db23e15` | pass | [npm audit of the web app after the Next.js bump](runs/2026-11-17_090400Z_web_db23e15/RUN.md) |
| 2026-11-17 09:03:28 | web | `db23e15` | pass | [Web browser suite: no style attributes, no CSP violations, Next.js 16.4.6](runs/2026-11-17_090328Z_web_db23e15/RUN.md) |
| 2026-11-17 09:03:03 | docs | `b09f584` | pass | [Link check of the account service docs](runs/2026-11-17_090303Z_docs_b09f584/RUN.md) |
| 2026-11-17 09:03:02 | web | `db23e15` | pass | [Web unit tests with style-src-attr 'none' and Next.js 16.4.6](runs/2026-11-17_090302Z_web_db23e15/RUN.md) |
| 2026-11-17 09:02:29 | accounts | `b09f584` | fail | [govulncheck of the account service with the container's Go 1.26.0 (expected findings)](runs/2026-11-17_090229Z_accounts_b09f584/RUN.md) |
| 2026-11-17 09:02:15 | accounts | `b09f584` | pass | [govulncheck and go vet of the account service](runs/2026-11-17_090215Z_accounts_b09f584/RUN.md) |
| 2026-11-17 09:02:02 | accounts | `b09f584` | pass | [Account service smoke test of the real binary](runs/2026-11-17_090202Z_accounts_b09f584/RUN.md) |
| 2026-11-17 09:01:41 | accounts | `b09f584` | pass | [Account service unit and attack tests (race detector)](runs/2026-11-17_090141Z_accounts_b09f584/RUN.md) |
| 2026-11-17 08:57:34 | tracing | `25c2313` | pass | [Volunteer --tracing option: setup, options list, compose hardening, desktop core](runs/2026-11-17_085734Z_tracing_25c2313/RUN.md) |
| 2026-11-17 08:57:28 | tracing | `25c2313` | pass | [Tracing against a real Jaeger 2.23.0](runs/2026-11-17_085728Z_tracing_25c2313/RUN.md) |
| 2026-11-17 08:57:25 | tracing | `25c2313` | pass | [Go gateway: govulncheck (current release)](runs/2026-11-17_085725Z_tracing_25c2313/RUN.md) |
| 2026-11-17 08:57:19 | desktop | `4a3de49` | pass | [Real volunteer stack on the PC: Sign-ins and keys, Models and Activity in the app window (dk21)](runs/2026-11-17_085719Z_desktop_4a3de49-2/RUN.md) |
| 2026-11-17 08:57:19 | desktop | `4a3de49` | pass | [Desktop app build and checks on the Windows PC at main 4a3de497 (dk21)](runs/2026-11-17_085719Z_desktop_4a3de49/RUN.md) |
| 2026-11-17 08:56:36 | local-ci | `debaf30` | partial | [local-ci first scheduled passes on the Windows PC (10 commits, 3 repos)](runs/2026-11-17_085636Z_local-ci_debaf30/RUN.md) |
| 2026-11-17 08:55:31 | local-ci | `14d9cd5` | pass | [local-ci config after merging main into the Go-only branch](runs/2026-11-17_085531Z_local-ci_14d9cd5/RUN.md) |
| 2026-11-17 08:55:09 | sharded | `7d7ef72` | pass | [S0: C++ runtime ctest with the real Qwen2.5-0.5B model, CPU, two stages in one process](runs/2026-11-17_085509Z_sharded_7d7ef72/RUN.md) |
| 2026-11-17 08:55:03 | tracing | `25c2313` | fail | [Go gateway: tracing unit tests, full suite, vet, govulncheck](runs/2026-11-17_085503Z_tracing_25c2313/RUN.md) |
| 2026-11-17 08:55:00 | admin-gui | `259cd1a` | fail | [Admin script B-D on Windows, attempts 1-2: harness setup failures](runs/2026-11-17_085500Z_admin-gui_259cd1a/RUN.md) |
| 2026-11-17 08:54:40 | node-typescript | `dbacfaa` | pass | [TypeScript node suite with the updated protocol copy (endpoint.ts)](runs/2026-11-17_085440Z_node-typescript_dbacfaa/RUN.md) |
| 2026-11-17 08:54:31 | installers | `13b1bc5` | pass | [Linux .deb/.rpm bundle of the desktop app with the new bundle settings (re-run)](runs/2026-11-17_085431Z_installers_13b1bc5/RUN.md) |
| 2026-11-17 08:54:06 | decentralized-gateway | `dbacfaa` | pass | [Decentralized gateway suite with DGW_ACCOUNTS_HASH=pbkdf2 and the directory POST address check](runs/2026-11-17_085406Z_decentralized-gateway_dbacfaa/RUN.md) |
| 2026-11-17 08:54:04 | decentralized-protocol | `dbacfaa` | pass | [Protocol library tests with the connect-time address check](runs/2026-11-17_085404Z_decentralized-protocol_dbacfaa/RUN.md) |
| 2026-11-17 08:53:39 | installers | `13b1bc5` | invalid | [INVALID (The check script exited 2: 'dpkg-deb -c \| grep -q' broke the pipe under set -o pipefail. The bundle itself built and listed LICENSE, NOTICE and THIRD-PARTY-NOTICES.txt, but the verdict pass w](runs/2026-11-17_085339Z_installers_13b1bc5/RUN.md) |
| 2026-11-17 08:52:41 | release | `13b1bc5` | pass | [Licence gate: desktop app](runs/2026-11-17_085241Z_release_13b1bc5-2/RUN.md) |
| 2026-11-17 08:52:41 | release | `13b1bc5` | partial | [release.py unit tests incl. new multi-arch and sign --dir checks](runs/2026-11-17_085241Z_release_13b1bc5/RUN.md) |
| 2026-11-17 08:52:40 | release | `13b1bc5` | pass | [release_app.py and third_party_notices.py unit tests](runs/2026-11-17_085240Z_release_13b1bc5/RUN.md) |
| 2026-11-17 08:51:51 | scripts | `5110a8c` | partial | [Script tests touched by the gateway retirement, compared with main](runs/2026-11-17_085151Z_scripts_5110a8c/RUN.md) |
| 2026-11-17 08:51:29 | tandemforge | `5234ad3` | pass | [TandemForge suite after syncing the embedded node to P2P-AI 7d7ef72 (delta_v1)](runs/2026-11-17_085129Z_tandemforge_5234ad3/RUN.md) |
| 2026-11-17 08:50:54 | admin-gui | `259cd1a` | pass | [Windows native tests of the four gateways (admin GUI checklist A) + govulncheck](runs/2026-11-17_085054Z_admin-gui_259cd1a/RUN.md) |
| 2026-11-17 08:50:39 | scripts | `8120fba` | invalid | [INVALID (The wrapper loop piped each test through tail, so a failing test did not change the exit code and the run was recorded as pass although test_release, test_check_api_docs and test_check_docker](runs/2026-11-17_085039Z_scripts_8120fba/RUN.md) |
| 2026-11-17 08:50:18 | e2e-matrix | `8120fba` | partial | [Node matrix attached straight to the Go node port (mock Ollama)](runs/2026-11-17_085018Z_e2e-matrix_8120fba/RUN.md) |
| 2026-11-17 08:49:40 | sandbox-images | `cc11aa0` | pass | [Cloud build of sandbox dev-core-ubuntu2604 (re-run)](runs/2026-11-17_084940Z_sandbox-images_cc11aa0-2/RUN.md) |
| 2026-11-17 08:49:40 | sandbox-images | `cc11aa0` | fail | [Cloud build of sandbox dev-core-ubi9 (re-run)](runs/2026-11-17_084940Z_sandbox-images_cc11aa0/RUN.md) |
| 2026-11-17 08:49:39 | sandbox-images | `cc11aa0` | pass | [Cloud build of sandbox dev-all-debian12 (re-run)](runs/2026-11-17_084939Z_sandbox-images_cc11aa0/RUN.md) |
| 2026-11-17 08:49:28 | decentralized-gateway | `8120fba` | pass | [gateway-core and decentralized gateway tests after the move](runs/2026-11-17_084928Z_decentralized-gateway_8120fba/RUN.md) |
| 2026-11-17 08:48:51 | gateway-conformance | `8120fba` | pass | [Conformance suite on the Go and decentralized gateways after ADR-030](runs/2026-11-17_084851Z_gateway-conformance_8120fba/RUN.md) |
| 2026-11-17 08:48:45 | desktop-commander | `975420c` | pass | [Desktop Commander real stack on the Linux-built image](runs/2026-11-17_084845Z_desktop-commander_975420c/RUN.md) |
| 2026-11-17 08:48:42 | sandbox-images | `975420c` | fail | [Cloud build of sandbox dev-core-ubuntu2604](runs/2026-11-17_084842Z_sandbox-images_975420c/RUN.md) |
| 2026-11-17 08:48:39 | sandbox-images | `975420c` | fail | [Cloud build of sandbox dev-core-ubi9](runs/2026-11-17_084839Z_sandbox-images_975420c/RUN.md) |
| 2026-11-17 08:48:37 | sandbox-images | `975420c` | pass | [Cloud build of sandbox dev-core-debian12](runs/2026-11-17_084837Z_sandbox-images_975420c/RUN.md) |
| 2026-11-17 08:47:55 | reach | `26eb878` | pass | [Phase 4 router mapping: Go unit tests with the race detector, vet, gofmt and govulncheck (Nodes Go module), after the br](runs/2026-11-17_084755Z_reach_26eb878/RUN.md) |
| 2026-11-17 08:46:38 | node-python | `24eb9fd` | pass | [Bandit and Semgrep on the Python node delta change and its e2e script](runs/2026-11-17_084638Z_node-python_24eb9fd/RUN.md) |
| 2026-11-17 08:46:02 | sandbox-images | `975420c` | invalid | [INVALID (The image built (sha256:f1ec69d0..., 4.1 GB) but build.sh was edited while bash was still reading it, so the script ended with a syntax error (exit 2). Re-run as a new record.): Cloud build o](runs/2026-11-17_084602Z_sandbox-images_975420c/RUN.md) |
| 2026-11-17 08:45:33 | local-ci | `c32d57f` | pass | [local_ci.py dry-run pass on the real P2P-AI-IDE repo (main + open PR), no statuses posted](runs/2026-11-17_084533Z_local-ci_c32d57f/RUN.md) |
| 2026-11-17 08:45:20 | reach | `b73cc5f` | fail | [Phase 4 router mapping: Go unit tests with the race detector, vet, gofmt and govulncheck (Nodes Go module), rerun with p](runs/2026-11-17_084520Z_reach_b73cc5f/RUN.md) |
| 2026-11-17 08:45:18 | local-ci | `c32d57f` | pass | [local_ci.py tests after CA/proxy env and dry-run state fix](runs/2026-11-17_084518Z_local-ci_c32d57f/RUN.md) |
| 2026-11-17 08:44:53 | admin-gui | `ddb634a` | pass | [Admin GUI pass B/C/D in the cloud: two Go gateways on real Redis, allow-list, 390 px Chromium](runs/2026-11-17_084453Z_admin-gui_ddb634a/RUN.md) |
| 2026-11-17 08:44:04 | reach | `b73cc5f` | invalid | [INVALID (The recorder saw exit code 0 only because the command piped go test into grep and govulncheck into tail without pipefail. The log shows a race-detector failure in internal/node TestBackendBre](runs/2026-11-17_084404Z_reach_b73cc5f/RUN.md) |
| 2026-11-17 08:44:03 | sandbox-images | `975420c` | pass | [Cloud build of sandbox-desktop-commander-debian12 (bases from mirror.gcr.io)](runs/2026-11-17_084403Z_sandbox-images_975420c/RUN.md) |
| 2026-11-17 08:44:00 | reach | `b73cc5f` | pass | [Phase 4 router mapping: all five two-NAT scenarios on the PC, 66 of 66](runs/2026-11-17_084400Z_reach_b73cc5f/RUN.md) |
| 2026-11-17 08:44:00 | node-python | `24eb9fd` | pass | [Python node full suite with delta_v1 and the flat workspace results](runs/2026-11-17_084400Z_node-python_24eb9fd/RUN.md) |
| 2026-11-17 08:43:53 | node-python | `24eb9fd` | pass | [Python node delta_v1 on a real Go gateway](runs/2026-11-17_084353Z_node-python_24eb9fd/RUN.md) |
| 2026-11-17 08:43:46 | gateway | `6e68237` | pass | [Go gateway vet + full race test suite with MCP exec sessions](runs/2026-11-17_084346Z_gateway_6e68237/RUN.md) |
| 2026-11-17 08:43:29 | tandemforge | `45b0c36` | pass | [TandemForge Python backend suite after the strict CSP change](runs/2026-11-17_084329Z_tandemforge_45b0c36/RUN.md) |
| 2026-11-17 08:43:28 | sandbox-images | `975420c` | fail | [Cloud build of sandbox-desktop-commander-debian12](runs/2026-11-17_084328Z_sandbox-images_975420c/RUN.md) |
| 2026-11-17 08:41:48 | local-ci | `2a606ae` | pass | [local_ci.py unit + end-to-end tests (fake gh, local origin)](runs/2026-11-17_084148Z_local-ci_2a606ae/RUN.md) |
| 2026-11-17 08:41:19 | tandemforge | `45b0c36` | invalid | [INVALID (Test setup fault: the 9 hostrun tests start a confined child with a clean environment, so PYTHONPATH does not reach it (ModuleNotFoundError: tandemforge.hostrun.confine). The package must be](runs/2026-11-17_084119Z_tandemforge_45b0c36/RUN.md) |
| 2026-11-17 08:41:17 | release | `56e497b` | fail | [Baseline: peer-node sandbox-image test on main](runs/2026-11-17_084117Z_release_56e497b/RUN.md) |
| 2026-11-17 08:41:09 | desktop | `63c480c` | pass | [Desktop app: Sign-ins and keys and the wider .env read-back (core, shell, UI smoke)](runs/2026-11-17_084109Z_desktop_63c480c/RUN.md) |
| 2026-11-17 08:41:07 | release | `4e3786b` | partial | [release.py and setup image tests after the deprecation lines](runs/2026-11-17_084107Z_release_4e3786b/RUN.md) |
| 2026-11-17 08:40:58 | tandemforge | `45b0c36` | invalid | [INVALID (Test setup fault: --env only records a variable, it does not set it, so PYTHONPATH was missing and every test module failed to import (ModuleNotFoundError: tandemforge). Re-run with env PYTHO](runs/2026-11-17_084058Z_tandemforge_45b0c36/RUN.md) |
| 2026-11-17 08:40:55 | node-manager | `4e3786b` | pass | [Node Manager tests after the deprecation notice](runs/2026-11-17_084055Z_node-manager_4e3786b/RUN.md) |
| 2026-11-17 08:40:30 | tandemforge | `45b0c36` | pass | [TandemForge desktop UI under the new strict CSP: every page, plus negative control](runs/2026-11-17_084030Z_tandemforge_45b0c36/RUN.md) |
| 2026-11-17 08:37:25 | docs | `47622e7` | pass | [Link check of the universal accounts design docs](runs/2026-11-17_083725Z_docs_47622e7/RUN.md) |
| 2026-11-17 08:29:27 | tandemforge | `2a94c32` | pass | [TandemForge desktop: type check, i18n check and build with the Stop button](runs/2026-11-17_082927Z_tandemforge_2a94c32/RUN.md) |
| 2026-11-17 08:29:13 | tandemforge | `2a94c32` | fail | [Semgrep again on the e2e scripts after the argv fix](runs/2026-11-17_082913Z_tandemforge_2a94c32/RUN.md) |
| 2026-11-17 08:29:00 | reach | `8691cfd` | fail | [Phase 4 router mapping, first PC run of the portmap scenario: mapping works, punch fails](runs/2026-11-17_082900Z_reach_8691cfd/RUN.md) |
| 2026-11-17 08:28:47 | tandemforge | `2a94c32` | pass | [Gateway panel in Chromium plus client checks, after moving the key out of argv](runs/2026-11-17_082847Z_tandemforge_2a94c32/RUN.md) |
| 2026-11-17 08:27:35 | tandemforge | `2a94c32` | pass | [Bandit and Semgrep on the gateway-mission Stop change and the UI check](runs/2026-11-17_082735Z_tandemforge_2a94c32/RUN.md) |
| 2026-11-17 08:25:21 | tandemforge | `2a94c32` | pass | [TandemForge full Python suite with the gateway-mission Stop](runs/2026-11-17_082521Z_tandemforge_2a94c32/RUN.md) |
| 2026-11-17 08:24:44 | tandemforge | `2a94c32` | pass | [Gateway panel clicked through in Chromium on a real Go gateway, node and sandbox, with Stop (after the Stop fix)](runs/2026-11-17_082444Z_tandemforge_2a94c32/RUN.md) |
| 2026-11-17 08:21:58 | tandemforge | `73a7764` | fail | [Gateway panel clicked through in Chromium on a real Go gateway, node and sandbox, with Stop](runs/2026-11-17_082158Z_tandemforge_73a7764/RUN.md) |
| 2026-11-17 08:18:31 | reach | `705d292` | pass | [Setup rendezvous options: volunteer reach and options tests, desktop core join files](runs/2026-11-17_081831Z_reach_705d292/RUN.md) |
| 2026-11-17 08:18:23 | reach | `705d292` | pass | [remote_gateway_e2e --via-reach with a rendezvous: full node join through a relay, setup.sh --gateway-rendezvous](runs/2026-11-17_081823Z_reach_705d292/RUN.md) |
| 2026-11-17 08:03:29 | reach | `d220965` | pass | [Phase 3b unit suites: Go reach agent and commands, Go gateway with the rendezvous, TypeScript directory](runs/2026-11-17_080329Z_reach_d220965/RUN.md) |
| 2026-11-17 08:03:21 | reach | `a773b6e` | pass | [punch_nat_e2e --scenario all: relay punch (cone, symmetric) and no-relay rendezvous punch (Go rendezvous, TypeScript dir](runs/2026-11-17_080321Z_reach_a773b6e/RUN.md) |
| 2026-11-17 07:57:11 | desktop | `b34c26b` | pass | [Missions and Experimental controls in the real app window on the PC (dk20)](runs/2026-11-17_075711Z_desktop_b34c26b/RUN.md) |
| 2026-11-17 07:57:02 | desktop | `b34c26b` | pass | [Desktop app release build on the Windows PC (dk20)](runs/2026-11-17_075702Z_desktop_b34c26b/RUN.md) |
| 2026-11-17 07:13:43 | federation | `ea821d2` | pass | [Hub link through a CONNECT proxy: Go gateway, TypeScript gateway and runner tests (phase 3a)](runs/2026-11-17_071343Z_federation_ea821d2/RUN.md) |
| 2026-11-17 07:13:37 | federation | `ea821d2` | pass | [docker-federation --via-reach: hub behind one NAT, members behind another, member links through a relay (pass)](runs/2026-11-17_071337Z_federation_ea821d2/RUN.md) |
| 2026-11-17 07:11:39 | federation | `f38719f` | fail | [docker-federation --via-reach: hub behind one NAT, members behind another, member links through a relay (first PC run)](runs/2026-11-17_071139Z_federation_f38719f/RUN.md) |
| 2026-11-17 07:11:31 | desktop | `b9edb73` | pass | [Desktop app: Models and Activity pages (core, shell, view tests, UI smoke)](runs/2026-11-17_071131Z_desktop_b9edb73/RUN.md) |
| 2026-11-17 07:10:21 | node-go | `b9edb73` | pass | [Go node: activity list (G1) and full suite (re-run)](runs/2026-11-17_071021Z_node-go_b9edb73/RUN.md) |
| 2026-11-17 07:10:02 | node-go | `b9edb73` | fail | [Go node: activity list (G1) and full suite](runs/2026-11-17_071002Z_node-go_b9edb73/RUN.md) |
| 2026-11-17 06:58:31 | tandemforge | `cb5d6b7` | fail | [Bandit on the C4c real-stack script](runs/2026-11-17_065831Z_tandemforge_cb5d6b7/RUN.md) |
| 2026-11-17 06:58:28 | tandemforge | `86330e2` | pass | [Semgrep on the gateway missions module (C4c)](runs/2026-11-17_065828Z_tandemforge_86330e2/RUN.md) |
| 2026-11-17 06:58:27 | tandemforge | `86330e2` | pass | [Bandit on the gateway missions module (C4c)](runs/2026-11-17_065827Z_tandemforge_86330e2/RUN.md) |
| 2026-11-17 06:56:25 | tandemforge | `86330e2` | pass | [TandemForge suite with offered tools and retries (C4c)](runs/2026-11-17_065625Z_tandemforge_86330e2/RUN.md) |
| 2026-11-17 06:55:59 | tandemforge | `86330e2` | pass | [TandemForge missions on a real gateway, Go node and sandbox runner (C4c)](runs/2026-11-17_065559Z_tandemforge_86330e2/RUN.md) |
| 2026-11-17 06:52:17 | desktop | `3a2d436` | pass | [Desktop view: build, unit tests and UI smoke with the header logo (after test fix)](runs/2026-11-17_065217Z_desktop_3a2d436/RUN.md) |
| 2026-11-17 06:50:57 | desktop | `cec3362` | pass | [Desktop view: build, unit tests and UI smoke with the header logo](runs/2026-11-17_065057Z_desktop_cec3362/RUN.md) |
| 2026-11-17 06:43:20 | tandemforge | `9cea02c` | pass | [TandemForge suite with the gateway mission view (after the settings test fix)](runs/2026-11-17_064320Z_tandemforge_9cea02c/RUN.md) |
| 2026-11-17 06:42:42 | tandemforge | `4b2fab9` | pass | [Desktop type check, i18n and eslint for the gateway mission panel](runs/2026-11-17_064242Z_tandemforge_4b2fab9/RUN.md) |
| 2026-11-17 06:42:38 | tandemforge | `4b2fab9` | pass | [Semgrep on the gateway mission routes](runs/2026-11-17_064238Z_tandemforge_4b2fab9-2/RUN.md) |
| 2026-11-17 06:42:38 | tandemforge | `4b2fab9` | fail | [Bandit on the gateway mission routes](runs/2026-11-17_064238Z_tandemforge_4b2fab9/RUN.md) |
| 2026-11-17 06:41:15 | tandemforge | `4b2fab9` | fail | [TandemForge suite with the gateway mission view (C4b)](runs/2026-11-17_064115Z_tandemforge_4b2fab9/RUN.md) |
| 2026-11-17 06:38:01 | desktop | `31077f5` | pass | [Live: mission and experimental controls against a real Go gateway (admin port step 4)](runs/2026-11-17_063801Z_desktop_31077f5/RUN.md) |
| 2026-11-17 06:37:44 | desktop | `31077f5` | pass | [Desktop app checks for the mission and experimental controls (admin port step 4)](runs/2026-11-17_063744Z_desktop_31077f5/RUN.md) |
| 2026-11-17 06:36:32 | desktop | `c90ddbe` | invalid | [INVALID (cargo fmt --check failed on core/tests/experimental_live.rs, so the core clippy and tests were skipped while the run still exited 0; the verdict pass was wrong. Re-run after cargo fmt in the](runs/2026-11-17_063632Z_desktop_c90ddbe/RUN.md) |
| 2026-11-17 06:34:34 | tandemforge | `7367a1f` | pass | [Semgrep on the gateway missions module](runs/2026-11-17_063434Z_tandemforge_7367a1f-2/RUN.md) |
| 2026-11-17 06:34:34 | tandemforge | `7367a1f` | pass | [Bandit on the gateway missions module](runs/2026-11-17_063434Z_tandemforge_7367a1f/RUN.md) |
| 2026-11-17 06:33:08 | tandemforge | `7367a1f` | pass | [TandemForge suite with gateway missions backend (C4a)](runs/2026-11-17_063308Z_tandemforge_7367a1f/RUN.md) |
| 2026-11-17 06:31:09 | branding | `ca04a40` | pass | [Icon build check and verification (P2P-AI, IDE, TandemForge)](runs/2026-11-17_063109Z_branding_ca04a40/RUN.md) |
| 2026-11-17 06:30:55 | tandemforge | `bfb41ca` | pass | [TandemForge webview build with the new tab icon](runs/2026-11-17_063055Z_tandemforge_bfb41ca/RUN.md) |
| 2026-11-17 06:21:39 | desktop | `17b2e9e` | partial | [PC window check of the Federation page against a real hub and member gateway](runs/2026-11-17_062139Z_desktop_17b2e9e-3/RUN.md) |
| 2026-11-17 06:21:39 | desktop | `17b2e9e` | pass | [PC re-run of the desktop tests with the deploy folder](runs/2026-11-17_062139Z_desktop_17b2e9e-2/RUN.md) |
| 2026-11-17 06:21:39 | desktop | `17b2e9e` | partial | [PC build and tests of the desktop app with federation controls (source bundle without deploy folder)](runs/2026-11-17_062139Z_desktop_17b2e9e/RUN.md) |
| 2026-11-17 06:20:13 | web | `2901128` | pass | [Gateway website build picks up the logo icons](runs/2026-11-17_062013Z_web_2901128/RUN.md) |
| 2026-11-17 06:20:05 | desktop | `e05a099` | pass | [Desktop app checks after the window-check fixes (Approve for waiting members, token count refresh)](runs/2026-11-17_062005Z_desktop_e05a099/RUN.md) |
| 2026-11-17 06:19:22 | node-manager | `2901128` | pass | [Node Python suite with logo tray, app icon and dashboard logo](runs/2026-11-17_061922Z_node-manager_2901128/RUN.md) |
| 2026-11-17 06:19:10 | branding | `2901128` | pass | [Icon build check and icon verification (P2P-AI + IDE)](runs/2026-11-17_061910Z_branding_2901128/RUN.md) |
| 2026-11-17 06:12:35 | tandemforge | `a8ff0d3` | pass | [Semgrep on the saved usage counters change](runs/2026-11-17_061235Z_tandemforge_a8ff0d3-2/RUN.md) |
| 2026-11-17 06:12:35 | tandemforge | `a8ff0d3` | pass | [Bandit on the saved usage counters change](runs/2026-11-17_061235Z_tandemforge_a8ff0d3/RUN.md) |
| 2026-11-17 06:11:13 | tandemforge | `a8ff0d3` | pass | [TandemForge suite with saved gateway usage counters (after the in-memory fix)](runs/2026-11-17_061113Z_tandemforge_a8ff0d3/RUN.md) |
| 2026-11-17 06:10:24 | tandemforge | `8415fcf` | pass | [Desktop type check, i18n and eslint for the usage counters UI](runs/2026-11-17_061024Z_tandemforge_8415fcf/RUN.md) |
| 2026-11-17 06:10:21 | tandemforge | `8415fcf` | pass | [Semgrep on the saved usage counters change](runs/2026-11-17_061021Z_tandemforge_8415fcf/RUN.md) |
| 2026-11-17 06:10:20 | tandemforge | `8415fcf` | pass | [Bandit on the saved usage counters change](runs/2026-11-17_061020Z_tandemforge_8415fcf/RUN.md) |
| 2026-11-17 06:08:58 | tandemforge | `8415fcf` | fail | [TandemForge suite with saved gateway usage counters](runs/2026-11-17_060858Z_tandemforge_8415fcf/RUN.md) |
| 2026-11-17 05:57:26 | tandemforge | `3f41b98` | pass | [TandemForge desktop type check, i18n check and lint (C3)](runs/2026-11-17_055726Z_tandemforge_3f41b98/RUN.md) |
| 2026-11-17 05:57:20 | tandemforge | `3f41b98` | pass | [Semgrep on TandemForge C3 routing](runs/2026-11-17_055720Z_tandemforge_3f41b98/RUN.md) |
| 2026-11-17 05:57:19 | tandemforge | `3f41b98` | fail | [Bandit on TandemForge C3 routing](runs/2026-11-17_055719Z_tandemforge_3f41b98/RUN.md) |
| 2026-11-17 05:55:56 | tandemforge | `3f41b98` | pass | [TandemForge suite with routing to gateway connections (C3)](runs/2026-11-17_055556Z_tandemforge_3f41b98/RUN.md) |
| 2026-11-17 05:46:36 | reach | `404c2cc` | pass | [Phase 2 (p2preach 0.3.0): punch protocol, QUIC path, relay fallback, refusals, race detector; module tests; govulncheck;](runs/2026-11-17_054636Z_reach_404c2cc/RUN.md) |
| 2026-11-17 05:45:28 | reach | `404c2cc` | fail | [Phase 2 (p2preach 0.3.0): punch protocol, QUIC path, relay fallback, refusals, race detector; module tests; govulncheck](runs/2026-11-17_054528Z_reach_404c2cc/RUN.md) |
| 2026-11-17 05:45:17 | reach | `a52477f` | fail | [Two-NAT hole punching test, cone scenario with packet capture: punch missed (test routers without a firewall)](runs/2026-11-17_054517Z_reach_a52477f/RUN.md) |
| 2026-11-17 05:45:17 | reach | `404c2cc` | pass | [Hole punching through two NATs in containers: direct QUIC path with cone NATs, clean relay fallback with a symmetric NAT](runs/2026-11-17_054517Z_reach_404c2cc/RUN.md) |
| 2026-11-17 05:42:54 | tandemforge | `1df3340` | pass | [Browser check of the P2P-AI gateways page](runs/2026-11-17_054254Z_tandemforge_1df3340/RUN.md) |
| 2026-11-17 05:42:08 | tandemforge | `1df3340` | pass | [TandemForge desktop type check, i18n check and lint (Gateways page)](runs/2026-11-17_054208Z_tandemforge_1df3340/RUN.md) |
| 2026-11-17 05:42:04 | tandemforge | `1df3340` | fail | [Semgrep on TandemForge gateway connections](runs/2026-11-17_054204Z_tandemforge_1df3340-2/RUN.md) |
| 2026-11-17 05:42:04 | tandemforge | `1df3340` | pass | [Bandit on TandemForge gateway connections](runs/2026-11-17_054204Z_tandemforge_1df3340/RUN.md) |
| 2026-11-17 05:40:42 | tandemforge | `1df3340` | pass | [TandemForge suite with gateway connections (C2)](runs/2026-11-17_054042Z_tandemforge_1df3340/RUN.md) |
| 2026-11-17 05:30:47 | node-python | `702a080` | pass | [Semgrep p/python on discovery.py (discover_clients)](runs/2026-11-17_053047Z_node-python_702a080/RUN.md) |
| 2026-11-17 05:30:46 | node-python | `702a080` | pass | [Bandit on discovery.py (discover_clients)](runs/2026-11-17_053046Z_node-python_702a080/RUN.md) |
| 2026-11-17 05:27:59 | node-python | `702a080` | pass | [Python node suite with discover_clients](runs/2026-11-17_052759Z_node-python_702a080/RUN.md) |
| 2026-11-17 05:21:33 | node-cpp | `bfb5d13` | pass | [C++ node suite with client_access parsing](runs/2026-11-17_052133Z_node-cpp_bfb5d13/RUN.md) |
| 2026-11-17 05:21:13 | node-rust | `bfb5d13` | pass | [Rust node suite with client_access parsing](runs/2026-11-17_052113Z_node-rust_bfb5d13/RUN.md) |
| 2026-11-17 05:20:58 | node-ts | `bfb5d13` | pass | [TypeScript node suite with client_access parsing](runs/2026-11-17_052058Z_node-ts_bfb5d13/RUN.md) |
| 2026-11-17 05:18:49 | reach | `2441246` | pass | [Full node join to a gateway behind NAT through a reach relay (remote_gateway_e2e.py --via-reach, ADR-026)](runs/2026-11-17_051849Z_reach_2441246/RUN.md) |
| 2026-11-17 05:18:20 | node-python | `bfb5d13` | pass | [Python node suite with client_access parsing](runs/2026-11-17_051820Z_node-python_bfb5d13/RUN.md) |
| 2026-11-17 05:17:49 | node-go | `bfb5d13` | pass | [Go node suite with client_access parsing](runs/2026-11-17_051749Z_node-go_bfb5d13/RUN.md) |
| 2026-11-17 05:17:19 | desktop | `6511d9c` | pass | [Desktop core federation controls against a live Go hub and member gateway (TLS)](runs/2026-11-17_051719Z_desktop_6511d9c/RUN.md) |
| 2026-11-17 05:16:16 | gateway | `bfb5d13` | pass | [Go gateway suite with client_access settings and advert](runs/2026-11-17_051616Z_gateway_bfb5d13/RUN.md) |
| 2026-11-17 05:16:15 | protocol | `bfb5d13` | pass | [Protocol library with client_access vectors](runs/2026-11-17_051615Z_protocol_bfb5d13/RUN.md) |
| 2026-11-17 05:16:06 | desktop | `6511d9c` | pass | [Desktop app: federation controls (admin port step 3), core + shell + app + UI smoke](runs/2026-11-17_051606Z_desktop_6511d9c/RUN.md) |
| 2026-11-17 05:11:27 | docs | `7266343` | pass | [Link check of the IDE plan, DECISIONS and docs index after merging main](runs/2026-11-17_051127Z_docs_7266343/RUN.md) |
| 2026-11-17 05:06:41 | desktop | `d84ca87` | pass | [Post-merge check before merging PR #512, without the Python step](runs/2026-11-17_050641Z_desktop_d84ca87/RUN.md) |
| 2026-11-17 05:06:20 | desktop | `d84ca87` | fail | [Post-merge check before merging PR #512 (main merged in)](runs/2026-11-17_050620Z_desktop_d84ca87/RUN.md) |
| 2026-11-17 04:43:13 | tandemforge | `686cee9` | pass | [Desktop type check after the copies setting](runs/2026-11-17_044313Z_tandemforge_686cee9/RUN.md) |
| 2026-11-17 04:43:09 | tandemforge | `686cee9` | fail | [Semgrep on the phase 5b TandemForge files](runs/2026-11-17_044309Z_tandemforge_686cee9/RUN.md) |
| 2026-11-17 04:43:08 | tandemforge | `686cee9` | fail | [Bandit on the phase 5b TandemForge files](runs/2026-11-17_044308Z_tandemforge_686cee9/RUN.md) |
| 2026-11-17 04:41:36 | tandemforge | `686cee9` | pass | [TandemForge Python suite with workspace snapshots and the copies setting](runs/2026-11-17_044136Z_tandemforge_686cee9/RUN.md) |
| 2026-11-17 04:41:32 | tandemforge | `686cee9` | pass | [Project copies end to end: mock gateway, embedded node, host runner (host-os)](runs/2026-11-17_044132Z_tandemforge_686cee9/RUN.md) |
| 2026-11-17 04:33:50 | docs | `c64d52c` | pass | [Link check of the IDE plan, ADR-029 and docs index after the answers](runs/2026-11-17_043350Z_docs_c64d52c/RUN.md) |
| 2026-11-17 04:33:45 | node-python | `9465a2d` | pass | [Semgrep on the Python node's changed files](runs/2026-11-17_043345Z_node-python_9465a2d/RUN.md) |
| 2026-11-17 04:33:44 | node-python | `9465a2d` | pass | [Bandit on the Python node's changed files](runs/2026-11-17_043344Z_node-python_9465a2d/RUN.md) |
| 2026-11-17 04:29:49 | node-python | `9465a2d` | pass | [Python node test suite with project copies and snapshots](runs/2026-11-17_042949Z_node-python_9465a2d/RUN.md) |
| 2026-11-17 04:12:35 | tandemforge-windows | `c8e6cf2` | pass | [TandemForge Windows sandbox on Windows 11 after the start fixes: self-test 11/11](runs/2026-11-17_041235Z_tandemforge-windows_c8e6cf2/RUN.md) |
| 2026-11-17 03:57:29 | tandemforge-windows | `cc3073a` | fail | [TandemForge Windows sandbox on Windows 11: first run (probe cannot start)](runs/2026-11-17_035729Z_tandemforge-windows_cc3073a/RUN.md) |
| 2026-11-17 03:41:28 | tandemforge | `06bc376` | pass | [semgrep on the host runner with process sessions](runs/2026-11-17_034128Z_tandemforge_06bc376/RUN.md) |
| 2026-11-17 03:41:27 | tandemforge | `06bc376` | fail | [bandit on the host runner with process sessions](runs/2026-11-17_034127Z_tandemforge_06bc376/RUN.md) |
| 2026-11-17 03:40:53 | tandemforge | `06bc376` | pass | [TandemForge host-runner and session tests as an ordinary user](runs/2026-11-17_034053Z_tandemforge_06bc376/RUN.md) |
| 2026-11-17 03:39:32 | tandemforge | `06bc376` | pass | [TandemForge full Python suite with process sessions](runs/2026-11-17_033932Z_tandemforge_06bc376/RUN.md) |
| 2026-11-17 03:39:23 | tandemforge | `06bc376` | pass | [Desktop app type check after the session setting](runs/2026-11-17_033923Z_tandemforge_06bc376/RUN.md) |
| 2026-11-17 03:38:07 | tandemforge | `58d14a6` | pass | [Process sessions end to end through the embedded P2P-AI node (host-os, as an ordinary user)](runs/2026-11-17_033807Z_tandemforge_58d14a6/RUN.md) |
| 2026-11-17 03:37:35 | tandemforge | `e2874b5` | invalid | [INVALID (Mislabelled and not a test of the intended code: the commit field is the P2P-AI commit e2874b5, not a TandemForge commit, because the step that committed the TandemForge change did not run (a](runs/2026-11-17_033735Z_tandemforge_e2874b5/RUN.md) |
| 2026-11-17 03:32:52 | desktop | `3cf6514` | pass | [Desktop core pull_model against a live Go gateway (TLS, fake slow Ollama)](runs/2026-11-17_033252Z_desktop_3cf6514/RUN.md) |
| 2026-11-17 03:32:18 | node-python | `7f7e526` | pass | [Python node suite with session forwarding](runs/2026-11-17_033218Z_node-python_7f7e526/RUN.md) |
| 2026-11-17 03:31:48 | desktop | `3cf6514` | pass | [Desktop app: Load a model on nodes (admin port step 2), core + app + UI smoke (rerun after fmt)](runs/2026-11-17_033148Z_desktop_3cf6514/RUN.md) |
| 2026-11-17 03:31:23 | desktop | `3064ea8` | invalid | [INVALID (cargo fmt --check failed (control.rs test and pull_live.rs not formatted), so the && chain skipped clippy and the core tests; the recorder saw exit 0 from the last command and the verdict pas](runs/2026-11-17_033123Z_desktop_3064ea8/RUN.md) |
| 2026-11-17 03:22:16 | desktop | `5c6ee41` | pass | [Desktop core and view after top models](runs/2026-11-17_032216Z_desktop_5c6ee41/RUN.md) |
| 2026-11-17 03:20:41 | gateway | `5c6ee41` | pass | [Go gateway suite with per-model usage history (top_models)](runs/2026-11-17_032041Z_gateway_5c6ee41/RUN.md) |
| 2026-11-17 03:20:31 | tandemforge | `1378d00` | pass | [semgrep on the host runner with the macOS adapter](runs/2026-11-17_032031Z_tandemforge_1378d00/RUN.md) |
| 2026-11-17 03:20:30 | tandemforge | `1378d00` | fail | [bandit on the host runner with the macOS adapter](runs/2026-11-17_032030Z_tandemforge_1378d00/RUN.md) |
| 2026-11-17 03:20:01 | tandemforge | `1378d00` | pass | [TandemForge host-runner tests as an ordinary user (macOS adapter change)](runs/2026-11-17_032001Z_tandemforge_1378d00/RUN.md) |
| 2026-11-17 03:18:55 | tandemforge | `1378d00` | pass | [TandemForge full Python suite with the macOS sandbox adapter](runs/2026-11-17_031855Z_tandemforge_1378d00/RUN.md) |
| 2026-11-17 03:14:00 | volunteer | `e6f6814` | pass | [PC dk18: Windows toolkits stage build, all four downloaded and hash-checked](runs/2026-11-17_031400Z_volunteer_e6f6814/RUN.md) |
| 2026-11-17 03:13:05 | desktop | `5273a22` | pass | [Rebalance and node states: core tests, clippy, view tests, UI smoke](runs/2026-11-17_031305Z_desktop_5273a22/RUN.md) |
| 2026-11-17 03:11:11 | tandemforge | `f940b5a` | pass | [semgrep on the host runner with the Windows adapter](runs/2026-11-17_031111Z_tandemforge_f940b5a/RUN.md) |
| 2026-11-17 03:11:09 | tandemforge | `f940b5a` | fail | [bandit on the host runner with the Windows adapter](runs/2026-11-17_031109Z_tandemforge_f940b5a/RUN.md) |
| 2026-11-17 03:10:25 | tandemforge | `f940b5a` | pass | [TandemForge host-runner tests as an ordinary user (Windows adapter change)](runs/2026-11-17_031025Z_tandemforge_f940b5a/RUN.md) |
| 2026-11-17 03:10:00 | desktop | `ceb78be` | pass | [PC dk17: desktop app build (Linux list, toolkits, Select all, live logs, website option)](runs/2026-11-17_031000Z_desktop_ceb78be/RUN.md) |
| 2026-11-17 03:09:30 | volunteer | `ceb78be` | fail | [PC dk17: Windows toolkits stage build (found a bug)](runs/2026-11-17_030930Z_volunteer_ceb78be/RUN.md) |
| 2026-11-17 03:09:11 | tandemforge | `f940b5a` | pass | [TandemForge full Python suite with the Windows sandbox adapter](runs/2026-11-17_030911Z_tandemforge_f940b5a/RUN.md) |
| 2026-11-17 03:08:30 | volunteer | `ceb78be` | pass | [PC dk17: website overlay after the profile fix](runs/2026-11-17_030830Z_volunteer_ceb78be/RUN.md) |
| 2026-11-17 03:06:00 | volunteer | `9a7ed61` | pass | [Website overlay keeps the Compose project valid under setup's probe profile](runs/2026-11-17_030600Z_volunteer_9a7ed61/RUN.md) |
| 2026-11-17 03:04:24 | desktop | `16e1629` | pass | [Desktop view: model tests, type check, build, UI smoke with Select all](runs/2026-11-17_030424Z_desktop_16e1629/RUN.md) |
| 2026-11-17 03:04:23 | volunteer | `16e1629` | pass | [fetch-toolkits.sh: real Node.js download matches its pin; a wrong pin is refused](runs/2026-11-17_030423Z_volunteer_16e1629/RUN.md) |
| 2026-11-17 03:04:19 | volunteer | `16e1629` | pass | [Windows toolkits: setup flags, fetch-toolkits refusals, lock shape, options check](runs/2026-11-17_030419Z_volunteer_16e1629/RUN.md) |
| 2026-11-17 02:59:08 | docs | `4e61a2b` | pass | [Link check of the agentic IDE plan page](runs/2026-11-17_025908Z_docs_4e61a2b/RUN.md) |
| 2026-11-17 02:48:27 | volunteer | `a9dd70e` | partial | [PC dk16: website overlay for real (Gateway role, --website)](runs/2026-11-17_024827Z_volunteer_a9dd70e/RUN.md) |
| 2026-11-17 02:42:01 | web | `a9dd70e` | pass | [Web secret-file config tests](runs/2026-11-17_024201Z_web_a9dd70e/RUN.md) |
| 2026-11-17 02:41:51 | desktop | `a9dd70e` | pass | [Desktop core tests and UI smoke after live logs and Linux list](runs/2026-11-17_024151Z_desktop_a9dd70e/RUN.md) |
| 2026-11-17 02:41:49 | volunteer | `a9dd70e` | pass | [Linux list, Website overlay: options check, setup tests, Dockerfile pins](runs/2026-11-17_024149Z_volunteer_a9dd70e/RUN.md) |
| 2026-11-17 02:22:00 | desktop | `d7f1d7f` | pass | [PC window check: save a gateway setting, Start, the running gateway gets it](runs/2026-11-17_022200Z_desktop_d7f1d7f/RUN.md) |
| 2026-11-17 02:17:45 | desktop | `d7f1d7f` | pass | [Desktop core with validate overlay and removals checked](runs/2026-11-17_021745Z_desktop_d7f1d7f/RUN.md) |
| 2026-11-17 02:16:06 | gateway | `d7f1d7f` | pass | [Go gateway suite with validate overlay mode](runs/2026-11-17_021606Z_gateway_d7f1d7f/RUN.md) |
| 2026-11-17 02:15:45 | desktop | `d7f1d7f` | pass | [PC build dk14: validate overlay fix, test gateway image rebuilt (Windows, release exe)](runs/2026-11-17_021545Z_desktop_d7f1d7f/RUN.md) |
| 2026-11-17 02:05:00 | desktop | `c226d6f` | pass | [PC build dk13: Agent runs and saving gateway settings (Windows, release exe)](runs/2026-11-17_020500Z_desktop_c226d6f/RUN.md) |
| 2026-11-17 02:04:46 | volunteer | `c226d6f` | pass | [compose.yml loads gateway-settings.env and keeps its own settings on top](runs/2026-11-17_020446Z_volunteer_c226d6f/RUN.md) |
| 2026-11-17 02:04:41 | tandemforge | `2341627` | pass | [Semgrep (p/python, p/security-audit) on the host runner and node code](runs/2026-11-17_020441Z_tandemforge_2341627-2/RUN.md) |
| 2026-11-17 02:04:41 | tandemforge | `2341627` | fail | [Bandit on the host runner and node code](runs/2026-11-17_020441Z_tandemforge_2341627/RUN.md) |
| 2026-11-17 02:04:32 | tandemforge | `2341627` | pass | [P2P-AI node page UI flow (Playwright, real backend, fresh node folder)](runs/2026-11-17_020432Z_tandemforge_2341627/RUN.md) |
| 2026-11-17 02:03:30 | tandemforge | `2341627` | pass | [Desktop UI smoke test, all 16 pages incl. P2P-AI node](runs/2026-11-17_020330Z_tandemforge_2341627/RUN.md) |
| 2026-11-17 02:03:29 | tandemforge | `2341627` | invalid | [INVALID (Harness state, not the product: the backend's node folder still held the policy saved by an earlier manual run of the same script, so the script's 'add a command' step found two rows (strict-](runs/2026-11-17_020329Z_tandemforge_2341627/RUN.md) |
| 2026-11-17 02:03:09 | tandemforge | `2341627` | pass | [Host runner and escape tests as an unprivileged user (private /dev/shm)](runs/2026-11-17_020309Z_tandemforge_2341627/RUN.md) |
| 2026-11-17 02:02:45 | gateway | `c226d6f` | pass | [Go gateway suite with the admin-wide agent run list (GET /v1/admin/agents/runs)](runs/2026-11-17_020245Z_gateway_c226d6f/RUN.md) |
| 2026-11-17 02:02:24 | desktop | `c226d6f` | pass | [Desktop view: tests, build, audit and UI smoke with Save to this setup and Agent runs](runs/2026-11-17_020224Z_desktop_c226d6f/RUN.md) |
| 2026-11-17 02:02:03 | desktop | `c226d6f` | pass | [Desktop core: fmt, clippy and Rust tests with saved gateway settings (gwsettings) and Agent runs](runs/2026-11-17_020203Z_desktop_c226d6f/RUN.md) |
| 2026-11-17 02:01:45 | tandemforge | `2341627` | pass | [TandemForge full Python suite after the private /dev/shm fix](runs/2026-11-17_020145Z_tandemforge_2341627/RUN.md) |
| 2026-11-17 01:56:00 | desktop | `e072fff` | pass | [PC build dk12: the window-check fixes (Windows, release exe)](runs/2026-11-17_015600Z_desktop_e072fff/RUN.md) |
| 2026-11-17 01:37:06 | desktop | `02be839` | pass | [UI smoke 32/32 after the fixes from the R2 window check](runs/2026-11-17_013706Z_desktop_02be839/RUN.md) |
| 2026-11-17 01:33:00 | desktop | `32443b5` | partial | [Desktop app R2: real window check of every R2 page on the PC](runs/2026-11-17_013300Z_desktop_32443b5/RUN.md) |
| 2026-11-17 00:58:03 | tandemforge | `908285c` | pass | [Host runner end to end through a real P2P-AI gateway (ADR-0006 phase 4)](runs/2026-11-17_005803Z_tandemforge_908285c/RUN.md) |
| 2026-11-17 00:57:33 | tandemforge | `908285c` | pass | [Host runner tests as an ordinary user: OS sandbox escape tests (ADR-0006 phase 4)](runs/2026-11-17_005733Z_tandemforge_908285c/RUN.md) |
| 2026-11-17 00:56:13 | tandemforge | `908285c` | pass | [TandemForge suite with the host runner (ADR-0006 phase 4), as root](runs/2026-11-17_005613Z_tandemforge_908285c/RUN.md) |
| 2026-11-17 00:54:28 | gateway | `078432e` | pass | [Go gateway suite with the host runner switches (ADR-028 phase 4)](runs/2026-11-17_005428Z_gateway_078432e/RUN.md) |
| 2026-11-17 00:45:54 | desktop | `32443b5` | pass | [Desktop app R2 slice 3 (five new gateway pages): full PC build](runs/2026-11-17_004554Z_desktop_32443b5/RUN.md) |
| 2026-11-17 00:44:54 | desktop | `32443b5` | pass | [Desktop view tests, build and UI smoke 32/32 with the five new gateway pages (R2 slice 3)](runs/2026-11-17_004454Z_desktop_32443b5/RUN.md) |
| 2026-11-17 00:44:44 | desktop | `32443b5` | pass | [Desktop core tests and clippy with the insight module (R2 slice 3)](runs/2026-11-17_004444Z_desktop_32443b5/RUN.md) |
| 2026-11-17 00:28:38 | desktop | `b6434c1` | pass | [Desktop app R2 (all slices so far, main merged): full PC build](runs/2026-11-17_002838Z_desktop_b6434c1/RUN.md) |
| 2026-11-17 00:25:59 | gateway | `6c76892` | pass | [Go gateway: PATCH /v1/admin/keys/{id} (edit a key's cap and trust), full Go suite](runs/2026-11-17_002559Z_gateway_6c76892/RUN.md) |
| 2026-11-17 00:25:59 | desktop | `6c76892` | pass | [Desktop app R2: Edit limits on API keys (cloud)](runs/2026-11-17_002559Z_desktop_6c76892/RUN.md) |
| 2026-11-16 23:56:07 | tandemforge | `d188007` | pass | [TandemForge node behind a real p2preach relay to a NAT-style Go gateway (ADR-0006 phase 3)](runs/2026-11-16_235607Z_tandemforge_d188007/RUN.md) |
| 2026-11-16 23:54:57 | tandemforge | `d188007` | pass | [TandemForge Python suite with relay join files, p2preach supervision and discovery (ADR-0006 phase 3)](runs/2026-11-16_235457Z_tandemforge_d188007/RUN.md) |
| 2026-11-16 23:49:40 | node-python | `d26ae89` | pass | [Python node suite with gateway_dial and relays in discovery entries](runs/2026-11-16_234940Z_node-python_d26ae89/RUN.md) |
| 2026-11-16 23:11:17 | tandemforge | `db3d82b` | pass | [TandemForge inference-only node against a real Go gateway with TLS, pin and approval (ADR-0006 phase 2)](runs/2026-11-16_231117Z_tandemforge_db3d82b/RUN.md) |
| 2026-11-16 23:10:02 | tandemforge | `db3d82b` | pass | [TandemForge Python suite with the inference-only P2P-AI node (ADR-0006 phase 2)](runs/2026-11-16_231002Z_tandemforge_db3d82b/RUN.md) |
| 2026-11-16 23:07:02 | desktop | `aa2a4a6` | pass | [Desktop app R2 slice 2: Toolkit calls and Model catalog (cloud)](runs/2026-11-16_230702Z_desktop_aa2a4a6/RUN.md) |
| 2026-11-16 22:57:35 | desktop | `cfaf0c2` | pass | [Desktop app R2: UI smoke test, 26 of 26 (cloud)](runs/2026-11-16_225735Z_desktop_cfaf0c2-2/RUN.md) |
| 2026-11-16 22:57:35 | desktop | `cfaf0c2` | pass | [Desktop app R2: core and view checks (cloud)](runs/2026-11-16_225735Z_desktop_cfaf0c2/RUN.md) |
| 2026-11-16 22:56:31 | tandemforge | `f5b9b8e` | pass | [TandemForge chats through a real P2P-AI Go gateway (phase 1 e2e)](runs/2026-11-16_225631Z_tandemforge_f5b9b8e/RUN.md) |
| 2026-11-16 22:56:03 | desktop | `cfaf0c2` | pass | [Desktop app R2: full PC build, checks and release exe](runs/2026-11-16_225603Z_desktop_cfaf0c2/RUN.md) |
| 2026-11-16 22:55:23 | tandemforge | `f5b9b8e` | pass | [TandemForge Python suite with the P2P-AI provider (phase 1)](runs/2026-11-16_225523Z_tandemforge_f5b9b8e/RUN.md) |
| 2026-11-16 22:24:13 | reach | `1856a21` | pass | [Relay settings in setup.sh, options.json and join files; p2preach keygen (ADR-026)](runs/2026-11-16_222413Z_reach_1856a21/RUN.md) |
| 2026-11-16 22:24:02 | reach | `1856a21` | pass | [Volunteer gateway set up with setup.sh --relay, reached through a relay by its relay name (ADR-026)](runs/2026-11-16_222402Z_reach_1856a21/RUN.md) |
| 2026-11-16 16:42:58 | reach | `a211f5d` | pass | [govulncheck of the nodes Go module after p2preach 0.2.0 (ADR-026 phase 1)](runs/2026-11-16_164258Z_reach_a211f5d/RUN.md) |
| 2026-11-16 16:41:36 | reach | `a211f5d` | fail | [p2preach 0.2.0 relay, serve, dial and the egress relay-name hook (ADR-026 phase 1)](runs/2026-11-16_164136Z_reach_a211f5d/RUN.md) |
| 2026-11-16 16:41:30 | reach | `a211f5d` | pass | [Relay path in containers (ADR-026 phase 1): egress, relay, gateway agent, verified TLS end to end](runs/2026-11-16_164130Z_reach_a211f5d/RUN.md) |
| 2026-11-16 16:40:00 | desktop | `93ba9bd` | pass | [Desktop app R1: real window checked on the PC](runs/2026-11-16_164000Z_desktop_93ba9bd/RUN.md) |
| 2026-11-16 16:24:14 | desktop | `93ba9bd` | pass | [Desktop app R1 (React view): full PC build, checks and release exe](runs/2026-11-16_162414Z_desktop_93ba9bd/RUN.md) |
| 2026-11-16 16:23:23 | reach | `130cf66` | pass | [Advert reach field (ADR-026 phase 0b): shared vectors in every parser, full suites](runs/2026-11-16_162323Z_reach_130cf66/RUN.md) |
| 2026-11-16 16:22:18 | desktop | `80a7335` | pass | [Desktop app R1: UI smoke test under the app CSP (light and dark)](runs/2026-11-16_162218Z_desktop_80a7335/RUN.md) |
| 2026-11-16 16:22:02 | desktop | `80a7335` | pass | [Desktop app R1: type check, view tests, build, npm audit](runs/2026-11-16_162202Z_desktop_80a7335/RUN.md) |
| 2026-11-16 16:15:18 | docs | `6b21756` | pass | [Link check of the TandemForge interop design (ADR-028)](runs/2026-11-16_161518Z_docs_6b21756/RUN.md) |
| 2026-11-16 16:06:06 | reach | `64df4fa` | pass | [govulncheck on p2preach and internal/reach](runs/2026-11-16_160606Z_reach_64df4fa/RUN.md) |
| 2026-11-16 16:02:52 | reach | `9f4b823` | pass | [p2preach natcheck on the Windows PC against public STUN servers](runs/2026-11-16_160252Z_reach_9f4b823/RUN.md) |
| 2026-11-16 16:01:24 | reach | `9f4b823` | pass | [p2preach 0.1.0 phase 0a: reach package and command tests, vet, 60 s fuzz of the STUN parser](runs/2026-11-16_160124Z_reach_9f4b823/RUN.md) |
| 2026-11-16 15:44:08 | docs | `013145c` | pass | [Link check after recording ADR-026](runs/2026-11-16_154408Z_docs_013145c/RUN.md) |
| 2026-11-16 15:19:04 | reach-design | `66e7b44` | pass | [CVE lookup for quic-go proposed by the NAT traversal design (ADR-026)](runs/2026-11-16_151904Z_reach-design_66e7b44/RUN.md) |
| 2026-11-16 15:15:49 | docs | `86dc692` | pass | [Link check of the desktop visibility and redesign plan](runs/2026-11-16_151549Z_docs_86dc692/RUN.md) |
| 2026-11-16 14:49:53 | desktop | `e7d43f8` | pass | [Desktop core and view checks for the host check (cloud)](runs/2026-11-16_144953Z_desktop_e7d43f8/RUN.md) |
| 2026-11-16 14:49:48 | desktop | `e7d43f8` | pass | [Desktop app on Windows: Check this computer shows Docker and Ollama (dk13)](runs/2026-11-16_144948Z_desktop_e7d43f8/RUN.md) |
| 2026-11-16 07:51:55 | desktop | `29da40f` | pass | [Desktop core 26 tests (current_setup new), clippy, fmt; view 9 tests and build](runs/2026-11-16_075155Z_desktop_29da40f/RUN.md) |
| 2026-11-16 07:51:54 | desktop | `29da40f` | pass | [Open shows an existing setup's choices (dk12)](runs/2026-11-16_075154Z_desktop_29da40f/RUN.md) |
| 2026-11-16 07:09:51 | desktop | `fdc4338` | pass | [Desktop view tests (9 incl. LiveLog), tsc, build; shell fmt; pump and plain_path unit tests compiled standalone](runs/2026-11-16_070951Z_desktop_fdc4338-2/RUN.md) |
| 2026-11-16 07:09:51 | desktop | `fdc4338` | pass | [Live setup log: Set up a gateway from the window on Windows (dk11)](runs/2026-11-16_070951Z_desktop_fdc4338/RUN.md) |
| 2026-11-16 07:01:24 | peer-node | `d194c90` | pass | [Linux retest: node DNS bound, peer-node relay and volunteer roles](runs/2026-11-16_070124Z_peer-node_d194c90/RUN.md) |
| 2026-11-16 06:47:50 | peer-node | `62a9b7e` | pass | [Compose hardening and volunteer options checks after the dns_opt change](runs/2026-11-16_064750Z_peer-node_62a9b7e/RUN.md) |
| 2026-11-16 06:45:01 | peer-node | `62a9b7e` | pass | [Where the node resolver bound applies, on the rendered Compose layouts](runs/2026-11-16_064501Z_peer-node_62a9b7e/RUN.md) |
| 2026-11-16 06:41:14 | peer-node | `3453c84` | invalid | [setup.sh compose tests on the Windows PC (invalid: WSL bash)](runs/2026-11-16_064114Z_peer-node_3453c84/RUN.md) |
| 2026-11-16 06:27:28 | desktop | `a6fbd52` | pass | [Desktop core (24 tests incl. API keys) and view (8 tests), fmt and clippy](runs/2026-11-16_062728Z_desktop_a6fbd52/RUN.md) |
| 2026-11-16 06:27:23 | desktop | `91738de` | pass | [Gateway view: make, use and delete an API key against a real gateway (dk10)](runs/2026-11-16_062723Z_desktop_91738de/RUN.md) |
| 2026-11-16 03:02:12 | desktop | `805747e` | pass | [Desktop core with the node approval client](runs/2026-11-16_030212Z_desktop_805747e/RUN.md) |
| 2026-11-16 02:59:00 | desktop | `805747e` | pass | [Gateway view: list, approve and revoke a real attached node (dk9)](runs/2026-11-16_025900Z_desktop_805747e/RUN.md) |
| 2026-11-16 02:57:00 | desktop | `a5008be` | pass | [Desktop app: hidden sections stay hidden (dk8)](runs/2026-11-16_025700Z_desktop_a5008be/RUN.md) |
| 2026-11-16 02:49:00 | desktop | `5a1cb4b` | partial | [Gateway view: write a join file from a real gateway and import it back (dk7)](runs/2026-11-16_024900Z_desktop_5a1cb4b/RUN.md) |
| 2026-11-16 02:45:33 | desktop | `2a0acf7` | pass | [Desktop core: writing join files (Gateway view, part 1)](runs/2026-11-16_024533Z_desktop_2a0acf7/RUN.md) |
| 2026-11-16 02:39:17 | desktop | `42cff5a` | pass | [Retest after merging main (#499-#503) into PR 497](runs/2026-11-16_023917Z_desktop_42cff5a/RUN.md) |
| 2026-11-15 22:36:27 | load | `967e637` | pass | [Chaos: node-b link with 200 ms delay and 5 % loss from 60 s to 120 s, python nodes, fading slow-start penalty](runs/2026-11-15_223627Z_load_967e637/RUN.md) |
| 2026-11-15 22:32:42 | load | `967e637` | pass | [Chaos: node-b link with 200 ms delay and 5 % loss from 60 s to 120 s, go nodes, fading slow-start penalty](runs/2026-11-15_223242Z_load_967e637/RUN.md) |
| 2026-11-15 22:30:26 | gateway | `967e637` | pass | [Go gateway suite (go1.27.3) with the fading slow-start penalty](runs/2026-11-15_223026Z_gateway_967e637/RUN.md) |
| 2026-11-15 22:24:18 | load | `97e3ba6` | pass | [Chaos: node-b link with 200 ms delay and 5 % loss from 60 s to 120 s, python nodes](runs/2026-11-15_222418Z_load_97e3ba6/RUN.md) |
| 2026-11-15 22:20:42 | load | `97e3ba6` | pass | [Chaos: node-b link with 200 ms delay and 5 % loss from 60 s to 120 s, go nodes](runs/2026-11-15_222042Z_load_97e3ba6/RUN.md) |
| 2026-11-15 21:37:19 | gateway | `3268c66` | pass | [Attached nodes with nothing loaded are not planned (hasModel empty = none) on main d1798e2: suite, race x5, docs](runs/2026-11-15_213719Z_gateway_3268c66/RUN.md) |
| 2026-11-15 21:35:00 | desktop | `5f06881` | pass | [Desktop app after the first-look fixes (dk6)](runs/2026-11-15_213500Z_desktop_5f06881/RUN.md) |
| 2026-11-15 21:30:20 | load | `ab99d2e` | pass | [Chaos: node-b backend killed at 60 s and back at 120 s, cpp nodes, an attached node with nothing loaded serves nothing](runs/2026-11-15_213020Z_load_ab99d2e/RUN.md) |
| 2026-11-15 21:29:00 | desktop | `1180e96` | partial | [Desktop app release build with the view embedded, and a first use of the window (dk5)](runs/2026-11-15_212900Z_desktop_1180e96/RUN.md) |
| 2026-11-15 21:28:02 | gateway | `ab99d2e` | pass | [Go gateway suite (go1.27.3) with hasModel 'none' for attached nodes](runs/2026-11-15_212802Z_gateway_ab99d2e/RUN.md) |
| 2026-11-15 21:27:41 | gateway | `ab99d2e` | fail | [Mutation check: the new tests with the old hasModel rule restored (expected to fail)](runs/2026-11-15_212741Z_gateway_ab99d2e/RUN.md) |
| 2026-11-15 21:27:00 | desktop | `200686a` | fail | [First look at the desktop window (dk4 build)](runs/2026-11-15_212700Z_desktop_200686a/RUN.md) |
| 2026-11-15 21:21:21 | gateway | `bc371b4` | pass | [Race detector x5 on every new ack/hold/failover test (filter in 211817Z missed three of them)](runs/2026-11-15_212121Z_gateway_bc371b4/RUN.md) |
| 2026-11-15 21:18:17 | gateway | `bc371b4` | pass | [Silent-node failover (GATEWAY_NODE_ACK_TIMEOUT_SEC), failover re-plan race fix, --chaos partition on main 33b8c4f: suite](runs/2026-11-15_211817Z_gateway_bc371b4/RUN.md) |
| 2026-11-15 21:11:27 | load | `a89ef66` | pass | [Chaos: node-b disconnected at 60 s and reconnected at 120 s, python nodes, gateway with the acknowledgement timeout and](runs/2026-11-15_211127Z_load_a89ef66/RUN.md) |
| 2026-11-15 21:07:45 | load | `a89ef66` | pass | [Chaos: node-b disconnected at 60 s and reconnected at 120 s, go nodes, gateway with the acknowledgement timeout and the](runs/2026-11-15_210745Z_load_a89ef66/RUN.md) |
| 2026-11-15 21:05:36 | gateway | `a89ef66` | pass | [Go gateway suite (go1.27.3) with the silent-after-answer rule](runs/2026-11-15_210536Z_gateway_a89ef66/RUN.md) |
| 2026-11-15 20:59:46 | load | `e96a2d4` | pass | [Chaos: node-b disconnected at 60 s and reconnected at 120 s, python nodes, gateway with the acknowledgement timeout](runs/2026-11-15_205946Z_load_e96a2d4/RUN.md) |
| 2026-11-15 20:56:04 | load | `e96a2d4` | pass | [Chaos: node-b disconnected at 60 s and reconnected at 120 s, go nodes, gateway with the acknowledgement timeout](runs/2026-11-15_205604Z_load_e96a2d4/RUN.md) |
| 2026-11-15 20:53:56 | gateway | `e96a2d4` | pass | [Go gateway suite (go1.27.3) with the acknowledgement timeout and the re-plan race fix](runs/2026-11-15_205356Z_gateway_e96a2d4/RUN.md) |
| 2026-11-15 20:52:02 | gateway | `e96a2d4` | pass | [Stress: the failover-wait tests 40 times while the gateway suite loads the PC](runs/2026-11-15_205202Z_gateway_e96a2d4/RUN.md) |
| 2026-11-15 20:48:30 | gateway | `1188958` | fail | [Go gateway suite (go1.27.3) with the node acknowledgement timeout, rerun](runs/2026-11-15_204830Z_gateway_1188958/RUN.md) |
| 2026-11-15 20:45:58 | gateway | `38a12d5` | fail | [Go gateway suite (go1.27.3) with the node acknowledgement timeout](runs/2026-11-15_204558Z_gateway_38a12d5/RUN.md) |
| 2026-11-15 20:38:46 | load | `f8ad853` | pass | [Chaos: node-b disconnected from the network at 60 s and reconnected at 120 s, python nodes](runs/2026-11-15_203846Z_load_f8ad853/RUN.md) |
| 2026-11-15 20:35:13 | load | `f8ad853` | pass | [Chaos: node-b disconnected from the network at 60 s and reconnected at 120 s, go nodes](runs/2026-11-15_203513Z_load_f8ad853/RUN.md) |
| 2026-11-15 20:30:15 | gateway | `d056999` | pass | [Backend-crash DNS bound (node dns_opt) + failover re-plan pause 5-50 ms on main 202df90: gateway suite, race, compose, d](runs/2026-11-15_203015Z_gateway_d056999/RUN.md) |
| 2026-11-15 20:23:08 | load | `23c9807` | pass | [Chaos: node-b backend killed at 60 s and back at 120 s, cpp nodes with the node DNS bound (dns_opt)](runs/2026-11-15_202308Z_load_23c9807/RUN.md) |
| 2026-11-15 20:21:12 | gateway | `23c9807` | pass | [Go gateway suite (go1.27.3) with the 5-50 ms failover re-plan pause](runs/2026-11-15_202112Z_gateway_23c9807/RUN.md) |
| 2026-11-15 20:14:55 | load | `4fc3c25` | pass | [Chaos: node-b backend killed at 60 s and back at 120 s, cpp nodes with the node DNS bound (dns_opt)](runs/2026-11-15_201455Z_load_4fc3c25/RUN.md) |
| 2026-11-15 20:11:30 | load | `4fc3c25` | pass | [Chaos: node-b backend killed at 60 s and back at 120 s, typescript nodes with the node DNS bound (dns_opt)](runs/2026-11-15_201130Z_load_4fc3c25/RUN.md) |
| 2026-11-15 20:08:17 | node-typescript | `202df90` | pass | [Diagnostic: the same lookups with resolver options timeout:1 attempts:2](runs/2026-11-15_200817Z_node-typescript_202df90/RUN.md) |
| 2026-11-15 20:06:09 | node-typescript | `202df90` | pass | [Diagnostic: lookup time of a stopped container's name per resolver (Docker Desktop)](runs/2026-11-15_200609Z_node-typescript_202df90/RUN.md) |
| 2026-11-15 20:00:14 | load | `202df90` | pass | [Diagnostic: backend-crash chaos run, typescript nodes with temporary timing logs](runs/2026-11-15_200014Z_load_202df90/RUN.md) |
| 2026-11-15 19:55:06 | gateway | `f9e6033` | pass | [Gateway failover wait (503 + Retry-After instead of 502 when the other node is full) on main 4de3d53: vet, full suite, r](runs/2026-11-15_195506Z_gateway_f9e6033/RUN.md) |
| 2026-11-15 19:51:34 | gateway | `f416dd3` | pass | [Go gateway suite (go1.27.3) with the failover wait and its access log fields](runs/2026-11-15_195134Z_gateway_f416dd3/RUN.md) |
| 2026-11-15 19:46:24 | load | `e991c2c` | pass | [Chaos: node-b backend killed at 60 s and back at 120 s, typescript nodes, gateway with the failover wait](runs/2026-11-15_194624Z_load_e991c2c/RUN.md) |
| 2026-11-15 19:42:41 | load | `e991c2c` | pass | [Chaos: node-b backend killed at 60 s and back at 120 s, cpp nodes, gateway with the failover wait](runs/2026-11-15_194241Z_load_e991c2c/RUN.md) |
| 2026-11-15 19:40:48 | gateway | `e991c2c` | pass | [Go gateway suite (go1.27.3) with the failover wait](runs/2026-11-15_194048Z_gateway_e991c2c/RUN.md) |
| 2026-11-15 19:27:45 | nodes | `bf80878` | pass | [Backend breaker in TypeScript, Rust, C++ nodes: rerun after the TypeScript test fix (Go, Python, TypeScript, Rust, docs)](runs/2026-11-15_192745Z_nodes_bf80878/RUN.md) |
| 2026-11-15 19:22:25 | nodes | `cf7ef4d` | fail | [Backend breaker in TypeScript, Rust, C++ nodes on main a8fa5b2: Go, Python, TypeScript, Rust suites and docs checks](runs/2026-11-15_192225Z_nodes_cf7ef4d/RUN.md) |
| 2026-11-15 19:17:16 | desktop | `7854b1a` | pass | [Retest after merging main into PR 497](runs/2026-11-15_191716Z_desktop_7854b1a/RUN.md) |
| 2026-11-15 19:09:10 | load | `183eb73` | pass | [Chaos: node-b's backend killed at 60 s and back at 120 s, python nodes with the backend breaker](runs/2026-11-15_190910Z_load_183eb73/RUN.md) |
| 2026-11-15 19:05:42 | load | `183eb73` | pass | [Chaos: node-b's backend killed at 60 s and back at 120 s, typescript nodes with the backend breaker](runs/2026-11-15_190542Z_load_183eb73/RUN.md) |
| 2026-11-15 19:05:15 | node-typescript | `183eb73` | pass | [TypeScript node suite (Node v24.21.0) with the in-flight lookup fix](runs/2026-11-15_190515Z_node-typescript_183eb73/RUN.md) |
| 2026-11-15 18:59:13 | load | `15458df` | pass | [Chaos: node-b's backend killed at 60 s and back at 120 s, cpp nodes with the backend breaker](runs/2026-11-15_185913Z_load_15458df/RUN.md) |
| 2026-11-15 18:55:13 | load | `15458df` | pass | [Chaos: node-b's backend killed at 60 s and back at 120 s, rust nodes with the backend breaker](runs/2026-11-15_185513Z_load_15458df/RUN.md) |
| 2026-11-15 18:51:43 | load | `15458df` | pass | [Chaos: node-b's backend killed at 60 s and back at 120 s, typescript nodes with the backend breaker](runs/2026-11-15_185143Z_load_15458df/RUN.md) |
| 2026-11-15 18:50:20 | node-cpp | `15458df` | pass | [C++ node suite (MinGW g++ 16.2, Ninja) with the backend breaker](runs/2026-11-15_185020Z_node-cpp_15458df/RUN.md) |
| 2026-11-15 18:49:47 | node-rust | `15458df` | pass | [Rust node suite (rustc 1.99.1) with the backend breaker](runs/2026-11-15_184947Z_node-rust_15458df/RUN.md) |
| 2026-11-15 18:49:21 | node-typescript | `15458df` | pass | [TypeScript node suite (Node v24.21.0) with the backend breaker](runs/2026-11-15_184921Z_node-typescript_15458df/RUN.md) |
| 2026-11-15 18:48:47 | node-go | `15458df` | pass | [Go node suite (go1.27.3) with the policy-refusal change](runs/2026-11-15_184847Z_node-go_15458df/RUN.md) |
| 2026-11-15 18:40:34 | node-cpp | `5e1e4cb` | fail | [C++ node suite (MinGW g++ 16.2, Ninja) with the backend breaker](runs/2026-11-15_184034Z_node-cpp_5e1e4cb/RUN.md) |
| 2026-11-15 18:39:50 | node-rust | `5e1e4cb` | pass | [Rust node suite (rustc 1.99.1) with the backend breaker](runs/2026-11-15_183950Z_node-rust_5e1e4cb/RUN.md) |
| 2026-11-15 18:39:24 | node-typescript | `5e1e4cb` | pass | [TypeScript node suite (Node v24.21.0) with the backend breaker](runs/2026-11-15_183924Z_node-typescript_5e1e4cb/RUN.md) |
| 2026-11-15 18:24:56 | nodes | `d2aebaa` | pass | [Node job limits + backend breaker, rebased on main 090a28f: gateway, Go, Python, TypeScript, Rust suites and docs checks](runs/2026-11-15_182456Z_nodes_d2aebaa/RUN.md) |
| 2026-11-15 18:11:12 | node-python | `72b8a6d` | pass | [Python node suite with the backend breaker](runs/2026-11-15_181112Z_node-python_72b8a6d/RUN.md) |
| 2026-11-15 18:10:39 | node-go | `72b8a6d` | pass | [Go node suite with the backend breaker](runs/2026-11-15_181039Z_node-go_72b8a6d/RUN.md) |
| 2026-11-15 18:01:14 | load | `0ffd56b` | pass | [Chaos: node-b's backend killed at 60 s and back at 120 s, Go nodes with the backend breaker](runs/2026-11-15_180114Z_load_0ffd56b/RUN.md) |
| 2026-11-15 17:58:37 | desktop | `200686a` | pass | [Desktop app Windows build: every check passes (dk4)](runs/2026-11-15_175837Z_desktop_200686a/RUN.md) |
| 2026-11-15 17:58:00 | load | `8c66a44` | pass | [Diagnosis: a killed backend container's name takes about 4 s to fail to resolve on Docker Desktop](runs/2026-11-15_175800Z_load_8c66a44/RUN.md) |
| 2026-11-15 17:54:53 | node-cpp | `8c66a44` | pass | [C++ node suite (MinGW g++ 16.2, Ninja)](runs/2026-11-15_175453Z_node-cpp_8c66a44/RUN.md) |
| 2026-11-15 17:54:19 | desktop | `cd8828d` | partial | [Desktop app Windows build with icons, MSVC toolchain (dk3)](runs/2026-11-15_175419Z_desktop_cd8828d/RUN.md) |
| 2026-11-15 17:53:57 | node-rust | `8c66a44` | pass | [Rust node suite](runs/2026-11-15_175357Z_node-rust_8c66a44/RUN.md) |
| 2026-11-15 17:53:29 | node-typescript | `8c66a44` | pass | [TypeScript node suite](runs/2026-11-15_175329Z_node-typescript_8c66a44/RUN.md) |
| 2026-11-15 17:51:37 | volunteer | `0f80b2e` | pass | [PR 493 rebased on main 83ba73f: volunteer stack on the PC (rs6)](runs/2026-11-15_175137Z_volunteer_0f80b2e/RUN.md) |
| 2026-11-15 17:50:44 | node-python | `8c66a44` | pass | [Python node suite](runs/2026-11-15_175044Z_node-python_8c66a44/RUN.md) |
| 2026-11-15 17:50:09 | node-go | `8c66a44` | pass | [Go node suite](runs/2026-11-15_175009Z_node-go_8c66a44/RUN.md) |
| 2026-11-15 17:48:19 | gateway | `8c66a44` | pass | [Go gateway suite with node job limits (main 83ba73f)](runs/2026-11-15_174819Z_gateway_8c66a44/RUN.md) |
| 2026-11-15 17:47:19 | volunteer | `879bdc1` | pass | [PR 493 after the rebase on main 83ba73f (with #495 and #496)](runs/2026-11-15_174719Z_volunteer_879bdc1/RUN.md) |
| 2026-11-15 17:44:41 | desktop | `210c71f` | fail | [Desktop app first Windows build (dk2)](runs/2026-11-15_174441Z_desktop_210c71f/RUN.md) |
| 2026-11-15 17:42:08 | desktop | `852d893` | partial | [Desktop app Node view: TypeScript view checks and the Rust core](runs/2026-11-15_174208Z_desktop_852d893/RUN.md) |
| 2026-11-15 17:42:00 | gateway | `5a5fed7` | pass | [PR 496 retest after merging main 4c190ec (PR 495): vet, full Go suite, race on new tests, compose wiring and hardening](runs/2026-11-15_174200Z_gateway_5a5fed7/RUN.md) |
| 2026-11-15 17:37:28 | node-rust | `23c94fe` | pass | [PR 495 retest: Rust node suite](runs/2026-11-15_173728Z_node-rust_23c94fe/RUN.md) |
| 2026-11-15 17:37:19 | desktop | `23a43d9` | pass | [Desktop app core: options list and join file import](runs/2026-11-15_173719Z_desktop_23a43d9/RUN.md) |
| 2026-11-15 17:37:01 | node-typescript | `23c94fe` | pass | [PR 495 retest: TypeScript node suite](runs/2026-11-15_173701Z_node-typescript_23c94fe/RUN.md) |
| 2026-11-15 17:34:56 | desktop | `da77963` | pass | [Desktop app core: options list checks and setup argument list](runs/2026-11-15_173456Z_desktop_da77963/RUN.md) |
| 2026-11-15 17:34:17 | node-python | `23c94fe` | pass | [PR 495 retest: Python node suite](runs/2026-11-15_173417Z_node-python_23c94fe/RUN.md) |
| 2026-11-15 17:33:41 | node-go | `23c94fe` | pass | [PR 495 retest: Go node suite](runs/2026-11-15_173341Z_node-go_23c94fe/RUN.md) |
| 2026-11-15 17:31:29 | gateway | `23c94fe` | pass | [PR 495 retest: Go gateway suite on main d2491a32](runs/2026-11-15_173129Z_gateway_23c94fe/RUN.md) |
| 2026-11-15 15:44:19 | volunteer | `ec2609c` | pass | [Cloud tests for the hardware profile PC-run fixes](runs/2026-11-15_154419Z_volunteer_ec2609c/RUN.md) |
| 2026-11-15 15:41:50 | volunteer | `ec2609c` | pass | [Hardware profile on the PC's own Ollama: apply, embedding model, restore (rs5)](runs/2026-11-15_154150Z_volunteer_ec2609c/RUN.md) |
| 2026-11-15 15:37:09 | gateway | `63a20e5` | pass | [Context pool size presets (standard\|large): vet, full Go suite, race on new tests, compose wiring and hardening](runs/2026-11-15_153709Z_gateway_63a20e5/RUN.md) |
| 2026-11-15 15:37:03 | volunteer | `7cb7e3c` | partial | [Hardware profile on the PC's own Ollama after the rs3 fixes (rs4)](runs/2026-11-15_153703Z_volunteer_7cb7e3c/RUN.md) |
| 2026-11-15 15:25:35 | volunteer | `64c3e02` | fail | [Hardware profile on the PC's own Ollama: --apply-ollama-settings and the embedding model (rs3)](runs/2026-11-15_152535Z_volunteer_64c3e02/RUN.md) |
| 2026-11-15 15:12:52 | volunteer | `64c3e02` | pass | [Hardware profile on the PC: auto picks gpu-large, gpu-small start gives 16384 context on the host Ollama](runs/2026-11-15_151252Z_volunteer_64c3e02/RUN.md) |
| 2026-11-15 15:12:00 | volunteer | `64c3e02` | pass | [Hardware profile: setup tests, guard, options list, Compose hardening, docs](runs/2026-11-15_151200Z_volunteer_64c3e02/RUN.md) |
| 2026-11-15 14:23:20 | volunteer | `2a90958` | pass | [setup.ps1 real start on the PC after the stderr fix: tests 6 of 6, stack and chat pass](runs/2026-11-15_142320Z_volunteer_2a90958/RUN.md) |
| 2026-11-15 14:22:05 | volunteer | `12eb676` | fail | [setup.ps1 real start on the PC, output redirected: launcher stopped early](runs/2026-11-15_142205Z_volunteer_12eb676/RUN.md) |
| 2026-11-15 14:07:47 | perf | `d2491a3` | pass | [Embedding retrieval check on this repo, embedding model beside the coding model (step 4)](runs/2026-11-15_140747Z_perf_d2491a3/RUN.md) |
| 2026-11-15 08:30:46 | deploy | `0288398` | pass | [Embedding model wiring: compose interpolation, hardening check, harness compile](runs/2026-11-15_083046Z_deploy_0288398/RUN.md) |
| 2026-11-15 08:22:32 | perf | `d2491a3` | partial | [MoE experiment qwen3-coder:30b on RX 7900 XT (step 3, labeled, not an eval-model run)](runs/2026-11-15_082232Z_perf_d2491a3/RUN.md) |
| 2026-11-15 08:10:50 | autopilot | `d2491a3` | partial | [Autopilot quick eval round on the GPU (step 2)](runs/2026-11-15_081050Z_autopilot_d2491a3/RUN.md) |
| 2026-11-15 08:05:57 | node-cpp | `55cbe5b` | pass | [C++ node suite with instant pickup, rerun 2 (MinGW g++ 16.2, Ninja)](runs/2026-11-15_080557Z_node-cpp_55cbe5b/RUN.md) |
| 2026-11-15 08:04:43 | node-cpp | `55cbe5b` | pass | [C++ node suite with instant pickup, rerun 1 (MinGW g++ 16.2, Ninja)](runs/2026-11-15_080443Z_node-cpp_55cbe5b/RUN.md) |
| 2026-11-15 08:02:19 | perf | `d2491a3` | pass | [GPU settings bench, qwen2.5-coder:7b on RX 7900 XT (step 1)](runs/2026-11-15_080219Z_perf_d2491a3/RUN.md) |
| 2026-11-15 08:02:01 | node-python | `55cbe5b` | pass | [Python node suite with instant pickup](runs/2026-11-15_080201Z_node-python_55cbe5b/RUN.md) |
| 2026-11-15 08:00:15 | load | `55cbe5b` | pass | [Load test with two go nodes after instant pickup, 4 clients at 3 req/s, 60 s](runs/2026-11-15_080015Z_load_55cbe5b/RUN.md) |
| 2026-11-15 07:59:10 | volunteer | `12eb676` | pass | [Restructure PR checks after rebasing on main d2491a32](runs/2026-11-15_075910Z_volunteer_12eb676/RUN.md) |
| 2026-11-15 07:59:00 | volunteer | `79cd927` | pass | [setup.ps1 launcher tests on the PC after the token-echo fix](runs/2026-11-15_075900Z_volunteer_79cd927/RUN.md) |
| 2026-11-15 07:58:27 | load | `55cbe5b` | pass | [Load test with two cpp nodes after instant pickup, 4 clients at 3 req/s, 60 s](runs/2026-11-15_075827Z_load_55cbe5b/RUN.md) |
| 2026-11-15 07:58:00 | volunteer | `79cd927` | fail | [setup.ps1 launcher tests on the PC, first run](runs/2026-11-15_075800Z_volunteer_79cd927/RUN.md) |
| 2026-11-15 07:56:30 | load | `55cbe5b` | pass | [Load test with two rust nodes after instant pickup, 4 clients at 3 req/s, 60 s](runs/2026-11-15_075630Z_load_55cbe5b/RUN.md) |
| 2026-11-15 07:55:39 | scripts | `4b0007b` | pass | [Pre-merge check of PR 487 on main 4daabc9: unit tests, gateway go test, compose config](runs/2026-11-15_075539Z_scripts_4b0007b/RUN.md) |
| 2026-11-15 07:55:03 | load | `55cbe5b` | pass | [Load test with two typescript nodes after instant pickup, 4 clients at 3 req/s, 60 s](runs/2026-11-15_075503Z_load_55cbe5b/RUN.md) |
| 2026-11-15 07:53:22 | load | `55cbe5b` | pass | [Load test with two python nodes after instant pickup, 4 clients at 3 req/s, 60 s](runs/2026-11-15_075322Z_load_55cbe5b/RUN.md) |
| 2026-11-15 07:50:53 | gateway | `55cbe5b` | pass | [Go gateway suite with the latency score](runs/2026-11-15_075053Z_gateway_55cbe5b/RUN.md) |
| 2026-11-15 07:50:17 | node-go | `55cbe5b` | pass | [Go node suite (unchanged code, protocol check)](runs/2026-11-15_075017Z_node-go_55cbe5b/RUN.md) |
| 2026-11-15 07:49:04 | node-cpp | `55cbe5b` | fail | [C++ node suite with instant pickup (MinGW g++ 16.2, Ninja)](runs/2026-11-15_074904Z_node-cpp_55cbe5b/RUN.md) |
| 2026-11-15 07:48:57 | node-rust | `55cbe5b` | fail | [Rust node clippy with instant pickup](runs/2026-11-15_074857Z_node-rust_55cbe5b/RUN.md) |
| 2026-11-15 07:48:12 | node-rust | `55cbe5b` | pass | [Rust node suite with instant pickup](runs/2026-11-15_074812Z_node-rust_55cbe5b/RUN.md) |
| 2026-11-15 07:47:44 | node-typescript | `55cbe5b` | pass | [TypeScript node suite with instant pickup](runs/2026-11-15_074744Z_node-typescript_55cbe5b/RUN.md) |
| 2026-11-15 07:47:41 | node-python | `55cbe5b` | invalid | [INVALID (Harness fault: the batch put MinGW's bin folder first on PATH (for the C++ build), so 'python' was MinGW's Python without pytest ('No module named pytest'). Nothing was tested; rerun with the](runs/2026-11-15_074741Z_node-python_55cbe5b/RUN.md) |
| 2026-11-15 07:43:46 | volunteer | `3069a4a` | pass | [Volunteer setup checks after the Windows curl hint](runs/2026-11-15_074346Z_volunteer_3069a4a/RUN.md) |
| 2026-11-15 07:36:40 | volunteer | `3069a4a` | pass | [Gateway-only stack on the PC with a node-only stack joining over the LAN, approval required](runs/2026-11-15_073640Z_volunteer_3069a4a/RUN.md) |
| 2026-11-15 07:33:12 | volunteer | `3069a4a` | pass | [Volunteer setup on Windows Docker Desktop picks the host Ollama and serves a chat](runs/2026-11-15_073312Z_volunteer_3069a4a/RUN.md) |
| 2026-11-15 07:32:37 | autopilot | `b864104` | pass | [autopilot](runs/2026-11-15_073237Z_autopilot_b864104/RUN.md) |
| 2026-11-15 07:25:07 | docs | `deafa84` | pass | [Docs checks after the roles change](runs/2026-11-15_072507Z_docs_deafa84/RUN.md) |
| 2026-11-15 07:24:47 | volunteer | `fc67f4e` | pass | [Compose hardening check of deploy/volunteer/compose.yml with the node scale setting](runs/2026-11-15_072447Z_volunteer_fc67f4e/RUN.md) |
| 2026-11-15 07:24:46 | volunteer | `fc67f4e` | pass | [Ollama pick, options list, regex bounds rerun on the roles commit](runs/2026-11-15_072446Z_volunteer_fc67f4e/RUN.md) |
| 2026-11-15 07:24:45 | volunteer | `fc67f4e` | pass | [Volunteer setup roles both, node, gateway (stubs)](runs/2026-11-15_072445Z_volunteer_fc67f4e/RUN.md) |
| 2026-11-15 06:48:06 | autopilot | `86b6177` | partial | [Autopilot quick tier, final CPU speed-up batch: all ranks on, RAM 3200, each task twice, then hybrid replay](runs/2026-11-15_064806Z_autopilot_86b6177/RUN.md) |
| 2026-11-15 06:46:37 | docs | `9d49247` | pass | [Docs checks after the options list](runs/2026-11-15_064637Z_docs_9d49247/RUN.md) |
| 2026-11-15 06:46:36 | volunteer | `9d49247` | pass | [Host Ollama pick tests rerun after the options-list comment in setup.sh](runs/2026-11-15_064636Z_volunteer_9d49247-2/RUN.md) |
| 2026-11-15 06:46:36 | volunteer | `9d49247` | pass | [Volunteer options list: checker tests, check, render --check](runs/2026-11-15_064636Z_volunteer_9d49247/RUN.md) |
| 2026-11-15 06:41:37 | docs | `f19586d` | pass | [Docs checks after the host-Ollama-first change](runs/2026-11-15_064137Z_docs_f19586d/RUN.md) |
| 2026-11-15 06:41:10 | volunteer | `3d0526c` | pass | [Shell regex bound check over setup scripts](runs/2026-11-15_064110Z_volunteer_3d0526c/RUN.md) |
| 2026-11-15 06:41:08 | volunteer | `3d0526c` | pass | [Volunteer setup picks the host Ollama first (stub docker/curl/nvidia-smi/ss)](runs/2026-11-15_064108Z_volunteer_3d0526c/RUN.md) |
| 2026-11-15 06:11:28 | docs | `1c2a877` | pass | [Restructure plan docs: bundle, API docs and link checks](runs/2026-11-15_061128Z_docs_1c2a877/RUN.md) |
| 2026-11-15 05:42:48 | autopilot | `411c6a9` | pass | [autopilot](runs/2026-11-15_054248Z_autopilot_411c6a9/RUN.md) |
| 2026-11-15 05:40:49 | perf | `c405caa` | partial | [CPU bench round 3/3b: speculative decoding (llama.cpp, 0.5b draft) and host Ollama reachability](runs/2026-11-15_054049Z_perf_c405caa/RUN.md) |
| 2026-11-15 04:56:28 | autopilot | `197e7ce` | pass | [autopilot](runs/2026-11-15_045628Z_autopilot_197e7ce/RUN.md) |
| 2026-11-15 04:52:00 | autopilot | `bcb91d2` | partial | [autopilot](runs/2026-11-15_045200Z_autopilot_bcb91d2/RUN.md) |
| 2026-11-15 04:20:43 | autopilot | `4ec9b54` | pass | [autopilot](runs/2026-11-15_042043Z_autopilot_4ec9b54/RUN.md) |
| 2026-11-15 04:19:29 | scripts | `6d9fdc1` | pass | [Unit tests: ollama_replay proxy, ollama_guard operator placement, cpu_bench llama.cpp mode](runs/2026-11-15_041929Z_scripts_6d9fdc1/RUN.md) |
| 2026-11-15 04:19:29 | autopilot | `fe4443c` | invalid | [INVALID (The analysis script ran from a session scratch folder, so command.txt names a machine-specific path and the run cannot be reproduced from the repository. The results stand, but the same analy](runs/2026-11-15_041929Z_autopilot_fe4443c/RUN.md) |
| 2026-11-15 04:18:05 | autopilot | `fe4443c` | pass | [autopilot](runs/2026-11-15_041805Z_autopilot_fe4443c/RUN.md) |
| 2026-11-15 04:00:27 | autopilot | `8fddde3` | pass | [autopilot](runs/2026-11-15_040027Z_autopilot_8fddde3/RUN.md) |
| 2026-11-15 03:58:50 | autopilot | `8fddde3` | invalid | [INVALID (The compose hardening check was called with a wrong argument (path instead of -f), so the run exited 2. The Go part passed (vet, TestAutopilotTersePrompts, full package 82 s) but is re-run in](runs/2026-11-15_035850Z_autopilot_8fddde3/RUN.md) |
| 2026-11-15 03:58:05 | scripts | `d543eb2` | pass | [Unit tests of scripts/cpu_bench.py (CPU inference benchmark)](runs/2026-11-15_035805Z_scripts_d543eb2/RUN.md) |
| 2026-11-15 03:57:00 | autopilot | `d543eb2` | partial | [autopilot](runs/2026-11-15_035700Z_autopilot_d543eb2/RUN.md) |
| 2026-11-15 03:37:37 | perf | `d543eb2` | pass | [CPU inference benchmark round 2 on the PC: thread and batch sweep in Docker, native Windows Ollama CPU-only](runs/2026-11-15_033737Z_perf_d543eb2/RUN.md) |
| 2026-11-15 03:23:50 | selftrain | `6af7f1f` | pass | [Idle-lost mode, cloud: Go and Python nodes after the timing fixes](runs/2026-11-15_032350Z_selftrain_6af7f1f/RUN.md) |
| 2026-11-15 03:23:29 | selftrain | `fc9727a` | pass | [Self-training batch st6b on the Windows PC: rerun of the st6 idle-lost misses after the timing fixes](runs/2026-11-15_032329Z_selftrain_fc9727a/RUN.md) |
| 2026-11-15 03:20:19 | perf | `d543eb2` | partial | [CPU inference benchmark round 1 on the PC: qwen2.5-coder:7b in the eval Ollama image (baseline, flash attention + q8 KV,](runs/2026-11-15_032019Z_perf_d543eb2/RUN.md) |
| 2026-11-15 03:09:07 | autopilot | `4c329f7` | pass | [Eval task and tier check; smoke script compiles with SMOKE_MAX_CYCLES](runs/2026-11-15_030907Z_autopilot_4c329f7/RUN.md) |
| 2026-11-15 03:04:25 | selftrain | `8eac299` | partial | [Idle-lost mode, cloud: Go, Python, Rust and TypeScript nodes; the time window closes mid-eval](runs/2026-11-15_030425Z_selftrain_8eac299/RUN.md) |
| 2026-11-15 03:04:25 | selftrain | `774cbca` | pass | [Idle-lost mode, cloud: TypeScript node under full CPU load after the first-reading fix](runs/2026-11-15_030425Z_selftrain_774cbca/RUN.md) |
| 2026-11-15 02:54:47 | selftrain | `8eac299` | partial | [Self-training batch st6 on the Windows PC: an eval stops when idle is lost (all five nodes)](runs/2026-11-15_025447Z_selftrain_8eac299/RUN.md) |
| 2026-11-15 02:49:25 | autopilot | `2c780b5` | pass | [Go gateway tests with the final check after the time limit](runs/2026-11-15_024925Z_autopilot_2c780b5/RUN.md) |
| 2026-11-14 19:39:34 | node-go | `22f5850` | pass | [Cloud checks of the chaos-runs bundle rebased on main f332621](runs/2026-11-14_193934Z_node-go_22f5850/RUN.md) |
| 2026-11-14 19:39:00 | autopilot | `e0bb96f` | partial | [Autopilot eval round 8 on the PC: experience-hints A/B, B arm (hints on), qwen2.5-coder:7b (e0bb96f)](runs/2026-11-14_193900Z_autopilot_e0bb96f/RUN.md) |
| 2026-11-14 19:35:53 | selftrain | `97df769` | pass | [Self-training batch st5c on the Windows PC: docker-selftrain compose test](runs/2026-11-14_193553Z_selftrain_97df769/RUN.md) |
| 2026-11-14 19:24:27 | load | `fdf2ab9` | pass | [Chaos: gateway restarted at 90 s during load, Go nodes](runs/2026-11-14_192427Z_load_fdf2ab9/RUN.md) |
| 2026-11-14 19:21:01 | load | `fdf2ab9` | pass | [Chaos: node-b's backend (mock Ollama) killed at 60 s and started at 120 s during load, Go nodes](runs/2026-11-14_192101Z_load_fdf2ab9/RUN.md) |
| 2026-11-14 19:19:35 | selftrain | `10fdd6b` | partial | [Self-training batch st5b on the Windows PC: blocked modes, real model, Docker step](runs/2026-11-14_191935Z_selftrain_10fdd6b/RUN.md) |
| 2026-11-14 19:17:28 | load | `fdf2ab9` | pass | [Chaos: node-b killed (SIGKILL) at 60 s and started at 120 s during 1.5 req/s load, Go nodes](runs/2026-11-14_191728Z_load_fdf2ab9/RUN.md) |
| 2026-11-14 19:10:31 | load | `22386c2` | fail | [Chaos: gateway restarted at 90 s during load, Go nodes (no recovery)](runs/2026-11-14_191031Z_load_22386c2/RUN.md) |
| 2026-11-14 19:09:38 | selftrain | `e60e0de` | partial | [PC batch st5 (Windows, no Docker): real model qwen2.5:3b, battery_unknown and real user input hold the node](runs/2026-11-14_190938Z_selftrain_e60e0de/RUN.md) |
| 2026-11-14 19:09:06 | selftrain | `e60e0de` | invalid | [INVALID (Recorded without its logs: the --log paths pointed into a network mount and none was copied, so the results cannot be checked from this folder. The same batch is recorded again, with all 33 f](runs/2026-11-14_190906Z_selftrain_e60e0de/RUN.md) |
| 2026-11-14 19:07:06 | load | `22386c2` | pass | [Chaos: node-b's mock Ollama killed at 60 s and started at 120 s, 1.5 req/s, Go nodes](runs/2026-11-14_190706Z_load_22386c2/RUN.md) |
| 2026-11-14 19:03:42 | load | `22386c2` | pass | [Chaos: node-b killed (SIGKILL) at 60 s and started at 120 s, 1.5 req/s, Go nodes](runs/2026-11-14_190342Z_load_22386c2/RUN.md) |
| 2026-11-14 19:01:57 | load | `22386c2` | pass | [Load test, two Go nodes, 32 clients on one key, gateway default limits (shedding mode)](runs/2026-11-14_190157Z_load_22386c2/RUN.md) |
| 2026-11-14 19:00:57 | selftrain | `77da3b1` | pass | [selftrain_e2e with the fixed mock, Go node](runs/2026-11-14_190057Z_selftrain_77da3b1/RUN.md) |
| 2026-11-14 19:00:52 | deploy | `77da3b1` | pass | [Mock Ollama attribute fix: drift check](runs/2026-11-14_190052Z_deploy_77da3b1/RUN.md) |
| 2026-11-14 18:59:51 | load | `22386c2` | pass | [Load test, two Go nodes, 8 clients, 120 s (capacity mode)](runs/2026-11-14_185951Z_load_22386c2/RUN.md) |
| 2026-11-14 18:59:15 | scripts | `20c981a` | pass | [Compose mock Ollama parity test after the fix (9/9)](runs/2026-11-14_185915Z_scripts_20c981a/RUN.md) |
| 2026-11-14 18:55:53 | load | `20c981a` | fail | [Chaos: gateway restarted at 90 s during load, Go nodes](runs/2026-11-14_185553Z_load_20c981a/RUN.md) |
| 2026-11-14 18:54:40 | load | `20c981a` | fail | [Chaos: node-b's backend (mock Ollama) killed at 60 s and started at 120 s during load, Go nodes](runs/2026-11-14_185440Z_load_20c981a/RUN.md) |
| 2026-11-14 18:53:28 | load | `20c981a` | fail | [Chaos: node-b killed (SIGKILL) at 60 s and started at 120 s during 1.5 req/s load, Go nodes](runs/2026-11-14_185328Z_load_20c981a/RUN.md) |
| 2026-11-14 18:52:14 | load | `20c981a` | fail | [Load test, two Go nodes, 32 clients on one key, gateway default limits (shedding mode)](runs/2026-11-14_185214Z_load_20c981a/RUN.md) |
| 2026-11-14 18:50:41 | load | `20c981a` | fail | [Load test, two Go nodes, 8 clients, 120 s (capacity mode)](runs/2026-11-14_185041Z_load_20c981a/RUN.md) |
| 2026-11-14 18:50:03 | autopilot | `c6a5c9e` | pass | [Compose config passes GATEWAY_EXPERIENCE_HINTS; smoke script compiles (re-run with placeholders)](runs/2026-11-14_185003Z_autopilot_c6a5c9e/RUN.md) |
| 2026-11-14 18:49:58 | load | `20c981a` | invalid | [INVALID (Harness fault: the recorder started 'bash' through Windows' search order, which found the WSL bash in System32 (no distribution installed), so load-soak.sh never ran ('execvpe(/bin/bash) fail](runs/2026-11-14_184958Z_load_20c981a-2/RUN.md) |
| 2026-11-14 18:49:58 | load | `20c981a` | invalid | [INVALID (Harness fault: the recorder started 'bash' through Windows' search order, which found the WSL bash in System32 (no distribution installed), so load-soak.sh never ran ('execvpe(/bin/bash) fail](runs/2026-11-14_184958Z_load_20c981a/RUN.md) |
| 2026-11-14 18:49:57 | load | `20c981a` | invalid | [INVALID (Harness fault: the recorder started 'bash' through Windows' search order, which found the WSL bash in System32 (no distribution installed), so load-soak.sh never ran ('execvpe(/bin/bash) fail](runs/2026-11-14_184957Z_load_20c981a-2/RUN.md) |
| 2026-11-14 18:49:57 | load | `20c981a` | invalid | [INVALID (Harness fault: the recorder started 'bash' through Windows' search order, which found the WSL bash in System32 (no distribution installed), so load-soak.sh never ran ('execvpe(/bin/bash) fail](runs/2026-11-14_184957Z_load_20c981a/RUN.md) |
| 2026-11-14 18:49:53 | load | `20c981a` | invalid | [INVALID (Harness fault: the recorder started 'bash' through Windows' search order, which found the WSL bash in System32 (no distribution installed), so load-soak.sh never ran ('execvpe(/bin/bash) fail](runs/2026-11-14_184953Z_load_20c981a/RUN.md) |
| 2026-11-14 18:49:47 | autopilot | `c6a5c9e` | invalid | [INVALID (Harness setup error: docker compose config needs the required secret variables; the command gave none, so compose stopped before resolving anything. Re-run with throw-away placeholder values](runs/2026-11-14_184947Z_autopilot_c6a5c9e/RUN.md) |
| 2026-11-14 18:48:12 | autopilot | `13f8b01` | partial | [Autopilot eval round 7 on the PC: six tasks, CPU-only 7B model](runs/2026-11-14_184812Z_autopilot_13f8b01/RUN.md) |
| 2026-11-14 13:47:33 | node-python | `20c981a` | pass | [Mock Ollama shutdown fix: full Python suite x2 on Windows](runs/2026-11-14_134733Z_node-python_20c981a/RUN.md) |
| 2026-11-14 13:37:05 | node-python | `9f40706` | pass | [Python node suite after the mock thread fix](runs/2026-11-14_133705Z_node-python_9f40706/RUN.md) |
| 2026-11-14 13:23:37 | node-python | `42f1c12` | partial | [Node Manager 413 test fix, 10 repeats + full suite on Windows](runs/2026-11-14_132337Z_node-python_42f1c12/RUN.md) |
| 2026-11-14 13:14:44 | node-manager | `72f01ce` | pass | [Node Manager control tests, oversize POST headers only](runs/2026-11-14_131444Z_node-manager_72f01ce/RUN.md) |
| 2026-11-14 13:12:14 | node-python | `e449bea` | pass | [Full Python node suite on Windows with the manager early-refusal fix](runs/2026-11-14_131214Z_node-python_e449bea-2/RUN.md) |
| 2026-11-14 13:12:14 | node-python | `e449bea` | partial | [test_manager_control.py repeated 10 times on Windows after the early-refusal body drain](runs/2026-11-14_131214Z_node-python_e449bea/RUN.md) |
| 2026-11-14 13:03:53 | node-manager | `bf8672a` | pass | [Node Manager control tests with refused-body draining](runs/2026-11-14_130353Z_node-manager_bf8672a/RUN.md) |
| 2026-11-14 13:01:37 | node-python | `665c19c` | partial | [test_manager_control.py repeated 5 times on Windows](runs/2026-11-14_130137Z_node-python_665c19c-3/RUN.md) |
| 2026-11-14 13:01:37 | node-python | `665c19c` | partial | [Python node suite on Windows after the MacosDefaults fix](runs/2026-11-14_130137Z_node-python_665c19c-2/RUN.md) |
| 2026-11-14 13:01:37 | node-python | `665c19c` | pass | [Python packaging entry tests on Windows after the MacosDefaults fix](runs/2026-11-14_130137Z_node-python_665c19c/RUN.md) |
| 2026-11-14 12:53:16 | python-node-packaging | `f21733a` | pass | [Packaged manager entry tests with the POSIX path fix](runs/2026-11-14_125316Z_python-node-packaging_f21733a/RUN.md) |
| 2026-11-14 12:49:30 | gateway-go | `a397763` | pass | [Go gateway module after merging main](runs/2026-11-14_124930Z_gateway-go_a397763/RUN.md) |
| 2026-11-14 12:48:28 | desktop-commander-docs | `cab6afc` | pass | [Desktop Commander docs checks](runs/2026-11-14_124828Z_desktop-commander-docs_cab6afc/RUN.md) |
| 2026-11-14 12:45:20 | desktop-commander-deps | `a708aea` | pass | [Desktop Commander pinned npm tree: audit and age](runs/2026-11-14_124520Z_desktop-commander-deps_a708aea/RUN.md) |
| 2026-11-14 12:45:07 | desktop-commander-deps | `a708aea` | fail | [Desktop Commander pinned npm tree: audit and age](runs/2026-11-14_124507Z_desktop-commander-deps_a708aea/RUN.md) |
| 2026-11-14 12:44:28 | desktop-commander | `a708aea` | pass | [Desktop Commander upstream tools, real stack](runs/2026-11-14_124428Z_desktop-commander_a708aea/RUN.md) |
| 2026-11-14 12:44:14 | desktop-commander-client | `a708aea` | pass | [Desktop Commander fixed client unit tests](runs/2026-11-14_124414Z_desktop-commander-client_a708aea/RUN.md) |
| 2026-11-14 12:42:45 | gateway-go | `a708aea` | pass | [Go gateway module with the dc-upstream tools](runs/2026-11-14_124245Z_gateway-go_a708aea/RUN.md) |
| 2026-11-14 12:40:53 | gateway | `3d23156` | pass | [Go gateway full suite with -race, S1b merged with current main](runs/2026-11-14_124053Z_gateway_3d23156/RUN.md) |
| 2026-11-14 12:39:30 | gateway | `cab341c` | pass | [S1b hint line: deliberate faults must fail the tests](runs/2026-11-14_123930Z_gateway_cab341c/RUN.md) |
| 2026-11-14 12:36:53 | gateway | `cab341c` | pass | [Go gateway full suite with -race after S1b experience hints](runs/2026-11-14_123653Z_gateway_cab341c/RUN.md) |
| 2026-11-14 12:33:20 | sandbox-windows | `13f8b01` | pass | [Sandbox package on Windows at medium integrity (S-1-16-8192), main](runs/2026-11-14_123320Z_sandbox-windows_13f8b01/RUN.md) |
| 2026-11-14 12:33:20 | node-ts | `13f8b01` | pass | [TypeScript node tests on Windows](runs/2026-11-14_123320Z_node-ts_13f8b01/RUN.md) |
| 2026-11-14 12:33:20 | node-rust | `13f8b01` | pass | [Rust node tests on Windows](runs/2026-11-14_123320Z_node-rust_13f8b01/RUN.md) |
| 2026-11-14 12:33:20 | node-python | `13f8b01` | fail | [Python node suite on Windows](runs/2026-11-14_123320Z_node-python_13f8b01/RUN.md) |
| 2026-11-14 12:33:20 | node-go | `13f8b01` | pass | [Go node tests on Windows](runs/2026-11-14_123320Z_node-go_13f8b01/RUN.md) |
| 2026-11-14 12:33:20 | node-cpp | `13f8b01` | pass | [C++ node build and ctest on Windows](runs/2026-11-14_123320Z_node-cpp_13f8b01/RUN.md) |
| 2026-11-14 12:33:20 | gateway-go | `13f8b01` | pass | [Go gateway tests on Windows](runs/2026-11-14_123320Z_gateway-go_13f8b01/RUN.md) |
| 2026-11-14 12:33:20 | embed | `13f8b01` | pass | [Embedding e2e for all five nodes on Windows](runs/2026-11-14_123320Z_embed_13f8b01/RUN.md) |
| 2026-11-14 12:33:20 | clients-go | `13f8b01` | pass | [Go client tests and SDK e2e on Windows](runs/2026-11-14_123320Z_clients-go_13f8b01/RUN.md) |
| 2026-11-14 12:28:56 | selftrain | `9cfee57` | pass | [selftrain_e2e default (mock) mode after the real-model change, Go node](runs/2026-11-14_122856Z_selftrain_9cfee57/RUN.md) |
| 2026-11-14 12:26:26 | selftrain | `9cfee57` | pass | [selftrain_e2e real-model mode: allow-list refusals and load/unload, Go and Python nodes](runs/2026-11-14_122626Z_selftrain_9cfee57/RUN.md) |
| 2026-11-14 12:24:54 | gateway | `13f8b01` | pass | [gateway](runs/2026-11-14_122454Z_gateway_13f8b01/RUN.md) |
| 2026-11-14 12:24:52 | gateway-tls | `13f8b01` | pass | [gateway-tls](runs/2026-11-14_122452Z_gateway-tls_13f8b01/RUN.md) |
| 2026-11-14 12:24:20 | docker-multi | `1085c82` | pass | [Multi-node Docker suite with two cpp nodes (Windows Docker Desktop)](runs/2026-11-14_122420Z_docker-multi_1085c82/RUN.md) |
| 2026-11-14 12:22:35 | docker-multi | `1085c82` | pass | [Multi-node Docker suite with two typescript nodes (Windows Docker Desktop)](runs/2026-11-14_122235Z_docker-multi_1085c82/RUN.md) |
| 2026-11-14 12:22:27 | decentralized-interop | `558b766` | pass | [Project pin through a real Go federation hub](runs/2026-11-14_122227Z_decentralized-interop_558b766/RUN.md) |
| 2026-11-14 12:22:23 | decentralized-web | `558b766` | pass | [Project pins: web unit tests](runs/2026-11-14_122223Z_decentralized-web_558b766/RUN.md) |
| 2026-11-14 12:21:48 | decentralized-gateway | `558b766` | pass | [Project pins: gateway unit tests](runs/2026-11-14_122148Z_decentralized-gateway_558b766/RUN.md) |
| 2026-11-14 12:20:19 | docker-multi | `1085c82` | pass | [Multi-node Docker suite with two rust nodes (Windows Docker Desktop)](runs/2026-11-14_122019Z_docker-multi_1085c82/RUN.md) |
| 2026-11-14 12:19:06 | docker-multi | `1085c82` | pass | [Multi-node Docker suite with two go nodes (Windows Docker Desktop)](runs/2026-11-14_121906Z_docker-multi_1085c82/RUN.md) |
| 2026-11-14 12:17:04 | docker-multi | `1085c82` | pass | [Multi-node Docker suite with two python nodes (Windows Docker Desktop)](runs/2026-11-14_121704Z_docker-multi_1085c82/RUN.md) |
| 2026-11-12 22:20:53 | test-matrix-docs | `aec5022` | pass | [test_matrix docs checks](runs/2026-11-12_222053Z_test-matrix-docs_aec5022/RUN.md) |
| 2026-11-12 22:18:58 | gateway-go | `9f955a7` | pass | [Go gateway module with test_matrix](runs/2026-11-12_221858Z_gateway-go_9f955a7/RUN.md) |
| 2026-11-12 22:14:41 | test-matrix | `7242993` | pass | [test_matrix real stack: Debian 12, Ubuntu 24.04, Alpine 3.22](runs/2026-11-12_221441Z_test-matrix_7242993/RUN.md) |
| 2026-11-12 22:14:25 | test-matrix | `ff0c1eb` | fail | [test_matrix real stack, first run: 16 of 20 (two harness faults)](runs/2026-11-12_221425Z_test-matrix_ff0c1eb/RUN.md) |
| 2026-11-12 21:49:21 | agent-run-os-docs | `f2a75ba` | pass | [macOS baseline docs: bundle and API docs checks](runs/2026-11-12_214921Z_agent-run-os-docs_f2a75ba/RUN.md) |
| 2026-11-12 21:47:39 | gateway-go | `f2a75ba` | pass | [Go gateway: vet and full unit tests after the macOS baseline](runs/2026-11-12_214739Z_gateway-go_f2a75ba/RUN.md) |
| 2026-11-12 21:47:20 | agent-run-os | `f2a75ba` | pass | [macOS runs as a labelled Linux baseline: targeted tests](runs/2026-11-12_214720Z_agent-run-os_f2a75ba/RUN.md) |
| 2026-11-12 21:42:53 | peer-node | `1085c82` | pass | [setup.ps1 PC check against a TLS gateway with the gateway relay: 79 of 79](runs/2026-11-12_214253Z_peer-node_1085c82/RUN.md) |
| 2026-11-12 21:37:19 | peer-node-relay | `46aac8e` | pass | [PC check fix rerun with Docker up (all 12 relay tests)](runs/2026-11-12_213719Z_peer-node-relay_46aac8e/RUN.md) |
| 2026-11-12 21:36:42 | peer-node-relay | `46aac8e` | pass | [PC check fix: -Lang rust with -CaFile accepted (direct layout)](runs/2026-11-12_213642Z_peer-node-relay_46aac8e/RUN.md) |
| 2026-11-12 21:32:51 | peer-node | `7b393c2` | partial | [setup.ps1 PC check against a TLS gateway with the gateway relay: 73 of 77](runs/2026-11-12_213251Z_peer-node_7b393c2/RUN.md) |
| 2026-11-12 21:16:14 | peer-node-relay-docs | `ce34ff2` | pass | [Docs checks after the peer node gateway relay docs](runs/2026-11-12_211614Z_peer-node-relay-docs_ce34ff2/RUN.md) |
| 2026-11-12 21:15:55 | compose-hardening | `ce63d16` | pass | [Compose hardening check of deploy/peer-node with the new gateway relay (all profiles)](runs/2026-11-12_211555Z_compose-hardening_ce63d16/RUN.md) |
| 2026-11-12 21:12:19 | peer-node | `ce63d16` | pass | [Peer node over TLS through its new gateway relay, with the sandbox and web runners](runs/2026-11-12_211219Z_peer-node_ce63d16/RUN.md) |
| 2026-11-12 21:11:54 | peer-node-relay | `ce63d16` | pass | [Peer node gateway relay: setup.sh, setup.ps1 address rules and the rendered Compose layout](runs/2026-11-12_211154Z_peer-node-relay_ce63d16/RUN.md) |
| 2026-11-12 20:52:12 | gateway-agent-run-os-docs | `8b866b4` | pass | [Docs checks for the agent run os field](runs/2026-11-12_205212Z_gateway-agent-run-os-docs_8b866b4/RUN.md) |
| 2026-11-12 20:48:02 | gateway-agent-run-os | `32d5f6b` | pass | [Agent runs name the operating system they need](runs/2026-11-12_204802Z_gateway-agent-run-os_32d5f6b/RUN.md) |
| 2026-11-12 20:44:56 | gateway-windows-only-tools-docs | `f3eea61` | pass | [Docs checks for the os-windows toolkit, on the tree merged with main](runs/2026-11-12_204456Z_gateway-windows-only-tools-docs_f3eea61/RUN.md) |
| 2026-11-12 20:40:32 | gateway-windows-only-tools | `9cd1499` | pass | [os-windows toolkit: services_status and event_log_tail, re-run with the corrected harness](runs/2026-11-12_204032Z_gateway-windows-only-tools_9cd1499/RUN.md) |
| 2026-11-12 20:38:03 | sandbox-windows | `b92036c` | pass | [Gateway os-windows toolkit scripts incl. services and event log, medium integrity](runs/2026-11-12_203803Z_sandbox-windows_b92036c/RUN.md) |
| 2026-11-12 20:35:01 | gateway-windows-only-tools | `b92036c` | fail | [os-windows toolkit: services_status and event_log_tail (Windows VM release)](runs/2026-11-12_203501Z_gateway-windows-only-tools_b92036c/RUN.md) |
| 2026-11-12 20:26:02 | gateway-windows-os-tools-docs | `5da7e50` | pass | [Docs checks for part 3d after the PC results, on the tree merged with main](runs/2026-11-12_202602Z_gateway-windows-os-tools-docs_5da7e50/RUN.md) |
| 2026-11-12 20:24:27 | sandbox-windows | `cf321f9` | pass | [Windows sandbox runner after the job-environment fix, medium integrity](runs/2026-11-12_202427Z_sandbox-windows_cf321f9/RUN.md) |
| 2026-11-12 20:23:19 | gateway-windows-os-tools-docs | `6e5eac3` | pass | [Docs checks for part 3d, with the runner environment fix and the volunteer pages](runs/2026-11-12_202319Z_gateway-windows-os-tools-docs_6e5eac3/RUN.md) |
| 2026-11-12 20:20:23 | sandbox-windows-env | `47a379f` | pass | [Windows runner job environment fix (cloud build checks)](runs/2026-11-12_202023Z_sandbox-windows-env_47a379f/RUN.md) |
| 2026-11-12 20:16:13 | gateway-windows-os-tools-docs | `afcdbd6` | pass | [Docs checks for part 3d (OS inspection tools in Windows)](runs/2026-11-12_201613Z_gateway-windows-os-tools-docs_afcdbd6/RUN.md) |
| 2026-11-12 20:16:03 | sandbox-windows | `dbb5fd4` | fail | [Gateway Windows OS tool scripts in a confined job, medium integrity](runs/2026-11-12_201603Z_sandbox-windows_dbb5fd4/RUN.md) |
| 2026-11-12 20:12:28 | gateway-windows-os-tools | `dbb5fd4` | pass | [Windows builds of the OS inspection tools (Windows VM release, part 3d), on the commit](runs/2026-11-12_201228Z_gateway-windows-os-tools_dbb5fd4/RUN.md) |
| 2026-11-12 20:07:49 | gateway-windows-os-tools | `9485b2e` | fail | [Windows builds of the OS inspection tools (Windows VM release, part 3d)](runs/2026-11-12_200749Z_gateway-windows-os-tools_9485b2e/RUN.md) |
| 2026-11-12 19:59:01 | gateway-windows-copies-docs | `2b369b2` | pass | [Docs: Windows project copies and Desktop Commander in Windows (part 3c)](runs/2026-11-12_195901Z_gateway-windows-copies-docs_2b369b2/RUN.md) |
| 2026-11-12 19:53:38 | gateway-windows-copies | `d8058fb` | pass | [Gateway: Windows project copies and Desktop Commander in Windows (part 3c), on main](runs/2026-11-12_195338Z_gateway-windows-copies_d8058fb/RUN.md) |
| 2026-11-12 19:47:03 | sandbox-windows | `0b399ca` | pass | [Sandbox runner with the gateway PowerShell probe test, medium integrity (S-1-16-8192)](runs/2026-11-12_194703Z_sandbox-windows_0b399ca/RUN.md) |
| 2026-11-12 19:47:03 | node-ts | `cb61780` | pass | [TypeScript node suite on Windows](runs/2026-11-12_194703Z_node-ts_cb61780/RUN.md) |
| 2026-11-12 19:47:03 | node-rust | `cb61780` | pass | [Rust node tests on Windows (gnu toolchain)](runs/2026-11-12_194703Z_node-rust_cb61780/RUN.md) |
| 2026-11-12 19:47:03 | node-python | `cb61780` | fail | [Python node suite on Windows](runs/2026-11-12_194703Z_node-python_cb61780/RUN.md) |
| 2026-11-12 19:47:02 | windows-vm-scripts | `cb61780` | pass | [setup.ps1 -Pin validation on PowerShell 5.1](runs/2026-11-12_194702Z_windows-vm-scripts_cb61780/RUN.md) |
| 2026-11-12 19:46:14 | gateway-windows-routing | `b596f44` | pass | [Gateway: Windows probe, OS routing and Windows project copies (parts 3b and 3c)](runs/2026-11-12_194614Z_gateway-windows-routing_b596f44/RUN.md) |
| 2026-11-12 19:35:21 | gateway-windows-routing-docs | `fdf9124` | pass | [Docs: Windows probe and OS routing (part 3b)](runs/2026-11-12_193521Z_gateway-windows-routing-docs_fdf9124/RUN.md) |
| 2026-11-12 19:30:51 | gateway-windows-routing | `fdf9124` | pass | [Gateway: Windows probe step and OS routing (part 3b), merged with main](runs/2026-11-12_193051Z_gateway-windows-routing_fdf9124/RUN.md) |
| 2026-11-12 19:26:01 | gateway-windows-routing | `cfa31a1` | pass | [Gateway: Windows probe step and OS routing (part 3b), re-run](runs/2026-11-12_192601Z_gateway-windows-routing_cfa31a1/RUN.md) |
| 2026-11-12 19:21:20 | gateway-windows-routing | `cfa31a1` | fail | [Gateway: Windows probe step and OS routing (part 3b)](runs/2026-11-12_192120Z_gateway-windows-routing_cfa31a1/RUN.md) |
| 2026-11-12 19:07:30 | rust-pin-setup | `f48ee9a` | pass | [rust-pin-setup](runs/2026-11-12_190730Z_rust-pin-setup_f48ee9a/RUN.md) |
| 2026-11-12 19:07:27 | rust-pin-setup | `f48ee9a` | pass | [rust-pin-setup](runs/2026-11-12_190727Z_rust-pin-setup_f48ee9a/RUN.md) |
| 2026-11-12 19:06:48 | windows-bridge-docs | `3b170d2` | pass | [Docs of the Windows node and its socket bridge (part 3a)](runs/2026-11-12_190648Z_windows-bridge-docs_3b170d2/RUN.md) |
| 2026-11-12 19:04:49 | windows-bridge-stack | `3b170d2` | pass | [Windows node and socket bridge: Compose, setup.sh and a cloud stack with a stand-in runner (after the main merge)](runs/2026-11-12_190449Z_windows-bridge-stack_3b170d2/RUN.md) |
| 2026-11-12 19:03:52 | egress-socket-bridge | `3b170d2` | pass | [Socket bridge in p2pegress: Go vet, tests, govulncheck and --check (part 3a, after the main merge)](runs/2026-11-12_190352Z_egress-socket-bridge_3b170d2/RUN.md) |
| 2026-11-12 18:59:27 | backup-pins | `2c91c6b` | pass | [backup-pins](runs/2026-11-12_185927Z_backup-pins_2c91c6b/RUN.md) |
| 2026-11-12 18:59:02 | backup-pins | `2c91c6b` | fail | [backup-pins](runs/2026-11-12_185902Z_backup-pins_2c91c6b/RUN.md) |
| 2026-11-12 18:58:51 | backup-pins | `2c91c6b` | pass | [backup-pins](runs/2026-11-12_185851Z_backup-pins_2c91c6b/RUN.md) |
| 2026-11-12 18:58:09 | backup-pins | `2c91c6b` | pass | [backup-pins](runs/2026-11-12_185809Z_backup-pins_2c91c6b/RUN.md) |
| 2026-11-12 18:58:00 | egress-socket-bridge | `3af3362` | pass | [Socket bridge in p2pegress: Go vet, tests, govulncheck and --check (part 3a)](runs/2026-11-12_185800Z_egress-socket-bridge_3af3362/RUN.md) |
| 2026-11-12 18:57:55 | backup-pins | `2c91c6b` | pass | [backup-pins](runs/2026-11-12_185755Z_backup-pins_2c91c6b/RUN.md) |
| 2026-11-12 18:57:41 | backup-pins | `2c91c6b` | pass | [backup-pins](runs/2026-11-12_185741Z_backup-pins_2c91c6b/RUN.md) |
| 2026-11-12 18:56:40 | windows-bridge-stack | `3af3362` | pass | [Windows node and socket bridge: Compose, setup.sh and a cloud stack with a stand-in runner (second run)](runs/2026-11-12_185640Z_windows-bridge-stack_3af3362/RUN.md) |
| 2026-11-12 18:55:19 | backup-pins | `2c91c6b` | pass | [backup-pins](runs/2026-11-12_185519Z_backup-pins_2c91c6b/RUN.md) |
| 2026-11-12 18:55:11 | windows-bridge-stack | `3af3362` | fail | [Windows node and socket bridge: Compose, setup.sh and a cloud stack with a stand-in runner](runs/2026-11-12_185511Z_windows-bridge-stack_3af3362/RUN.md) |
| 2026-11-12 18:54:48 | backup-pins | `2c91c6b` | pass | [backup-pins](runs/2026-11-12_185448Z_backup-pins_2c91c6b/RUN.md) |
| 2026-11-12 18:44:12 | node-go | `3af3362` | pass | [Go node tests on Windows after go.mod move to go 1.27.0](runs/2026-11-12_184412Z_node-go_3af3362/RUN.md) |
| 2026-11-12 18:44:12 | clients-go | `3af3362` | pass | [Go client SDK e2e on Windows (TLS, 0600 check skipped on Windows)](runs/2026-11-12_184412Z_clients-go_3af3362-2/RUN.md) |
| 2026-11-12 18:44:12 | clients-go | `3af3362` | pass | [Go client tests on Windows after go.mod move to go 1.27.0](runs/2026-11-12_184412Z_clients-go_3af3362/RUN.md) |
| 2026-11-12 18:39:10 | windows-vm-scripts | `5b525f2` | pass | [Windows VM OEM scripts config.ps1 / parse check on PowerShell 5.1](runs/2026-11-12_183910Z_windows-vm-scripts_5b525f2/RUN.md) |
| 2026-11-12 18:35:07 | windows-vm-scripts | `b9a622e` | pass | [Windows VM runner scripts: committed state of part 2b](runs/2026-11-12_183507Z_windows-vm-scripts_b9a622e/RUN.md) |
| 2026-11-12 18:35:05 | windows-vm-image | `b9a622e` | pass | [Windows VM image: committed state of part 2b](runs/2026-11-12_183505Z_windows-vm-image_b9a622e/RUN.md) |
| 2026-11-12 18:33:57 | docs-windows-vm | `b9a622e` | pass | [Docs of the Windows runner in the VM (part 2b)](runs/2026-11-12_183357Z_docs-windows-vm_b9a622e/RUN.md) |
| 2026-11-12 18:31:29 | redis-modes | `0b79c4e` | fail | [redis-modes](runs/2026-11-12_183129Z_redis-modes_0b79c4e/RUN.md) |
| 2026-11-12 18:31:14 | redis-modes | `0b79c4e` | pass | [redis-modes](runs/2026-11-12_183114Z_redis-modes_0b79c4e/RUN.md) |
| 2026-11-12 18:30:33 | sandbox-windows | `310b9f0` | pass | [Windows runner after merging main (go line 1.27.0)](runs/2026-11-12_183033Z_sandbox-windows_310b9f0/RUN.md) |
| 2026-11-12 18:29:37 | redis-modes | `0b79c4e` | pass | [redis-modes](runs/2026-11-12_182937Z_redis-modes_0b79c4e/RUN.md) |
| 2026-11-12 18:27:56 | windows-vm-compose | `310b9f0` | pass | [Windows VM compose: final runner settings for part 2b](runs/2026-11-12_182756Z_windows-vm-compose_310b9f0/RUN.md) |
| 2026-11-12 18:27:55 | windows-vm-image | `310b9f0` | pass | [Windows VM image: runner program and final scripts for part 2b](runs/2026-11-12_182755Z_windows-vm-image_310b9f0/RUN.md) |
| 2026-11-12 18:26:53 | windows-vm | `310b9f0` | pass | [Windows VM entry wrapper: final cases for part 2b](runs/2026-11-12_182653Z_windows-vm_310b9f0/RUN.md) |
| 2026-11-12 18:26:35 | sandbox-windows | `81db6ec` | partial | [Sandbox runner, true Medium integrity (S-1-16-8192)](runs/2026-11-12_182635Z_sandbox-windows_81db6ec-2/RUN.md) |
| 2026-11-12 18:26:35 | sandbox-windows | `81db6ec` | fail | [Sandbox runner, elevated (High), four packages](runs/2026-11-12_182635Z_sandbox-windows_81db6ec/RUN.md) |
| 2026-11-12 18:26:35 | sandbox-windows | `733ca15` | fail | [Sandbox runner, restricted-token run (not true medium)](runs/2026-11-12_182635Z_sandbox-windows_733ca15-2/RUN.md) |
| 2026-11-12 18:26:35 | sandbox-windows | `733ca15` | fail | [Sandbox runner, elevated (High)](runs/2026-11-12_182635Z_sandbox-windows_733ca15/RUN.md) |
| 2026-11-12 18:26:35 | sandbox-windows | `68355e0` | pass | [Sandbox runner, restricted-token run](runs/2026-11-12_182635Z_sandbox-windows_68355e0/RUN.md) |
| 2026-11-12 18:26:35 | sandbox-windows | `310b9f0` | pass | [Sandbox runner, true Medium integrity (S-1-16-8192) on 310b9f0c](runs/2026-11-12_182635Z_sandbox-windows_310b9f0-2/RUN.md) |
| 2026-11-12 18:26:35 | sandbox-windows | `310b9f0` | pass | [Sandbox runner, elevated (High), four packages on 310b9f0c](runs/2026-11-12_182635Z_sandbox-windows_310b9f0/RUN.md) |
| 2026-11-12 18:26:34 | sandbox-windows | `5d1d0c1` | pass | [Sandbox runner (PR 441), elevated, sandbox and p2psandbox](runs/2026-11-12_182634Z_sandbox-windows_5d1d0c1/RUN.md) |
| 2026-11-12 18:26:34 | node-ts | `2c1e501` | pass | [TypeScript node tests on Windows](runs/2026-11-12_182634Z_node-ts_2c1e501/RUN.md) |
| 2026-11-12 18:26:34 | node-rust | `2c1e501` | pass | [Rust node build and cargo tests on Windows](runs/2026-11-12_182634Z_node-rust_2c1e501/RUN.md) |
| 2026-11-12 18:26:34 | node-go | `68355e0` | partial | [Go node tests after the CRLF fix, plus Go gateway tests](runs/2026-11-12_182634Z_node-go_68355e0/RUN.md) |
| 2026-11-12 18:26:34 | node-go | `2c1e501` | fail | [Go node tests (go test ./...) on Windows](runs/2026-11-12_182634Z_node-go_2c1e501/RUN.md) |
| 2026-11-12 18:26:34 | node-cpp | `2c1e501` | pass | [C++ node CMake/Ninja build and ctest on Windows](runs/2026-11-12_182634Z_node-cpp_2c1e501/RUN.md) |
| 2026-11-12 18:26:34 | embed | `2c1e501` | pass | [Embedding client libraries (go, python, typescript, rust, cpp) on Windows](runs/2026-11-12_182634Z_embed_2c1e501/RUN.md) |
| 2026-11-12 18:21:41 | windows-vm-image | `310b9f0` | pass | [Windows VM image: runner program and final scripts](runs/2026-11-12_182141Z_windows-vm-image_310b9f0/RUN.md) |
| 2026-11-12 18:21:41 | windows-vm-compose | `310b9f0` | pass | [Windows VM compose: runner settings on the final image](runs/2026-11-12_182141Z_windows-vm-compose_310b9f0/RUN.md) |
| 2026-11-12 18:21:20 | windows-vm-scripts | `310b9f0` | pass | [Windows VM runner scripts: parse check and boot-script logic in PowerShell 7](runs/2026-11-12_182120Z_windows-vm-scripts_310b9f0/RUN.md) |
| 2026-11-12 18:16:48 | windows-vm | `310b9f0` | pass | [Windows VM entry wrapper: configuration CD, runner port, key link refused](runs/2026-11-12_181648Z_windows-vm_310b9f0/RUN.md) |
| 2026-11-12 18:15:29 | go-godebug | `68355e0` | pass | [go-godebug](runs/2026-11-12_181529Z_go-godebug_68355e0/RUN.md) |
| 2026-11-12 18:15:23 | windows-vm-compose | `310b9f0` | pass | [Windows VM compose: runner settings, configuration CD and port 7400](runs/2026-11-12_181523Z_windows-vm-compose_310b9f0/RUN.md) |
| 2026-11-12 18:15:17 | go-godebug | `68355e0` | pass | [go-godebug](runs/2026-11-12_181517Z_go-godebug_68355e0/RUN.md) |
| 2026-11-12 18:14:42 | go-godebug | `68355e0` | pass | [go-godebug](runs/2026-11-12_181442Z_go-godebug_68355e0/RUN.md) |
| 2026-11-12 18:11:42 | windows-vm-image | `310b9f0` | pass | [Windows VM image: runner program is present and reproducible](runs/2026-11-12_181142Z_windows-vm-image_310b9f0/RUN.md) |
| 2026-11-12 18:09:02 | windows-vm | `310b9f0` | pass | [Windows VM entry wrapper: configuration CD and runner port](runs/2026-11-12_180902Z_windows-vm_310b9f0/RUN.md) |
| 2026-11-12 18:02:28 | sandbox-windows | `81db6ec` | pass | [Windows runner tests after PC run rd33: skip the protection test when elevated, close the log file](runs/2026-11-12_180228Z_sandbox-windows_81db6ec/RUN.md) |
| 2026-11-12 17:58:06 | node-windows-portability | `733ca15` | pass | [Go node module tests on Windows: compose broker policy check with CRLF, web runner test skip](runs/2026-11-12_175806Z_node-windows-portability_733ca15/RUN.md) |
| 2026-11-12 17:56:19 | docs-sandbox-windows | `6fadfb7` | pass | [Windows runner docs after the termination fix and the settings and log files](runs/2026-11-12_175619Z_docs-sandbox-windows_6fadfb7/RUN.md) |
| 2026-11-12 17:55:30 | sandbox-windows | `6fadfb7` | pass | [Windows runner: protected from termination, clean start, settings and log files; cloud checks](runs/2026-11-12_175530Z_sandbox-windows_6fadfb7/RUN.md) |
| 2026-11-12 17:48:31 | docs-sandbox-windows | `5d1d0c1` | pass | [Windows sandbox runner docs after the outbound-rule check](runs/2026-11-12_174831Z_docs-sandbox-windows_5d1d0c1/RUN.md) |
| 2026-11-12 17:47:44 | sandbox-windows | `5d1d0c1` | pass | [Windows sandbox runner: firewall check also refuses outbound allow rules; cloud checks](runs/2026-11-12_174744Z_sandbox-windows_5d1d0c1/RUN.md) |
| 2026-11-12 17:41:30 | docs-sandbox-windows | `68355e0` | pass | [Windows sandbox runner docs, final: bundle, API docs, links and anchors](runs/2026-11-12_174130Z_docs-sandbox-windows_68355e0/RUN.md) |
| 2026-11-12 17:40:29 | sandbox-windows | `68355e0` | pass | [Windows sandbox runner (slice 2a): cloud build, vet, test compile on the final code](runs/2026-11-12_174029Z_sandbox-windows_68355e0/RUN.md) |
| 2026-11-12 17:39:57 | docs-sandbox-windows | `68355e0` | pass | [Windows sandbox runner docs: bundle, API docs, links and anchors](runs/2026-11-12_173957Z_docs-sandbox-windows_68355e0/RUN.md) |
| 2026-11-12 17:34:56 | sandbox-windows | `68355e0` | pass | [Windows sandbox runner (slice 2a): cloud build, vet, test compile; Linux suites unchanged](runs/2026-11-12_173456Z_sandbox-windows_68355e0/RUN.md) |
| 2026-11-12 17:30:48 | rust-gateway-timeouts | `2c1e501` | pass | [rust-gateway-timeouts](runs/2026-11-12_173048Z_rust-gateway-timeouts_2c1e501/RUN.md) |
| 2026-11-12 17:24:06 | model-info | `978c8dd` | pass | [model-info](runs/2026-11-12_172406Z_model-info_978c8dd/RUN.md) |
| 2026-11-12 17:23:51 | model-info | `978c8dd` | pass | [model-info](runs/2026-11-12_172351Z_model-info_978c8dd/RUN.md) |
| 2026-11-12 17:23:37 | model-info | `978c8dd` | pass | [model-info](runs/2026-11-12_172337Z_model-info_978c8dd/RUN.md) |
| 2026-11-12 17:23:23 | model-info | `978c8dd` | pass | [model-info](runs/2026-11-12_172323Z_model-info_978c8dd/RUN.md) |
| 2026-11-12 17:23:16 | model-info | `978c8dd` | pass | [model-info](runs/2026-11-12_172316Z_model-info_978c8dd/RUN.md) |
| 2026-11-12 17:23:09 | model-info | `978c8dd` | pass | [model-info](runs/2026-11-12_172309Z_model-info_978c8dd/RUN.md) |
| 2026-11-12 17:10:05 | windows-vm | `2e3c5a2` | pass | [Windows VM hardening: docs bundle, API docs, checker tests, shell bounds](runs/2026-11-12_171005Z_windows-vm_2e3c5a2/RUN.md) |
| 2026-11-12 17:09:00 | windows-vm | `36cafcc` | pass | [setup.sh --windows stops without KVM, before the Windows VM image is needed](runs/2026-11-12_170900Z_windows-vm_36cafcc/RUN.md) |
| 2026-11-12 17:08:56 | model-info | `6837b86` | pass | [model-info](runs/2026-11-12_170856Z_model-info_6837b86/RUN.md) |
| 2026-11-12 17:08:49 | model-info | `6837b86` | pass | [model-info](runs/2026-11-12_170849Z_model-info_6837b86/RUN.md) |
| 2026-11-12 17:07:07 | windows-vm | `c3d03b0` | partial | [setup.sh --windows --windows-version 11e: KVM check on Docker Desktop (PC)](runs/2026-11-12_170707Z_windows-vm_c3d03b0/RUN.md) |
| 2026-11-12 17:05:57 | windows-vm | `87282cc` | pass | [Windows VM overlay in Docker without KVM after the VNC fix](runs/2026-11-12_170557Z_windows-vm_87282cc/RUN.md) |
| 2026-11-12 17:04:45 | windows-vm | `87282cc` | pass | [Windows VM container ports after the fix: no VNC, no QEMU control ports](runs/2026-11-12_170445Z_windows-vm_87282cc/RUN.md) |
| 2026-11-12 17:03:59 | windows-vm | `87282cc` | pass | [Windows VM entry wrapper: refusals, deny-by-default environment, prepared marker (re-run)](runs/2026-11-12_170359Z_windows-vm_87282cc/RUN.md) |
| 2026-11-12 17:03:58 | model-info | `d93be23` | pass | [model-info](runs/2026-11-12_170358Z_model-info_d93be23/RUN.md) |
| 2026-11-12 17:03:25 | windows-vm | `4924f43` | fail | [Windows VM entry wrapper: refusals, deny-by-default environment, prepared marker](runs/2026-11-12_170325Z_windows-vm_4924f43/RUN.md) |
| 2026-11-12 17:02:36 | model-info | `d93be23` | pass | [model-info](runs/2026-11-12_170236Z_model-info_d93be23/RUN.md) |
| 2026-11-12 17:02:24 | model-info | `d93be23` | pass | [model-info](runs/2026-11-12_170224Z_model-info_d93be23/RUN.md) |
| 2026-11-12 17:02:21 | model-info | `d93be23` | pass | [model-info](runs/2026-11-12_170221Z_model-info_d93be23/RUN.md) |
| 2026-11-12 16:59:15 | windows-vm | `c3d03b0` | pass | [Windows VM container: which ports listen and which answer on win_internal (re-run)](runs/2026-11-12_165915Z_windows-vm_c3d03b0/RUN.md) |
| 2026-11-12 16:59:04 | windows-vm | `c3d03b0` | fail | [Windows VM container: which ports listen and which answer on win_internal](runs/2026-11-12_165904Z_windows-vm_c3d03b0/RUN.md) |
| 2026-11-12 16:54:19 | windows-vm | `4b4a6da` | pass | [Windows VM frame: docs bundle, API docs, checker tests, shell bounds](runs/2026-11-12_165419Z_windows-vm_4b4a6da/RUN.md) |
| 2026-11-12 16:53:07 | clients-ts | `231ec16` | pass | [client_sdk_e2e.py --client typescript (PC)](runs/2026-11-12_165307Z_clients-ts_231ec16/RUN.md) |
| 2026-11-12 16:53:07 | clients-python | `231ec16` | pass | [client_sdk_e2e.py --client python (PC)](runs/2026-11-12_165307Z_clients-python_231ec16-2/RUN.md) |
| 2026-11-12 16:53:07 | clients-python | `231ec16` | pass | [P2P-AI-Clients/Python unittest discover (PC)](runs/2026-11-12_165307Z_clients-python_231ec16/RUN.md) |
| 2026-11-12 16:53:06 | clients-ts | `231ec16` | pass | [P2P-AI-Clients/TypeScript npm ci and npm test (PC)](runs/2026-11-12_165306Z_clients-ts_231ec16/RUN.md) |
| 2026-11-12 16:53:06 | clients-go | `231ec16` | pass | [client_sdk_e2e.py --client go (PC, after #432)](runs/2026-11-12_165306Z_clients-go_231ec16-2/RUN.md) |
| 2026-11-12 16:53:06 | clients-go | `231ec16` | pass | [P2P-AI-Clients/Go go test ./... (PC, re-run)](runs/2026-11-12_165306Z_clients-go_231ec16/RUN.md) |
| 2026-11-12 16:47:17 | windows-vm | `eacefb5` | pass | [Windows VM overlay in Docker without KVM: Microsoft-only download, isolated run, console password](runs/2026-11-12_164717Z_windows-vm_eacefb5/RUN.md) |
| 2026-11-12 16:46:25 | windows-vm | `eacefb5` | pass | [Windows VM entry wrapper: refusals, console password and the prepared marker](runs/2026-11-12_164625Z_windows-vm_eacefb5/RUN.md) |
| 2026-11-12 16:40:37 | windows-vm | `8cc3b88` | pass | [Windows VM overlay in Docker without KVM: Microsoft-only download, isolated run](runs/2026-11-12_164037Z_windows-vm_8cc3b88/RUN.md) |
| 2026-11-12 16:40:10 | windows-vm | `8cc3b88` | pass | [setup.sh --windows stops without KVM (re-run, harness fixed)](runs/2026-11-12_164010Z_windows-vm_8cc3b88/RUN.md) |
| 2026-11-12 16:39:55 | windows-vm | `8cc3b88` | fail | [setup.sh --windows stops without KVM](runs/2026-11-12_163955Z_windows-vm_8cc3b88/RUN.md) |
| 2026-11-12 16:39:04 | windows-vm | `8cc3b88` | pass | [Windows VM entry wrapper: refusals and the prepared marker](runs/2026-11-12_163904Z_windows-vm_8cc3b88/RUN.md) |
| 2026-11-12 16:38:31 | client-sdk | `f1e022d` | pass | [client-sdk](runs/2026-11-12_163831Z_client-sdk_f1e022d/RUN.md) |
| 2026-11-12 16:37:59 | windows-vm | `8cc3b88` | pass | [Windows VM frame: unit and static checks](runs/2026-11-12_163759Z_windows-vm_8cc3b88/RUN.md) |
| 2026-11-12 16:36:22 | compose-test | `4fb9508` | pass | [volunteer_stack_e2e.sh --replace --docker-tests on Docker Desktop 29.9.2 (PC)](runs/2026-11-12_163622Z_compose-test_4fb9508/RUN.md) |
| 2026-11-12 16:36:22 | clients-go | `4fb9508` | partial | [client_sdk_e2e.py (go client) on Windows](runs/2026-11-12_163622Z_clients-go_4fb9508-2/RUN.md) |
| 2026-11-12 16:36:22 | clients-go | `4fb9508` | pass | [P2P-AI-Clients/Go go test ./... (PC)](runs/2026-11-12_163622Z_clients-go_4fb9508/RUN.md) |
| 2026-11-12 16:25:04 | client-sdk-py | `b6e0407` | pass | [client-sdk-py](runs/2026-11-12_162504Z_client-sdk-py_b6e0407/RUN.md) |
| 2026-11-12 16:24:54 | client-sdk-py | `b6e0407` | pass | [client-sdk-py](runs/2026-11-12_162454Z_client-sdk-py_b6e0407/RUN.md) |
| 2026-11-12 16:16:55 | client-sdk-ts | `414f8ec` | pass | [client-sdk-ts](runs/2026-11-12_161655Z_client-sdk-ts_414f8ec/RUN.md) |
| 2026-11-12 16:16:54 | client-sdk-ts | `414f8ec` | pass | [client-sdk-ts](runs/2026-11-12_161654Z_client-sdk-ts_414f8ec/RUN.md) |
| 2026-11-12 16:13:45 | sandbox-sessions | `f7c62a2` | pass | [sandbox-session-e2e.sh with Landlock confinement on Docker Desktop (PC)](runs/2026-11-12_161345Z_sandbox-sessions_f7c62a2/RUN.md) |
| 2026-11-12 16:13:45 | hub-site | `f7c62a2` | pass | [p2p.py docker-hub-site with discovery directory (PC Docker, main f7c62a2)](runs/2026-11-12_161345Z_hub-site_f7c62a2/RUN.md) |
| 2026-11-12 16:02:50 | client-sdk | `f862228` | pass | [client-sdk](runs/2026-11-12_160250Z_client-sdk_f862228/RUN.md) |
| 2026-11-12 16:02:48 | client-sdk | `f862228` | pass | [client-sdk](runs/2026-11-12_160248Z_client-sdk_f862228/RUN.md) |
| 2026-11-12 15:59:42 | compose-test | `dfd295a` | pass | [After merging #426: gateway builds, compose-test tests on main](runs/2026-11-12_155942Z_compose-test_dfd295a/RUN.md) |
| 2026-11-12 15:58:02 | compose-test | `68c442f` | pass | [Python checks after the compose-test change, merged with main](runs/2026-11-12_155802Z_compose-test_68c442f/RUN.md) |
| 2026-11-12 15:49:58 | hub-site | `0aa31a1` | pass | [p2p.py docker-hub-site (PC Docker, main 0aa31a1)](runs/2026-11-12_154958Z_hub-site_0aa31a1/RUN.md) |
| 2026-11-12 15:49:58 | compose-broker | `b869e9e` | invalid | [volunteer stack with docker-tests profile, hardening check not run (PC)](runs/2026-11-12_154958Z_compose-broker_b869e9e/RUN.md) |
| 2026-11-12 15:49:58 | compose-broker | `0aa31a1` | pass | [volunteer stack hardening check with compose broker (PC, re-run of rd24)](runs/2026-11-12_154958Z_compose-broker_0aa31a1/RUN.md) |
| 2026-11-12 15:49:57 | compose-broker | `b869e9e` | pass | [compose broker engine tests on Docker Desktop 29.9.2](runs/2026-11-12_154957Z_compose-broker_b869e9e/RUN.md) |
| 2026-11-12 15:47:34 | compose-test | `9bd77b5` | pass | [compose-test safeguards: each removed safeguard is caught (second run)](runs/2026-11-12_154734Z_compose-test_9bd77b5/RUN.md) |
| 2026-11-12 15:44:34 | sandbox-root-compose | `10be75c` | pass | [sandbox-root-compose](runs/2026-11-12_154434Z_sandbox-root-compose_10be75c/RUN.md) |
| 2026-11-12 15:41:19 | sandbox-confine | `f77e541` | pass | [sandbox-confine](runs/2026-11-12_154119Z_sandbox-confine_f77e541/RUN.md) |
| 2026-11-12 15:40:52 | sandbox-confine | `f77e541` | pass | [sandbox-confine](runs/2026-11-12_154052Z_sandbox-confine_f77e541/RUN.md) |
| 2026-11-12 15:37:28 | federation-hub-site | `fa570cf` | pass | [federation-hub-site](runs/2026-11-12_153728Z_federation-hub-site_fa570cf/RUN.md) |
| 2026-11-12 15:37:23 | compose-test | `2e2d86c` | fail | [compose-test safeguards: each removed safeguard is caught](runs/2026-11-12_153723Z_compose-test_2e2d86c/RUN.md) |
| 2026-11-12 15:36:12 | federation-hub-site | `fa570cf` | pass | [federation-hub-site](runs/2026-11-12_153612Z_federation-hub-site_fa570cf/RUN.md) |
| 2026-11-12 15:34:43 | compose-test | `2e2d86c` | pass | [Go gateway suite with the compose-test toolkit](runs/2026-11-12_153443Z_compose-test_2e2d86c/RUN.md) |
| 2026-11-12 15:32:39 | compose-test | `2e2d86c` | pass | [compose_up_test end to end: gateway, node, broker, Docker](runs/2026-11-12_153239Z_compose-test_2e2d86c/RUN.md) |
| 2026-11-12 15:28:15 | sandbox-confine | `f4e91bb` | pass | [sandbox-confine](runs/2026-11-12_152815Z_sandbox-confine_f4e91bb/RUN.md) |
| 2026-11-12 15:27:41 | sandbox-confine | `f4e91bb` | pass | [sandbox-confine](runs/2026-11-12_152741Z_sandbox-confine_f4e91bb/RUN.md) |
| 2026-11-12 15:23:47 | decentralized-directory-image | `c5cf47e` | pass | [Dockerfile pin check incl. Dockerfile.directory](runs/2026-11-12_152347Z_decentralized-directory-image_c5cf47e/RUN.md) |
| 2026-11-12 15:23:46 | decentralized-directory-image | `c5cf47e` | pass | [trivy scan of the directory image](runs/2026-11-12_152346Z_decentralized-directory-image_c5cf47e/RUN.md) |
| 2026-11-12 15:23:45 | decentralized-directory-image | `c5cf47e` | pass | [Hardened smoke test of the directory image](runs/2026-11-12_152345Z_decentralized-directory-image_c5cf47e/RUN.md) |
| 2026-11-12 15:23:44 | decentralized-directory-image | `c5cf47e` | pass | [Build the directory image](runs/2026-11-12_152344Z_decentralized-directory-image_c5cf47e/RUN.md) |
| 2026-11-12 15:23:43 | decentralized-directory | `c5cf47e` | pass | [Directory unit tests incl. direct HTTPS](runs/2026-11-12_152343Z_decentralized-directory_c5cf47e/RUN.md) |
| 2026-11-12 15:17:41 | federation-hub-site | `b869e9e` | pass | [federation-hub-site](runs/2026-11-12_151741Z_federation-hub-site_b869e9e/RUN.md) |
| 2026-11-12 15:16:16 | federation-hub-site | `b869e9e` | pass | [federation-hub-site](runs/2026-11-12_151616Z_federation-hub-site_b869e9e/RUN.md) |
| 2026-11-12 15:08:11 | compose-broker | `0d0e342` | pass | [Broker engine tests with extra probe addresses (all engine tests)](runs/2026-11-12_150811Z_compose-broker_0d0e342/RUN.md) |
| 2026-11-12 15:07:47 | compose-broker | `7a8374d` | pass | [Broker isolation test with extra probe addresses](runs/2026-11-12_150747Z_compose-broker_7a8374d/RUN.md) |
| 2026-11-12 15:06:22 | compose-broker | `f15c1ac` | pass | [Post-merge check 2: shell regex bounds and docs after main's site-image script](runs/2026-11-12_150622Z_compose-broker_f15c1ac/RUN.md) |
| 2026-11-12 15:04:40 | decentralized-site-image | `036af52` | pass | [Dockerfile pin check incl. Dockerfile.site](runs/2026-11-12_150440Z_decentralized-site-image_036af52-2/RUN.md) |
| 2026-11-12 15:04:40 | decentralized-site-image | `036af52` | pass | [trivy scan of the site image](runs/2026-11-12_150440Z_decentralized-site-image_036af52/RUN.md) |
| 2026-11-12 15:04:38 | decentralized-site-image | `036af52` | pass | [Hardened smoke test of the site image](runs/2026-11-12_150438Z_decentralized-site-image_036af52/RUN.md) |
| 2026-11-12 15:04:26 | decentralized-site-image | `036af52` | pass | [Build the Federation Hub site image](runs/2026-11-12_150426Z_decentralized-site-image_036af52/RUN.md) |
| 2026-11-12 15:03:52 | compose-broker | `9b547cd` | pass | [Post-merge check: broker and gateway compose tests after merging main](runs/2026-11-12_150352Z_compose-broker_9b547cd/RUN.md) |
| 2026-11-12 14:58:58 | compose-broker | `4fbdeb6` | pass | [Volunteer stack with the docker-tests overlay (second repeat)](runs/2026-11-12_145858Z_compose-broker_4fbdeb6/RUN.md) |
| 2026-11-12 14:58:09 | web-browse | `2670af5` | pass | [Browser image with CA bundle, web_browse and web_fetch, egress mode docs (PC Docker, re-run of rd21)](runs/2026-11-12_145809Z_web-browse_2670af5/RUN.md) |
| 2026-11-12 14:58:09 | setup-script | `2670af5` | pass | [test_shell_regex_bounds.py under Git Bash (PC, re-run of rd22)](runs/2026-11-12_145809Z_setup-script_2670af5/RUN.md) |
| 2026-11-12 14:58:08 | web-browse | `2670af5` | pass | [Browser image with CA bundle, web_browse and web_fetch, egress mode open (PC Docker, re-run of rd21)](runs/2026-11-12_145808Z_web-browse_2670af5/RUN.md) |
| 2026-11-12 14:56:25 | compose-broker | `4fbdeb6` | invalid | [INVALID (The one FAIL is a fault of the scratch script, not of the change: it read State.Health of p2p-node, which has no healthcheck in deploy/volunteer/compose.yml (docker inspect: map has no entry](runs/2026-11-12_145625Z_compose-broker_4fbdeb6/RUN.md) |
| 2026-11-12 14:55:35 | decentralized-web | `b198ad8` | pass | [Web unit tests after merging main (child hubs)](runs/2026-11-12_145535Z_decentralized-web_b198ad8/RUN.md) |
| 2026-11-12 14:55:21 | compose-broker | `4fbdeb6` | pass | [Python checks: hardening check, node entrypoint, shell regex bounds](runs/2026-11-12_145521Z_compose-broker_4fbdeb6/RUN.md) |
| 2026-11-12 14:55:18 | compose-broker | `4fbdeb6` | invalid | [INVALID (Stopped at the first image build, before any check: inside docker build the Go module download for the gateway failed certificate verification behind the cloud's TLS-inspecting proxy (x509: c](runs/2026-11-12_145518Z_compose-broker_4fbdeb6/RUN.md) |
| 2026-11-12 14:55:15 | compose-broker | `4fbdeb6` | pass | [Compose broker image as a hardened container](runs/2026-11-12_145515Z_compose-broker_4fbdeb6/RUN.md) |
| 2026-11-12 14:55:01 | decentralized-gateway | `b198ad8` | pass | [Gateway unit tests after merging main (child hubs)](runs/2026-11-12_145501Z_decentralized-gateway_b198ad8/RUN.md) |
| 2026-11-12 14:54:44 | compose-broker | `4fbdeb6` | pass | [Compose broker against a real Docker engine](runs/2026-11-12_145444Z_compose-broker_4fbdeb6/RUN.md) |
| 2026-11-12 14:53:55 | decentralized-web | `38420b7` | pass | [Phone check after pool requests](runs/2026-11-12_145355Z_decentralized-web_38420b7/RUN.md) |
| 2026-11-12 14:53:54 | compose-broker | `4fbdeb6` | pass | [Go node module suite: broker unit tests and node forwarding](runs/2026-11-12_145354Z_compose-broker_4fbdeb6/RUN.md) |
| 2026-11-12 14:53:32 | decentralized-interop | `38420b7` | pass | [Pool request through a real Go federation hub](runs/2026-11-12_145332Z_decentralized-interop_38420b7/RUN.md) |
| 2026-11-12 14:53:29 | decentralized-web | `38420b7` | pass | [Pool mode line: web unit tests](runs/2026-11-12_145329Z_decentralized-web_38420b7/RUN.md) |
| 2026-11-12 14:52:55 | decentralized-gateway | `38420b7` | pass | [Pool requests: gateway unit tests](runs/2026-11-12_145255Z_decentralized-gateway_38420b7/RUN.md) |
| 2026-11-12 14:52:15 | gateway | `7e3788c` | pass | [gateway](runs/2026-11-12_145215Z_gateway_7e3788c/RUN.md) |
| 2026-11-12 14:51:13 | compose-broker | `4fbdeb6` | pass | [Go gateway suite with the compose policy change](runs/2026-11-12_145113Z_compose-broker_4fbdeb6/RUN.md) |
| 2026-11-12 14:50:48 | gateway | `7e3788c` | pass | [gateway](runs/2026-11-12_145048Z_gateway_7e3788c/RUN.md) |
| 2026-11-12 14:43:16 | decentralized-web | `04e6e06` | pass | [Phone check after project placement](runs/2026-11-12_144316Z_decentralized-web_04e6e06/RUN.md) |
| 2026-11-12 14:43:08 | decentralized-interop | `04e6e06` | pass | [Placement against a real Go federation hub](runs/2026-11-12_144308Z_decentralized-interop_04e6e06/RUN.md) |
| 2026-11-12 14:43:06 | decentralized-web | `04e6e06` | pass | [Project placement card: web unit tests](runs/2026-11-12_144306Z_decentralized-web_04e6e06/RUN.md) |
| 2026-11-12 14:42:33 | decentralized-gateway | `04e6e06` | pass | [Placement view and what-if: gateway unit tests](runs/2026-11-12_144233Z_decentralized-gateway_04e6e06/RUN.md) |
| 2026-11-12 14:42:31 | decentralized-protocol | `04e6e06` | pass | [Placement mirror against the shared vectors](runs/2026-11-12_144231Z_decentralized-protocol_04e6e06/RUN.md) |
| 2026-11-12 14:37:13 | web-browse | `35ed59e` | pass | [PC follow-ups: CA bundle in the browser image, Git Bash in the token test](runs/2026-11-12_143713Z_web-browse_35ed59e/RUN.md) |
| 2026-11-12 14:34:08 | gateway | `34e1a9b` | pass | [gateway](runs/2026-11-12_143408Z_gateway_34e1a9b/RUN.md) |
| 2026-11-12 14:34:06 | setup-script | `7e13a3a` | fail | [test_shell_regex_bounds.py under Git Bash (PC)](runs/2026-11-12_143406Z_setup-script_7e13a3a/RUN.md) |
| 2026-11-12 14:34:06 | remote-gateway | `7e13a3a` | pass | [remote_gateway_e2e.py with setup.sh --gateway-on-lan (PC Docker)](runs/2026-11-12_143406Z_remote-gateway_7e13a3a/RUN.md) |
| 2026-11-12 14:33:08 | web-browse | `b4273ad` | partial | [Browser image web_browse and web_fetch checks, egress mode docs (PC Docker)](runs/2026-11-12_143308Z_web-browse_b4273ad-2/RUN.md) |
| 2026-11-12 14:33:08 | web-browse | `b4273ad` | partial | [Browser image web_browse and web_fetch checks, egress mode open (PC Docker)](runs/2026-11-12_143308Z_web-browse_b4273ad/RUN.md) |
| 2026-11-12 14:33:08 | embed | `b4273ad` | pass | [embed_e2e.py node cpp (PC)](runs/2026-11-12_143308Z_embed_b4273ad-5/RUN.md) |
| 2026-11-12 14:33:08 | embed | `b4273ad` | pass | [embed_e2e.py node rust (PC)](runs/2026-11-12_143308Z_embed_b4273ad-4/RUN.md) |
| 2026-11-12 14:33:08 | embed | `b4273ad` | pass | [embed_e2e.py node typescript (PC)](runs/2026-11-12_143308Z_embed_b4273ad-3/RUN.md) |
| 2026-11-12 14:33:08 | embed | `b4273ad` | pass | [embed_e2e.py node python (PC)](runs/2026-11-12_143308Z_embed_b4273ad-2/RUN.md) |
| 2026-11-12 14:33:08 | embed | `b4273ad` | pass | [embed_e2e.py node go (PC)](runs/2026-11-12_143308Z_embed_b4273ad/RUN.md) |
| 2026-11-12 14:32:16 | gateway | `34e1a9b` | fail | [gateway](runs/2026-11-12_143216Z_gateway_34e1a9b/RUN.md) |
| 2026-11-12 14:30:44 | gateway | `34e1a9b` | pass | [gateway](runs/2026-11-12_143044Z_gateway_34e1a9b/RUN.md) |
| 2026-11-12 14:27:52 | decentralized-web | `c180c95` | pass | [Phone check after gateway clusters](runs/2026-11-12_142752Z_decentralized-web_c180c95/RUN.md) |
| 2026-11-12 14:27:44 | decentralized-interop | `c180c95` | pass | [Clusters against a real Go federation hub with a monitor key](runs/2026-11-12_142744Z_decentralized-interop_c180c95/RUN.md) |
| 2026-11-12 14:27:41 | decentralized-web | `c180c95` | pass | [Hub clusters: web unit tests](runs/2026-11-12_142741Z_decentralized-web_c180c95/RUN.md) |
| 2026-11-12 14:27:08 | decentralized-gateway | `c180c95` | pass | [Hub clusters: gateway unit tests](runs/2026-11-12_142708Z_decentralized-gateway_c180c95/RUN.md) |
| 2026-11-12 14:15:30 | docs | `b4273ad` | pass | [docs](runs/2026-11-12_141530Z_docs_b4273ad/RUN.md) |
| 2026-11-12 14:11:58 | gateway | `b4273ad` | pass | [gateway](runs/2026-11-12_141158Z_gateway_b4273ad/RUN.md) |
| 2026-11-12 14:09:06 | volunteer-setup | `3733dcb` | pass | [setup.sh token check without a regex bound over 255](runs/2026-11-12_140906Z_volunteer-setup_3733dcb/RUN.md) |
| 2026-11-12 14:03:02 | embed | `3338029` | pass | [embed](runs/2026-11-12_140302Z_embed_3338029/RUN.md) |
| 2026-11-12 14:02:20 | node-cpp | `3338029` | pass | [node-cpp](runs/2026-11-12_140220Z_node-cpp_3338029/RUN.md) |
| 2026-11-12 14:00:58 | web-browse-gateway | `7be8b95` | pass | [web_browse after merging main: gateway module, node web packages, helpers](runs/2026-11-12_140058Z_web-browse-gateway_7be8b95/RUN.md) |
| 2026-11-12 13:52:00 | remote-gateway | `e850aa3` | fail | [Volunteer stack remote mode e2e on Windows (round rd20)](runs/2026-11-12_135200Z_remote-gateway_e850aa3/RUN.md) |
| 2026-11-12 13:50:06 | embed | `3aed535` | pass | [embed](runs/2026-11-12_135006Z_embed_3aed535/RUN.md) |
| 2026-11-12 13:50:00 | node-go | `e3a3591` | pass | [Windows go test of the Go node (round rd19)](runs/2026-11-12_135000Z_node-go_e3a3591/RUN.md) |
| 2026-11-12 13:50:00 | gateway | `e3a3591` | pass | [Windows go test of the Go gateway (round rd19)](runs/2026-11-12_135000Z_gateway_e3a3591/RUN.md) |
| 2026-11-12 13:50:00 | embed | `e3a3591` | pass | [embed_e2e.py with the Go node on Windows (round rd19)](runs/2026-11-12_135000Z_embed_e3a3591/RUN.md) |
| 2026-11-12 13:49:49 | web-browse-gateway | `9a5a314` | pass | [web_browse gateway tool: gateway module tests, node and runner tests, helpers](runs/2026-11-12_134949Z_web-browse-gateway_9a5a314/RUN.md) |
| 2026-11-12 13:49:34 | node-rust | `3aed535` | pass | [node-rust](runs/2026-11-12_134934Z_node-rust_3aed535/RUN.md) |
| 2026-11-12 13:45:26 | docs | `23f62d2` | pass | [docs](runs/2026-11-12_134526Z_docs_23f62d2/RUN.md) |
| 2026-11-12 13:43:21 | embed | `23f62d2` | pass | [embed](runs/2026-11-12_134321Z_embed_23f62d2/RUN.md) |
| 2026-11-12 13:43:08 | node-typescript | `23f62d2` | pass | [node-typescript](runs/2026-11-12_134308Z_node-typescript_23f62d2/RUN.md) |
| 2026-11-12 13:36:16 | node-python | `599a867` | pass | [Python node suite with the embed command](runs/2026-11-12_133616Z_node-python_599a867/RUN.md) |
| 2026-11-12 13:36:16 | embed | `599a867` | pass | [embed_e2e.py with the Python node](runs/2026-11-12_133616Z_embed_599a867/RUN.md) |
| 2026-11-12 13:34:29 | remote-gateway | `3ee98e6` | pass | [Remote-mode volunteer stack against a gateway on a host LAN address (cloud, Linux Docker)](runs/2026-11-12_133429Z_remote-gateway_3ee98e6/RUN.md) |
| 2026-11-12 13:23:28 | web-browse | `bbbf8ef` | pass | [web_browse end to end with the default block list for Chromium's own calls](runs/2026-11-12_132328Z_web-browse_bbbf8ef/RUN.md) |
| 2026-11-12 13:21:54 | web-browse | `dc0f9d2` | pass | [web_browse end to end: the browser image behind the egress proxy (cloud Docker)](runs/2026-11-12_132154Z_web-browse_dc0f9d2/RUN.md) |
| 2026-11-12 13:20:09 | web-browse | `dc0f9d2` | pass | [web_browse: Go node module tests, p2pweb settings, setup --browser, compose and pins](runs/2026-11-12_132009Z_web-browse_dc0f9d2/RUN.md) |
| 2026-11-12 13:12:00 | pull-heartbeat | `756743c` | pass | [Pull heartbeat e2e, cpp node on Windows (round rd18)](runs/2026-11-12_131200Z_pull-heartbeat_756743c-5/RUN.md) |
| 2026-11-12 13:12:00 | pull-heartbeat | `756743c` | pass | [Pull heartbeat e2e, rust node on Windows (round rd18)](runs/2026-11-12_131200Z_pull-heartbeat_756743c-4/RUN.md) |
| 2026-11-12 13:12:00 | pull-heartbeat | `756743c` | pass | [Pull heartbeat e2e, typescript node on Windows (round rd18)](runs/2026-11-12_131200Z_pull-heartbeat_756743c-3/RUN.md) |
| 2026-11-12 13:12:00 | pull-heartbeat | `756743c` | pass | [Pull heartbeat e2e, python node on Windows (round rd18)](runs/2026-11-12_131200Z_pull-heartbeat_756743c-2/RUN.md) |
| 2026-11-12 13:12:00 | pull-heartbeat | `756743c` | pass | [Pull heartbeat e2e, go node on Windows (round rd18)](runs/2026-11-12_131200Z_pull-heartbeat_756743c/RUN.md) |
| 2026-11-12 13:09:17 | decentralized-web | `e8ba45b` | pass | [Phone check with the network map](runs/2026-11-12_130917Z_decentralized-web_e8ba45b/RUN.md) |
| 2026-11-12 13:08:59 | decentralized-interop | `e8ba45b` | pass | [Network map against a real Go federation hub](runs/2026-11-12_130859Z_decentralized-interop_e8ba45b/RUN.md) |
| 2026-11-12 13:08:57 | decentralized-web | `e8ba45b` | pass | [Network map web unit tests](runs/2026-11-12_130857Z_decentralized-web_e8ba45b/RUN.md) |
| 2026-11-12 13:08:24 | decentralized-gateway | `e8ba45b` | pass | [Hub view and GET /v1/admin/hub unit tests](runs/2026-11-12_130824Z_decentralized-gateway_e8ba45b/RUN.md) |
| 2026-11-12 13:08:15 | embed | `27debe7` | pass | [embed](runs/2026-11-12_130815Z_embed_27debe7/RUN.md) |
| 2026-11-12 13:06:55 | gateway | `27debe7` | pass | [gateway](runs/2026-11-12_130655Z_gateway_27debe7/RUN.md) |
| 2026-11-12 13:06:24 | node-go | `27debe7` | pass | [node-go](runs/2026-11-12_130624Z_node-go_27debe7/RUN.md) |
| 2026-11-12 13:03:39 | docs | `044e4da` | pass | [docs](runs/2026-11-12_130339Z_docs_044e4da/RUN.md) |
| 2026-11-12 12:56:18 | desktop-commander | `ef683f8` | pass | [Upstream Desktop Commander 0.3.1: npm supply-chain check](runs/2026-11-12_125618Z_desktop-commander_ef683f8/RUN.md) |
| 2026-11-12 12:53:39 | tool-bundles | `ef683f8` | pass | [desktop-commander bundle: Go gateway vet and tests](runs/2026-11-12_125339Z_tool-bundles_ef683f8/RUN.md) |
| 2026-11-12 12:50:00 | pull-heartbeat | `756743c` | invalid | [Pull heartbeat e2e first attempt on Windows (round rd17, setup error)](runs/2026-11-12_125000Z_pull-heartbeat_756743c/RUN.md) |
| 2026-11-12 12:42:38 | scripts | `3773a4f` | pass | [scripts](runs/2026-11-12_124238Z_scripts_3773a4f/RUN.md) |
| 2026-11-12 12:42:17 | node-lifecycle | `3773a4f` | pass | [node-lifecycle](runs/2026-11-12_124217Z_node-lifecycle_3773a4f/RUN.md) |
| 2026-11-12 12:41:52 | node-lifecycle | `3773a4f` | pass | [node-lifecycle](runs/2026-11-12_124152Z_node-lifecycle_3773a4f/RUN.md) |
| 2026-11-12 12:40:46 | volunteer-compare | `63c7b65` | pass | [Comparison with the gateway relay, images rebuilt first, harness that explains no_capacity](runs/2026-11-12_124046Z_volunteer-compare_63c7b65/RUN.md) |
| 2026-11-12 12:40:19 | volunteer-compare | `78481ae` | pass | [Comparison harness unit tests with the scheduler explanation](runs/2026-11-12_124019Z_volunteer-compare_78481ae/RUN.md) |
| 2026-11-12 12:35:58 | volunteer-compare | `d722c95` | pass | [Layout A three times in a row, with container logs, to find why its chats are refused with 503 no_capacity](runs/2026-11-12_123558Z_volunteer-compare_d722c95/RUN.md) |
| 2026-11-12 12:30:00 | node-rust | `08f6958` | pass | [cargo test of the Rust node with the model worker on Windows (round rd16)](runs/2026-11-12_123000Z_node-rust_08f6958/RUN.md) |
| 2026-11-12 12:30:00 | node-go | `08f6958` | pass | [Windows go test of the Go node with the model worker (round rd16)](runs/2026-11-12_123000Z_node-go_08f6958/RUN.md) |
| 2026-11-12 12:30:00 | node-cpp | `08f6958` | pass | [C++ node build and ctest with the model worker on Windows (round rd16)](runs/2026-11-12_123000Z_node-cpp_08f6958/RUN.md) |
| 2026-11-12 12:30:00 | gateway | `08f6958` | pass | [Windows go test of the Go gateway (round rd16)](runs/2026-11-12_123000Z_gateway_08f6958/RUN.md) |
| 2026-11-12 12:29:53 | volunteer-compare | `e9d5929` | pass | [Comparison runs with the gateway relay: B's node reaches its gateway only through the relay](runs/2026-11-12_122953Z_volunteer-compare_e9d5929/RUN.md) |
| 2026-11-12 12:28:23 | gateway-relay | `444e64c` | pass | [Gateway relay: Go node module, p2pegress --check, node entrypoint and setup.sh option checks](runs/2026-11-12_122823Z_gateway-relay_444e64c/RUN.md) |
| 2026-11-12 12:23:09 | node-pickup | `23f6fb6` | pass | [Go gateway and Go node suites after merging main (model worker) into the instant-pickup branch](runs/2026-11-12_122309Z_node-pickup_23f6fb6/RUN.md) |
| 2026-11-12 12:22:52 | node-cpp | `de699e7` | pass | [node-cpp](runs/2026-11-12_122252Z_node-cpp_de699e7/RUN.md) |
| 2026-11-12 12:16:18 | node-rust | `4e12795` | pass | [node-rust](runs/2026-11-12_121618Z_node-rust_4e12795/RUN.md) |
| 2026-11-12 12:10:47 | node-typescript | `ff81d2c` | pass | [node-typescript](runs/2026-11-12_121047Z_node-typescript_ff81d2c/RUN.md) |
| 2026-11-12 12:04:15 | node-python | `48f6906` | pass | [node-python](runs/2026-11-12_120415Z_node-python_48f6906/RUN.md) |
| 2026-11-12 12:04:05 | node-go | `48f6906` | pass | [node-go](runs/2026-11-12_120405Z_node-go_48f6906/RUN.md) |
| 2026-11-12 12:03:37 | node-go | `48f6906` | pass | [node-go](runs/2026-11-12_120337Z_node-go_48f6906/RUN.md) |
| 2026-11-12 12:01:54 | volunteer-compare | `d8783f5` | pass | [Layout comparison after the departed-node fix](runs/2026-11-12_120154Z_volunteer-compare_d8783f5/RUN.md) |
| 2026-11-12 11:59:15 | node-pickup | `d8783f5` | pass | [Departed nodes leave routing at once: Go gateway and Go node suites](runs/2026-11-12_115915Z_node-pickup_d8783f5/RUN.md) |
| 2026-11-12 11:55:30 | volunteer-compare | `75e6cd4` | pass | [Layout B alone, to look into its 502 answers in the full comparison](runs/2026-11-12_115530Z_volunteer-compare_75e6cd4/RUN.md) |
| 2026-11-12 11:55:10 | volunteer-stack | `f4f4db1` | pass | [V3 ollama-guard upstream is host-only (round rd15)](runs/2026-11-12_115510Z_volunteer-stack_f4f4db1/RUN.md) |
| 2026-11-12 11:55:00 | volunteer-stack | `f4f4db1` | pass | [V2 volunteer stack with a real model via host Ollama on Windows (round rd15)](runs/2026-11-12_115500Z_volunteer-stack_f4f4db1-2/RUN.md) |
| 2026-11-12 11:55:00 | volunteer-stack | `f4f4db1` | pass | [V1 volunteer stack mock e2e on Windows, Docker Desktop (round rd15)](runs/2026-11-12_115500Z_volunteer-stack_f4f4db1/RUN.md) |
| 2026-11-12 11:49:33 | volunteer-stack | `75e6cd4` | pass | [Volunteer setup: TLS file modes set in a container; Linux end to end](runs/2026-11-12_114933Z_volunteer-stack_75e6cd4/RUN.md) |
| 2026-11-12 11:44:40 | volunteer-compare | `01a5ee9` | pass | [Layout comparison with instant pickup, repeat with error codes](runs/2026-11-12_114440Z_volunteer-compare_01a5ee9/RUN.md) |
| 2026-11-12 11:44:34 | volunteer-compare | `01a5ee9` | pass | [Comparison harness unit tests (error codes, paced sequential chats)](runs/2026-11-12_114434Z_volunteer-compare_01a5ee9/RUN.md) |
| 2026-11-12 11:41:00 | volunteer-stack | `c01553e` | fail | [V1 volunteer stack diagnostic with container logs on Windows (round rd14)](runs/2026-11-12_114100Z_volunteer-stack_c01553e/RUN.md) |
| 2026-11-12 11:39:30 | volunteer-compare | `47942a3` | pass | [Layout A alone, to look into its failed chats in run 113228Z](runs/2026-11-12_113930Z_volunteer-compare_47942a3/RUN.md) |
| 2026-11-12 11:32:28 | volunteer-compare | `47942a3` | pass | [Comparison runs after instant pickup and the answer check: A peer-node + gateway, B all-in-one node + gateway, C all-in-](runs/2026-11-12_113228Z_volunteer-compare_47942a3/RUN.md) |
| 2026-11-12 11:29:20 | node-pickup | `47942a3` | pass | [Instant job pickup: Go gateway and Go node suites](runs/2026-11-12_112920Z_node-pickup_47942a3/RUN.md) |
| 2026-11-12 11:26:00 | volunteer-stack | `91d5aec` | pass | [V3 ollama-guard upstream is host-only on Windows (round rd13)](runs/2026-11-12_112600Z_volunteer-stack_91d5aec/RUN.md) |
| 2026-11-12 11:21:11 | attach-integrity | `54f47aa` | pass | [Attached-node answer check, per-peer rate bucket, node event retry and last-token fixes: gateway, Go, Python and TypeScr](runs/2026-11-12_112111Z_attach-integrity_54f47aa/RUN.md) |
| 2026-11-12 11:16:56 | attach-integrity | `68f4b66` | fail | [Attached-node answer check, per-peer rate bucket, node event retry and last-token fixes: gateway, Go, Python and TypeScr](runs/2026-11-12_111656Z_attach-integrity_68f4b66/RUN.md) |
| 2026-11-12 11:16:00 | volunteer-stack | `91d5aec` | fail | [V2 volunteer stack with real model via host Ollama on Windows (round rd13)](runs/2026-11-12_111600Z_volunteer-stack_91d5aec/RUN.md) |
| 2026-11-12 11:13:00 | volunteer-stack | `91d5aec` | fail | [V1 volunteer stack mock e2e on Windows after the mkdir fix (round rd13)](runs/2026-11-12_111300Z_volunteer-stack_91d5aec/RUN.md) |
| 2026-11-12 11:08:47 | volunteer-stack | `10a3c1a` | pass | [Volunteer setup on NTFS-like folders (unit) and the Linux stack end to end after the Git Bash fix](runs/2026-11-12_110847Z_volunteer-stack_10a3c1a/RUN.md) |
| 2026-11-12 11:07:00 | node-cpp | `218f53b` | pass | [C++ node build and ctest on Windows (round rd12, MSYS2 mingw64)](runs/2026-11-12_110700Z_node-cpp_218f53b/RUN.md) |
| 2026-11-12 11:05:00 | node-rust | `218f53b` | pass | [cargo test of the Rust node on Windows (round rd12, MSYS2 mingw64)](runs/2026-11-12_110500Z_node-rust_218f53b/RUN.md) |
| 2026-11-12 10:58:03 | volunteer-compare | `b1c09bc` | pass | [Comparison runs: today's peer-node layout (A), all-in-one node with a separate gateway (B), all-in-one stack (C)](runs/2026-11-12_105803Z_volunteer-compare_b1c09bc/RUN.md) |
| 2026-11-12 10:32:10 | volunteer-stack | `7e4449a` | invalid | [V3 guard upstream check (round rd11, not reachable)](runs/2026-11-12_103210Z_volunteer-stack_7e4449a/RUN.md) |
| 2026-11-12 10:32:00 | volunteer-stack | `7e4449a` | fail | [V2 volunteer stack with real model via host Ollama on Windows (round rd11)](runs/2026-11-12_103200Z_volunteer-stack_7e4449a/RUN.md) |
| 2026-11-12 10:31:30 | volunteer-stack | `7e4449a` | fail | [V1 volunteer stack mock e2e on Windows (round rd11)](runs/2026-11-12_103130Z_volunteer-stack_7e4449a/RUN.md) |
| 2026-11-12 10:31:00 | sandbox-sessions | `7e4449a` | pass | [Sandbox session e2e under Git Bash on Windows (round rd11, after #373)](runs/2026-11-12_103100Z_sandbox-sessions_7e4449a/RUN.md) |
| 2026-11-12 10:19:02 | volunteer-stack | `bc5f8b5` | pass | [All-in-one volunteer stack end to end, rerun after the chat retry fix](runs/2026-11-12_101902Z_volunteer-stack_bc5f8b5/RUN.md) |
| 2026-11-12 10:16:00 | docs | `eeee46d` | pass | [DOCUMENTATION.md is up to date with docs/ at this commit](runs/2026-11-12_101600Z_docs_eeee46d/RUN.md) |
| 2026-11-12 10:15:31 | docs | `be4dff7` | pass | [Relative link and anchor check of the new and changed docs and DOCUMENTATION.md](runs/2026-11-12_101531Z_docs_be4dff7/RUN.md) |
| 2026-11-12 10:15:15 | volunteer-stack | `0c4d733` | fail | [All-in-one volunteer stack end to end (own gateway, mock Ollama, Linux sandbox, web runner)](runs/2026-11-12_101515Z_volunteer-stack_0c4d733/RUN.md) |
| 2026-11-12 10:15:12 | docs | `be4dff7` | pass | [API docs checker tests and full route check after merging main](runs/2026-11-12_101512Z_docs_be4dff7/RUN.md) |
| 2026-11-12 10:15:11 | docs | `be4dff7` | pass | [Docs bundle generator unit tests](runs/2026-11-12_101511Z_docs_be4dff7/RUN.md) |
| 2026-11-12 10:15:00 | volunteer-stack | `0c4d733` | pass | [Isolation probe and host-only Ollama guard unit tests](runs/2026-11-12_101500Z_volunteer-stack_0c4d733/RUN.md) |
| 2026-11-12 10:04:00 | toolkits | `a3417ab` | pass | [Real-model toolkit checks and dev-core bundle run (round rd10)](runs/2026-11-12_100400Z_toolkits_a3417ab/RUN.md) |
| 2026-11-12 10:03:00 | sandbox | `a3417ab` | pass | [Sandbox smoke with run inputs, all five nodes (round rd10)](runs/2026-11-12_100300Z_sandbox_a3417ab/RUN.md) |
| 2026-11-12 10:00:00 | peer-node | `a3417ab` | pass | [Windows Go node tests and loaded-model filter check on the Python node (round rd10)](runs/2026-11-12_100000Z_peer-node_a3417ab/RUN.md) |
| 2026-11-12 10:00:00 | node-rust | `a3417ab` | invalid | [cargo test of the Rust node on Windows (round rd10, toolchain missing)](runs/2026-11-12_100000Z_node-rust_a3417ab/RUN.md) |
| 2026-11-12 10:00:00 | node-cpp | `a3417ab` | invalid | [C++ node CMake build on Windows (round rd10, no compiler)](runs/2026-11-12_100000Z_node-cpp_a3417ab/RUN.md) |
| 2026-11-12 10:00:00 | gateway | `a3417ab` | pass | [Windows go test of gateway and federation-hub (round rd10)](runs/2026-11-12_100000Z_gateway_a3417ab/RUN.md) |
| 2026-11-12 09:56:33 | sandbox-sessions | `ba2cf02` | pass | [sandbox-session-e2e.sh after the openssl path fix (Linux)](runs/2026-11-12_095633Z_sandbox-sessions_ba2cf02/RUN.md) |
| 2026-11-12 09:56:24 | ingress-gencert | `ba2cf02` | pass | [ingress gencert: certificates pass strict verifiers (script attached)](runs/2026-11-12_095624Z_ingress-gencert_ba2cf02/RUN.md) |
| 2026-11-12 09:55:51 | ingress-gencert | `ba2cf02` | pass | [ingress gencert: certificates pass strict verifiers](runs/2026-11-12_095551Z_ingress-gencert_ba2cf02/RUN.md) |
| 2026-11-12 09:55:37 | ingress-gencert | `ba2cf02` | pass | [ingress gencert: leaf Authority Key Identifier (unit tests)](runs/2026-11-12_095537Z_ingress-gencert_ba2cf02/RUN.md) |
| 2026-11-12 09:53:16 | docs | `821469d` | pass | [Removal of p2p-ai-model-network: moved parts still work](runs/2026-11-12_095316Z_docs_821469d/RUN.md) |
| 2026-11-12 09:47:13 | docs | `cfbd0f6` | pass | [API docs coverage check: every route in docs/api](runs/2026-11-12_094713Z_docs_cfbd0f6/RUN.md) |
| 2026-11-12 09:47:05 | docs | `cfbd0f6` | pass | [API docs coverage check: unit tests](runs/2026-11-12_094705Z_docs_cfbd0f6/RUN.md) |
| 2026-11-12 09:17:28 | decentralized-web | `9ec9820` | pass | [Phone check with sign-up and the Account page](runs/2026-11-12_091728Z_decentralized-web_9ec9820/RUN.md) |
| 2026-11-12 09:17:23 | decentralized-web | `9ec9820` | pass | [Web app tests with accounts](runs/2026-11-12_091723Z_decentralized-web_9ec9820/RUN.md) |
| 2026-11-12 09:16:50 | decentralized-gateway | `9ec9820` | pass | [Gateway tests with email and password accounts](runs/2026-11-12_091650Z_decentralized-gateway_9ec9820/RUN.md) |
| 2026-11-12 08:51:30 | decentralized-interop | `03ce843` | pass | [P2P-Web with the decentralized gateway (check-web)](runs/2026-11-12_085130Z_decentralized-interop_03ce843/RUN.md) |
| 2026-11-12 08:51:06 | p2p-web | `03ce843` | pass | [P2P-Web unit tests with the Decentralized network view](runs/2026-11-12_085106Z_p2p-web_03ce843/RUN.md) |
| 2026-11-12 08:45:00 | peer-node | `03f85a6` | pass | [setup.ps1 PC check against a TLS gateway: 65 of 65 (PowerShell 5.1 and 7, single node and three OSes, host Ollama)](runs/2026-11-12_084500Z_peer-node_03f85a6/RUN.md) |
| 2026-11-12 08:44:25 | decentralized-web | `352a935` | pass | [Phone-width browser check with More tab and API keys](runs/2026-11-12_084425Z_decentralized-web_352a935/RUN.md) |
| 2026-11-12 08:43:50 | decentralized-web | `0e52cb6` | pass | [Web app tests after P2P-Web parity](runs/2026-11-12_084350Z_decentralized-web_0e52cb6/RUN.md) |
| 2026-11-12 08:43:28 | node-go | `1c4d999` | pass | [Go node lists only served installed models](runs/2026-11-12_084328Z_node-go_1c4d999/RUN.md) |
| 2026-11-12 08:40:25 | node-cpp | `60de805` | pass | [Served-models filter at source (C++)](runs/2026-11-12_084025Z_node-cpp_60de805/RUN.md) |
| 2026-11-12 08:40:13 | node-rust | `60de805` | pass | [Served-models filter at source (Rust)](runs/2026-11-12_084013Z_node-rust_60de805/RUN.md) |
| 2026-11-12 08:40:00 | node-typescript | `60de805` | pass | [Served-models filter at source (TypeScript)](runs/2026-11-12_084000Z_node-typescript_60de805/RUN.md) |
| 2026-11-12 08:38:17 | node-python | `60de805` | pass | [Served-models filter at source (Python)](runs/2026-11-12_083817Z_node-python_60de805/RUN.md) |
| 2026-11-12 08:34:54 | decentralized | `a99cabb` | pass | [All decentralized suites via run.mjs test](runs/2026-11-12_083454Z_decentralized_a99cabb/RUN.md) |
| 2026-11-12 08:34:48 | decentralized-interop | `a99cabb` | pass | [Decentralized gateway joins a real Go federation hub](runs/2026-11-12_083448Z_decentralized-interop_a99cabb/RUN.md) |
| 2026-11-12 08:34:42 | decentralized-interop | `a99cabb` | pass | [Original nodes (all five languages) attach to the decentralized gateway](runs/2026-11-12_083442Z_decentralized-interop_a99cabb/RUN.md) |
| 2026-11-12 08:33:08 | node-cpp | `ff1d8c8` | pass | [Nodes report only served models (C++)](runs/2026-11-12_083308Z_node-cpp_ff1d8c8/RUN.md) |
| 2026-11-12 08:32:56 | node-rust | `ff1d8c8` | pass | [Nodes report only served models (Rust)](runs/2026-11-12_083256Z_node-rust_ff1d8c8/RUN.md) |
| 2026-11-12 08:32:43 | node-typescript | `ff1d8c8` | pass | [Nodes report only served models (TypeScript)](runs/2026-11-12_083243Z_node-typescript_ff1d8c8/RUN.md) |
| 2026-11-12 08:30:59 | node-python | `ff1d8c8` | pass | [Nodes report only served models (Python)](runs/2026-11-12_083059Z_node-python_ff1d8c8/RUN.md) |
| 2026-11-12 08:29:50 | node-go | `8c24575` | pass | [Go node unit tests for the setup-ps1-pc-check branch (allowed-models filter) on current main](runs/2026-11-12_082950Z_node-go_8c24575/RUN.md) |
| 2026-11-12 08:27:29 | node-go | `ce3bb1b` | pass | [Go node unit tests and the SAST gate self-test for the sast branch on current main](runs/2026-11-12_082729Z_node-go_ce3bb1b/RUN.md) |
| 2026-11-12 08:22:53 | gateway | `3f55dd9` | pass | [Go gateway unit tests for the load-test branch (full-node failover fix) on current main](runs/2026-11-12_082253Z_gateway_3f55dd9/RUN.md) |
| 2026-11-12 08:21:26 | toolkits | `28ea851` | partial | [Real-model checks: find_definition, workspace_diff, lookup_docs, tool bundle dev-core (qwen2.5-coder:7b)](runs/2026-11-12_082126Z_toolkits_28ea851/RUN.md) |
| 2026-11-12 08:20:13 | node-cpp | `0fae602` | pass | [C++ node run inputs by reference](runs/2026-11-12_082013Z_node-cpp_0fae602/RUN.md) |
| 2026-11-12 08:20:00 | peer-node | `f3c9086` | fail | [setup.ps1 PC check, both PowerShell editions and -Preset dev-all: multi-OS with host Ollama refused by Compose](runs/2026-11-12_082000Z_peer-node_f3c9086/RUN.md) |
| 2026-11-12 08:18:20 | sandbox | `28ea851` | pass | [Sandbox smoke WITH run inputs for the python, typescript and rust nodes](runs/2026-11-12_081820Z_sandbox_28ea851/RUN.md) |
| 2026-11-12 08:18:20 | sandbox-sessions | `28ea851` | fail | [sandbox-session-e2e.sh under Git Bash on Windows (K)](runs/2026-11-12_081820Z_sandbox-sessions_28ea851/RUN.md) |
| 2026-11-12 08:18:18 | peer-node | `28ea851` | pass | [setup.ps1 -Web argument checks on Windows PowerShell 5.1](runs/2026-11-12_081818Z_peer-node_28ea851/RUN.md) |
| 2026-11-12 08:18:03 | security-scan | `28ea851` | pass | [govulncheck with go1.27.4 on the Windows host (gateway and node)](runs/2026-11-12_081803Z_security-scan_28ea851/RUN.md) |
| 2026-11-12 08:16:57 | node-go | `03f85a6` | pass | [Go node unit tests with the shared-backend model filter](runs/2026-11-12_081657Z_node-go_03f85a6/RUN.md) |
| 2026-11-12 08:11:39 | node-rust | `7642d6c` | pass | [Rust node run inputs by reference](runs/2026-11-12_081139Z_node-rust_7642d6c/RUN.md) |
| 2026-11-12 08:05:46 | node-typescript | `1da970a` | pass | [TypeScript node run inputs by reference](runs/2026-11-12_080546Z_node-typescript_1da970a/RUN.md) |
| 2026-11-12 08:05:00 | peer-node | `f3c9086` | fail | [setup.ps1 PC check after the Go node fix: chat checks hit a harness CRLF fault](runs/2026-11-12_080500Z_peer-node_f3c9086/RUN.md) |
| 2026-11-12 07:59:00 | peer-node | `1e01729` | invalid | [INVALID (Recorded with the wrong commit and description: this log (24 passed, 4 failed) came from f3c90869, after the Go node fix, and its failures were only the harness's CRLF fault. The run that sho](runs/2026-11-12_075900Z_peer-node_1e01729/RUN.md) |
| 2026-11-12 07:58:48 | node-python | `32d1841` | pass | [Python node run inputs by reference](runs/2026-11-12_075848Z_node-python_32d1841/RUN.md) |
| 2026-11-12 07:45:00 | peer-node | `1e01729` | fail | [setup.ps1 PC check, first full run on main: node advertises the host's own model](runs/2026-11-12_074500Z_peer-node_1e01729/RUN.md) |
| 2026-11-12 07:32:23 | sandbox-sessions | `a442c7a` | pass | [Sandbox session e2e after the Git Bash changes (Linux unchanged)](runs/2026-11-12_073223Z_sandbox-sessions_a442c7a/RUN.md) |
| 2026-11-12 07:31:45 | sandbox-sessions | `a442c7a` | invalid | [INVALID (The Docker daemon of the cloud container was not running (it had stopped after a container restart), so the image build failed before any check ran; says nothing about the script. Re-run afte](runs/2026-11-12_073145Z_sandbox-sessions_a442c7a/RUN.md) |
| 2026-11-12 07:15:59 | node-go | `8a51738` | pass | [Go node unit tests with the workspace search symlink fix](runs/2026-11-12_071559Z_node-go_8a51738/RUN.md) |
| 2026-11-12 07:15:42 | security-scan | `8a51738` | pass | [sast_gate.py self-tests](runs/2026-11-12_071542Z_security-scan_8a51738/RUN.md) |
| 2026-11-12 07:15:40 | security-scan | `8a51738` | pass | [SAST: Bandit, gosec (Windows and Linux targets), Semgrep, gate against the reviewed baseline](runs/2026-11-12_071540Z_security-scan_8a51738/RUN.md) |
| 2026-11-12 07:06:36 | node-python | `25816d4` | pass | [Linux install.sh checks after the macOS recipe changes](runs/2026-11-12_070636Z_node-python_25816d4/RUN.md) |
| 2026-11-12 07:04:31 | node-python | `25816d4` | pass | [Linux node package build after the macOS recipe changes](runs/2026-11-12_070431Z_node-python_25816d4/RUN.md) |
| 2026-11-12 07:04:19 | node-python | `25816d4` | pass | [pip-audit of the build requirements with macOS entries](runs/2026-11-12_070419Z_node-python_25816d4/RUN.md) |
| 2026-11-12 07:04:18 | node-python | `25816d4` | pass | [macOS arm64 wheels resolve for the pinned build set](runs/2026-11-12_070418Z_node-python_25816d4/RUN.md) |
| 2026-11-12 07:04:14 | node-python | `25816d4` | pass | [macOS install.sh with stand-in macOS tools](runs/2026-11-12_070414Z_node-python_25816d4/RUN.md) |
| 2026-11-12 07:04:13 | node-python | `25816d4` | pass | [Packaged manager entry: macOS Finder defaults](runs/2026-11-12_070413Z_node-python_25816d4/RUN.md) |
| 2026-11-12 06:57:00 | load | `2a44779` | pass | [One-hour soak: two Python nodes, 1.5 req/s, resource sampling every 60 s](runs/2026-11-12_065700Z_load_2a44779/RUN.md) |
| 2026-11-12 06:52:33 | load | `ef510fd` | pass | [Load test after the fix: two Python nodes, 8 clients, 120 s (sheds load cleanly)](runs/2026-11-12_065233Z_load_ef510fd/RUN.md) |
| 2026-11-12 06:50:21 | sandbox | `1e01729` | pass | [Sandbox smoke for the typescript, rust and cpp nodes with SMOKE_SANDBOX_NO_INPUTS=1](runs/2026-11-12_065021Z_sandbox_1e01729/RUN.md) |
| 2026-11-12 06:50:15 | peer-node | `1e01729` | invalid | [setup.ps1 argument checks and sandbox session e2e, first attempt (invalid)](runs/2026-11-12_065015Z_peer-node_1e01729/RUN.md) |
| 2026-11-12 06:49:10 | load | `1e01729` | fail | [Load test before the fix: two Python nodes, 8 clients, 120 s (fails: nodes quarantined)](runs/2026-11-12_064910Z_load_1e01729/RUN.md) |
| 2026-11-12 06:48:37 | gateway | `1e01729` | pass | [Go gateway unit tests with the busy-node fix](runs/2026-11-12_064837Z_gateway_1e01729/RUN.md) |
| 2026-11-12 06:10:38 | gateway | `1e01729` | partial | [Windows Go tests, govulncheck and fs-workspace node tests (round rd8)](runs/2026-11-12_061038Z_gateway_1e01729/RUN.md) |
| 2026-11-12 06:07:19 | node-python | `5001135` | pass | [pip-audit of the node package build requirements](runs/2026-11-12_060719Z_node-python_5001135/RUN.md) |
| 2026-11-12 06:06:44 | node-python | `5001135` | pass | [Linux node package is reproducible](runs/2026-11-12_060644Z_node-python_5001135/RUN.md) |
| 2026-11-12 06:06:32 | node-python | `5001135` | pass | [Linux node package install.sh checks](runs/2026-11-12_060632Z_node-python_5001135/RUN.md) |
| 2026-11-12 06:04:15 | node-python | `5001135` | pass | [Linux node package build (tests, frozen smoke test)](runs/2026-11-12_060415Z_node-python_5001135/RUN.md) |
| 2026-11-12 05:49:38 | selftrain | `cf21b57` | pass | [Self-training end to end (cpp node) after the Windows stop fix](runs/2026-11-12_054938Z_selftrain_cf21b57/RUN.md) |
| 2026-11-12 05:48:26 | selftrain | `cf21b57` | pass | [Self-training end to end (rust node) after the Windows stop fix](runs/2026-11-12_054826Z_selftrain_cf21b57/RUN.md) |
| 2026-11-12 05:47:14 | selftrain | `cf21b57` | pass | [Self-training end to end (typescript node) after the Windows stop fix](runs/2026-11-12_054714Z_selftrain_cf21b57/RUN.md) |
| 2026-11-12 05:46:03 | selftrain | `cf21b57` | pass | [Self-training end to end (python node) after the Windows stop fix](runs/2026-11-12_054603Z_selftrain_cf21b57/RUN.md) |
| 2026-11-12 05:44:44 | selftrain | `cf21b57` | pass | [Self-training end to end (go node) after the Windows stop fix](runs/2026-11-12_054444Z_selftrain_cf21b57/RUN.md) |
| 2026-11-12 05:44:42 | selftrain | `cf21b57` | pass | [PC batch st4: self-training end to end of all five nodes on Windows after the fix](runs/2026-11-12_054442Z_selftrain_cf21b57/RUN.md) |
| 2026-11-12 05:43:59 | node | `cf21b57` | pass | [Windows stop fix: deliberate faults (Python and C++)](runs/2026-11-12_054359Z_node_cf21b57/RUN.md) |
| 2026-11-12 05:43:58 | node-rust | `cf21b57` | pass | [Rust node: Windows type-check after the Windows stop fix](runs/2026-11-12_054358Z_node-rust_cf21b57/RUN.md) |
| 2026-11-12 05:43:58 | node-cpp | `cf21b57` | pass | [C++ node: Windows cross build after the Windows stop fix](runs/2026-11-12_054358Z_node-cpp_cf21b57/RUN.md) |
| 2026-11-12 05:43:20 | node-cpp | `cf21b57` | pass | [C++ node: all tests after the Windows stop fix](runs/2026-11-12_054320Z_node-cpp_cf21b57/RUN.md) |
| 2026-11-12 05:43:08 | node-rust | `cf21b57` | pass | [Rust node: all tests after the Windows stop fix](runs/2026-11-12_054308Z_node-rust_cf21b57/RUN.md) |
| 2026-11-12 05:41:33 | node-python | `cf21b57` | pass | [Python node: all tests after the Windows stop fix](runs/2026-11-12_054133Z_node-python_cf21b57/RUN.md) |
| 2026-11-12 05:40:01 | selftrain | `cf21b57` | pass | [PC batch st4: Python, Rust and C++ node tests on Windows after the Windows stop fix](runs/2026-11-12_054001Z_selftrain_cf21b57/RUN.md) |
| 2026-11-12 05:08:50 | selftrain | `e8686af` | partial | [PC batch st3: Rust and C++ node tests on Windows with the hardware tool time limit](runs/2026-11-12_050850Z_selftrain_e8686af/RUN.md) |
| 2026-11-12 04:56:48 | selftrain | `409c2c6` | partial | [PC batch st2: self-training end to end of all five nodes on Windows](runs/2026-11-12_045648Z_selftrain_409c2c6/RUN.md) |
| 2026-11-12 04:47:44 | selftrain | `a0f953a` | fail | [PC batch st1: Windows unit tests of all five nodes and the Go gateway, and the old end to end](runs/2026-11-12_044744Z_selftrain_a0f953a/RUN.md) |
| 2026-11-12 02:43:14 | tool-bundles | `29debf4` | pass | [govulncheck of the Go gateway with tool bundles](runs/2026-11-12_024314Z_tool-bundles_29debf4/RUN.md) |
| 2026-11-12 02:41:44 | tool-bundles | `29debf4` | pass | [Go gateway unit tests with tool bundles for agent runs](runs/2026-11-12_024144Z_tool-bundles_29debf4/RUN.md) |
| 2026-11-12 02:31:12 | shell-session | `2125240` | pass | [Go gateway unit tests with the shell-session toolkit after merging main (#349)](runs/2026-11-12_023112Z_shell-session_2125240/RUN.md) |
| 2026-11-12 02:29:08 | shell-session | `a43135a` | pass | [shell-session tools on a real gateway, Go node and sandbox runner](runs/2026-11-12_022908Z_shell-session_a43135a/RUN.md) |
| 2026-11-12 02:29:06 | shell-session | `a43135a` | pass | [govulncheck of the Go gateway with the shell-session toolkit](runs/2026-11-12_022906Z_shell-session_a43135a/RUN.md) |
| 2026-11-12 02:27:38 | shell-session | `a43135a` | pass | [Go gateway unit tests with the shell-session toolkit](runs/2026-11-12_022738Z_shell-session_a43135a/RUN.md) |
| 2026-11-12 02:24:12 | gateway | `ddf22cc` | pass | [Go gateway: all tests with the race detector after the share_experience switch](runs/2026-11-12_022412Z_gateway_ddf22cc/RUN.md) |
| 2026-11-12 02:23:43 | web | `ddf22cc` | pass | [Web app: unit tests after the share_experience checkbox](runs/2026-11-12_022343Z_web_ddf22cc/RUN.md) |
| 2026-11-12 02:23:39 | web | `ddf22cc` | pass | [Web app: type check and lint after the share_experience checkbox](runs/2026-11-12_022339Z_web_ddf22cc/RUN.md) |
| 2026-11-12 02:22:45 | gateway | `ddf22cc` | pass | [Per-project share_experience switch: deliberate faults](runs/2026-11-12_022245Z_gateway_ddf22cc/RUN.md) |
| 2026-11-12 02:03:31 | sandbox-sessions | `69e2112` | pass | [Process sessions in a real, locked-down runner container](runs/2026-11-12_020331Z_sandbox-sessions_69e2112/RUN.md) |
| 2026-11-12 02:03:29 | sandbox-sessions | `69e2112` | pass | [Process sessions: govulncheck of the Go node module](runs/2026-11-12_020329Z_sandbox-sessions_69e2112/RUN.md) |
| 2026-11-12 02:02:43 | sandbox-sessions | `69e2112` | pass | [Process sessions: runner and node unit tests, race detector, Windows vet](runs/2026-11-12_020243Z_sandbox-sessions_69e2112/RUN.md) |
| 2026-11-12 01:58:53 | node | `558627b` | pass | [Rust and C++ hardware tool runners: deliberate faults](runs/2026-11-12_015853Z_node_558627b/RUN.md) |
| 2026-11-12 01:58:13 | node-rust | `558627b` | pass | [Rust node: Windows type check and lint after the hardware tool time limit](runs/2026-11-12_015813Z_node-rust_558627b/RUN.md) |
| 2026-11-12 01:58:13 | node-cpp | `558627b` | pass | [C++ node: Windows cross build after the hardware tool time limit](runs/2026-11-12_015813Z_node-cpp_558627b/RUN.md) |
| 2026-11-12 01:57:23 | node-cpp | `558627b` | pass | [C++ node: all tests after the hardware tool time limit](runs/2026-11-12_015723Z_node-cpp_558627b/RUN.md) |
| 2026-11-12 01:57:11 | node-rust | `558627b` | pass | [Rust node: all tests after the hardware tool time limit](runs/2026-11-12_015711Z_node-rust_558627b/RUN.md) |
| 2026-11-12 01:42:44 | selftrain | `71bdb34` | pass | [Idle evaluation jobs, Go gateway with Go node, native, after the Windows changes to the script](runs/2026-11-12_014244Z_selftrain_71bdb34/RUN.md) |
| 2026-11-12 01:28:07 | peer-node | `b82545b` | pass | [Volunteer peer node over TLS with the web runner in proxy mode open: a public page arrives, this host's own address by n](runs/2026-11-12_012807Z_peer-node_b82545b/RUN.md) |
| 2026-11-12 01:28:02 | deploy | `b8dcffa` | pass | [Compose hardening check after the self-training variables](runs/2026-11-12_012802Z_deploy_b8dcffa/RUN.md) |
| 2026-11-12 01:27:45 | deploy | `b8dcffa` | pass | [Node entrypoint self-training switch: deliberate faults](runs/2026-11-12_012745Z_deploy_b8dcffa/RUN.md) |
| 2026-11-12 01:27:43 | deploy | `b8dcffa` | pass | [Node entrypoint: self-training switch tests](runs/2026-11-12_012743Z_deploy_b8dcffa/RUN.md) |
| 2026-11-12 01:24:44 | peer-node | `b82545b` | pass | [Volunteer peer node over TLS with the sandbox runner and the web runner (proxy mode docs): setup, layout, smoke, web_fet](runs/2026-11-12_012444Z_peer-node_b82545b/RUN.md) |
| 2026-11-12 01:24:29 | peer-node | `b82545b` | pass | [Compose hardening check: peer node with every profile (init, sandbox, web), public gateway, egress stack](runs/2026-11-12_012429Z_peer-node_b82545b/RUN.md) |
| 2026-11-12 01:24:19 | peer-node | `b82545b` | pass | [Peer node setup: release images and the new --web option (setup.sh with a stub-free --no-start run)](runs/2026-11-12_012419Z_peer-node_b82545b/RUN.md) |
| 2026-11-12 01:06:22 | node-cpp | `11ae2e5` | pass | [C++ node self-training: deliberate faults, second run (after the test fixes)](runs/2026-11-12_010622Z_node-cpp_11ae2e5/RUN.md) |
| 2026-11-12 01:04:35 | selftrain | `11ae2e5` | pass | [Idle evaluation jobs, Go gateway with the C++ node, native](runs/2026-11-12_010435Z_selftrain_11ae2e5/RUN.md) |
| 2026-11-12 01:04:35 | node-cpp | `11ae2e5` | pass | [C++ node cross-compiled for Windows with idle-time self-training](runs/2026-11-12_010435Z_node-cpp_11ae2e5/RUN.md) |
| 2026-11-12 01:03:44 | node-cpp | `11ae2e5` | pass | [C++ node suite with idle-time self-training (S2b part 4)](runs/2026-11-12_010344Z_node-cpp_11ae2e5/RUN.md) |
| 2026-11-12 00:58:31 | gateway | `4b8493f` | pass | [govulncheck on the Go gateway (lookup_docs)](runs/2026-11-12_005831Z_gateway_4b8493f/RUN.md) |
| 2026-11-12 00:56:39 | gateway | `4b8493f` | pass | [Go gateway: whole suite with race (lookup_docs)](runs/2026-11-12_005639Z_gateway_4b8493f/RUN.md) |
| 2026-11-12 00:56:16 | offline-docs | `4b8493f` | pass | [lookup_docs tests by name (offline-docs 0.1.0)](runs/2026-11-12_005616Z_offline-docs_4b8493f/RUN.md) |
| 2026-11-12 00:52:00 | autopilot | `19f7c12` | partial | [Autopilot eval round 6 on the PC: ten tasks with find_definition, workspace_diff and rollback of broken files, qwen2.5-c](runs/2026-11-12_005200Z_autopilot_19f7c12/RUN.md) |
| 2026-11-12 00:50:40 | toolkits | `2722e75` | pass | [Toolkits e2e (qwen2.5:3b) and edit/compose/snapshot extra checks after the diagnostics fix](runs/2026-11-12_005040Z_toolkits_2722e75/RUN.md) |
| 2026-11-12 00:46:27 | autopilot | `0820222` | pass | [Go gateway tests: tests that cannot load rank worst, tasks_retried](runs/2026-11-12_004627Z_autopilot_0820222/RUN.md) |
| 2026-11-12 00:45:13 | web-fetch | `2722e75` | pass | [Web fetch gateway tests and web-e2e on the main stack in docs and open mode](runs/2026-11-12_004513Z_web-fetch_2722e75/RUN.md) |
| 2026-11-12 00:45:10 | gateway | `2722e75` | pass | [Windows Go vet and tests, gateway and node (round rd7)](runs/2026-11-12_004510Z_gateway_2722e75/RUN.md) |
| 2026-11-12 00:44:42 | node-cpp | `a49cf8e` | fail | [C++ node self-training: deliberate faults, first run (8 of 26 not caught)](runs/2026-11-12_004442Z_node-cpp_a49cf8e/RUN.md) |
| 2026-11-12 00:44:37 | gateway | `b5dec7a` | pass | [Go gateway: whole suite with race after merging main (workspace_diff + find_definition tip)](runs/2026-11-12_004437Z_gateway_b5dec7a/RUN.md) |
| 2026-11-12 00:43:42 | security-scan | `acf0818` | pass | [govulncheck: Go gateway and Go node (workspace_diff)](runs/2026-11-12_004342Z_security-scan_acf0818/RUN.md) |
| 2026-11-12 00:43:25 | security-scan | `2722e75` | pass | [Go 1.27.4 pin: Windows govulncheck, gateway images, image batch, trivy](runs/2026-11-12_004325Z_security-scan_2722e75/RUN.md) |
| 2026-11-12 00:41:54 | gateway | `acf0818` | pass | [Go gateway: whole suite with race (workspace_diff)](runs/2026-11-12_004154Z_gateway_acf0818/RUN.md) |
| 2026-11-12 00:41:16 | node-go | `acf0818` | pass | [Go node: whole suite (fs-workspace 1.4.0, workspace_diff)](runs/2026-11-12_004116Z_node-go_acf0818/RUN.md) |
| 2026-11-12 00:41:04 | fs-workspace | `acf0818` | pass | [fs-workspace 1.4.0 toolkit tests (workspace_diff)](runs/2026-11-12_004104Z_fs-workspace_acf0818/RUN.md) |
| 2026-11-12 00:30:06 | release | `522c3de` | pass | [release.py peer-gateway archive with web app images](runs/2026-11-12_003006Z_release_522c3de/RUN.md) |
| 2026-11-12 00:28:46 | autopilot | `a49744b` | pass | [Go gateway tests with the find_definition hint in work runs](runs/2026-11-12_002846Z_autopilot_a49744b/RUN.md) |
| 2026-11-12 00:26:24 | release | `8b5b5d3` | pass | [release.py peer-node archive lists every sandbox image](runs/2026-11-12_002624Z_release_8b5b5d3/RUN.md) |
| 2026-11-12 00:26:22 | release | `8b5b5d3` | pass | [Peer-node setup reads RELEASE-IMAGES.env](runs/2026-11-12_002622Z_release_8b5b5d3/RUN.md) |
| 2026-11-12 00:24:03 | gateway | `fc3377a` | pass | [Go gateway: whole suite with race after merging main (find_definition + max_minutes)](runs/2026-11-12_002403Z_gateway_fc3377a/RUN.md) |
| 2026-11-12 00:21:50 | gateway | `d6b9c3d` | pass | [govulncheck on the Go gateway (find_definition)](runs/2026-11-12_002150Z_gateway_d6b9c3d/RUN.md) |
| 2026-11-12 00:20:38 | autopilot | `a583c3e` | pass | [Go gateway mission tests with the per-mission minute limit](runs/2026-11-12_002038Z_autopilot_a583c3e/RUN.md) |
| 2026-11-12 00:19:50 | gateway | `d6b9c3d` | pass | [Go gateway: whole suite with the race detector (find_definition)](runs/2026-11-12_001950Z_gateway_d6b9c3d/RUN.md) |
| 2026-11-12 00:19:39 | code-nav | `d6b9c3d` | pass | [find_definition tests by name (code-nav 0.1.0)](runs/2026-11-12_001939Z_code-nav_d6b9c3d/RUN.md) |
| 2026-11-12 00:16:55 | selftrain | `a7228ca` | pass | [Idle evaluation end to end: real Go gateway with the real Go node (regression after adding --node rust)](runs/2026-11-12_001655Z_selftrain_a7228ca/RUN.md) |
| 2026-11-12 00:12:23 | node-rust | `a7228ca` | pass | [Rust node self-training: 24 deliberate faults, each must make a test fail](runs/2026-11-12_001223Z_node-rust_a7228ca/RUN.md) |
| 2026-11-12 00:12:00 | node-rust | `a7228ca` | pass | [cargo audit of the Rust node's Cargo.lock (RustSec advisory database)](runs/2026-11-12_001200Z_node-rust_a7228ca/RUN.md) |
| 2026-11-12 00:11:19 | node-rust | `a7228ca` | pass | [Rust node type check and clippy for Windows (code and tests), incl. the self-training Windows calls](runs/2026-11-12_001119Z_node-rust_a7228ca/RUN.md) |
| 2026-11-12 00:10:44 | node-rust | `a7228ca` | pass | [Rust node tests incl. idle-time self-training (shared self_training vectors, eval_job worker, stoppable client)](runs/2026-11-12_001044Z_node-rust_a7228ca/RUN.md) |
| 2026-11-12 00:08:27 | selftrain | `a7228ca` | pass | [Idle evaluation end to end: real Go gateway with the real Rust node](runs/2026-11-12_000827Z_selftrain_a7228ca/RUN.md) |
| 2026-11-12 00:03:14 | security-scan | `f4ebe73` | pass | [Compose hardening check of the main stack with the web, webtest, sandbox and test profiles](runs/2026-11-12_000314Z_security-scan_f4ebe73/RUN.md) |
| 2026-11-12 00:02:33 | web-fetch | `f4ebe73` | pass | [Real stack, proxy mode open: web_fetch through the whole chain, a public name that resolves to a private address](runs/2026-11-12_000233Z_web-fetch_f4ebe73/RUN.md) |
| 2026-11-12 00:01:46 | web-fetch | `f4ebe73` | pass | [Real stack, proxy mode docs: web_fetch through gateway, Go node, web runner and egress proxy](runs/2026-11-12_000146Z_web-fetch_f4ebe73/RUN.md) |
| 2026-11-12 00:00:14 | web-fetch | `f4ebe73` | pass | [Images of the web profile built from an empty cache (gateway, dev image, Go node, web runner, egress proxy)](runs/2026-11-12_000014Z_web-fetch_f4ebe73/RUN.md) |
| 2026-11-11 23:59:14 | node-rust | `1fef64c` | partial | [Rust node self-training: first deliberate-fault run, 22 of 24 caught](runs/2026-11-11_235914Z_node-rust_1fef64c/RUN.md) |
| 2026-11-11 23:50:18 | gateway | `ea8a0c2` | pass | [govulncheck of the Go gateway module on Go 1.27.4, with web_fetch](runs/2026-11-11_235018Z_gateway_ea8a0c2/RUN.md) |
| 2026-11-11 23:48:32 | gateway | `ea8a0c2` | pass | [Go gateway: vet and every test with the race detector, with web_fetch](runs/2026-11-11_234832Z_gateway_ea8a0c2/RUN.md) |
| 2026-11-11 23:47:59 | web-fetch | `ea8a0c2` | pass | [Web fetch, gateway side: the new tests by name](runs/2026-11-11_234759Z_web-fetch_ea8a0c2/RUN.md) |
| 2026-11-11 19:51:28 | node-typescript | `c88a7ca` | pass | [TypeScript node tests after merging main (self-training together with the auto re-selection change)](runs/2026-11-11_195128Z_node-typescript_c88a7ca/RUN.md) |
| 2026-11-11 19:48:52 | selftrain | `2d18b56` | pass | [Idle evaluation end to end: real Go gateway with the real python node](runs/2026-11-11_194852Z_selftrain_2d18b56/RUN.md) |
| 2026-11-11 19:47:41 | selftrain | `2d18b56` | pass | [Idle evaluation end to end: real Go gateway with the real go node](runs/2026-11-11_194741Z_selftrain_2d18b56/RUN.md) |
| 2026-11-11 19:46:27 | selftrain | `2d18b56` | pass | [Idle evaluation end to end: real Go gateway with the real typescript node](runs/2026-11-11_194627Z_selftrain_2d18b56/RUN.md) |
| 2026-11-11 19:46:14 | node-typescript | `2d18b56` | pass | [TypeScript node tests incl. idle-time self-training (shared self_training vectors, eval_job worker)](runs/2026-11-11_194614Z_node-typescript_2d18b56/RUN.md) |
| 2026-11-11 19:37:59 | node-cpp | `e8620ca` | pass | [C++ node sandbox tests under ThreadSanitizer](runs/2026-11-11_193759Z_node-cpp_e8620ca/RUN.md) |
| 2026-11-11 19:37:47 | node-cpp | `e8620ca` | pass | [C++ node tests with sandbox job forwarding](runs/2026-11-11_193747Z_node-cpp_e8620ca/RUN.md) |
| 2026-11-11 19:33:48 | security-scan | `c9b6587` | pass | [Go stage of all 17 Dockerfiles built with the new pin; binaries report go1.27.4 and scan clean (repeat with the fixed sc](runs/2026-11-11_193348Z_security-scan_c9b6587/RUN.md) |
| 2026-11-11 19:32:56 | web-fetch | `c9b6587` | pass | [Web runner check in real Docker, mode docs, images built with the Go 1.27.4 pin](runs/2026-11-11_193256Z_web-fetch_c9b6587/RUN.md) |
| 2026-11-11 19:32:50 | egress | `c9b6587` | pass | [Egress proxy check in real Docker, mode docs, image built with the Go 1.27.4 pin](runs/2026-11-11_193250Z_egress_c9b6587/RUN.md) |
| 2026-11-11 19:30:15 | security-scan | `c9b6587` | fail | [Go stage of all 17 Dockerfiles built with the new pin; binaries report go1.27.4 and scan clean](runs/2026-11-11_193015Z_security-scan_c9b6587/RUN.md) |
| 2026-11-11 19:29:16 | node-go | `c9b6587` | pass | [Go node module: vet for three operating systems and every test with the race detector on Go 1.27.4](runs/2026-11-11_192916Z_node-go_c9b6587/RUN.md) |
| 2026-11-11 19:26:32 | gateway | `c9b6587` | pass | [Go gateway: vet and every test with the race detector on Go 1.27.4](runs/2026-11-11_192632Z_gateway_c9b6587/RUN.md) |
| 2026-11-11 19:26:06 | node-rust | `b3c50cf` | pass | [Rust node cargo test with sandbox job forwarding](runs/2026-11-11_192606Z_node-rust_b3c50cf/RUN.md) |
| 2026-11-11 19:25:47 | node-go | `c9b6587` | pass | [govulncheck of the Go node module on Go 1.27.4](runs/2026-11-11_192547Z_node-go_c9b6587/RUN.md) |
| 2026-11-11 19:25:47 | node-cpp | `8f60aea` | pass | [C++ node tests: reputation in auto re-selection](runs/2026-11-11_192547Z_node-cpp_8f60aea/RUN.md) |
| 2026-11-11 19:25:44 | gateway | `c9b6587` | pass | [govulncheck of the Go gateway module on Go 1.27.4](runs/2026-11-11_192544Z_gateway_c9b6587/RUN.md) |
| 2026-11-11 19:25:43 | security-scan | `c9b6587` | pass | [Go version inside the old and the new pinned golang images](runs/2026-11-11_192543Z_security-scan_c9b6587/RUN.md) |
| 2026-11-11 19:25:42 | security-scan | `c9b6587` | pass | [Dockerfile pin rules and release script tests after the Go 1.27.4 pin](runs/2026-11-11_192542Z_security-scan_c9b6587/RUN.md) |
| 2026-11-11 19:25:37 | node-rust | `8f60aea` | pass | [Rust node tests: reputation in auto re-selection](runs/2026-11-11_192537Z_node-rust_8f60aea/RUN.md) |
| 2026-11-11 19:25:24 | node-ts | `8f60aea` | pass | [TypeScript node tests: reputation in auto re-selection](runs/2026-11-11_192524Z_node-ts_8f60aea/RUN.md) |
| 2026-11-11 19:24:48 | node-go | `8f60aea` | pass | [Go node tests (race): reputation in auto re-selection](runs/2026-11-11_192448Z_node-go_8f60aea/RUN.md) |
| 2026-11-11 19:23:41 | node-python | `8f60aea` | pass | [Python node tests: reputation in auto re-selection](runs/2026-11-11_192341Z_node-python_8f60aea/RUN.md) |
| 2026-11-11 19:23:00 | autopilot | `c726091` | partial | [Autopilot eval round 5 on the PC: all ten tasks with the import-reach hint, qwen2.5-coder:7b (c726091)](runs/2026-11-11_192300Z_autopilot_c726091/RUN.md) |
| 2026-11-11 19:22:23 | selftrain | `38347ab` | pass | [Idle evaluation end to end: real Go gateway with the real Go node (regression after the vector refactor)](runs/2026-11-11_192223Z_selftrain_38347ab/RUN.md) |
| 2026-11-11 19:21:12 | web-fetch | `f31ced4` | pass | [Web fetch (node side) compose checks in docs and open mode, node Go tests, fs-workspace tests](runs/2026-11-11_192112Z_web-fetch_f31ced4/RUN.md) |
| 2026-11-11 19:21:07 | selftrain | `38347ab` | pass | [Idle evaluation end to end: real Go gateway with the real Python node](runs/2026-11-11_192107Z_selftrain_38347ab/RUN.md) |
| 2026-11-11 19:21:06 | node-go | `38347ab` | pass | [Go node type-check for Windows (go vet with GOOS=windows) after the self-training vector tests](runs/2026-11-11_192106Z_node-go_38347ab/RUN.md) |
| 2026-11-11 19:20:18 | node-go | `38347ab` | pass | [Go node tests with the race detector, incl. the shared self_training vectors and two fixes they found](runs/2026-11-11_192018Z_node-go_38347ab/RUN.md) |
| 2026-11-11 19:18:37 | node-python | `38347ab` | pass | [Python node tests incl. idle-time self-training (shared self_training vectors, eval_job worker)](runs/2026-11-11_191837Z_node-python_38347ab/RUN.md) |
| 2026-11-11 19:18:05 | gateway | `f31ced4` | pass | [Go gateway: unit tests with the race detector (import reach hint)](runs/2026-11-11_191805Z_gateway_f31ced4/RUN.md) |
| 2026-11-11 19:12:32 | gateway | `85c53d7` | pass | [Go gateway, whole suite after the diagnostics fix: vet for linux and windows, all tests with the race detector](runs/2026-11-11_191232Z_gateway_85c53d7/RUN.md) |
| 2026-11-11 19:12:19 | gateway | `85c53d7` | pass | [compose_check: the sanitizer and route tests by name](runs/2026-11-11_191219Z_gateway_85c53d7/RUN.md) |
| 2026-11-11 19:11:46 | node-go | `85c53d7` | pass | [Go node module with the pinned argument limit of the sandbox runner: vet for three operating systems, all tests with the](runs/2026-11-11_191146Z_node-go_85c53d7/RUN.md) |
| 2026-11-11 19:11:38 | gateway | `85c53d7` | pass | [diagnostics, the step size check, run_python and the lint gate: tests by name](runs/2026-11-11_191138Z_gateway_85c53d7/RUN.md) |
| 2026-11-11 19:11:36 | toolkits | `85c53d7` | pass | [diagnostics through the real sandbox runner code: all seven checker programs accepted and run, the old size refused](runs/2026-11-11_191136Z_toolkits_85c53d7/RUN.md) |
| 2026-11-11 18:55:33 | node-go | `2660b37` | pass | [govulncheck of the Go node module (with the web runner) on Go 1.27.4: no vulnerabilities found](runs/2026-11-11_185533Z_node-go_2660b37/RUN.md) |
| 2026-11-11 18:55:29 | node-go | `2660b37` | fail | [govulncheck of the Go node module (with the web runner) on Go 1.27.3, the toolchain of the pinned image: 1 standard-libr](runs/2026-11-11_185529Z_node-go_2660b37/RUN.md) |
| 2026-11-11 18:53:59 | node-entrypoint | `2660b37` | pass | [Node entrypoint: P2P_NODE_WEB_SOCKET is validated, written as web_socket for the Go node, refused for other languages (1](runs/2026-11-11_185359Z_node-entrypoint_2660b37/RUN.md) |
| 2026-11-11 18:53:56 | web-fetch | `2660b37` | pass | [Web runner image fails closed at start: default route, root, missing or wrong settings (16 checks)](runs/2026-11-11_185356Z_web-fetch_2660b37/RUN.md) |
| 2026-11-11 18:52:50 | web-fetch | `2660b37` | pass | [Web runner refuses an intercepted TLS certificate (negative check, no CA override)](runs/2026-11-11_185250Z_web-fetch_2660b37/RUN.md) |
| 2026-11-11 18:52:18 | web-fetch | `2660b37` | pass | [Web runner behind the egress proxy in real Docker, proxy mode open: 26 checks, a public name with a private address is r](runs/2026-11-11_185218Z_web-fetch_2660b37/RUN.md) |
| 2026-11-11 18:51:56 | web-fetch | `2660b37` | pass | [Web runner behind the egress proxy in real Docker, proxy mode docs: 26 checks over the socket](runs/2026-11-11_185156Z_web-fetch_2660b37/RUN.md) |
| 2026-11-11 18:49:43 | web-fetch | `2660b37` | pass | [Web runner page-to-text fuzzing, 60 seconds](runs/2026-11-11_184943Z_web-fetch_2660b37/RUN.md) |
| 2026-11-11 18:49:13 | web-fetch | `2660b37` | pass | [Web runner and node forwarding: every test by name (page to text, URL rules, fetch through a real egress proxy, signatur](runs/2026-11-11_184913Z_web-fetch_2660b37/RUN.md) |
| 2026-11-11 18:48:29 | node-go | `2660b37` | pass | [Go node module with the web runner: vet for linux, windows and darwin, all tests with the race detector](runs/2026-11-11_184829Z_node-go_2660b37/RUN.md) |
| 2026-11-11 18:47:01 | autopilot | `b486a0e` | pass | [Smoke script compiles after the write-guard counters; eval tasks sound](runs/2026-11-11_184701Z_autopilot_b486a0e/RUN.md) |
| 2026-11-11 14:58:29 | node-typescript | `3c5379e` | pass | [TypeScript node tests incl. sandbox run_job forwarding (fake runner on a Unix socket)](runs/2026-11-11_145829Z_node-typescript_3c5379e/RUN.md) |
| 2026-11-11 14:55:00 | autopilot | `8c8bc8b` | partial | [Autopilot eval round 4 on the PC: all ten tasks with the write guard, qwen2.5-coder:7b (8c8bc8b)](runs/2026-11-11_145500Z_autopilot_8c8bc8b/RUN.md) |
| 2026-11-11 14:52:25 | gateway | `68e1c91` | pass | [Go gateway: full test suite after merging main into the experience sharing branch (ADR-023 slice S3)](runs/2026-11-11_145225Z_gateway_68e1c91/RUN.md) |
| 2026-11-11 14:52:00 | sandbox | `9e79334` | pass | [Python node with a real p2psandbox runner (dev-core-debian12): sandbox smoke](runs/2026-11-11_145200Z_sandbox_9e79334/RUN.md) |
| 2026-11-11 14:50:48 | gateway | `ca68b30` | pass | [Go gateway: Windows type-check with the experience sharing code and tests (ADR-023 slice S3)](runs/2026-11-11_145048Z_gateway_ca68b30/RUN.md) |
| 2026-11-11 14:50:44 | gateway | `ca68b30` | pass | [Go gateway: the experience tests by name (sharing through a federation hub, ADR-023 slice S3)](runs/2026-11-11_145044Z_gateway_ca68b30/RUN.md) |
| 2026-11-11 14:48:44 | gateway | `ca68b30` | pass | [Go gateway: full test suite with experience sharing through a federation hub (ADR-023 slice S3)](runs/2026-11-11_144844Z_gateway_ca68b30/RUN.md) |
| 2026-11-11 14:47:10 | node-python | `b687d96` | pass | [Python node tests incl. sandbox run_job forwarding (fake runner on a Unix socket)](runs/2026-11-11_144710Z_node-python_b687d96/RUN.md) |
| 2026-11-11 14:39:35 | gateway-rust | `0a085a2` | pass | [Rust gateway tests: requirements fail closed](runs/2026-11-11_143935Z_gateway-rust_0a085a2/RUN.md) |
| 2026-11-11 14:39:32 | gateway-ts | `0a085a2` | pass | [TypeScript gateway tests: requirements fail closed](runs/2026-11-11_143932Z_gateway-ts_0a085a2/RUN.md) |
| 2026-11-11 14:39:31 | gateway-python | `0a085a2` | pass | [Python gateway unit and mock-node tests: requirements fail closed](runs/2026-11-11_143931Z_gateway-python_0a085a2/RUN.md) |
| 2026-11-11 14:30:49 | gateway | `9ad2c0c` | pass | [Go gateway package tests with the /v1/models requirements filter](runs/2026-11-11_143049Z_gateway_9ad2c0c/RUN.md) |
| 2026-11-11 14:21:54 | gateway | `51bf421` | pass | [Go gateway: whole test suite with the write guard after merging main (vet, race detector)](runs/2026-11-11_142154Z_gateway_51bf421/RUN.md) |
| 2026-11-11 14:18:37 | gateway | `15d7b80` | pass | [Go gateway: whole test suite with the write guard, final code (vet, race detector)](runs/2026-11-11_141837Z_gateway_15d7b80/RUN.md) |
| 2026-11-11 14:17:00 | gateway | `55c76ec` | pass | [Python line check compared with a real Python: every file on sys.path that Python compiles](runs/2026-11-11_141700Z_gateway_55c76ec/RUN.md) |
| 2026-11-11 14:16:59 | gateway | `55c76ec` | pass | [Write guard: its own tests, verbose (fixes, refusals, agent run flow, Python rule in the edit tools)](runs/2026-11-11_141659Z_gateway_55c76ec/RUN.md) |
| 2026-11-11 14:14:50 | gateway | `55c76ec` | pass | [Go gateway: whole test suite with the write guard (vet, race detector)](runs/2026-11-11_141450Z_gateway_55c76ec/RUN.md) |
| 2026-11-11 14:14:41 | gateway | `ef1aecc` | pass | [Go gateway: full test suite after merging main into the S2c branch](runs/2026-11-11_141441Z_gateway_ef1aecc/RUN.md) |
| 2026-11-11 14:14:10 | node-go | `ef1aecc` | pass | [Go node: full test suite after merging main into the S2c branch](runs/2026-11-11_141410Z_node-go_ef1aecc/RUN.md) |
| 2026-11-11 14:12:55 | node-go | `200aa36` | pass | [Go node: the package and its test files compile for Windows again (go vet with GOOS=windows)](runs/2026-11-11_141255Z_node-go_200aa36/RUN.md) |
| 2026-11-11 14:11:32 | selftrain | `200aa36` | pass | [Idle evaluation jobs end to end: real Go gateway with real Go node, native processes](runs/2026-11-11_141132Z_selftrain_200aa36/RUN.md) |
| 2026-11-11 14:10:48 | egress | `c61c989` | pass | [Egress proxy compose checks (docs mode, open mode) and Go tests](runs/2026-11-11_141048Z_egress_c61c989/RUN.md) |
| 2026-11-11 14:10:37 | security-scan | `c61c989` | partial | [Windows Go tests (gateway, node), fs-workspace node test, govulncheck](runs/2026-11-11_141037Z_security-scan_c61c989/RUN.md) |
| 2026-11-11 14:09:44 | gateway | `200aa36` | pass | [Go gateway: full test suite with idle evaluation jobs and the score store (ADR-023 S2c)](runs/2026-11-11_140944Z_gateway_200aa36/RUN.md) |
| 2026-11-11 14:09:02 | toolkits | `c61c989` | partial | [Toolkits e2e (real qwen2.5:3b) and edit/compose/snapshot extra checks](runs/2026-11-11_140902Z_toolkits_c61c989/RUN.md) |
| 2026-11-11 14:09:01 | node-go | `200aa36` | pass | [Go node: full test suite with the idle eval_job worker (ADR-023 S2c)](runs/2026-11-11_140901Z_node-go_200aa36/RUN.md) |
| 2026-11-11 14:08:26 | autopilot | `c61c989` | pass | [Smoke script compiles and eval tasks stay sound after the noop-aware task check](runs/2026-11-11_140826Z_autopilot_c61c989/RUN.md) |
| 2026-11-11 13:52:31 | sandbox | `b939f5d` | pass | [dev-data-ubi9 sandbox image re-run after the python3 -E -P probe fix](runs/2026-11-11_135231Z_sandbox_b939f5d/RUN.md) |
| 2026-11-11 13:46:40 | egress | `622c3a8` | pass | [Egress proxy in Docker, mode open: a public name that resolves to a private address](runs/2026-11-11_134640Z_egress_622c3a8/RUN.md) |
| 2026-11-11 13:46:13 | egress | `622c3a8` | pass | [Egress proxy in Docker, mode docs: probe from the internal network](runs/2026-11-11_134613Z_egress_622c3a8/RUN.md) |
| 2026-11-11 13:45:30 | node-go | `622c3a8` | pass | [Go node module after adding the egress package: go vet and all tests](runs/2026-11-11_134530Z_node-go_622c3a8/RUN.md) |
| 2026-11-11 13:45:06 | egress | `622c3a8` | pass | [Egress proxy: go vet (linux, windows) and unit tests with the race detector](runs/2026-11-11_134506Z_egress_622c3a8/RUN.md) |
| 2026-11-11 13:42:00 | sandbox | `b939f5d` | pass | [dev-data-ubuntu2604 sandbox image re-run after the python3 -E -P probe fix](runs/2026-11-11_134200Z_sandbox_b939f5d/RUN.md) |
| 2026-11-11 11:03:00 | autopilot | `c59c66a` | partial | [Autopilot eval round 3 on the PC: five harder tasks, qwen2.5-coder:7b (c59c66a)](runs/2026-11-11_110300Z_autopilot_c59c66a/RUN.md) |
| 2026-11-11 09:25:00 | sandbox | `05d0027` | fail | [dev-data-ubi9 sandbox image: smoke fails, probe misses the Python modules](runs/2026-11-11_092500Z_sandbox_05d0027/RUN.md) |
| 2026-11-11 09:20:20 | history-test | `2694222` | pass | [Recorder unit tests after the wider secret-name rule](runs/2026-11-11_092020Z_history-test_2694222/RUN.md) |
| 2026-11-11 09:15:45 | gateway | `c27fda6` | pass | [Go gateway unit tests with the experience store (ADR-023 S1)](runs/2026-11-11_091545Z_gateway_c27fda6/RUN.md) |
| 2026-11-11 09:15:01 | decentralized-gateway | `d01ccde` | pass | [Decentralized TS gateway tests: coordinator uses peer reputation](runs/2026-11-11_091501Z_decentralized-gateway_d01ccde/RUN.md) |
| 2026-11-11 09:15:00 | sandbox | `05d0027` | pass | [dev-data-ubuntu2604 sandbox image: build, sandbox smoke, release trivy gate](runs/2026-11-11_091500Z_sandbox_05d0027/RUN.md) |
| 2026-11-11 09:12:09 | gateway | `8a3a8e0` | pass | [Go gateway: unit tests with the race detector](runs/2026-11-11_091209Z_gateway_8a3a8e0/RUN.md) |
| 2026-11-11 09:12:08 | history-test | `8a3a8e0` | pass | [Unit tests of the HistoryTest recorder](runs/2026-11-11_091208Z_history-test_8a3a8e0/RUN.md) |
| 2026-11-11 09:12:08 | gateway | `8a3a8e0` | pass | [Go gateway: go vet (static checks)](runs/2026-11-11_091208Z_gateway_8a3a8e0/RUN.md) |
| 2026-11-11 09:12:08 | autopilot | `8a3a8e0` | pass | [Autopilot eval tasks are sound (fail as shipped, pass with the reference fix)](runs/2026-11-11_091208Z_autopilot_8a3a8e0/RUN.md) |
| 2026-11-11 09:03:00 | sandbox | `f932a67` | pass | [dev-systems-ubi9 sandbox image: build, sandbox smoke, release trivy gate](runs/2026-11-11_090300Z_sandbox_f932a67/RUN.md) |
| 2026-11-11 08:55:00 | autopilot | `be60b4a` | partial | [Autopilot eval round 2 on the PC: five tasks, qwen2.5-coder:7b (be60b4a)](runs/2026-11-11_085500Z_autopilot_be60b4a/RUN.md) |
| 2026-11-11 08:44:02 | ollama | `c99bead` | pass | [Diagnosis: is qwen2.5:14b kept loaded in the bundled Ollama under 16 GB](runs/2026-11-11_084402Z_ollama_c99bead/RUN.md) |
| 2026-11-11 06:07:04 | autopilot | `c27a02c` | partial | [Autopilot eval baseline on the PC: five tasks, qwen2.5-coder:7b (c27a02c)](runs/2026-11-11_060704Z_autopilot_c27a02c/RUN.md) |
| 2026-11-11 05:47:26 | ollama | `c99bead` | partial | [Bundled Docker Ollama stack, 16 GB limit, preload image and guard deny](runs/2026-11-11_054726Z_ollama_c99bead/RUN.md) |
| 2026-11-11 05:30:18 | toolkits | `d195067` | pass | [Tool-calling scorecard, plain vs --assist (3b, llama3.2 1b, coder 7b)](runs/2026-11-11_053018Z_toolkits_d195067/RUN.md) |
| 2026-11-11 05:26:07 | ollama | `3db09fa` | pass | [Model picker detects the AMD GPUs on Windows](runs/2026-11-11_052607Z_ollama_3db09fa/RUN.md) |
| 2026-11-11 05:10:06 | toolkits | `c8e09f0` | pass | [Tool-calling scorecard on qwen2.5 3b, coder 7b and 14b](runs/2026-11-11_051006Z_toolkits_c8e09f0/RUN.md) |
| 2026-11-11 05:01:06 | ollama | `b3443f7` | pass | [Host Ollama behind the ollama-guard proxy (PR #237)](runs/2026-11-11_050106Z_ollama_b3443f7/RUN.md) |
| 2026-11-11 04:54:57 | ollama | `4966571` | partial | [Bundled Docker Ollama stack with model pull job and preload image (first try)](runs/2026-11-11_045457Z_ollama_4966571/RUN.md) |
| 2026-11-11 04:49:45 | sandbox | `a017d54` | partial | [Toolkit e2e on three sandbox OS images (debian12, ubi9, ubuntu2604)](runs/2026-11-11_044945Z_sandbox_a017d54/RUN.md) |
| 2026-11-10 20:50:48 | autopilot | `6b51a91` | partial | [Autopilot end to end on the PC, 3B model (e10 on 6b51a91): report only](runs/2026-11-10_205048Z_autopilot_6b51a91/RUN.md) |
| 2026-11-10 11:52:29 | autopilot | `fdca8cb` | pass | [Autopilot end to end on the PC, real model (e9 on fdca8cb): report only](runs/2026-11-10_115229Z_autopilot_fdca8cb/RUN.md) |
| 2026-11-10 11:25:54 | autopilot | `62b8d4f` | pass | [Autopilot and Auto Improve end to end on the PC, real model (e9, 62b8d4f)](runs/2026-11-10_112554Z_autopilot_62b8d4f/RUN.md) |
| 2026-11-10 10:37:20 | sandbox | `8d827b1` | partial | [Toolkit e2e on three sandbox OS images, first try](runs/2026-11-10_103720Z_sandbox_8d827b1/RUN.md) |
| 2026-11-10 09:27:49 | security-scan | `96d8bf9` | pass | [Legacy bridge image rebuilt without cache and rescanned (PR #192)](runs/2026-11-10_092749Z_security-scan_96d8bf9/RUN.md) |
| 2026-11-10 08:34:15 | toolkits | `96d8bf9` | pass | [Toolkits e2e with qwen2.5:14b, agent run and approval, govulncheck](runs/2026-11-10_083415Z_toolkits_96d8bf9/RUN.md) |
| 2026-11-10 07:34:16 | toolkits | `1021254` | fail | [Toolkits e2e with real models, two compose projects in parallel](runs/2026-11-10_073416Z_toolkits_1021254/RUN.md) |
| 2026-11-10 03:25:34 | release | `95183f5` | partial | [PC batch pass 3: Windows Go tests, govulncheck, sandbox smoke, docker-p2p, negative, web builds](runs/2026-11-10_032534Z_release_95183f5/RUN.md) |
| 2026-11-10 02:38:33 | security-scan | `96d8bf9` | invalid | [Legacy bridge image rebuild and trivy rescan, attempt 1 (invalid)](runs/2026-11-10_023833Z_security-scan_96d8bf9/RUN.md) |
| 2026-11-10 01:12:32 | sandbox | `a9672a3` | pass | [Dev sandbox images ship npm 11.21.2 (PR #164)](runs/2026-11-10_011232Z_sandbox_a9672a3/RUN.md) |
| 2026-11-10 00:31:28 | release | `bc04073` | partial | [PC batch pass 2: unit, Windows Go tests, docker-p2p, negative, restart, federation, Ubuntu sandbox](runs/2026-11-10_003128Z_release_bc04073/RUN.md) |
<!-- index:end -->
