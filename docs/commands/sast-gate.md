# `scripts/sast_gate.py` - SAST gate (Bandit, gosec, Semgrep)

## Purpose

Static analysis of the project's own code, as NIST SP 800-218 PW.7.2 and SP 800-53 SA-11(1) ask. The CI job `sast`
(`.github/workflows/ci-cd.yml`) runs three scanners, and this script decides: a **high-severity finding that the
reviewed baseline does not accept fails the job**, and so does a **report of a scan that did not read all of the code**.
Lower severities are reported only, in the uploaded `sast-reports` artifact. The baseline file is described in
[files/sast-baseline.md](../files/sast-baseline.md).

```
python3 scripts/sast_gate.py check    [--bandit FILE] [--gosec FILE]... [--semgrep FILE] [--baseline FILE] [--root DIR] [--out FILE]
python3 scripts/sast_gate.py baseline [same report options] --reason TEXT --by TEXT --date YYYY-MM-DD
```

**Privileges.** An ordinary user; it only reads files. No network.

## How it works

| Scanner | Version (CI) | What it covers | Counted as high severity |
|---|---|---|---|
| Bandit | 1.9.4 | Python: nodes, gateways, NodeBridge, conformance runner, `scripts/`, `deploy/` (tests excluded) | `issue_severity` HIGH with confidence MEDIUM or HIGH |
| gosec | v2.31.0 | The three Go modules (`P2P-AI-Gateways/Go`, `P2P-AI-Nodes/Go`, `P2P-AI-Clients/Go`), each as built for Linux, for Windows and for macOS: nine reports | `severity` HIGH with confidence MEDIUM or HIGH |
| Semgrep | 1.184.0, rules `p/default` | All languages (tests, `HistoryTest`, `node_modules` excluded) | `severity` ERROR, and every place it could not check (`not-checked:...`, below) |

Each high finding gets a fingerprint: tool, rule, file and the SHA-256 of the flagged source line with spaces trimmed.
Line numbers are left out, so code moving in the file keeps the fingerprint; editing the flagged line makes it new and
it needs a fresh review. `check` prints every new finding and every baseline entry no longer found (fixed or moved).

gosec reads the files of one target system per run. Until 2026-12-22 CI ran it for Linux only, so nobody saw what it finds in
files that are built only for Windows; now `GOSEC_MODULES` and `GOSEC_SYSTEMS` in the job name every module and system. The
job writes one report for each pair, and the gate gets all of them by name, so a pair without a report stops it. Most files
are in all three reports; the same rule at the same line counts once.

### A scan must be complete

"No finding" means nothing when the scanner skipped the code. Until 2026-12-22 the gate did not look at that, and gosec
had left out the rules that need type information on the gateway's largest package without the job turning red. So `check`
and `baseline` stop with exit code 2, before they compare anything, when:

| Report | What stops the gate |
|---|---|
| any | It is missing, is not valid JSON, lacks one of the parts below, says that no file was read, or names a file that is not in this repository (a report from another folder or commit). |
| gosec | `Golang errors` is not empty: a file or package was not loaded with its types. `Golang errors`, `Stats` and `Issues` must be there. |
| Bandit | `errors` is not empty. `errors`, `metrics` with its totals, and `results` must be there. |
| Semgrep | An entry in `errors` of another level than `warn`. `errors`, `paths.scanned` and `results` must be there. |

Semgrep reports smaller gaps as warnings. They do not stop the gate by themselves, but none is dropped silently:

* **`not-checked:<kind>`**, with the rule id behind it when only one rule is concerned: Semgrep could not read a file, or a
  rule failed on it. This counts as a high finding. Read the place by hand and accept it in the baseline with what you
  found and what checks the file instead. The fingerprint is that of the whole file (line 0), so the entry stays valid while
  the file changes; the reason must say when to read it again.
* **`note: ...`**: `PartialParsing`, a few characters that Semgrep's parser skipped in a file it otherwise read. Printed,
  not counted.

**Why v2.31.0 is the minimum for gosec.** Older versions hand the files of a package to the Go tools as one list of
absolute paths. The Go tools split a list above 16,383 characters into parts, and each part then fails to load, because it
refers to code in the others. `P2P-AI-Gateways/Go/internal/gateway` was over that limit in CI. The next largest package,
`P2P-AI-Nodes/Go/internal/node`, had 9,084 characters. Since v2.31.0 gosec loads the folder as one unit, and the length no
longer matters.

## Options

| Option | Type, default | What it does |
|---|---|---|
| `check` / `baseline` | command | `check` compares; `baseline` prints new findings as baseline entries with the given reason (it writes nothing). |
| `--bandit` | file | Bandit JSON report (`bandit -f json`). |
| `--gosec` | file, repeatable | gosec JSON report, one per module (and per target OS). Run gosec **without `-quiet`**: with it, a module without findings gets no report, and a missing report stops the gate. |
| `--semgrep` | file | Semgrep JSON report. |
| `--baseline` | file, `.sast-baseline.json` | The reviewed baseline. |
| `--root` | folder, the repository | Paths in reports are made relative to it. A finding outside it stops the gate, and nothing outside it is read (CWE-22). |
| `--out` | file | Comparison as JSON (`found`, `new`, `gone`). |
| `--reason`, `--by`, `--date` | text | For `baseline`: the review reason, who reviewed (a task or thread, never a person's name), the date. All required. |

**Exit codes.** 0 no new high finding; 1 new high findings; 2 bad usage, an unreadable report, a scan that did not read
all of the code, or a baseline entry without `reason`, `reviewed_by` or `date`. CI treats 1 and 2 as failures.

## How it is secure

* The gate fails closed: an incomplete, empty, missing or foreign report is an error, never a pass (CWE-636, CWE-754,
  NIST SI-10, SSDF PW.7.2).
* Reports and the baseline are parsed as untrusted data: 64 MiB cap (CWE-400), field types checked (CWE-20), files outside
  the repository never read (CWE-22).
* Only rule ids, paths, line numbers and hashes are printed, never source text or a scanner's own error text, so a secret
  a scanner flags is not repeated in the CI log (CWE-532). Control characters are removed from rule ids (CWE-117).
* Scanner versions are exact (CWE-1357); gosec is checked against sum.golang.org. `TODO(security)`: hash-lock Bandit
  and Semgrep like `deploy/requirements/`.
* A baseline entry cannot be added without a reason and a reviewer (accepted-risk record, NIST CA-5, RA-7).

## Examples

```
# Basic: what CI does, after the scanners wrote their reports to sast-reports/ (one gosec report per module and system).
reports=()
for m in P2P-AI-Gateways P2P-AI-Nodes P2P-AI-Clients; do
  for system in linux windows darwin; do reports+=(--gosec "sast-reports/gosec-$m-$system.json"); done
done
python3 scripts/sast_gate.py check --bandit sast-reports/bandit.json "${reports[@]}" --semgrep sast-reports/semgrep.json

# Common: run the scanners locally (Windows PC: Semgrep through Docker), then the gate.
bandit -r P2P-AI-Nodes/Python scripts deploy -x '*/tests/*,*/test_*.py' -f json -o b.json -q
(cd P2P-AI-Gateways/Go && GOOS=linux gosec -fmt json -out ../../g1.json -exclude-generated ./...)        # no -quiet
(cd P2P-AI-Gateways/Go && GOOS=windows gosec -fmt json -out ../../g1-windows.json -exclude-generated ./...)   # and so on
docker run --rm -v "$PWD:/src:ro" -w /src semgrep/semgrep:1.184.0 semgrep scan --config p/default --metrics off --json -o s.json
python3 scripts/sast_gate.py check --bandit b.json --gosec g1.json --gosec g1-windows.json --semgrep s.json

# Advanced: a new finding was reviewed and accepted; print its entry, then paste it into .sast-baseline.json.
python3 scripts/sast_gate.py baseline --gosec g1.json --reason "fixed argv, no shell" --by "Harden X thread" --date 2026-11-12
```

## Results

| Date | Run | Result |
|---|---|---|
| 2026-11-12 | [2026-11-12_071540Z_security-scan_8a51738](../../HistoryTest/runs/2026-11-12_071540Z_security-scan_8a51738/RUN.md) | First scan. 2 real findings fixed (workspace search followed symlinks, gosec G122; npm through cmd.exe, Bandit B602). The other 58 distinct high findings reviewed and baselined; gate PASS. Self-tests: [2026-11-12_071542Z_security-scan_8a51738](../../HistoryTest/runs/2026-11-12_071542Z_security-scan_8a51738/RUN.md) (7/7). |
| 2026-12-22 | [2026-12-22_170847Z_sast_6726078](../../HistoryTest/runs/2026-12-22_170847Z_sast_6726078/RUN.md) | gosec v2.31.0 on all three Go modules, complete: 143 high findings, 47 of them new to the gate. With Semgrep and Bandit 212 high findings, all reviewed; gate PASS. The report of v2.30.0 for the gateway module is refused with exit code 2. Self-tests 14/14. |
| 2026-12-22 | [2026-12-22_184731Z_sast_be37089](../../HistoryTest/runs/2026-12-22_184731Z_sast_be37089/RUN.md) | gosec for Linux, Windows and macOS on all three Go modules: nine reports, complete. With Semgrep and Bandit 222 high findings, all in the baseline; gate PASS. A missing report, an empty list of systems and a report with unread code each stop the gate. Self-tests 15/15. |

## Limitations

* Rust, C++ and TypeScript are covered only by Semgrep's generic rules. Follow-ups: `cargo clippy -D warnings` with
  security lints, CodeQL for C++ and TypeScript.
* gosec reads what is built for Linux, Windows and macOS on the CI machine's processor type (amd64). A file for another system or
  processor only would be left out without a word; the Go code has none (checked 2026-12-22). Test files are not read
  (gosec leaves them out unless `-tests` is given).
* The gate trusts what a scanner says about its own gaps. A scanner that skips code without a word in its report is not
  noticed; compare the number of files it read (`Stats.files`, `paths.scanned`) when a scanner version changes.
* A `//line` comment decides which file name and line gosec reports. The project's Go code has none (checked 2026-12-22).
  `#nosec` comments hide a finding from the gate; there are four, with the reason next to them or in the file's header.
* A baseline accepts a finding at one line; it does not prove the code safe. Reviews are recorded in the baseline.

## Troubleshooting

| Message | Cause and fix |
|---|---|
| `NEW gosec G... file:line` | Fix it, or review it and add the entry printed by `baseline` with a real reason. |
| `FIXED or moved (remove from the baseline)` | The finding is gone, or its line changed. Remove the entry; if the line only changed, review it again. |
| `an entry lacks ... reason` | Every entry needs `reason`, `reviewed_by` and `date`. |
| `gosec could not read all of the code` with file names | The Go code does not build, a dependency was not downloaded, or gosec is older than v2.31.0. Run `go build ./...` in the module first. |
| `no '...' part as this gate expects it`, `read no file`, `read no line of code` | The scanner stopped early, wrote another format, or ran in the wrong folder. Read the step above the gate in the CI log. |
| `a finding names a file that is not in this repository` | The report belongs to another folder or commit, or `--root` is wrong. Scan again. |
| `...gosec-....json: FileNotFoundError` | gosec wrote no report. Check that it runs without `-quiet`. |
| `NEW semgrep not-checked:...` | Semgrep could not check that file or run that rule on it. Read the place by hand, then add an entry. |
| Many `FIXED or moved` lines for `*_linux.go`, `*_windows.go` or `*_darwin.go` | The report for that system is not among the `--gosec` options. Do not remove the entries; add the run. |
