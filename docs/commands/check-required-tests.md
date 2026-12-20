# `scripts/check_required_tests.py` - fail a run when a required test was skipped, missing or failed

**Purpose.** A run that "passes" because a required test was skipped or never found is a false green. This gate reads test reports and a list of required tests and exits 1 unless each required test is present and passing. It can also check [HistoryTest](../../HistoryTest/README.md) run folders. Since 2026-12-14 (PRC-H-01) it is wired into the maintainer's local runners: `scripts/test-all.sh` and `scripts/test-all.ps1` capture a report from each Go and Python run they make and pass them to the gate before the run is declared complete, so an unexpected skip fails the local run today. GitHub gating stays PRC-A-25 (not done). This page covers the script, the list and its tests.

**Synopsis.** `python3 -I scripts/check_required_tests.py --required FILE [--report FILE ...] [--history-run DIR ...] [--allow-history-skips] [--platform linux|windows|macos] [--elevated auto|yes|no]`

**Privileges.** Ordinary user; reads files only (no network, no subprocess). Python 3.9+, standard library only (no dependency to CVE-check).

| Option | Type, default | What it does |
|---|---|---|
| `--required` | file, required | One test id per line; `#` starts a comment; `*` and `?` match like `fnmatch`. An empty list is an error (exit 2), never a pass. A pattern that matches nothing is reported as `NOT FOUND`. |
| `--report` | file, repeatable | A report in any supported format (below). Results of all reports are merged; if a name appears twice the worst status wins (fail > skip > pass), so a retry cannot hide a failure. |
| `--history-run` | folder, repeatable | A `HistoryTest/runs/<id>` folder: `manifest.json` `run.verdict` must be `pass`, `run.failed` 0, and `run.skipped` 0 unless `--allow-history-skips`. |
| `--allow-history-skips` | flag | Accept skipped tests in `--history-run` folders (the required-list check still fails on skips). |
| `--platform` | `linux`, `windows` or `macos`; default: the OS the script runs on | Which platform-tagged lines of `--required` apply. A line `[windows] <id>` names a test that only exists on Windows (`//go:build windows` file, `skipif(os.name != "nt")`): it is required when the platform is `windows` and ignored otherwise. An unknown or malformed tag, or a list with no pattern left for the platform, is exit 2 (fails closed, CWE-754). Added 2026-12-19: the Linux run of `scripts/test-all.sh` reported 46 Windows-only ids as `NOT FOUND`. |
| `--elevated` | `auto` (default), `yes` or `no` | Whether the tests ran from an elevated Windows account. Only `[windows-unelevated] <id>` lines depend on it: such a test only proves its point from a standard account (an elevated token bypasses the protection it checks, so it skips there by design). It is required on Windows when the run is unelevated (the owner's PC batch) and not when elevated (GitHub's hosted Windows runners are administrators). `auto` asks Windows (`IsUserAnAdmin`); a failed check counts as unelevated, so the requirement stays (fails closed, CWE-754). `yes` on an unelevated run would drop those requirements, so don't pass it by hand. Added 2026-12-20 for `TestJobCannotEndAProtectedRunner`. |

**Report formats** (detected from content): p2p.py `--report` JSON (`checks[]` of `{name, ok}`, see [p2p-test-report](p2p-test-report.md)); `go test -json` (id is `<package>.<Test>`); JUnit XML (id is `<classname>.<name>`; pytest `--junitxml`, ctest `--output-junit`, vitest); generic JSON `{"tests":[{"name","status"}]}` with status `pass|fail|skip`. Any unrecognised status word counts as a failure.

**Exit codes.** 0 gate passed. 1 gate failed (lines `NOT FOUND:`, `SKIPPED:`, `FAILED:` or a bad HistoryTest verdict, then `GATE FAILED: n problem(s)`). 2 usage or input error: unreadable, oversized (> 20 MiB), malformed or empty input, XML with DOCTYPE or ENTITY. Unreadable input fails closed.

**Security.** CWE-754 (missing or skipped counts as failure), CWE-611 (no XML entity expansion), CWE-400 (size cap), CWE-20 (shape checks). NIST SI-10, SA-11.

**Examples.**
```
python3 -I scripts/check_required_tests.py --required required-tests.txt --report go-test.json --report junit.xml
python3 -I scripts/check_required_tests.py --required required-tests.txt --history-run HistoryTest/runs/<run-id>
```

**Tests.** `python3 -I scripts/test_check_required_tests.py` (24 tests). Archived: [2026-12-12_135512Z_skip-gate_9654735](../../HistoryTest/runs/2026-12-12_135512Z_skip-gate_9654735/RUN.md).

**The required list.** `scripts/required-tests.txt` holds 1102 ids: 845 Go ids as the full import path (`github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/lab.TestScratchDirOutsideTarget`) and 257 Python ids as `<module>.<function>` (`tests.test_activity.test_limit_parse_rejects_odd_input`). It is generated from real reports, excludes fuzz `/seed` entries (not stable ids) and skip-only tests, and must be regenerated when a test is renamed or removed. Run the gate on clean reports to check it passes, then on a report with one required test skipped, renamed or removed to check it fails (exit 1); an empty list must exit 2.

**Limits.** The tool trusts the report: it cannot tell a real pass from a report that was edited. The required list must be kept in step with the tests by hand.
