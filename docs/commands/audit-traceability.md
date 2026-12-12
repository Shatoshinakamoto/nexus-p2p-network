# `scripts/audit_traceability.py` - per-row audit of the requirements traceability matrix

**Purpose.** [REQUIREMENTS_TRACEABILITY.md](../REQUIREMENTS_TRACEABILITY.md) cites source files, tests, docs and HistoryTest runs as evidence. This script checks, for every `R-` row, that each cited reference still exists, and writes a report of the broken ones ([audits/traceability-audit-2026-12-12.md](../audits/traceability-audit-2026-12-12.md), generated, do not edit). PRC-E-25.

**Test references (PRC-H-07).** A test cited as `` `path::TestName` `` must exist in that file (kind `test-name`); a cited `HistoryTest/runs/<id>` must have a manifest verdict of pass or partial (fail and invalid are flagged). Local CI (PRC-H-08): the `scripts` check in `scripts/local-ci.json` runs `--check`, so a broken reference fails it.

**Synopsis.** `python3 -I scripts/audit_traceability.py [--root DIR] [--matrix FILE] [--out FILE] [--check]`

**Privileges.** Ordinary user; reads files only (no network, no subprocess). Python 3.9+, standard library only (no dependency to CVE-check).

| Option | Type, default | What it does |
|---|---|---|
| `--root` | folder, the repo | Repository root. Every cited path must resolve inside it (CWE-22). |
| `--matrix` | file, `docs/REQUIREMENTS_TRACEABILITY.md` | The matrix to audit (max 5 MiB). |
| `--out` | file, stdout | Write the markdown report here; must be inside `--root` (exit 2 otherwise). |
| `--check` | flag | Exit 1 when anything is broken (default exit 0). |

**What is checked.** Markdown links (resolved from the matrix folder); backtick paths (repo root, `docs/`, or a path suffix of any repo file, so `lib/auth.ts` and `server.go:113` work; a `:LINE` past the end of the file is reported); `Test...`, `test_...` and `Name()` identifiers (must appear in a source file); `HistoryTest/runs/<id>` folders (must exist; the manifest verdict must be `pass` or `partial`). Globs, URLs, flags and placeholders are skipped. A reference in a sentence that calls it removed, deleted, legacy or frozen is history, not broken.

**What is not checked.** It does not run any test, and an existing reference is not proof that the status in the row is right. Rows with no checkable reference are listed at the end of the report (follow-up PRC-H-07).

**Exit codes.** 0 ok; 1 broken references with `--check`; 2 usage or input error.

**Examples.**
```
python3 -I scripts/audit_traceability.py --out docs/audits/traceability-audit-2026-12-12.md
python3 -I scripts/audit_traceability.py --check          # report to stdout, fail on broken references
```

**Tests.** `python3 -I scripts/test_audit_traceability.py` (11 tests: good and missing references, line past EOF, suffix match, removed history, HistoryTest verdicts, path escape, non-references, CLI exit codes).

**Result 2026-12-12.** 54 rows, 101 references: the first run found 8 references to removed code (Python and Rust gateway files and tests, ADR-031); the matrix now marks them as removed history (audit-log pass 4). Second run: 0 broken.
