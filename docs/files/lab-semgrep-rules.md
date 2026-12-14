# Lab semgrep rule pack (`deploy/lab/semgrep-rules/`)

## What it is

The offline security lab's own Semgrep rules (ADR-063). Semgrep in the lab runs only on local rules: `--config auto`
logs in to the Semgrep Registry, which a lab with no network cannot reach (verified 2026-12-12 under `unshare -rn`:
exit 2, a proxy error to semgrep.dev), and the Semgrep-maintained Registry rules are licensed for internal business use
only (Semgrep Rules License v1.0), so they may not be bundled into images the project distributes. These rules are the
project's own work, Apache-2.0 like the repository.

- **Location:** `deploy/lab/semgrep-rules/p2p-lab.yml` (one file today; every `*.yml` in the folder is loaded).
- **Shipped:** copied into the toolbox image at `/opt/p2p-lab/semgrep-rules/`
  (`deploy/Dockerfile.sandbox.lab-toolbox-debian13`).
- **Read by:** `semgrep`, started by `p2plab` with `--config {semgrep_rules}` (catalogue entry `semgrep`). The folder
  comes from `P2P_LAB_SEMGREP_RULES` (absolute, clean path) or the default `/opt/p2p-lab/semgrep-rules`; if it is
  missing, semgrep is skipped with the reason "offline data set semgrep-rules is not present".
- **Tested by:** `TestRealToolsOffline` in `P2P-AI-Nodes/Go/internal/lab/catalog_test.go` with the fixtures in
  `internal/lab/testdata/semgrep/` (`bad.*` must match, `good.*` must not), and by `scripts/offline_lab_e2e.py`.

## Format

Standard Semgrep rule YAML. Every rule has a stable id `p2p-lab.<language>.<name>`, a severity (`ERROR` or `WARNING`),
a message that names the risk and the safer alternative, and `metadata.cwe` in the `CWE-n: title` form (the lab's
SARIF reader takes the CWE from it) plus `metadata.owasp`.

## Entries

All 14 rules were added on 2026-12-12 by the tool-integrations thread, for Pheonix's offline pentest catalogue request,
to give the lab AST-aware versions of the weaknesses its built-in line rules look for (fewer false positives).

| Rule id | Language | Finds | CWE / OWASP 2021 | Why it is there |
|---|---|---|---|---|
| `p2p-lab.python.subprocess-shell-true` | Python | `subprocess.*(..., shell=True, ...)` | CWE-78 / A03 | shell injection through a command string |
| `p2p-lab.python.os-system` | Python | `os.system(x)`, `os.popen(x)` | CWE-78 / A03 | same, older API |
| `p2p-lab.python.eval-exec` | Python | `eval`/`exec` of a non-literal | CWE-95 / A03 | code injection |
| `p2p-lab.python.yaml-unsafe-load` | Python | `yaml.load` without a safe loader | CWE-502 / A08 | object construction from YAML |
| `p2p-lab.python.pickle-load` | Python | `pickle.load`/`loads` | CWE-502 / A08 | code execution on unpickling |
| `p2p-lab.python.sql-format` | Python | SQL built with `%`, `.format`, f-strings or `+` passed to `execute` | CWE-89 / A03 | SQL injection |
| `p2p-lab.python.requests-verify-false` | Python | `requests.*(..., verify=False)` | CWE-295 / A02 | TLS verification off |
| `p2p-lab.js.eval` | JavaScript, TypeScript | `eval`, `new Function` of a non-literal | CWE-95 / A03 | code injection |
| `p2p-lab.js.child-process-exec` | JavaScript, TypeScript | `child_process` `exec`/`execSync` | CWE-78 / A03 | shell injection |
| `p2p-lab.js.innerhtml` | JavaScript, TypeScript | assignment to `innerHTML`/`outerHTML` of a non-literal | CWE-79 / A03 | DOM XSS |
| `p2p-lab.js.tls-reject-unauthorized-false` | JavaScript, TypeScript | `rejectUnauthorized: false` | CWE-295 / A02 | TLS verification off |
| `p2p-lab.go.exec-shell` | Go | `exec.Command("sh"/"bash", "-c", ...)` | CWE-78 / A03 | shell injection |
| `p2p-lab.go.sql-sprintf` | Go | `Query`/`Exec`/`Prepare` (and `Context` forms) of a `fmt.Sprintf` or concatenated string | CWE-89 / A03 | SQL injection |
| `p2p-lab.go.insecure-skip-verify` | Go | `InsecureSkipVerify: true` | CWE-295 / A02 | TLS verification off |

Verified 2026-12-12 with semgrep 1.189.0, offline (`--metrics off`, no network namespace): every line in `bad.py`,
`bad.js`, `bad.go` matched, nothing in `good.*` did (12 findings on the fixture).

## Changing it safely

1. Add or change a rule; keep it precise (a rule that fires on safe code trains people to ignore the report).
2. Add a positive line to the matching `bad.*` fixture and a safe look-alike to `good.*`.
3. Run `go test ./internal/lab/ -run TestRealToolsOffline -v` with semgrep on PATH (or `P2P_LAB_TEST_SEMGREP=<path>`).
4. Add the rule to the table above (why, who, date) and to `docs/CHANGELOG.md`. Pheonix approves the PR.
5. Never copy rules from the Semgrep Registry or other rule packs whose licence forbids redistribution; write them.

An operator can mount their own rules instead (`P2P_LAB_SEMGREP_RULES=/path`), for example the Registry rules they
are licensed to use internally; those are then their own responsibility.

## Risks of misconfiguring it

- A rule that is too broad floods the report and hides real findings; one that is too narrow gives false comfort.
  The report's tool plan always says semgrep ran with this pack, not that the code is safe.
- Semgrep rules can only match code; they never run it. A malformed rule makes semgrep report an error, which the lab
  shows as a tool error (it is never read as "no findings").
