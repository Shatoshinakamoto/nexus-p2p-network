# `scripts/network_status.py`: network status report

**Purpose.** Makes the [network status report](../features/network-status-report.md) of a release from a plain-text sheet
(OMS-N4). Numbers and page cannot disagree, and the same input always gives the same bytes.

**Synopsis.**

```
python3 -I scripts/network_status.py sheet --since DAY --until DAY [--status FILE] [--out FILE]
python3 -I scripts/network_status.py render --sheet-bin PATH --now DAY
python3 -I scripts/network_status.py check [--sheet-bin PATH]
```

**Privileges.** None. No network. `render` and `check --sheet-bin` start the one program you name.

## Options

| Option | Type, default | What it does |
|---|---|---|
| `--since`, `--until` | `YYYY-MM-DD`, required | First and last day, both included, at most 120 days. Choose finished days, or later runs change the counts |
| `--status` | file, none | A saved `GET /v1/status` answer. Only cluster names and node counts are taken. The answer needs a key to fetch: don't commit the file |
| `--out` | file, `docs/sheets/network-status.nxs` | Where the sheet goes |
| `--sheet-bin` | absolute path | The `nexus-sheet` program of nexus-engine (`cargo build --release -p nexus-sheet`). SECURITY: it is run with your rights, so name only one you built or trust |
| `--now` | `YYYY-MM-DD`, required | The date printed on the page. There is no default, so a rerun gives the same page |

`check` says whether the committed sheet still matches `HistoryTest/INDEX.csv`, and with `--sheet-bin` whether the page
matches the sheet. It is not part of CI: a run that is archived late or marked invalid later changes old days rightly.

Environment variables: none. Exit codes: `0` fine, `1` a difference or a refusal by `nexus-sheet`, `2` bad arguments or
input. Output: files only; problems go to stderr.

## Files

| File | What it is |
|---|---|
| `docs/sheets/network-status.nxs` | The numbers, written by `sheet`. Not edited by hand |
| `docs/sheets/network-status.md.in` | The text of the page, with places for calculated values. Edited by hand |
| `docs/features/network-status-report.md` | The page, written by `render` |

## Examples

```sh
# Basic: the last release week.
python3 -I scripts/network_status.py sheet --since 2026-12-19 --until 2026-12-25
python3 -I scripts/network_status.py render --sheet-bin /path/to/nexus-sheet --now 2026-12-26

# With the nodes of a gateway (the key stays in the environment).
curl -s -H "Authorization: Bearer $GATEWAY_ADMIN_KEY" http://127.0.0.1:8080/v1/status > /tmp/status.json
python3 -I scripts/network_status.py sheet --since 2026-12-19 --until 2026-12-25 --status /tmp/status.json

# Is the committed report current?
python3 -I scripts/network_status.py check --sheet-bin /path/to/nexus-sheet
```

## Security

Text from the test index and the status answer enters a cell only if it matches a list of plain characters, so it can't
become a formula (CWE-94, CWE-1236; NIST SI-10). Node names, addresses and keys are never copied (CWE-200). The renderer
gets an argument list, an empty environment and 60 seconds (CWE-78, CWE-400). Files are replaced in one step (CWE-367).

Tests: `python3 -I scripts/test_network_status.py` (11 tests, in CI). Evidence: [`2026-12-26_143459Z_gateway_1251931`](../../HistoryTest/runs/2026-12-26_143459Z_gateway_1251931/RUN.md).
