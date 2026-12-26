# `deploy/desktop-commander/`: the pinned Desktop Commander server

Added 2026-11-14. Read by `deploy/Dockerfile.sandbox.desktop-commander-debian12` (the opt-in runner image) only;
nothing else in the project reads these files. Feature: [desktop-commander-upstream.md](../features/desktop-commander-upstream.md).

| File | What it is |
|---|---|
| `package.json` | the one dependency and the security overrides (below) |
| `package-lock.json` | the whole resolved tree, 542 packages (resolved again on 2026-12-26 as of 2026-12-13), each with its registry URL and `integrity` hash |
| `desktop-commander-call.py` | the fixed MCP client, installed as `/usr/local/bin/desktop-commander` |
| `test_desktop_commander_call.py` | the client's unit tests (not copied into the image) |

The Dockerfile also holds `DC_TOOLS_SHA256`, the digest of the reviewed tool list (25 tools, names and input schemas):
`ae547cc215bc65c292355be625dab7f418a12c22728d7e37e026f6ba7d15a46f` for 0.3.1.

## `package.json` entries

JSON has no comments, so every entry is explained here.

| Entry | Value | Why | Requested by | Added |
|---|---|---|---|---|
| `dependencies."@wonderwhy-er/desktop-commander"` | `0.3.1` | the upstream server; 0.3.2 (2026-11-10) and 0.3.3 (2026-11-12) were under two weeks old and still pin zod 3 | decision card, Pheonix (2026-11-14) | 2026-11-14 |
| `overrides."@wonderwhy-er/desktop-commander".glob` | `14.0.6` (`.`), with `minimatch` `11.0.10` | glob 10 carries GHSA-3g3m-2fjr-6pw4 (moderate) and pulls minimatch 9 with GHSA-g3hv-75wg-m249 (moderate); first set 2026-11-14 to 14.0.3 / 11.0.3; raised 2026-12-05 because glob <=14.0.5 (GHSA-qxr8-q827-836c, GHSA-c6wh-w8c3-cv3g, moderate) and minimatch 7.4.0-11.0.7 (GHSA-cf2h-pxjq-68xw, GHSA-c859-jr93-m5j4, GHSA-hqmv-qgp3-jx75, high) were published since | this thread; security audit 2026-12-05 (AUD-P2P-02) | 2026-11-14, raised 2026-12-05 |
| `overrides.exceljs.uuid` | `11.1.1` | exceljs pulls uuid 8 with GHSA-w5hq-g745-h8pq (moderate) | this thread | 2026-11-14 |
| `overrides.exceljs.unzipper` | `0.12.5` | exceljs 4.4.0 asks for unzipper `^0.10.11`, which pulls `binary` 0.3.0 and then `buffers` 0.1.1, a package with no licence in its tarball or metadata (licence review: no grant). unzipper 0.11.6 (MIT) no longer depends on `binary`, `buffers` or `chainsaw`; the lockfile lost 84 packages (only removals plus the unzipper bump). Raised to 0.12.5 for GHSA-2756-j7rr-9464 (high). Checked at run time: exceljs read a workbook with 2,000 rows, at once and as a stream | PRC-G-11; roadmap audit | 2026-12-12, raised 2026-12-26 |
| `overrides.hono` | `4.13.26` | five moderate hono advisories (routing and middleware bypasses) fixed in 4.13.16; raised for GHSA-fchq-xxfc-3c5m; the MCP SDK's HTTP transport is not used (stdio, no network), the fix is taken anyway | this thread; roadmap audit | 2026-11-14, raised 2026-12-26 |
| `overrides."@hono/node-server"` | `2.1.6` | GHSA-qv5m-9pm6-hqp3 and GHSA-jpvv-r467-5p4w (moderate), fixed in 2.1.6 | this thread | 2026-11-14 |
| `overrides.cross-spawn` | `7.1.2` | cross-spawn 7.0.0-7.1.0: GHSA-ghv9-86vm-4v8m, GHSA-m6qr-m48x-3xhh, GHSA-w3gc-668g-rf8f (npm audit: critical; command and argument injection on Windows only, so not reachable in the Debian image, fixed anyway) | security audit 2026-12-05 (AUD-P2P-02) | 2026-12-05 |
| `overrides.semver` | `7.8.6` | GHSA-rfgr-cjwv-66j6 in the version that the tree picked before | roadmap audit | 2026-12-26 |
| `overrides.ws` | `8.23.1` | ws 8.0.0-8.22.2: GHSA-37g9-w4hg-h9qr (high, memory exhaustion via unbounded automatic pong replies) | security audit 2026-12-05 (AUD-P2P-02) | 2026-12-05 |

Not overridden: `zod` (GHSA-mrhx-c7xc-m3w5, high). zod 4 is the only fixed line and it empties every input schema of
the server (checked 2026-11-14). Accepted risk with compensating controls, see the feature page and the security log.
The older `glob` copies of AUD-P2P-03 (2026-12-05): the one under `rimraf` is gone since 2026-12-26. Two copies of glob 7.2.3
are left under `archiver-utils` and `zip-stream`. `npm audit` no longer reports them (2026-12-26), and they are used as a
library for exceljs's zip writing, not as the glob command line; see
[security/audit-2026-12-05.md](../security/audit-2026-12-05.md).

## How to change it

1. Change `package.json`, then resolve the tree again as of a date at least a few days back (security fixes may be
   newer, as hono's were):
   `npm install --package-lock-only --ignore-scripts --before=<date>` in `deploy/desktop-commander`.
2. Check it: `npm audit --package-lock-only`, the packages with `hasInstallScript`, entries without `integrity`, and
   the publish dates (the scan of [2026-11-14_124520Z_desktop-commander-deps_a708aea](../../HistoryTest/runs/2026-11-14_124520Z_desktop-commander-deps_a708aea/RUN.md)
   has the script).
3. Install it once (`npm ci --ignore-scripts`), print the tool list digest with `desktop-commander-call.py
   --print-digest` (with the paths at the top of the file pointed at the install), review what changed in the tool list,
   and move `DC_TOOLS_SHA256` in the Dockerfile.
4. Run `scripts/desktop_commander_stack_e2e.py` and archive the runs; update this page with the reason and date.

A reviewer who owns the sandbox images approves the change. Risks of getting it wrong: an unreviewed tool list (the
digest check is what stops it), a tarball without a hash, or an install script that runs at build.
