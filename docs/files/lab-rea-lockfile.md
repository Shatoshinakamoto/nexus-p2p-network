# REA lock for the lab toolbox image (`deploy/lab/rea/`)

## What it is

Two files that pin REA (`rea-agents`, [morluto/rea](https://github.com/morluto/rea), MIT) for the offline lab toolbox
image (`deploy/Dockerfile.sandbox.lab-toolbox-debian13`):

| File | Format | What it holds |
|---|---|---|
| `deploy/lab/rea/package.json` | npm manifest (JSON) | one dependency, `"rea-agents": "7.1.0"` (exact), `private: true`, licence Apache-2.0 for the wrapper itself |
| `deploy/lab/rea/package-lock.json` | npm lockfile v3 (JSON) | every package with its version and, for registry packages, a `sha512` integrity hash |

- **Read by:** the toolbox Dockerfile's `reatools` stage (`npm ci --ignore-scripts --omit=dev --omit=optional`), and
  `scripts/licence_review.py` (component `sandbox-lab-rea`).
- **Why it exists:** batch B5 part 2 of the tool-integrations plan (Pheonix's request of 2026-12-12 to integrate the
  triaged tools; REA was triaged as "integrate the release audit as a separate program"). Added 2026-12-12 by the
  tool-integrations thread, PR 725.
- **What runs from it:** only `rea audit-release-exposure <target> --json` (catalogue id `rea`), in the lab's binary
  phase, with the `node-offline` environment (no update check). REA's capture, agent, MCP and instrumentation
  features are never started.

## How the hashes cover everything

`rea-agents` ships 44 direct dependencies (160 packages with their own dependencies) inside its own tarball
(`bundleDependencies`); the lockfile marks them `inBundle: true`. npm does not download them separately, so what
protects them is the `sha512` of the `rea-agents` tarball (their own recorded hashes are informational). `npm ci`
refuses to install if a downloaded tarball's hash differs from the lock (CWE-494, SLSA).

`--omit=optional` leaves out 61 optional packages (REA's optional `frida` instrumentation tree with its prebuilt
native download, and platform add-ons of `@lydell/node-pty` and `@napi-rs/lzma`). The release audit gives the same
result without them (checked 2026-12-12 on a fixture with a source map and an ELF binary). 132 packages are installed.

## Dependency and advisory status (checked 2026-12-12)

| Version | npm audit (`--omit=dev --omit=optional`) | Decision |
|---|---|---|
| 7.0.0 | 2 critical: bundled cross-spawn 7.0.x (GHSA-ghv9-86vm-4v8m, GHSA-m6qr-m48x-3xhh, GHSA-w3gc-668g-rf8f; Windows command and argument injection), plus moderate minimatch via frida | rejected |
| 7.1.0 | 0 (cross-spawn 7.1.2). With optional packages: 3 moderate, all minimatch GHSA-g3hv-75wg-m249 and GHSA-c859-jr93-m5j4 inside the optional frida tree, which is not installed | **used** |

OSV.dev: no advisory for `rea-agents@7.1.0` or the bundled `openpgp@6.3.3` (2026-12-12). Node engine requirement:
`^22.23.4 || ^24.22.1 || >=26.12.1`; the image's Node is 22.23.5.

Licences of the 132 installed packages (licence review, 2026-12-12): 130 allowed, `openpgp` LGPL-3.0-or-later
(conditional: used unmodified as a library inside REA), and `commander` 2.0.0 accepted as MIT from its Readme
([licence-policy.md](licence-policy.md)).

## Changing it safely

1. Edit the version in `package.json` (exact version only, never a range).
2. Regenerate the lock: `cd deploy/lab/rea && npm install --package-lock-only --ignore-scripts --no-audit`.
3. Check it like the image installs it:
   ```sh
   d=$(mktemp -d); cp deploy/lab/rea/package*.json "$d"/; cd "$d"
   npm ci --ignore-scripts --omit=dev --omit=optional && npm audit --omit=dev --omit=optional
   NO_UPDATE_NOTIFIER=1 CI=1 node node_modules/rea-agents/scripts/rea.mjs --version
   ```
4. Run `go test ./internal/lab/ -run 'REA|TestRealB5ToolsOffline'` with that `rea` on `PATH` (the output format must
   still parse), then `python3 scripts/licence_review.py` and commit the regenerated `docs/files/dependency-licences.md`.
5. Record the runs in `HistoryTest/`, update this page, `deploy/lab/NOTICE.md`, the catalogue's `source` field,
   `docs/CHANGELOG.md` and `docs/SECURITY-LOG.md`. Pheonix approves the PR.

## Risks of misconfiguring it

- **Installing with scripts** (`npm ci` without `--ignore-scripts`) would run install hooks of 100+ packages at build
  time, including frida's native download (CWE-829). Keep the flag.
- **Installing optional packages** ships the frida tree and its minimatch advisories, and changes the licence picture.
  Keep `--omit=optional`, and keep `sandbox-lab-rea` in `NPM_OMIT_OPTIONAL` only while the image uses it.
- **A version range** in `package.json` would let `npm install` pick a different REA than the one reviewed.
- **Running other REA commands** in the lab (they start capture, agents or instrumentation) is outside what this was
  reviewed for; the catalogue's argv is the only place that decides what runs.
