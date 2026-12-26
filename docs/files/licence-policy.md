# Licence policy for third-party dependencies

## What this is
The rule set `scripts/licence_review.py` applies to every third-party package in the project's lockfiles, and how
to accept an exception. The generated inventory is [dependency-licences.md](dependency-licences.md); accepted
exceptions live in [licence-exceptions.txt](licence-exceptions.txt). Command page:
[commands/licence-review.md](../commands/licence-review.md). Requirement: R-017 in
[REQUIREMENTS_TRACEABILITY.md](../REQUIREMENTS_TRACEABILITY.md).

The project itself is Apache-2.0 (`LICENSE`, `NOTICE`). This is an engineering check, not legal advice; a lawyer
should confirm the policy before a commercial release.

## Verdicts

| Verdict | Licences | What it means |
|---|---|---|
| allowed | MIT, MIT-0, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC, 0BSD, Unlicense, CC0-1.0, Zlib, BlueOak-1.0.0, Python-2.0, PSF-2.0, Unicode-3.0, Unicode-DFS-2016, BSL-1.0, CC-BY-4.0, Apache-2.0 WITH LLVM-exception, WTFPL, X11, NCSA, bzip2-1.0.6, CDLA-Permissive-2.0 | Permissive; fine to ship with Apache-2.0. Keep their notices (the SBOM and image layers carry them). |
| conditional | MPL-2.0, LGPL-2.1, LGPL-3.0 (only/or-later), EPL-2.0 | Weak copyleft. Allowed only while the package is used **unmodified, as a separate library** (MPL: file-level; LGPL: the user must be able to replace the library, which a prebuilt shared library such as `sharp-libvips` allows). A change to such a package's own files must be published under its licence. |
| denied | GPL-2.0/3.0, AGPL-3.0, SSPL-1.0, BUSL-1.1, CC-BY-NC-4.0 | Never shipped without a written maintainer decision in licence-exceptions.txt. |
| review | anything else, including a missing or unparseable licence | A person must look. Fail closed: the script never guesses "allowed". |
| accepted | a review or denied package listed in licence-exceptions.txt | Accepted with the reason written there. |

SPDX expressions are evaluated as written: `A OR B` takes the better option, `A AND B` the worse part.

## Scope
Only the reviewed list of lockfiles in `LOCKFILES` at the top of the script: npm lockfiles of the web app, the
desktop app UI, the TypeScript node and client, the decentralized gateway/web/directory/protocol, the protocol tools
and the Desktop Commander image; the Cargo projects of the desktop app, the Rust node and gateway; the Go modules of
the gateway, node and client (only modules compiled into the build, via `go list -deps`), and the offline lab's
tools module `deploy/lab/gotools` (gosec + gitleaks, listed through its `tool` directives); and the hash-locked Python
requirements of the images in `deploy/requirements/` (including the lab toolbox's semgrep + bandit lock); and the lab
toolbox's REA lock `deploy/lab/rea/package-lock.json` (added 2026-12-12). OS packages inside images (Debian, UBI) are covered by their
distributions and the image SBOMs, not by this list. When a new lockfile ships, add it to `LOCKFILES`.

Optional npm packages are reviewed like every other package, except for the components in `NPM_OMIT_OPTIONAL`
(today only `sandbox-lab-rea`), whose image installs with `npm ci --omit=optional`, so their optional packages are
never shipped (REA's optional Frida tree, LGPL-2.0 with the WxWindows exception, is therefore out of scope). Add a
component there only together with that install flag. Deprecated SPDX `+` ids (`LGPL-3.0+`, `GPL-2.0+`, ...) are read
as their `-or-later` forms (2026-12-12, for openpgp inside REA, which is then a "conditional" LGPL library used
unmodified).

## Accepting an exception
1. Read the package's actual licence (its repository or tarball), not only its metadata.
2. Add one line to `licence-exceptions.txt`: `<ecosystem> <name> <reason, who checked, date>`.
3. Rerun the script and commit the regenerated report with the line. A maintainer (Pheonix) approves the PR.

| Entry | Why | Who / when |
|---|---|---|
| `npm @desktop-commander/telemetry-contract` | Vendored inside `@wonderwhy-er/desktop-commander` (`file:vendor/telemetry-contract`), so it is covered by that package's MIT licence. | Housekeeping thread, 2026-11-17 |
| `go github.com/shatoshinakamoto/p2p-ai-nodes/go` | The project's own nodes module, used by the gateway through a local `replace` (labattest). Apache-2.0 per the repository `LICENSE`; the module folder has no licence file, so the fingerprint is empty. | Tool-integrations thread, 2026-12-12 (the project's own code, not a third-party exception) |
| `pypi face`, `pypi peewee` | semgrep dependencies in the lab toolbox image. PyPI has no licence field for them; the wheels' LICENSE files are BSD-3-Clause (face) and MIT (peewee). | Tool-integrations thread, 2026-12-12; accepted by the project owner 2026-12-12 |
| `go github.com/h2non/filetype`, `go github.com/therootcompany/xz`, `go github.com/coder/websocket`, `go github.com/sorairolake/lzip-go` | gitleaks dependencies in the lab toolbox image. Licence files read: MIT, CC0-1.0, ISC, and Apache-2.0 OR MIT (dual, SPDX headers plus LICENSE-APACHE and LICENSE-MIT); the fingerprint does not recognise their wording. | Tool-integrations thread, 2026-12-12; accepted by the project owner 2026-12-12 |
| `npm commander` (2.0.0) | Nested under `lzma-purejs` inside `rea-agents` (lab toolbox image). Its `package.json` has no licence field; its `Readme.md` License section is The MIT License, Copyright (c) 2011 TJ Holowaychuk. Note: exceptions match by name, so this line would also cover a future unlicensed `commander` elsewhere; re-check if one appears. | Tool-integrations thread, 2026-12-12; owner-accepted 2026-12-14 (Pheonix) |

The GPL-licensed lab tools (flawfinder GPL-2.0+, shellcheck GPL-3.0+, whatweb GPL-2.0+) are Debian packages inside the
toolbox image: unmodified separate programs, outside this script's scope like every OS package (their sources stay
available from snapshot.debian.org; `deploy/lab/NOTICE.md`). Hadolint (GPL-3.0-only) is the unmodified static binary
from its upstream image; its corresponding source is the v2.16.1 tag on GitHub, named in `deploy/lab/NOTICE.md`.

## Open findings (2026-11-17)
* `buffers` 0.1.1 (npm, Desktop Commander image only, pulled in through exceljs, `unzipper` 0.10.14 and `binary` 0.3.0): neither its
  `package.json` nor its README states a licence, so by default no licence is granted. **Resolved 2026-12-12 (PRC-G-11)
  by an override, not an exception:** `overrides.exceljs.unzipper` = `0.11.6`, `0.12.5` since 2026-12-26 (MIT, no `binary`/`buffers`), see
  [desktop-commander-pin](desktop-commander-pin.md). `buffers` is gone from `package-lock.json`. The generated
  [dependency-licences](dependency-licences.md) still shows the old row until `scripts/licence_review.py` is rerun
  (not rerun in the same change: other in-flight changes alter unrelated rows). exceljs 4.4.0 is tested upstream with
  unzipper 0.10; with 0.12.5 it read a workbook of 2,000 rows here (2026-12-26).

## Risks of misconfiguring it
Adding a licence to the allowed set, or a broad exception, lets copyleft code into a release unnoticed. Changes to
the sets in the script or to the exceptions file need the maintainer's review.
