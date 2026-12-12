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
the gateway, node and client (only modules compiled into the build, via `go list -deps`); and the hash-locked Python
requirements of the images in `deploy/requirements/`. OS packages inside images (Debian, UBI) are covered by their
distributions and the image SBOMs, not by this list. When a new lockfile ships, add it to `LOCKFILES`.

## Accepting an exception
1. Read the package's actual licence (its repository or tarball), not only its metadata.
2. Add one line to `licence-exceptions.txt`: `<ecosystem> <name> <reason, who checked, date>`.
3. Rerun the script and commit the regenerated report with the line. A maintainer (Pheonix) approves the PR.

| Entry | Why | Who / when |
|---|---|---|
| `npm @desktop-commander/telemetry-contract` | Vendored inside `@wonderwhy-er/desktop-commander` (`file:vendor/telemetry-contract`), so it is covered by that package's MIT licence. | Housekeeping thread, 2026-11-17 |

## Open findings (2026-11-17)
* `buffers` 0.1.1 (npm, Desktop Commander image only, pulled in through exceljs, `unzipper` 0.10.14 and `binary` 0.3.0): neither its
  `package.json` nor its README states a licence, so by default no licence is granted. **Resolved 2026-12-12 (PRC-G-11)
  by an override, not an exception:** `overrides.exceljs.unzipper` = `0.11.6` (MIT, no `binary`/`buffers`), see
  [desktop-commander-pin](desktop-commander-pin.md). `buffers` is gone from `package-lock.json`. The generated
  [dependency-licences](dependency-licences.md) still shows the old row until `scripts/licence_review.py` is rerun
  (not rerun in the same change: other in-flight changes alter unrelated rows). Risk left: exceljs 4.4.0 is tested upstream
  with unzipper 0.10, so the override is untested against a real `.xlsx` read.

## Risks of misconfiguring it
Adding a licence to the allowed set, or a broad exception, lets copyleft code into a release unnoticed. Changes to
the sets in the script or to the exceptions file need the maintainer's review.
