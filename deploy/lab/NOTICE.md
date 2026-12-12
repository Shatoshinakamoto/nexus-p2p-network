# Offline lab toolbox: third-party tools and their licences

This file is copied into the offline lab toolbox image (`deploy/Dockerfile.sandbox.lab-toolbox-debian13`) at
`/usr/share/doc/p2p-lab-toolbox/NOTICE.md`. It lists the third-party programs in that image. Each one is shipped
**unmodified, as a separate program**: the lab driver (`p2plab`) starts it with a fixed argument list and reads its
output; no project code links to it.

| Program | Version | Licence | Where its source and licence text are |
|---|---|---|---|
| semgrep (engine and CLI) | 1.189.0 | LGPL-2.1-or-later | PyPI `semgrep==1.189.0`; licence in `/opt/p2p-lab/venv/lib/python3.13/site-packages/semgrep-1.189.0.dist-info/` |
| bandit | 1.9.4 | Apache-2.0 | PyPI `bandit==1.9.4`; licence in the venv's `bandit-1.9.4.dist-info/` |
| Python packages semgrep and bandit need | see `deploy/requirements/sandbox-lab-toolbox.txt` | each in its `*.dist-info/` folder in the venv | PyPI, the exact versions and hashes in that lock |
| gosec | v2.30.0 | Apache-2.0 | `github.com/securego/gosec/v2`, built from source (`deploy/lab/gotools`) |
| gitleaks | v8.30.1 | MIT | `github.com/zricethezav/gitleaks/v8`, built from source (`deploy/lab/gotools`) |
| Go modules built into gosec and gitleaks | see `deploy/lab/gotools/go.sum` | see `docs/files/dependency-licences.md` | the Go module proxy, the exact versions and hashes in that go.sum |
| Go toolchain | 1.27.5 | BSD-3-Clause | `/usr/local/go/LICENSE`; https://go.dev/dl/ |
| flawfinder | Debian 13 package | GPL-2.0-or-later | `/usr/share/doc/flawfinder/copyright`; source package on https://snapshot.debian.org |
| shellcheck | Debian 13 package | GPL-3.0-or-later | `/usr/share/doc/shellcheck/copyright`; source package on https://snapshot.debian.org |
| checksec | Debian 13 package | BSD-3-Clause | `/usr/share/doc/checksec/copyright`; source package on https://snapshot.debian.org |
| whatweb (and the Ruby it runs on) | Debian 13 packages | GPL-2.0-or-later (whatweb); Ruby's own terms | `/usr/share/doc/whatweb/copyright` and `/usr/share/doc/ruby*/copyright`; source packages on https://snapshot.debian.org |
| hadolint | v2.16.1 | GPL-3.0-only | the static binary from `docker.io/hadolint/hadolint:v2.16.1` (digest in the Dockerfile), unmodified; licence text `/usr/share/common-licenses/GPL-3`; corresponding source: https://github.com/hadolint/hadolint/tree/v2.16.1 |
| REA (`rea-agents`) | 7.1.0 | MIT | npm `rea-agents@7.1.0` (source https://github.com/morluto/rea); licence in `/opt/p2p-lab/rea/node_modules/rea-agents/LICENSE`; REA's own `THIRD_PARTY_NOTICES.md`, `DISCLAIMER.md` and `licenses/` folder are kept unmodified next to it (they cover its derived tables and its Windows-only native add-on, which Linux never loads) |
| npm packages bundled in REA | see `deploy/lab/rea/package-lock.json` (optional packages are not installed) | each in its folder under `/opt/p2p-lab/rea/node_modules/rea-agents/node_modules/`; openpgp is LGPL-3.0-or-later, used unmodified | npm, the exact versions in that lock, covered by the rea-agents tarball hash |
| Node.js | 22.23.5 | MIT (and the licences in its LICENSE file) | the binary from `docker.io/library/node:22-trixie-slim` (digest in the Dockerfile); https://nodejs.org |

The Debian packages come from the snapshot date in the Dockerfile's `APT_SNAPSHOT`; their exact versions are listed
in `/usr/share/p2p-ai/apt-packages.txt` inside the image.

The semgrep rules in `/opt/p2p-lab/semgrep-rules/` are the project's own (Apache-2.0). Semgrep-maintained rules
from the Semgrep Registry are **not** included: their licence (Semgrep Rules License v1.0) does not allow
redistribution in a product.
