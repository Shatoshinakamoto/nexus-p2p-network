# `deploy/requirements/` (hash-pinned Python locks for the images)

## What it is
The exact Python packages installed into the two Python images built from `deploy/`:

| File | Read by | Contents |
|---|---|---|
| `node.in` | maintainers, Dependabot | Direct runtime dependencies of the Python node image (`cryptography`). |
| `node-punch.in` | maintainers | The Python node's optional direct-path dependency (`aioquic==1.8.0`) on top of `node.in` (ADR-026 phase 2b, [python-node-reach.md](../features/python-node-reach.md)). |
| `node-punch.txt` | `deploy/Dockerfile.punch-python` (TEST ONLY two-NAT test), operators who install the direct path | Lock: aioquic and its tree, exact versions and SHA-256 hashes. |
| `node.txt` | `deploy/Dockerfile.node`, CI `pip-audit` | Lock: `cryptography`, `cffi`, `pycparser`, each with an exact version and SHA-256 hashes. |
| `bridge.in` | maintainers, Dependabot | Direct runtime dependencies of the NodeBridge image (`aiohttp`, `cryptography`). |
| `sandbox-dev-core.in` | maintainers, Dependabot | Python packages for jobs in the dev-core sandbox images (`pytest`). |
| `sandbox-dev-data.in` | maintainers, Dependabot | Python packages for jobs in the dev-data sandbox image (numpy, pandas, pyarrow). |
| `sandbox-dev-data.txt` | `deploy/Dockerfile.sandbox.dev-data-debian12`, `-ubuntu2604`, `-ubi9`, CI `pip-audit` | Lock: numpy, pandas, pyarrow, python-dateutil, tzdata. Only the cp312, cp313 and cp314 manylinux x86_64/aarch64 wheels and pure-Python wheels are hashed, so only Python 3.12 to 3.14 on Linux can install it (UBI 9, Debian 12, Ubuntu 26.04). |
| `sandbox-dev-core.txt` | `deploy/Dockerfile.sandbox.dev-core-debian12`, `deploy/Dockerfile.sandbox.dev-core-ubi9`, CI `pip-audit` | Lock: pytest, iniconfig, packaging, pluggy, pygments. All pure Python, so one lock serves Python 3.13 (Debian) and 3.12 (UBI). |
| `sandbox-lab-toolbox.in` | maintainers | The offline lab toolbox's Python tools: `semgrep==1.189.0`, `bandit==1.9.4` (added 2026-12-12). |
| `sandbox-lab-toolbox.txt` | `deploy/Dockerfile.sandbox.lab-toolbox-debian13`, `scripts/licence_review.py`, `pip-audit` | Lock: semgrep, bandit and 68 dependencies, every file hashed; every package has Linux x86_64 and aarch64 wheels for CPython 3.13. Installed with `--no-deps --require-hashes --only-binary=:all:` into `/opt/p2p-lab/venv`. Details and the accepted advisories: [lab-toolbox-requirements.md](lab-toolbox-requirements.md). |

The project `requirements.txt` files (for example `P2P-AI-Nodes/Python/requirements.txt`) stay as they are for development and tests. Test-only packages such as pytest are never installed into a node, gateway or bridge image. The one exception is on purpose: the dev-core sandbox images install pytest for the users' jobs, which have no network to fetch it ([features/dev-images.md](../features/dev-images.md)).

## Format
pip requirements syntax, as produced by `pip-compile --generate-hashes`:
```
cryptography==50.0.2 \
    --hash=sha256:<64 hex> \
    --hash=sha256:<64 hex> \
    # via -r deploy/requirements/node.in
```
Each package lists the hash of every file PyPI publishes for that version (all wheels and the sdist), so the same lock works on x86_64 and arm64. The Dockerfiles install with:
```
pip install --require-hashes --only-binary=:all: -r /tmp/requirements.txt
```
* `--require-hashes`: every package, including transitive ones, must be listed with a matching hash. A missing dependency or a changed file fails the build.
* `--only-binary=:all:`: wheels only, so no `setup.py` or build backend runs during the image build.

## Entries
| Package | Version | Why it is there | Added |
|---|---|---|---|
| cryptography | 50.0.2 | Ed25519 identity and signatures (node and bridge) | 2026-11-02 |
| cffi | 2.1.1 | required by cryptography | 2026-11-02 |
| pycparser | 3.12 | required by cffi | 2026-11-02 |
| aiohappyeyeballs, aiosignal, attrs, frozenlist, multidict, propcache, yarl, idna | see `bridge.txt` | required by aiohttp | 2026-11-02 |
| typing-extensions | 4.16.0 | required by aiohttp and aiosignal on Python < 3.13 | 2026-11-02 |
| pytest | 9.2.0 | `sandbox-dev-core.txt`: lets a job run a project's tests offline. Requested by the platform roadmap (section 5, the dev-core toolkit; phase 4) | 2026-11-08 |
| iniconfig, packaging, pluggy, pygments | 2.3.1, 26.3, 1.7.0, 2.21.0 | required by pytest | 2026-11-08 |
| numpy, pandas, pyarrow | 2.5.4, 3.1.1, 26.0.1 | `sandbox-dev-data.txt`: data jobs offline (arrays, data frames, Parquet/Arrow files). Requested by the platform roadmap (toolkit presets, `dev-data`) | 2026-11-11 |
| aioquic | 1.8.0 | `node-punch.txt`: QUIC for the Python node's direct path through both NATs (ADR-026 phase 2b; Pheonix, D8 "both"). OSV.dev 2026-11-17: no advisory has ever been published for aioquic; CISA KEV 2026.11.13: none | 2026-11-17 |
| pylsqpack, pyopenssl, service-identity, certifi, attrs | 1.1.1, 26.4.0, 26.1.0, 2026.10.23, 26.1.0 | required by aioquic (QPACK, certificate chain check, host name check, CA bundle). OSV.dev 2026-11-17: no advisory for these versions | 2026-11-17 |
| python-dateutil, tzdata | 4.0.0, 2026.6 | required by pandas (python-dateutil needs tzdata) | 2026-11-11 |
| semgrep, bandit | 1.189.0, 1.9.4 | `sandbox-lab-toolbox.txt`: static security scanners the offline lab runs on the person's own code (ADR-063; Pheonix's tool-catalogue request, 2026-12-12). pip-audit 2026-12-12: semgrep and bandit clean; advisories in two dependencies, see below | 2026-12-12 |
| mcp, wcmatch (+ 66 more, see the lock) | 1.29.0, 8.5.2 | required by semgrep (it pins `mcp==1.29.0` exactly and imports it at start, and needs `wcmatch~=8.3`). pip-audit 2026-12-12: mcp has GHSA-84m7-p3x7-pcfv, GHSA-5h93-6whr-6q8j, GHSA-w4fh-qvv9-3v23, GHSA-rwrf-2pqf-9j8j, GHSA-qx49-fqc8-xw99 (fixed in 1.30.0) and wcmatch has GHSA-53pm-wgxf-c6qf (fixed in 11.2); accepted risk in [SECURITY-LOG](../SECURITY-LOG.md) because the lab never runs `semgrep mcp` and has no network | 2026-12-12 |

The versions were resolved on 2026-11-02 for CPython 3.12 on Linux with `pip install --dry-run --report`, and the hashes were taken from the PyPI JSON API. Both locks were checked to resolve completely under `--require-hashes` for x86_64 and aarch64.

Dependabot #25 moved both images to `python:3.13-slim` on 2026-11-02. The same day, both locks were re-checked for CPython 3.13: `pip download --require-hashes --only-binary=:all: --python-version 3.13` fetched every wheel with a matching hash for x86_64 and aarch64 (node: 3 wheels, bridge: 13). No lock change was needed.

## Changing it safely
1. Edit the `.in` file only for a new or removed **direct** dependency.
2. Regenerate the lock with Python 3.13 (the image's Python):
   ```bash
   python3.13 -m pip install pip-tools
   pip-compile --generate-hashes --allow-unsafe --strip-extras \
     --output-file=deploy/requirements/node.txt deploy/requirements/node.in
   ```
   Do the same for `bridge` and `sandbox-dev-core` (that lock must also resolve for Python 3.12, the UBI 9 image's Python: check with `pip download --require-hashes --only-binary=:all: --python-version 3.12`). Dependabot (`.github/dependabot.yml`, pip ecosystem) also proposes monthly updates.
3. Run `pip-audit --require-hashes -r deploy/requirements/<name>.txt` and rebuild the image (`docker compose -f deploy/compose.yml build`). CI does both, and runs trivy on the image.
4. Review the diff. A new transitive package or a changed hash for an **unchanged** version is a red flag, so check the upstream release before approving.

## Risks of misconfiguring it
* Removing `--require-hashes` or a hash line turns the lock back into "whatever the index serves".
* Hand-editing a version without regenerating breaks hash checking (the build fails closed) or drops a needed transitive dependency.
* Locks generated on another Python version can miss marker-dependent packages, for example typing-extensions on Python < 3.13. Always regenerate with the images' Python version (3.13 while they use `python:3.13-slim`).
