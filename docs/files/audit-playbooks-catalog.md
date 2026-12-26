# Audit catalogue (`audit-playbooks-v1.json`)

- **What it is:** the kinds of project NEXUS can recognise, the checks that fit each kind, 63 line rules and the questions for
  a reviewer. JSON, no comments; this page documents it.
- **Where:** `P2P-AI-Nodes/Go/auditplan/catalog/`, and byte for byte the same in nexus-engine
  (`crates/nexus-audit/catalog/`). Compiled into the programs; nothing replaces it at run time.
- **Read by:** the gateway (`POST /v1/audits/plan`), the offline lab (`p2plab`) and `nexus-audit`.
- **Requested by:** Pheonix, 2026-12-26. All entries were added on that day.

## Format

| Key | Content |
|---|---|
| `schema`, `version` | format name and catalogue version |
| `always` | checks for every project |
| `tools[]` | `id`, `name`, `bin` (empty: built in), `argv` (`{src}`, `{out}`, `{db}`, `{rules}`, `{files:.c,.h}` are filled in by the runner), `parser`, `finds`, `licence`, `homepage`, `needs` (`none`, `rules`, `advisory-db`), `ok_exit`, `runs_project_code`, `env`, `depth` |
| `types[]` | `id`, `name`, `group`, `files` (`*.ext`, `folder/name`, `folder/*` or a name), `content` (a pattern in a file), `tools`, `isolation` (weakest allowed when the project's code runs), `review` (questions) |
| `rules[]` | `id`, `exts`, `pattern`, `unless` (keeps the rule quiet), `cwe`, `level`, `message` |

Unknown keys are errors.

## Checks

| Id | What it finds | Licence | Smallest depth | Needs | Runs the project's code |
|---|---|---|---|---|---|
| `nx-rules` | Known-dangerous calls and settings in 25+ languages, as leads to check | built in | quick | none | no |
| `nx-ci` | Unpinned actions, script injection and over-broad tokens in CI files | built in | quick | none | no |
| `nx-container` | Root users, floating tags, docker.sock mounts and privileged containers | built in | quick | none | no |
| `nx-elf` | ELF files without PIE, RELRO, a non-executable stack or stack protection | built in | quick | none | no |
| `nx-kconfig` | Kernel .config files without the usual hardening options | built in | quick | none | no |
| `nx-patch` | Removed checks, overflow-prone allocations, leaks and new attack surface in patches | built in | quick | none | no |
| [`gitleaks`](https://github.com/gitleaks/gitleaks) | Committed keys, tokens and passwords | MIT | quick | none | no |
| [`semgrep`](https://github.com/semgrep/semgrep) | Injection, unsafe APIs and OWASP patterns in many languages | LGPL-2.1 | standard | rules | no |
| [`osv-scanner`](https://github.com/google/osv-scanner) | Known-vulnerable packages in every lockfile | Apache-2.0 | standard | advisory-db | no |
| [`trivy-config`](https://github.com/aquasecurity/trivy) | Dockerfile, Kubernetes, Terraform and Helm settings | Apache-2.0 | standard | none | no |
| [`cppcheck`](https://github.com/danmar/cppcheck) | Buffer errors, null dereferences, leaks and undefined behaviour | GPL-3.0-or-later | standard | none | no |
| [`flawfinder`](https://github.com/david-a-wheeler/flawfinder) | Risky C library calls ranked by danger | GPL-2.0-or-later | standard | none | no |
| [`sparse`](https://sparse.docs.kernel.org/) | Address-space, endianness and locking mistakes in C | MIT | deep | none | no |
| [`shellcheck`](https://github.com/koalaman/shellcheck) | Quoting, globbing and injection mistakes in shell scripts | GPL-3.0-or-later | standard | none | no |
| [`hadolint`](https://github.com/hadolint/hadolint) | Dockerfile mistakes, with shell checks inside RUN | GPL-3.0 | standard | none | no |
| [`zizmor`](https://github.com/zizmorcore/zizmor) | Template injection, token exposure and unpinned actions | MIT | standard | none | no |
| [`bandit`](https://github.com/PyCQA/bandit) | shell=True, pickle, yaml.load, weak crypto and similar | Apache-2.0 | standard | none | no |
| [`gosec`](https://github.com/securego/gosec) | Command injection, weak crypto and unsafe paths in Go | Apache-2.0 | standard | none | no |
| [`cargo-audit`](https://github.com/rustsec/rustsec) | RustSec advisories for Cargo.lock | Apache-2.0 OR MIT | standard | advisory-db | no |
| [`slither`](https://github.com/crytic/slither) | Re-entrancy, access control and arithmetic errors in contracts | AGPL-3.0 | standard | none | yes, after approval |
| [`mobsfscan`](https://github.com/MobSF/mobsfscan) | Android and iOS storage, transport and WebView mistakes | LGPL-3.0-or-later | standard | none | no |
| [`kube-linter`](https://github.com/stackrox/kube-linter) | Privileged pods, missing limits and exposed host paths | Apache-2.0 | standard | none | no |
| [`verilator-lint`](https://github.com/verilator/verilator) | Width, latch and clocking mistakes in Verilog | LGPL-3.0-only OR Artistic-2.0 | standard | none | no |
| [`yara`](https://github.com/VirusTotal/yara) | Files that match the malware rules you supply | BSD-3-Clause | deep | rules | no |
| [`cargo-clippy`](https://github.com/rust-lang/rust-clippy) | Suspicious and incorrect Rust, build scripts included | MIT OR Apache-2.0 | deep | none | yes, after approval |
| [`kernel-apply`](https://savannah.gnu.org/projects/patch/) | Whether every patch applies to the tree, in order | GPL-3.0-or-later | standard | none | no |
| [`kernel-checkpatch`](https://docs.kernel.org/dev-tools/checkpatch.html) | Kernel coding and safety rules from the tree's own checkpatch.pl | GPL-2.0-only | standard | none | yes, after approval |
| [`kernel-warnings`](https://docs.kernel.org/dev-tools/sparse.html) | New warnings in the files the patches touch (W=1, sparse when installed) | GPL-2.0-only | standard | none | yes, after approval |
| [`kernel-build`](https://docs.kernel.org/kbuild/kconfig.html) | Whether the patched kernel builds with the sanitizers on | GPL-2.0-only | standard | none | yes, after approval |
| [`kernel-boot`](https://www.qemu.org/docs/master/system/introduction.html) | KASAN, UBSAN, lockdep, WARNING and oops reports while the patched kernel boots and runs its tests | GPL-2.0-only | standard | none | yes, after approval |

The tools are separate programs that a person installs. None of their code is in this repository, so their licences do not
reach it.

## Changing it

1. Change the file in nexus-engine, run `cargo test -p nexus-audit`, and set the new SHA-256 in `src/catalog.rs`.
2. Copy the file here and set the same value in `CatalogSHA256` (`auditplan/catalog.go`). Run `go test ./auditplan ./internal/lab`.
3. The repository owner approves both pull requests.

## Risks

- `argv` decides what runs: a careless entry could add a network call. Keep tools offline (NIST CM-7).
- `runs_project_code: false` on a tool that does run code would skip the person's approval (CWE-862).
- Patterns must stay in the common subset of Rust `regex` and Go RE2. Both are linear-time (CWE-1333).
