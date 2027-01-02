# `scripts/bench_kit.py` - the benchmark kit for the desktop installers (NBS-40, NBS-42)

**Added 2026-12-26.** The kit is one folder with everything a computer needs to work as a benchmark provider for Hugging Face
models. An installer that carries it lets people switch this on in the desktop app without installing nexus-engine, Python
packages or test sets themselves ([features/benchmark-desktop-kit.md](../features/benchmark-desktop-kit.md)). It is optional:
an installer built without `--bench-kit` is as big as before and the app says that this part is not included.

| Subcommand | What it does |
|---|---|
| `packs` | Downloads each public test set at its pinned revision and makes a signed test pack of it |
| `build` | Builds the programs for this computer's system and puts the kit together |
| `verify` | Checks a kit folder: every file is listed, unchanged, needed or allowed |

## Synopsis

```
python3 -I scripts/bench_kit.py packs  --engine DIR --out DIR --key-dir DIR [--suite NAME ...]
python3 -I scripts/bench_kit.py build  --engine DIR --packs DIR --out DIR [--prebuilt] [--python-zip FILE]
python3 -I scripts/bench_kit.py verify --dir DIR [--os linux|windows]
```

**Privileges:** an ordinary user. Only the out folder, the build folder of nexus-engine and the Go and Cargo caches are
written. **Needs:** Python 3.11+, git, Go, Cargo, and a [nexus-engine](https://github.com/Shatoshinakamoto/nexus-engine)
checkout with nexus-database beside it (nexus-engine builds with it). `packs` also needs a built `nexus-bench`.
**Network:** `packs` reads GitHub and huggingface.co; `build` reads the crate and module servers, and on Windows python.org.

## Options

| Subcommand | Option | Argument | Default | Description |
|---|---|---|---|---|
| all but `verify` | `--engine` | folder | required | The nexus-engine checkout |
| `packs`, `build` | `--out` | folder | required | New or empty; a folder with files in it is refused |
| `packs` | `--key-dir` | folder | required | The key that signs the packs (Ed25519 and ML-DSA-65); made on first use. Keep it: it says who made the packs |
| `packs` | `--suite` | `gsm8k`, `math-500`, `bbh`, `mmlu-pro`, `ifeval` | all | Only this one. Repeatable |
| `build` | `--packs` | folder | required | One folder per suite, as `packs` writes them |
| `build` | `--prebuilt` | | off | Takes `nexus-runtime` and `nexus-bench` from `target/release` as they are. The kit is marked as a test build |
| `build` | `--python-zip` | file | downloaded | Windows only: the pinned Python download, when it is on this computer already. Its digest is checked all the same |
| `verify` | `--dir` | folder | required | The kit |
| `verify` | `--os` | `linux`, `windows` | this computer's | Which system the kit is for, so that one computer can check both |

## What is in a kit

| Path | What | From |
|---|---|---|
| `bin/p2pbench` | The benchmark provider | This repository |
| `bin/nexus-runtime`, `bin/nexus-bench` | The program that runs models, and the one that signs results | nexus-engine |
| `adapters/` | The questions' prompts and scoring (`nbs_adapters.py`, `ifeval_checks.py`) and [the runner](p2pbench-nexus-hf-runner.md) | nexus-engine, this repository |
| `packs/<suite>/` | `pack.json` (signed) and `items.jsonl`; 20,903 questions in all five | `packs` |
| `python/` | Windows only: Python 3.15.2 from python.org, unpacked | [Pinned](../files/toolchain-packs-manifest.md) |
| `licences/` | Licence texts of both projects, the test sets and every library in the programs | Checked while building |
| `KIT.json` | See below | |
| `SHA256SUMS` | One line `<sha256>  <path>` for every other file | |

A Linux kit is about 150 MB on disk; `nexus-runtime` is most of it.

`KIT.json`:

| Key | Type | Meaning |
|---|---|---|
| `format` | text | `p2p-bench-kit-v1`. Another value is refused |
| `os`, `arch` | text | `linux` or `windows`; `x86_64` |
| `questions` | object | Number of questions per suite. Its names must be exactly the folders in `packs/` |
| `python` | text | Version of the Python in the kit, empty on Linux |
| `commits` | object | The commits of `network`, `engine` and `database` that the kit was built from |
| `test_build` | true or false | True with `--prebuilt` or when a checkout had changed files. `release_app.py` ships such a kit only with `--allow-dirty` |

## Security

- **Only what is listed, and unchanged** (NIST SI-7). `verify` refuses a changed, missing or extra file, a link, and every name
  that a kit may not have (CWE-22, CWE-59). `release_app.py` runs it before a kit goes into an installer, and the app checks
  every file again each time it starts the provider.
- **The digests are not a signature.** They show damage and mix-ups. That a kit comes from the project is shown by the signature
  on the installer's own `SHA256SUMS` ([desktop-installers](../features/desktop-installers.md)).
- **Downloads are pinned.** Test sets by revision and SHA-256 (in the adapters), Python by SHA-256, Go modules by `go.sum`,
  crates by `Cargo.lock` (CWE-494). Nothing is unpacked before its digest is right.
- **A pack must be what its folder says.** `nexus-bench pack verify` checks signature, licence and digests, and the script
  compares the name (CWE-345). Otherwise models would be scored with the wrong questions.
- **No folder names of the builder** (CWE-200). Programs often contain the paths of their source files, and with them a user
  name. Go is built with `-trimpath`, Rust with `--remap-path-prefix`, and then all three programs are searched for the home
  folder. A build that still has it stops.
- **Licence gate** (NIST SP 800-161 SR-3). A library whose licence is not on the allow-list of
  [`third_party_notices.py`](third-party-notices.md) stops the build.
- Argument lists only, no shell (CWE-78).

`--prebuilt` is the only option that lowers a check: the programs are not searched for folder names and may be older than the
checkout. That is why such a kit is a test build.

## Environment, exit codes, output

Reads `PATH`, `CARGO_HOME` and the usual proxy and certificate variables. `RUSTFLAGS` is not used, so options such as
`target-cpu=native` do not get into programs for other computers. Exit code 0 when all is well, 1 when a step failed (one line on
standard error says which), 2 for wrong options. `build` and `verify` print one line, for example
`benchmark kit OK: bbh (6511), gsm8k (1319), ifeval (541), math-500 (500), mmlu-pro (12032)`.

## Examples

```sh
# Once, and again only when a test set changes: the packs. Keep the folder and the key.
python3 -I scripts/bench_kit.py packs --engine ../nexus-engine --out ~/bench/packs --key-dir ~/bench/pack-key
# Linux: a kit, then the .deb and .rpm with it
python3 -I scripts/bench_kit.py build --engine ../nexus-engine --packs ~/bench/packs --out /tmp/bench-kit-linux
python3 -I scripts/release_app.py build --app desktop --version v0.2.0 --platform linux --bench-kit /tmp/bench-kit-linux
```

```powershell
# Windows, with Microsoft's C++ build tools. The checkouts and CARGO_HOME are outside the home folder; see below.
$env:CARGO_HOME = "D:\rel\cargo"
python -I scripts\bench_kit.py build --engine D:\rel\nexus-engine --packs D:\rel\packs --out D:\rel\bench-kit-win
python -I scripts\release_app.py build --app desktop --version v0.2.0 --platform windows --bench-kit D:\rel\bench-kit-win
```

The same packs serve both systems, so every provider answers the same questions.

## Limits

- Only x86_64 Linux and Windows. **The Windows build has not been run yet**; it is on the list of checks for the owner's PC.
- **Linux: build on the oldest system that you want to support.** The engine's programs need at least the C library of the
  computer that built them. A kit from Ubuntu 24.04 does not run on Debian 12; one from Debian 12 runs on both.
- **Windows: keep sources out of your home folder.** Some libraries contain C code, and Microsoft's compiler has no documented
  option that changes the paths it writes. Set `CARGO_HOME` and put the checkouts on another path; otherwise the build stops
  with a message that says this.
- The packs are signed with the key you give. The provider checks the digests of its packs, not who signed them.

## Dependencies

| Name | Version | Why | Checked |
|---|---|---|---|
| Go modules of `p2pbench` | `P2P-AI-Nodes/Go/go.sum` | The provider | `govulncheck` 1.9.0, 2026-12-26: no known vulnerability |
| Crates of `nexus-runtime` and `nexus-bench` | nexus-engine's `Cargo.lock` | Running models, signing | `cargo audit` 0.22.1, 2026-12-26: no known vulnerability in these two programs. One crate, `paste` 1.0.15, is unmaintained (RUSTSEC-2024-0436); it runs only while the programs are compiled |
| Python for Windows | 3.15.2 | The adapters and the runner; they use its standard library only | [toolchain-packs](../features/toolchain-packs.md#5-dependencies) |

## Tests

`python3 -I scripts/test_bench_kit.py` (15 tests, under a second, no compiler and no network): good kits for both systems, every
refusal named above, packs in the wrong folder, the pinned download, the compiler options and the copy into the installer's
folder. `python3 -I scripts/test_release_app.py` covers `--bench-kit`. The workflow runs the first one. A kit with the real
programs is built and used by [`nbs_bench_kit_e2e.sh`](nbs-bench-kit-e2e.md).
