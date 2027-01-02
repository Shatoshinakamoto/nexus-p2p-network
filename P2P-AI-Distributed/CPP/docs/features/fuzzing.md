# Fuzz targets for the runtime's decoders

## 1. Overview

Every C++ decoder that reads bytes from a peer, a model file or an operator file has a fuzz target in
`runtime/fuzz/`. A fuzz target feeds a decoder inputs it was never written for: truncated, bit-flipped, oversized
or random. It also checks the decoder's own promises, for example "a plan that decodes re-encodes to the same
bytes". Unit tests check the inputs someone thought of. Fuzzing finds the ones nobody did.

Each target runs in two ways from the same source file:

| Mode | Binary | Compiler | When |
|---|---|---|---|
| Regression replay | `fuzz_<target>` | any (GCC, Clang, MinGW, MSVC) | every `ctest` run, about 2 seconds for all targets |
| Coverage-guided | `fuzz_<target>_libfuzzer` | Clang with `-DP2PGPU_FUZZ=ON` | on demand, minutes to hours, with AddressSanitizer and UBSan |

| Target | Decoder (header) | Input it stands for | Invariants checked beyond "no crash" |
|---|---|---|---|
| `plan` | `decode_plan` (`stage_protocol.hpp`) | an execution plan from a head or a plan file | re-encodes to exactly the input (canonical only); 1 to `kMaxStages` stages; 64-byte signature |
| `frame` | `decode_frame` (`framing.hpp`), `decode_compressed_frame` (`compression.hpp`) | any byte on a data or control channel | payload within the cap and within the input; re-encoding gives back exactly the consumed bytes |
| `messages` | stage `decode_activation`, tensor `decode_activation`, `decode_hello`, `decode_challenge`, `decode_register`, `decode_register_ack`, `decode_policy`, `decode_checkpoint`, `decode_activation_f16`, `open_checkpoint` (2026-12-26) | message bodies from peers, checkpoint files | stage activations: `n_tokens * n_embd` finite values within the limits, exact re-encoding; others: encoding is stable |
| `gguf` | `GGUFFile::open`, `parse`, `read_tensor` (`gguf.hpp`) | a downloaded or peer-supplied model file | every tensor lies inside the file and reads back with exactly `byte_size` bytes |
| `decompress` | `CompressionEngine::decompress` and `compress` (`compression.hpp`) | compressed prompts, attachments and frames | output never over the cap (decompression bombs); compress then decompress gives back the input; compress refuses only input over the cap |
| `text` (POSIX, mTLS builds) | `decode_plan_b64`, `load_trust_file`, `parse_stage_head_args`, `parse_stage_worker_args`, `sanitize_model_output`, `sanitize_for_log`, `parse_spiffe_peer_id` | plan files, trust files, command lines, model output, peer names in logs, the URI SAN of a peer certificate | parsed options are within their documented ranges (peer ids in the SPIFFE alphabet, valid trust domains); the output filters leave no control characters (and the log filter at most 128 printable bytes); an accepted SPIFFE ID is exactly `spiffe://<valid trust domain>/peer/<valid id>`, a pinned trust domain never accepts more, and refusals are fixed printable messages |

## 2. How it works

```mermaid
flowchart LR
  S["p2pgpu_fuzz_seeds()<br/>valid inputs built with the real encoders"] --> R["fuzz_replay_main.cpp<br/>seeds, truncations, bit flips,<br/>fixed-seed mutations"]
  S -->|"--write-seeds DIR"| C["corpus directory"]
  C --> L["libFuzzer<br/>coverage-guided mutation,<br/>ASan + UBSan"]
  R --> T["LLVMFuzzerTestOneInput<br/>decoder + FUZZ_CHECK invariants"]
  L --> T
  L -->|"crash-* file"| R
```

- `fuzz_harness.hpp` declares the two functions each target defines: `LLVMFuzzerTestOneInput`, the libFuzzer
  entry point, and `p2pgpu_fuzz_seeds()`, which builds valid inputs with the runtime's own encoders.
  `FUZZ_CHECK(cond)` prints the failed condition and aborts. Unlike `assert`, it is never compiled out.
- Targets that cover several decoders use the first input byte as a selector and pass the rest to the
  decoder it picks. The selector table is in each target's header comment.
- `fuzz_replay_main.cpp` is the driver for the regression binaries. For each seed it runs the seed itself, every
  prefix of it, every single-bit flip of its first 1024 bytes, and `--mutations N` random mutations (default
  2000). The mutations are byte overwrites, "interesting" values, inserts, deletes, 32-bit huge lengths,
  duplicated chunks and truncations. The pseudo-random generator has a fixed seed, so a failure reproduces
  exactly. Files and directories on the command line are replayed after that, so a libFuzzer crash file can be
  re-run on any compiler.
- **Allocation guard.** The replay binaries replace the global `operator new`. A single request over the limit
  (16 MiB by default, `--max-alloc-mb`) aborts with its size. Inputs are at most 1 MiB, so a decoder that asks
  for more than that at once is sizing memory from a length field it has not checked. libFuzzer runs get the
  same limit through `-malloc_limit_mb=16`. The guard is in the replay driver only; the runtime library and the
  production binaries are unchanged.
- **CMake.** Every target is always built and registered as the ctest test `fuzz_<target>`, which must print
  `all passed`. `-DP2PGPU_FUZZ=ON` also builds `fuzz_<target>_libfuzzer`, and configuring fails unless the
  compiler is Clang. Every fuzz binary gets the project's usual hardening (`p2pgpu_harden`: warnings as errors,
  stack protector, `_FORTIFY_SOURCE=3` in release builds, full RELRO).

## 3. How it is secure

The fuzz targets are test code, not shipped code. What they protect is the decoders they exercise.

| Threat | Control | Reference |
|---|---|---|
| Out-of-bounds read or write on hostile bytes | AddressSanitizer in the libFuzzer build; `FUZZ_CHECK` on every bound a decoder promises | CWE-125, CWE-787 |
| Integer overflow in length and offset arithmetic | UBSan with `-fno-sanitize-recover=undefined`; the GGUF target checks `data_offset + offset + size` against the file size | CWE-190 |
| Memory sized by an unchecked length field | the 16 MiB single-allocation guard (replay) and `-malloc_limit_mb=16` (libFuzzer) | CWE-770, CWE-789 |
| Decompression bombs | the output cap is checked on every accepted payload, with a 1 KiB cap selectable so the boundary is reachable | CWE-409 |
| More than one encoding for the same signed plan | the plan target requires `encode(decode(x)) == x` for every accepted input | CWE-347 |
| Control characters reaching terminals and logs | both output filters are checked on every input | CWE-117, CWE-150 |
| Unchecked command-line values reaching the stage binaries | every accepted option is checked against its documented range | CWE-20 |

- **Temporary files.** The GGUF and trust-file targets write each input to one private file made with `mkstemp`
  (owner-only, unpredictable name) and remove it at exit (CWE-377). The trust file is then set to mode 0644,
  because the loader rejects files that group or others can write.
- **Randomness.** The replay's `std::mt19937_64` with a fixed seed only generates test inputs. It is never used
  for anything secret, so CWE-338 does not apply.
- **Standards.** Fuzzing every parser of untrusted input is dynamic analysis under NIST SSDF PW.8 and
  SP 800-53 SA-11(8), and supports SI-10 (input validation). Having these tests does not by itself satisfy any of
  those controls; that needs an assessment.

## 4. How to use it

**Regression replay (any compiler).** The targets are built with the rest of the runtime and run with ctest:

```sh
cmake -S . -B build -G Ninja
cmake --build build
ctest --test-dir build -R '^fuzz_' --output-on-failure
```

The replay binary's options:

```text
fuzz_<target> [--mutations N] [--max-alloc-mb N] [--write-seeds DIR] [FILE|DIR]...
```

| Option | Default | What it does |
|---|---|---|
| `--mutations N` | 2000 | random mutations per seed after the seeds, truncations and bit flips |
| `--max-alloc-mb N` | 16 | single-allocation limit in MiB (1 to 4096; other values fall back to 16) |
| `--write-seeds DIR` | none | writes the seeds as files `seed-0`, `seed-1`, ... into `DIR` (created if missing) and exits, to start a libFuzzer corpus |
| `FILE` or `DIR` | none | after the built-in inputs, replays each regular file of at most 1 MiB (directories recursively) |

It exits 0 and prints `fuzz-replay: S seeds, N inputs, all passed` when every input passed. A failed invariant,
the allocation guard or a sanitizer aborts the process with a message on stderr.

**Coverage-guided with libFuzzer (Clang).** Use a separate build directory, so the instrumented library never
mixes with a normal build:

```sh
CC=clang CXX=clang++ cmake -S . -B build-fuzz -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo -DP2PGPU_FUZZ=ON \
  -DCMAKE_CXX_FLAGS="-fsanitize=fuzzer-no-link,address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer" \
  -DCMAKE_EXE_LINKER_FLAGS="-fsanitize=address,undefined"
cmake --build build-fuzz --target fuzz_gguf fuzz_gguf_libfuzzer

mkdir -p corpus/gguf
build-fuzz/fuzz_gguf --write-seeds corpus/gguf
build-fuzz/fuzz_gguf_libfuzzer -max_total_time=600 -timeout=10 -malloc_limit_mb=16 -rss_limit_mb=2048 \
  -max_len=16384 -artifact_prefix=crashes/ corpus/gguf
```

`-fsanitize=fuzzer-no-link` instruments the runtime library for coverage. Only the `_libfuzzer` binaries link
libFuzzer itself. On Debian and Ubuntu, libFuzzer and the sanitizer runtimes come in the `libclang-rt-<N>-dev`
package that matches the compiler.

To check a crash file, replay it on the normal build, then fix the decoder and add the file's case to a unit test:

```sh
build/fuzz_gguf crashes/crash-<sha1>
```

Suggested `-max_len` values: 4096 for `plan`, 8192 for `frame`, `messages` and `text`, 16384 for `gguf` and
`decompress`.

## 5. Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| p2pgpu_runtime | this repository | the decoders under test | n/a |
| C++ standard library | C++20 (`<filesystem>`, `<random>`, `<atomic>`) | replay driver, temporary files | n/a |
| libFuzzer and sanitizer runtimes (LLVM compiler-rt) | the Clang in use; verified with Ubuntu `clang-18` and `libclang-rt-18-dev` 1:18.1.3-1ubuntu1 | coverage-guided fuzzing, ASan, UBSan (optional, build-time only, never shipped) | no live lookup was possible from the development sandbox; check with `osv-scanner` or the distribution's tracker |

No new runtime dependency. Production binaries do not link anything from `runtime/fuzz/`.

## 6. Limitations and known risks

- The replay's mutations are blind (no coverage feedback). They find shallow bugs every build; the libFuzzer
  runs find deeper ones. Run libFuzzer after changing a decoder.
- The targets check structure, not meaning. For example, `decode_plan` is fuzzed without signature
  verification, which `test_runtime` covers separately with real keys.
- The `text` target needs the mTLS build on a POSIX system. MinGW and MSVC builds do not have it.
- MinGW has no AddressSanitizer or UBSan, so Windows builds run only the replay. Fuzz on Linux or macOS with
  Clang.
- `GGUFFile` reads from a `FILE*`, so the GGUF target writes each input to disk. That makes it about ten times
  slower than the in-memory targets.
- Not covered yet: the gateways' JSON request bodies (Go, Python, TypeScript, Rust) and the nodes' message
  parsers. Tracked in `docs/MASTER-TODO.md` section 2 at the repository root.

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `P2PGPU_FUZZ=ON needs Clang (libFuzzer)` at configure | Configure with `CC=clang CXX=clang++` in a new build directory. |
| Link error `cannot find ... libclang_rt.fuzzer-x86_64.a` | The sanitizer runtimes are missing. Install `libclang-rt-<N>-dev` for your Clang version. |
| `fuzz-replay: one allocation of N bytes is over the ...-byte limit` | A decoder sized an allocation from an unchecked field. Bound it by the bytes actually left in the input. Raise `--max-alloc-mb` only if the allocation is legitimate. |
| `FUZZ_CHECK failed: <condition>` | The decoder broke one of its promises. The condition and line name which one. Re-run the crash file on the replay build to debug it without sanitizers. |
| `fuzz_text` missing | It is built only with mTLS (OpenSSL found) on a non-Windows host. |
| libFuzzer stops with `rss limit exhausted` | ASan uses much more memory than a normal build. Keep `-rss_limit_mb=2048` or raise it. A single huge allocation shows up as `malloc limit` instead. |
