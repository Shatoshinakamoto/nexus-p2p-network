# Build — P2P-AI-Distributed/CPP (C++20 runtime)

**Build system:** CMake ≥ 3.24 + Ninja (or any generator). **Platforms:** Windows (MinGW-w64/MSVC, Winsock) and Linux/macOS (POSIX).
Verified on: Windows, g++ 16.2.0 (WinLibs UCRT), CMake 4.4.4, Ninja 1.13.2.

## Quick start

```powershell
cd P2P-AI-Distributed/CPP
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```

All dependencies are fetched by CMake from **pinned release tarballs verified by SHA-256**
(no git clone, no network at runtime):

| Dependency | Version | Purpose | Notes |
|---|---|---|---|
| zstd | 1.5.7 | prompt/file compression (high ratio) | static |
| lz4 | 1.10.0 | low-latency compression | static |
| libsodium (via libsodium-cmake) | 1.0.20 | Ed25519 plan/registration signatures, SHA-256, CSPRNG | static, hash-pinned |
| OpenSSL | optional (3.x or 4.x) | mTLS transport, `p2p_stage_worker`, `p2p_stage_head`, `test_mtls` | built only if `find_package(OpenSSL)` succeeds; POSIX and, since 2026-11-23, Windows (MSYS2: `pacman -S mingw-w64-x86_64-openssl`; cross-build checked with MinGW-w64 13 and OpenSSL 4.1.0, HistoryTest/runs/2026-11-23_044252Z_sharded_d6d61cd-2) |
| Python 3 | optional | `interop_python` ctest | stdlib only |

## Targets

| Target | Description |
|---|---|
| `p2pgpu_runtime` | static library with all runtime sources |
| `test_runtime` | v0.1 unit suite (framing, plans, planner, session, compression, ed25519, prompt verifier) |
| `test_integration` | GGUF v3 parse/fuzz, GGUF-driven 2-stage CPU pipeline, checkpoint recovery, handshake, adaptive compression, TCP loopback, metrics |
| `smoke` | in-process 80-layer 2-stage planner + pipeline demo |
| `interop_tool` | emits/checks canonical frames for the Python reference (`tools/interop_test.py`) |
| `fuzz_plan`, `fuzz_frame`, `fuzz_messages`, `fuzz_gguf`, `fuzz_decompress`, `fuzz_text` | fuzz targets for every untrusted-input decoder, built as regression replays and run by ctest (`fuzz_text` only with mTLS). With `-DP2PGPU_FUZZ=ON` (Clang) also `fuzz_<name>_libfuzzer`. See `docs/features/fuzzing.md` |

## Build flags and security hardening

`-Wall -Wextra -Wpedantic -Werror -fstack-protector-strong`; on non-Windows additionally `-Wl,-z,relro,-z,now`, and
`-D_FORTIFY_SOURCE=3` in release builds (`Release`, `RelWithDebInfo`, `MinSizeRel`).
Options: `-DCMAKE_BUILD_TYPE=Debug|Release|RelWithDebInfo`.
`-DP2PGPU_SANITIZE=ON` (default `OFF`, PRC-F-39, GCC or Clang, dev/CI only) compiles and links everything with
`-fsanitize=address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer -g`, so a finding fails the test.
Use `-DCMAKE_BUILD_TYPE=RelWithDebInfo` so the stack protector and `_FORTIFY_SOURCE=3` stay on. Under GCC the
two libstdc++ false positives `-Warray-bounds` and `-Wmaybe-uninitialized` are downgraded from errors in this mode only.
Example (offline, system libraries): `cmake -S . -B build-san -DCMAKE_BUILD_TYPE=RelWithDebInfo -DP2PGPU_SANITIZE=ON -DP2PGPU_FETCH_DEPS=OFF && cmake --build build-san -j && ctest --test-dir build-san --output-on-failure`.
Last run 2026-12-12: 21/21 passed (`HistoryTest/runs/2026-12-12_141052Z_cpp-distributed-sanitizers_0000000`).
`-DP2PGPU_FUZZ=ON` (default `OFF`, Clang only; configure fails with another compiler) also builds the libFuzzer binaries.
Use it in a separate build directory with `-fsanitize=fuzzer-no-link,address,undefined`; the full command is in
`docs/features/fuzzing.md`. It changes no production target.

## Test commands

```powershell
ctest --test-dir build --output-on-failure      # every suite, including the fuzz replays
ctest --test-dir build -R '^fuzz_'               # only the fuzz replays (about 2 s)
.\build\test_runtime.exe ; .\build\test_integration.exe ; .\build\smoke.exe
```

Exit code 0 = pass. See `docs/TEST_RESULTS.md` for recorded results.

## Compute backend capability matrix

Only the CPU path executes operations today. GPU backends are **detection only** (`runtime/src/backend_registry.cpp`);
they are never selected because `compute_implemented=false`. Telemetry reporting a GPU is not usable compute.

| Backend | CMake option / find | Build guard | Detects devices | Executes ops | Test status |
|---|---|---|---|---|---|
| CPU (reference + GGUF CPU) | always | — | yes | **yes** | tested (ctest) |
| Vulkan (AMD/NVIDIA/Intel, Win/Linux) | `P2PGPU_ENABLE_VULKAN`, `find_package(Vulkan)` | `P2PGPU_HAVE_VULKAN` | enumeration code written | no | selection logic mock-tested; SDK path **not built or run on hardware** |
| CUDA (NVIDIA) | `P2PGPU_ENABLE_CUDA`, `find_package(CUDAToolkit)` | `P2PGPU_HAVE_CUDA` | enumeration code written | no | mock-tested only; SDK path **not built or run** |
| HIP/ROCm (AMD) | `P2PGPU_ENABLE_HIP`, `find_package(hip CONFIG)` | `P2PGPU_HAVE_HIP` | enumeration code written | no | mock-tested only; SDK path **not built or run** |
| Metal | — | — | no | no | not implemented |

This table is the telemetry/selection layer. GPU **compute** comes from llama.cpp's ggml backends when the runtime is
built with `-DP2PGPU_WITH_LLAMA=ON` plus a GPU flag (`-DP2PGPU_LLAMA_VULKAN=ON`, `_HIP`, `_CUDA`, `_METAL`): the
whole-model `GgufInferenceEngine` and, since 2026-11-17, the layer-range stage executor (`GgmlStageConfig::backend`,
`p2p_stage_worker`/`p2p_stage_head --backend --gpu-device`). See
[docs/features/sharded-inference.md](docs/features/sharded-inference.md#gpu-stages).

Without SDKs the build is unchanged and the runtime reports `sdk-not-compiled`; with an SDK but no device, `no-device`.
Selection (`BackendSelector`, preference list e.g. `vulkan,cuda,cpu`, optional CPU fallback) fails with `DeviceInvalid`
and per-backend reasons when a required backend is unusable. Verified (Windows, MinGW g++/Ninja, no Vulkan/CUDA/HIP
installed): CMake reports `Vulkan=FALSE CUDA=FALSE HIP=0`, builds cleanly, and all 5 ctest suites pass
(`backend_selection` is new). MSVC/Linux were not run here; the added CMake uses only standard `find_package` and the
existing harden function.

**llama.cpp:** `LlamaBackend::forward` (stage-based ComputeBackend) is still an explicit error stub. Real inference is a
**separate** API, `GgufInferenceEngine` (`gguf_inference.hpp`), backed by llama.cpp `v0.8.0`
(commit `8642541b…`, MIT, SHA-256-pinned tarball). See below and [docs/features/gguf-inference.md](docs/features/gguf-inference.md).

## Real GGUF inference (optional, `-DP2PGPU_WITH_LLAMA=ON`)

Default configure is unchanged and offline. With `P2PGPU_WITH_LLAMA=ON` the pinned llama.cpp tarball is downloaded at
configure time (or use `-DP2PGPU_LLAMA_SOURCE_DIR=<tree>` for offline builds; the tree must be the pinned release).

```
cmake -S . -B build-llama -G Ninja -DCMAKE_BUILD_TYPE=Release -DP2PGPU_WITH_LLAMA=ON [-DP2PGPU_LLAMA_VULKAN=ON|-DP2PGPU_LLAMA_CUDA=ON|-DP2PGPU_LLAMA_HIP=ON|-DP2PGPU_LLAMA_METAL=ON]
cmake --build build-llama && ctest --test-dir build-llama --output-on-failure
set P2PGPU_TEST_MODEL=path\to\model.gguf   (optional real smoke; also P2PGPU_TEST_BACKEND, P2PGPU_TEST_MODEL_SHA256)
build-llama\infer_cli.exe --list | <model> <cpu|cuda|rocm|vulkan|metal> "<prompt>" [max_tokens] [sha256]
```

| Backend | Option | Configure-time check | Runtime check | Status |
|---|---|---|---|---|
| CPU | always with `WITH_LLAMA` | — | — | **built, ran real Qwen2.5-0.5B inference (Windows, MinGW)** |
| Vulkan | `P2PGPU_LLAMA_VULKAN` | Vulkan headers+loader+`glslc` else `FATAL_ERROR` | built + Vulkan device enumerated by ggml, else `DeviceInvalid` | built and run 2026-11-23 on Windows with MSYS2 mingw64 (packages gcc, cmake, ninja, vulkan-headers, vulkan-loader, shaderc, spirv-headers): RX 7900 XT + RX 580, stage splits equal llama.cpp (HistoryTest/runs/2026-11-23_035300Z_sharded_901474c) |
| CUDA | `P2PGPU_LLAMA_CUDA` (+ optional `P2PGPU_CUDA_ARCHITECTURES`) | CUDA Toolkit with `nvcc` and cuBLAS else `FATAL_ERROR` | as above (ggml registry name "CUDA") | **not built/run** (no NVIDIA SDK/GPU on this host) |
| HIP/ROCm | `P2PGPU_LLAMA_HIP` (+ optional `P2PGPU_HIP_ARCHITECTURES`) | `hip`, `hipblas`, `rocblas` >= 6.1 (honours `ROCM_PATH`, `/opt/rocm`) else `FATAL_ERROR` | as above (ggml registry name "ROCm") | **not built/run** (no ROCm SDK on this host) |
| Metal | `P2PGPU_LLAMA_METAL` | Apple only else `FATAL_ERROR` | as above | **not built/run** (no Apple host) |

GPU options require `WITH_LLAMA`, CUDA and HIP are mutually exclusive. A request for a backend that was not built or
has no device fails with `DeviceInvalid` ("refusing to fall back"); there is never a silent CPU fallback. Verified
(configure only): Vulkan/CUDA/HIP/Metal `=ON` fail with explicit messages on this host. Only CPU executed real compute.

**Support levels (per vendor; never conflate them):**

| Level | Meaning | How established | NVIDIA CUDA | AMD ROCm/HIP |
|---|---|---|---|---|
| Compiled | llama.cpp backend built into the binary | `infer_cli --list` shows `cuda=1` / `rocm=1` | no (needs `-DP2PGPU_LLAMA_CUDA=ON`) | no (needs `-DP2PGPU_LLAMA_HIP=ON`) |
| Enumerated | ggml sees a device at runtime | `infer_cli --list` prints `device backend=...` | no | no |
| Executed | real tokens generated on that backend | ctest `gpu_smoke_cuda` / `gpu_smoke_rocm` **Passed** (not Skipped) with `P2PGPU_TEST_MODEL` | **never run** | **never run** |

Both GPU paths are therefore "integrated per llama.cpp's supported CMake flow, configure-checked, unexecuted". The
smoke tests are registered only when the backend is built and exit 77 (ctest "Skipped") when no device or model is
present. The `gpu_option_configure` ctest checks the configure-time failures (offline, no GPU needed). ROCm on Windows
needs `CMAKE_CXX_COMPILER` set to the ROCm clang (upstream treats the C++ compiler as hipcc there); on Linux set
`-DCMAKE_HIP_COMPILER=/opt/rocm/llvm/bin/clang++`. Example:
`cmake -S . -B build-cuda -G Ninja -DP2PGPU_WITH_LLAMA=ON -DP2PGPU_LLAMA_CUDA=ON && cmake --build build-cuda &&
set P2PGPU_TEST_MODEL=m.gguf && ctest --test-dir build-cuda -R gpu_smoke -V`.
Build notes: `GGML_NATIVE=OFF` (portable), OpenMP off, and `GGML_CPU_REPACK=OFF` because the Q4_0 repack kernel
segfaulted under MinGW-w64 GCC 16 (workaround, root cause not investigated). Not supported: pipeline-stage split
inference (llama.cpp runs whole models); the GGUF pre-validator also rejects tensor types absent from `gguf.hpp`.

## Troubleshooting

- *Process exits with 0xC0000135 on Windows:* the MinGW runtime DLLs are not on `PATH`; refresh the shell `PATH`.
- *FetchContent fails with `fork`/`child_copy` errors:* do not use `GIT_REPOSITORY` in MSYS builds; this project uses tarball URLs for that reason.
- *mTLS not built:* install OpenSSL development files and re-run CMake; the unit suite does not cover `mtls_transport.cpp` (see docs/THREAT-MODEL.md, "unverified").
- The legacy `Makefile` targets Linux g++ ≥ 12 with system libsodium/zstd/lz4 and is kept for reference only; CMake is authoritative.

## Verify dependencies (CVE check)

No live CVE-database lookup was performed by the authors of this change. Run before release:

```bash
osv-scanner --lockfile=CMakeLists.txt   # or: trivy fs . ; grype dir:.
```
