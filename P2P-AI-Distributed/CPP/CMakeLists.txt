# CMakeLists.txt -- P2P GPU distributed AI model network runtime.
#
# Purpose: builds the C++20 runtime library (p2pgpu_runtime), the unit/integration test
#   binary (test_runtime) and the smoke demo. Works with MinGW/MSVC/GCC/Clang.
# Security: CM-6/SA-15 hardened flags applied when the toolchain supports them
#   (stack protector, FORTIFY, PIE/RELRO on ELF, warnings-as-errors for OUR code only).
#   Third-party sources are fetched at PINNED tags/commits (SLSA / NIST SP 800-161);
#   override with -DP2PGPU_FETCH_DEPS=OFF to use system packages instead.
# Dependencies: zstd v1.5.7, lz4 v1.10.0, libsodium (via libsodium-cmake pinned commit),
#   optional OpenSSL (mTLS) found via find_package -- the mTLS transport is skipped if absent.
cmake_minimum_required(VERSION 3.20)
project(p2pgpu_runtime LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

option(P2PGPU_FETCH_DEPS "Fetch zstd/lz4/libsodium from pinned upstream sources" ON)
option(P2PGPU_WERROR "Treat warnings in project code as errors" ON)
option(P2PGPU_ENABLE_MTLS "Build the OpenSSL mTLS transport when OpenSSL is found" ON)

# PRC-F-39: AddressSanitizer + UndefinedBehaviorSanitizer for the WHOLE build (our code and the fetched/system
# libraries are compiled by the same toolchain, so they are instrumented as far as they are built here). Use
# -DCMAKE_BUILD_TYPE=RelWithDebInfo so the stack protector, FORTIFY_SOURCE and the other hardening flags below stay
# on (they need optimisation) and reports carry line numbers. A finding fails the test: UBSan recovery is off.
# SECURITY: dynamic detection of CWE-119/CWE-125/CWE-416/CWE-190/CWE-476 in every test (NIST SSDF PW.8, SA-11).
# DEV/CI ONLY: sanitized binaries are slower and larger and are never shipped. GCC/Clang only (MSVC: use /fsanitize=address).
option(P2PGPU_SANITIZE "Build with AddressSanitizer + UndefinedBehaviorSanitizer (GCC/Clang, dev/CI only)" OFF)
if(P2PGPU_SANITIZE)
  if(MSVC)
    message(FATAL_ERROR "P2PGPU_SANITIZE=ON needs GCC or Clang (MSVC: configure with /fsanitize=address yourself)")
  endif()
  add_compile_options(-fsanitize=address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer -g)
  add_link_options(-fsanitize=address,undefined)
  message(STATUS "P2PGPU_SANITIZE=ON: ASan + UBSan (dev/CI only; never ship these binaries)")
endif()

option(P2PGPU_ENABLE_VULKAN "Detect Vulkan devices if the Vulkan SDK/loader is found" ON)
option(P2PGPU_ENABLE_CUDA "Detect NVIDIA devices if the CUDA Toolkit is found" ON)
option(P2PGPU_ENABLE_HIP "Detect AMD devices if HIP/ROCm is found" ON)

include(CheckCXXCompilerFlag)
include(FetchContent)

# ---- Optional real GGUF inference (llama.cpp) ----------------------------------------
# OFF by default: the default configure stays offline-buildable and links no llama.cpp. When ON, llama.cpp is
# fetched at a PINNED release (tarball + SHA-256) or taken from P2PGPU_LLAMA_SOURCE_DIR for offline builds.
# GPU options map to llama.cpp's own backends (ggml CUDA / HIP / Vulkan / Metal); each one fails the CONFIGURE
# step if its SDK is missing -- no silent downgrade to CPU (CWE-755). CPU is always built with llama.cpp.
option(P2PGPU_WITH_LLAMA "Build real GGUF inference via vendored/fetched llama.cpp (needs network or P2PGPU_LLAMA_SOURCE_DIR)" OFF)
option(P2PGPU_LLAMA_CUDA "llama.cpp CUDA backend (NVIDIA; needs CUDA Toolkit)" OFF)
option(P2PGPU_LLAMA_HIP "llama.cpp HIP/ROCm backend (AMD; needs ROCm/HIP SDK)" OFF)
option(P2PGPU_LLAMA_VULKAN "llama.cpp Vulkan backend (needs Vulkan SDK incl. glslc)" OFF)
option(P2PGPU_LLAMA_METAL "llama.cpp Metal backend (Apple only)" OFF)
set(P2PGPU_CUDA_ARCHITECTURES "" CACHE STRING "Optional CMAKE_CUDA_ARCHITECTURES for the CUDA backend (e.g. 86;89); empty = llama.cpp default list")
set(P2PGPU_HIP_ARCHITECTURES "" CACHE STRING "Optional CMAKE_HIP_ARCHITECTURES / gfx targets for the HIP backend (e.g. gfx1100); empty = toolchain default")
set(P2PGPU_LLAMA_SOURCE_DIR "" CACHE PATH "Local llama.cpp source tree (skips download; must match the pinned release)")
set(P2PGPU_LLAMA_VERSION "v0.8.0")
set(P2PGPU_LLAMA_COMMIT "8642541b255bfb5dc39cd351a178be09013a55d6")
set(P2PGPU_LLAMA_SHA256 "1688A167A8EDD9499CDD0C19B8BD044F0FA184B466981977BBF2222D884953A4")

if(NOT P2PGPU_WITH_LLAMA)
  foreach(_gpu CUDA HIP VULKAN METAL)
    if(P2PGPU_LLAMA_${_gpu})
      message(FATAL_ERROR "P2PGPU_LLAMA_${_gpu}=ON requires -DP2PGPU_WITH_LLAMA=ON")
    endif()
  endforeach()
else()
  if(P2PGPU_LLAMA_CUDA AND P2PGPU_LLAMA_HIP)
    message(FATAL_ERROR "P2PGPU_LLAMA_CUDA and P2PGPU_LLAMA_HIP are mutually exclusive in llama.cpp")
  endif()
  if(P2PGPU_LLAMA_CUDA)
    find_package(CUDAToolkit QUIET)
    if(NOT CUDAToolkit_FOUND OR NOT CUDAToolkit_NVCC_EXECUTABLE)
      message(FATAL_ERROR "P2PGPU_LLAMA_CUDA=ON but the CUDA Toolkit (with nvcc) was not found (install it or set CUDAToolkit_ROOT; not falling back to CPU)")
    endif()
    if(NOT TARGET CUDA::cublas)
      message(FATAL_ERROR "P2PGPU_LLAMA_CUDA=ON but cuBLAS was not found in the CUDA Toolkit (llama.cpp's CUDA backend requires it)")
    endif()
    if(P2PGPU_CUDA_ARCHITECTURES)
      set(CMAKE_CUDA_ARCHITECTURES "${P2PGPU_CUDA_ARCHITECTURES}")
    endif()
  endif()
  if(P2PGPU_LLAMA_HIP)
    # llama.cpp's ggml-hip adds ROCM_PATH / /opt/rocm to the prefix path itself; mirror that so the check agrees.
    if(DEFINED ENV{ROCM_PATH})
      list(APPEND CMAKE_PREFIX_PATH "$ENV{ROCM_PATH}" "$ENV{ROCM_PATH}/lib64/cmake")
    elseif(EXISTS /opt/rocm)
      list(APPEND CMAKE_PREFIX_PATH /opt/rocm /opt/rocm/lib64/cmake)
    endif()
    find_package(hip CONFIG QUIET)
    find_package(hipblas CONFIG QUIET)
    find_package(rocblas CONFIG QUIET)
    if(NOT hip_FOUND OR NOT hipblas_FOUND OR NOT rocblas_FOUND)
      message(FATAL_ERROR "P2PGPU_LLAMA_HIP=ON but the ROCm/HIP SDK (hip, hipblas, rocblas; >= 6.1) was not found (set ROCM_PATH or CMAKE_PREFIX_PATH; not falling back to CPU)")
    endif()
    if(hip_VERSION VERSION_LESS 6.1)
      message(FATAL_ERROR "P2PGPU_LLAMA_HIP=ON requires HIP >= 6.1 (found ${hip_VERSION})")
    endif()
    if(P2PGPU_HIP_ARCHITECTURES)
      set(CMAKE_HIP_ARCHITECTURES "${P2PGPU_HIP_ARCHITECTURES}")
    endif()
  endif()
  if(P2PGPU_LLAMA_VULKAN)
    find_package(Vulkan QUIET COMPONENTS glslc)
    if(NOT Vulkan_FOUND OR NOT Vulkan_GLSLC_EXECUTABLE)
      message(FATAL_ERROR "P2PGPU_LLAMA_VULKAN=ON but the Vulkan SDK (headers, loader and glslc) was not found")
    endif()
  endif()
  if(P2PGPU_LLAMA_METAL AND NOT APPLE)
    message(FATAL_ERROR "P2PGPU_LLAMA_METAL=ON is only valid on Apple platforms")
  endif()

  # llama.cpp configuration: static, CPU always, no tools/tests/network features, portable (not -march=native).
  set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
  set(LLAMA_BUILD_COMMON OFF CACHE BOOL "" FORCE)
  set(LLAMA_BUILD_TESTS OFF CACHE BOOL "" FORCE)
  set(LLAMA_BUILD_TOOLS OFF CACHE BOOL "" FORCE)
  set(LLAMA_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
  set(LLAMA_BUILD_SERVER OFF CACHE BOOL "" FORCE)
  set(LLAMA_BUILD_APP OFF CACHE BOOL "" FORCE)
  set(LLAMA_BUILD_UI OFF CACHE BOOL "" FORCE)
  set(LLAMA_OPENSSL OFF CACHE BOOL "" FORCE)
  set(LLAMA_BUILD_HTML OFF CACHE BOOL "" FORCE)
  set(GGML_NATIVE OFF CACHE BOOL "" FORCE)
  set(GGML_OPENMP OFF CACHE BOOL "" FORCE)
  # Runtime Q4_0 repacking crashed (SIGSEGV in ggml_gemv_q4_0_8x8_q8_0) under MinGW-w64 GCC 16 on x86-64;
  # disabled for all targets until upstream/toolchain is verified. Costs some CPU speed, not correctness.
  set(GGML_CPU_REPACK OFF CACHE BOOL "" FORCE)
  set(GGML_BACKEND_DL OFF CACHE BOOL "" FORCE)
  set(GGML_CUDA ${P2PGPU_LLAMA_CUDA} CACHE BOOL "" FORCE)
  set(GGML_HIP ${P2PGPU_LLAMA_HIP} CACHE BOOL "" FORCE)
  set(GGML_VULKAN ${P2PGPU_LLAMA_VULKAN} CACHE BOOL "" FORCE)
  set(GGML_METAL ${P2PGPU_LLAMA_METAL} CACHE BOOL "" FORCE)
  if(P2PGPU_LLAMA_SOURCE_DIR)
    if(NOT EXISTS "${P2PGPU_LLAMA_SOURCE_DIR}/include/llama.h")
      message(FATAL_ERROR "P2PGPU_LLAMA_SOURCE_DIR does not contain llama.cpp (include/llama.h missing)")
    endif()
    add_subdirectory(${P2PGPU_LLAMA_SOURCE_DIR} ${CMAKE_BINARY_DIR}/_deps/llama-build EXCLUDE_FROM_ALL)
  else()
    FetchContent_Declare(llama_cpp  # ggml-org/llama.cpp ${P2PGPU_LLAMA_VERSION}, MIT license
      URL https://github.com/ggml-org/llama.cpp/archive/${P2PGPU_LLAMA_COMMIT}.tar.gz
      URL_HASH SHA256=${P2PGPU_LLAMA_SHA256}
      DOWNLOAD_EXTRACT_TIMESTAMP TRUE)
    FetchContent_MakeAvailable(llama_cpp)
  endif()
  message(STATUS "llama.cpp ${P2PGPU_LLAMA_VERSION} enabled: CPU=ON CUDA=${P2PGPU_LLAMA_CUDA} HIP=${P2PGPU_LLAMA_HIP} Vulkan=${P2PGPU_LLAMA_VULKAN} Metal=${P2PGPU_LLAMA_METAL}")
endif()

# ---- Dependencies -------------------------------------------------------------------
if(P2PGPU_FETCH_DEPS)
  set(ZSTD_BUILD_PROGRAMS OFF CACHE BOOL "" FORCE)
  set(ZSTD_BUILD_TESTS OFF CACHE BOOL "" FORCE)
  set(ZSTD_BUILD_SHARED OFF CACHE BOOL "" FORCE)
  set(ZSTD_BUILD_STATIC ON CACHE BOOL "" FORCE)
  # Tarball URLs + SHA-256 pins (no git submodule/sh dependency; SLSA-style integrity).
  FetchContent_Declare(zstd  # v1.5.7
    URL https://github.com/facebook/zstd/archive/ac66b19e6bd6b83238bf008eecc1298105298532.tar.gz
    URL_HASH SHA256=566EA800F5DF33B0B76E3FB2B93F95FFB58E82449074341B11FF2882B10CBC64
    SOURCE_SUBDIR build/cmake DOWNLOAD_EXTRACT_TIMESTAMP TRUE)
  set(LZ4_BUILD_CLI OFF CACHE BOOL "" FORCE)
  set(LZ4_BUILD_LEGACY_LZ4C OFF CACHE BOOL "" FORCE)
  set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
  set(BUILD_STATIC_LIBS ON CACHE BOOL "" FORCE)
  FetchContent_Declare(lz4  # v1.10.0
    URL https://github.com/lz4/lz4/archive/ebb370ca83af193212df4dcbadcc5d87bc0de2f0.tar.gz
    URL_HASH SHA256=EB1A93E934D4FD29DF6E2061BA0BF447568561764D758F4A5662C0E29370FFA9
    SOURCE_SUBDIR build/cmake DOWNLOAD_EXTRACT_TIMESTAMP TRUE)
  set(SODIUM_DISABLE_TESTS ON CACHE BOOL "" FORCE)
  # libsodium-cmake expects the libsodium sources in its libsodium/ subdir (a git submodule).
  FetchContent_Declare(sodium_cmake
    URL https://github.com/robinlinden/libsodium-cmake/archive/9b2848dfc1b917a9410f0de9d81059b26cbfaa8d.tar.gz
    URL_HASH SHA256=DFE8E7A8291A940A41C2EF73CC94B36981C28769A726892225EB27960CB443DD
    SOURCE_DIR ${CMAKE_BINARY_DIR}/_deps/sodium-wrapper DOWNLOAD_EXTRACT_TIMESTAMP TRUE)
  FetchContent_Declare(sodium_upstream  # libsodium 1.0.20
    URL https://github.com/jedisct1/libsodium/releases/download/1.0.20-RELEASE/libsodium-1.0.20.tar.gz
    URL_HASH SHA256=EBB65EF6CA439333C2BB41A0C1990587288DA07F6C7FD07CB3A18CC18D30CE19
    SOURCE_DIR ${CMAKE_BINARY_DIR}/_deps/sodium-wrapper/libsodium DOWNLOAD_EXTRACT_TIMESTAMP TRUE)
  FetchContent_MakeAvailable(zstd lz4)
  if(NOT TARGET sodium)
    FetchContent_GetProperties(sodium_cmake)
    if(NOT sodium_cmake_POPULATED)
      cmake_policy(PUSH)
      if(POLICY CMP0169)
        cmake_policy(SET CMP0169 OLD)
      endif()
      FetchContent_Populate(sodium_cmake)
      FetchContent_Populate(sodium_upstream)
      cmake_policy(POP)
    endif()
    add_subdirectory(${CMAKE_BINARY_DIR}/_deps/sodium-wrapper ${CMAKE_BINARY_DIR}/_deps/sodium-build EXCLUDE_FROM_ALL)
  endif()
  set(P2PGPU_ZSTD_TARGET libzstd_static)
  set(P2PGPU_LZ4_TARGET lz4_static)
  set(P2PGPU_SODIUM_TARGET sodium)
  # Fetched libs expose include dirs only in their own tree; add them explicitly.
  set(P2PGPU_EXTRA_INCLUDES ${zstd_SOURCE_DIR}/lib ${lz4_SOURCE_DIR}/lib
    ${CMAKE_BINARY_DIR}/_deps/sodium-wrapper/libsodium/src/libsodium/include)
else()
  find_package(zstd CONFIG REQUIRED)
  find_package(lz4 CONFIG REQUIRED)
  find_package(unofficial-sodium CONFIG REQUIRED)
  set(P2PGPU_ZSTD_TARGET zstd::libzstd)
  set(P2PGPU_LZ4_TARGET lz4::lz4)
  set(P2PGPU_SODIUM_TARGET unofficial-sodium::sodium)
endif()

set(P2PGPU_MTLS OFF)
if(P2PGPU_ENABLE_MTLS)
  find_package(OpenSSL QUIET)
  if(OpenSSL_FOUND OR OPENSSL_FOUND)
    set(P2PGPU_MTLS ON)
  else()
    message(STATUS "OpenSSL not found: mTLS transport NOT built (plain TCP is DEV ONLY)")
  endif()
endif()

# ---- Library ------------------------------------------------------------------------
set(P2PGPU_SOURCES
  runtime/src/gguf.cpp runtime/src/llama_adapter.cpp runtime/src/tcp_channel.cpp
  runtime/src/cluster_planner.cpp runtime/src/cluster_runtime.cpp runtime/src/prompt_verifier.cpp runtime/src/compression.cpp
  runtime/src/ed25519_verifier.cpp runtime/src/control_plane.cpp runtime/src/gguf_cpu_backend.cpp
  runtime/src/backend_registry.cpp runtime/src/verified_model.cpp runtime/src/gguf_inference.cpp
  runtime/src/stage_protocol.cpp runtime/src/session_checkpoint.cpp runtime/src/ggml_stage.cpp)
if(P2PGPU_MTLS)
  # mTLS transport, tail-stage worker and head-side driver building blocks. POSIX and Windows (Winsock and
  # Windows ACL checks since 2026-11-23, so the stage programs run natively on Windows GPUs).
  list(APPEND P2PGPU_SOURCES runtime/src/mtls_transport.cpp runtime/src/secure_file.cpp
       runtime/src/stage_worker.cpp runtime/src/stage_head.cpp)
endif()

add_library(p2pgpu_runtime STATIC ${P2PGPU_SOURCES})
target_include_directories(p2pgpu_runtime PUBLIC runtime/include)
target_include_directories(p2pgpu_runtime PRIVATE ${P2PGPU_EXTRA_INCLUDES})
target_compile_definitions(p2pgpu_runtime PUBLIC HAVE_ZSTD HAVE_LZ4 HAVE_SODIUM)
target_link_libraries(p2pgpu_runtime PUBLIC ${P2PGPU_ZSTD_TARGET} ${P2PGPU_LZ4_TARGET} ${P2PGPU_SODIUM_TARGET})
if(P2PGPU_MTLS)
  target_compile_definitions(p2pgpu_runtime PUBLIC HAVE_OPENSSL)
  target_link_libraries(p2pgpu_runtime PUBLIC OpenSSL::SSL OpenSSL::Crypto)
endif()
if(WIN32)
  # ws2_32: Winsock; advapi32: the DACL checks of secure_file.cpp (both are KnownDLLs, loaded from System32).
  target_link_libraries(p2pgpu_runtime PUBLIC ws2_32 advapi32)
endif()
if(P2PGPU_WITH_LLAMA)
  # PUBLIC defines describe which llama.cpp backends were BUILT; they never claim a device exists.
  target_compile_definitions(p2pgpu_runtime PUBLIC P2PGPU_WITH_LLAMA
    P2PGPU_LLAMA_VERSION_STR="${P2PGPU_LLAMA_VERSION}")
  foreach(_gpu CUDA HIP VULKAN METAL)
    if(P2PGPU_LLAMA_${_gpu})
      target_compile_definitions(p2pgpu_runtime PUBLIC P2PGPU_LLAMA_BUILT_${_gpu})
    endif()
  endforeach()
  target_link_libraries(p2pgpu_runtime PRIVATE llama)
  # llama.cpp's public include dirs come with the target; Werror below applies to our code only.
endif()

# Optional GPU SDK detection (enumeration only; no GPU kernels yet). Each is OFF-safe: if the SDK is
# absent the define is not set and the runtime reports "sdk-not-compiled". Use -DP2PGPU_ENABLE_<X>=OFF to skip.
if(P2PGPU_ENABLE_VULKAN)
  find_package(Vulkan QUIET)
  if(Vulkan_FOUND)
    target_compile_definitions(p2pgpu_runtime PUBLIC P2PGPU_HAVE_VULKAN)
    target_link_libraries(p2pgpu_runtime PUBLIC Vulkan::Vulkan)
  endif()
endif()
if(P2PGPU_ENABLE_CUDA)
  find_package(CUDAToolkit QUIET)
  if(CUDAToolkit_FOUND)
    target_compile_definitions(p2pgpu_runtime PUBLIC P2PGPU_HAVE_CUDA)
    target_link_libraries(p2pgpu_runtime PUBLIC CUDA::cudart)
  endif()
endif()
if(P2PGPU_ENABLE_HIP)
  find_package(hip CONFIG QUIET)
  if(hip_FOUND)
    target_compile_definitions(p2pgpu_runtime PUBLIC P2PGPU_HAVE_HIP __HIP_PLATFORM_AMD__)
    target_link_libraries(p2pgpu_runtime PUBLIC hip::host)
  endif()
endif()
message(STATUS "GPU SDKs: Vulkan=${Vulkan_FOUND} CUDA=${CUDAToolkit_FOUND} HIP=${hip_FOUND} (device detection for telemetry; GPU compute comes from -DP2PGPU_LLAMA_<GPU>=ON)")

# ---- Hardening / warnings (project code only) ----------------------------------------
function(p2pgpu_harden target)
  if(MSVC)
    target_compile_options(${target} PRIVATE /W4 /GS)
    if(P2PGPU_WERROR)
      target_compile_options(${target} PRIVATE /WX)
    endif()
    return()
  endif()
  target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic)
  if(P2PGPU_WERROR)
    target_compile_options(${target} PRIVATE -Werror)
  endif()
  # SECURITY-WARNING: GCC 12+ at -O3 reports -Wfree-nonheap-object / -Wstringop-overflow from inside libstdc++
  # std::vector growth paths (push_back/resize after reserve) in correct code, e.g. bytes.hpp put_u8/put_u32.
  # Those two stay enabled as visible warnings but no longer fail the build; every other warning still errors.
  # Runtime memory-safety controls (FORTIFY_SOURCE=3, stack protector, RELRO) are unaffected.
  # TODO(security): drop this once the CI compiler stops emitting them for the flagged call sites.
  if(P2PGPU_WERROR AND CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    target_compile_options(${target} PRIVATE -Wno-error=free-nonheap-object -Wno-error=stringop-overflow)
  endif()
  # SECURITY-WARNING: with -fsanitize GCC's optimiser reports -Warray-bounds / -Wmaybe-uninitialized from inside
  # libstdc++ (std::vector assignment, std::function in <regex>) in correct code. Under P2PGPU_SANITIZE only, those
  # two stay visible warnings; the sanitizers themselves (which abort on a real out-of-bounds access or use of
  # uninitialised memory at run time) are the control that matters for them. Non-sanitizer builds keep -Werror.
  # TODO(security): drop once the CI GCC stops emitting them under ASan.
  if(P2PGPU_SANITIZE AND P2PGPU_WERROR AND CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    target_compile_options(${target} PRIVATE -Wno-error=array-bounds -Wno-error=maybe-uninitialized)
  endif()
  check_cxx_compiler_flag(-fstack-protector-strong HAS_SSP)
  if(HAS_SSP)
    target_compile_options(${target} PRIVATE -fstack-protector-strong)
  endif()
  if(NOT WIN32 AND CMAKE_BUILD_TYPE MATCHES "Rel")
    target_compile_definitions(${target} PRIVATE _FORTIFY_SOURCE=3)
  endif()
  if(NOT WIN32 AND NOT APPLE)
    target_link_options(${target} PRIVATE -Wl,-z,relro,-z,now)
  endif()
endfunction()

p2pgpu_harden(p2pgpu_runtime)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release)
endif()

# ---- Executables --------------------------------------------------------------------
add_executable(test_runtime runtime/tests/test_runtime.cpp)
target_link_libraries(test_runtime PRIVATE p2pgpu_runtime)
# Shared plan vector written by the Go gateway's plan signer test (protocol/examples/plan-v1.txt);
# test_runtime also looks in ./protocol/examples, where the runtime image keeps it.
target_compile_definitions(test_runtime PRIVATE
  P2PGPU_PLAN_VECTOR_SRC="${CMAKE_CURRENT_SOURCE_DIR}/protocol/examples/plan-v1.txt"
  P2PGPU_CONTROL_VECTOR_SRC="${CMAKE_CURRENT_SOURCE_DIR}/protocol/examples/control-v1.txt")
p2pgpu_harden(test_runtime)

add_executable(test_integration runtime/tests/test_integration.cpp)
target_link_libraries(test_integration PRIVATE p2pgpu_runtime)
p2pgpu_harden(test_integration)
add_executable(test_backend runtime/tests/test_backend.cpp)
target_link_libraries(test_backend PRIVATE p2pgpu_runtime)
p2pgpu_harden(test_backend)
add_executable(interop_tool runtime/src/interop_tool.cpp)
target_link_libraries(interop_tool PRIVATE p2pgpu_runtime)
p2pgpu_harden(interop_tool)
add_executable(smoke runtime/src/smoke_main.cpp)
target_link_libraries(smoke PRIVATE p2pgpu_runtime)
p2pgpu_harden(smoke)
add_executable(test_inference runtime/tests/test_inference.cpp)
target_link_libraries(test_inference PRIVATE p2pgpu_runtime)
p2pgpu_harden(test_inference)
# PRC-D-06: hash and load the same open model file (CWE-367).
add_executable(test_verified_model runtime/tests/test_verified_model.cpp)
target_link_libraries(test_verified_model PRIVATE p2pgpu_runtime)
p2pgpu_harden(test_verified_model)
# PRC-D-02 / PRC-D-04: cluster plan path and prompt-verified message ladder.
add_executable(test_cluster_runtime runtime/tests/test_cluster_runtime.cpp)
target_link_libraries(test_cluster_runtime PRIVATE p2pgpu_runtime)
p2pgpu_harden(test_cluster_runtime)
add_executable(infer_cli runtime/src/infer_cli.cpp)
target_link_libraries(infer_cli PRIVATE p2pgpu_runtime)
p2pgpu_harden(infer_cli)

enable_testing()
add_test(NAME runtime_unit COMMAND test_runtime)
add_test(NAME integration COMMAND test_integration)
add_test(NAME backend_selection COMMAND test_backend)
add_test(NAME gguf_inference_boundaries COMMAND test_inference)
add_test(NAME verified_model_toctou COMMAND test_verified_model)
add_test(NAME cluster_runtime COMMAND test_cluster_runtime)
# Configure-time availability tests: re-configure this project in a scratch dir with each GPU option ON and assert
# the outcome matches the host (explicit FATAL_ERROR when the SDK is absent; "SKIPPED" when it is present, since a
# full vendor build is out of scope for a unit test). Needs no network: the llama block fails before any fetch.
add_test(NAME gpu_option_configure
  COMMAND ${CMAKE_COMMAND} -DSRC=${CMAKE_SOURCE_DIR} -DWORK=${CMAKE_BINARY_DIR}/gpu_option_configure
    -DGENERATOR=${CMAKE_GENERATOR} -P ${CMAKE_SOURCE_DIR}/runtime/tests/gpu_option_configure.cmake)
set_tests_properties(gpu_option_configure PROPERTIES SKIP_REGULAR_EXPRESSION "SKIPPED")
# Conditional GPU execution smokes: registered only for backends that were BUILT. They exit 77 (ctest "Skipped",
# never "Passed") when no device or no model is available, 0 only when real tokens were generated on that backend.
if(P2PGPU_WITH_LLAMA AND P2PGPU_LLAMA_CUDA)
  add_test(NAME gpu_smoke_cuda COMMAND test_inference --gpu-smoke cuda)
  set_tests_properties(gpu_smoke_cuda PROPERTIES SKIP_RETURN_CODE 77)
endif()
if(P2PGPU_WITH_LLAMA AND P2PGPU_LLAMA_HIP)
  add_test(NAME gpu_smoke_rocm COMMAND test_inference --gpu-smoke rocm)
  set_tests_properties(gpu_smoke_rocm PROPERTIES SKIP_RETURN_CODE 77)
endif()
add_executable(test_sharded runtime/tests/test_sharded.cpp)
target_link_libraries(test_sharded PRIVATE p2pgpu_runtime)
p2pgpu_harden(test_sharded)
add_test(NAME sharded_inference COMMAND test_sharded)
# Chains of three and more stages, link probes, f16 activations, fair scheduling, checkpoints and recovery, the link
# planner and the ring collectives (runtime/tests/test_pipeline.cpp). Mock stages; a real model with P2PGPU_TEST_MODEL.
add_executable(test_pipeline runtime/tests/test_pipeline.cpp)
target_link_libraries(test_pipeline PRIVATE p2pgpu_runtime)
p2pgpu_harden(test_pipeline)
add_test(NAME stage_pipeline COMMAND test_pipeline)
set_tests_properties(stage_pipeline PROPERTIES TIMEOUT 120)
# Benchmark tool (docs/commands/p2p-stage-bench.md): loopback only, plaintext, DEV ONLY; never part of an image.
add_executable(p2p_stage_bench runtime/src/stage_bench_main.cpp)
target_link_libraries(p2p_stage_bench PRIVATE p2pgpu_runtime)
p2pgpu_harden(p2p_stage_bench)
add_test(NAME stage_bench_collectives COMMAND p2p_stage_bench --mode collectives --ranks 2 --rounds 3)
set_tests_properties(stage_bench_collectives PROPERTIES PASS_REGULAR_EXPRESSION "\"kind\":\"tensor_parallel_estimate\"" TIMEOUT 60)
# Operator tool (docs/commands/p2p-stage-plan.md): places the stages from measured links. No network, no keys. Its test
# is with the other Python tests below.
add_executable(p2p_stage_plan runtime/src/stage_plan_main.cpp)
target_link_libraries(p2p_stage_plan PRIVATE p2pgpu_runtime)
p2pgpu_harden(p2p_stage_plan)
# The real-model smoke runs inside test_inference when P2PGPU_TEST_MODEL (and optionally P2PGPU_TEST_BACKEND,
# P2PGPU_TEST_MODEL_SHA256) are set in the environment; otherwise it reports SKIPPED. The build never fetches models.
add_test(NAME smoke_two_stage COMMAND smoke)
# mTLS loopback suite: real TLS 1.3 handshakes over 127.0.0.1 with a throw-away
# PKI generated at test time (good path plus every fail-closed case: untrusted CA,
# identity and SAN mismatch, revoked cert, handshake/read deadlines).
# SECURITY: exercises NIST SC-8/IA-3 controls and CWE-295/297/299/400 regressions.
# POSIX and Windows (2026-11-23); on Windows the permission cases use DACLs instead of mode bits.
if(P2PGPU_MTLS)
  find_package(Threads REQUIRED)
  add_executable(test_mtls runtime/tests/test_mtls.cpp)
  target_link_libraries(test_mtls PRIVATE p2pgpu_runtime Threads::Threads)
  p2pgpu_harden(test_mtls)
  add_test(NAME mtls_loopback COMMAND test_mtls)
  set_tests_properties(mtls_loopback PROPERTIES TIMEOUT 60)
  # p2p_stage_worker: long-running tail-stage server over mTLS (docs/commands/p2p-stage-worker.md).
  # Real compute needs -DP2PGPU_WITH_LLAMA=ON; without it the binary exits 1 at model load with a clear error.
  add_executable(p2p_stage_worker runtime/src/stage_worker_main.cpp)
  target_link_libraries(p2p_stage_worker PRIVATE p2pgpu_runtime)
  p2pgpu_harden(p2p_stage_worker)
  # Invalid arguments are rejected before any network or file access (fail fast, no partial start).
  add_test(NAME stage_worker_usage COMMAND p2p_stage_worker --listen 127.0.0.1:0)
  set_tests_properties(stage_worker_usage PROPERTIES PASS_REGULAR_EXPRESSION "error: --listen: expected IPV4:PORT")
  # p2p_stage_head: head-side driver that runs stage 0 with a gateway-signed plan (docs/commands/p2p-stage-head.md).
  # Real compute needs -DP2PGPU_WITH_LLAMA=ON; without it the binary exits 1 at model load with a clear error.
  add_executable(p2p_stage_head runtime/src/stage_head_main.cpp)
  # Threads: the resident mode's stdin watcher for caller-initiated cancel (stage_head_main.cpp, PRC-F-11).
  target_link_libraries(p2p_stage_head PRIVATE p2pgpu_runtime Threads::Threads)
  p2pgpu_harden(p2p_stage_head)
  # Invalid arguments are rejected before any network or file access, and a prompt on argv is refused (CWE-214).
  add_test(NAME stage_head_usage COMMAND p2p_stage_head --connect 127.0.0.1:0)
  set_tests_properties(stage_head_usage PROPERTIES PASS_REGULAR_EXPRESSION "error: --connect: expected IPV4:PORT")
  add_test(NAME stage_head_no_argv_prompt COMMAND p2p_stage_head --prompt secret)
  set_tests_properties(stage_head_no_argv_prompt PROPERTIES PASS_REGULAR_EXPRESSION "error: --prompt: is not supported")
  # --print-public-key end to end: a fixed 0600 seed prints its known public key, and a 0644 seed is refused.
  # The script writes its seed files in the build tree only (never the source tree) and removes them.
  add_test(NAME stage_worker_print_public_key
           COMMAND ${CMAKE_COMMAND} -DWORKER=$<TARGET_FILE:p2p_stage_worker>
                   -DWORK=${CMAKE_CURRENT_BINARY_DIR}/stage_worker_pubkey -P
                   ${CMAKE_CURRENT_SOURCE_DIR}/runtime/tests/stage_worker_pubkey.cmake)
endif()
find_package(Python3 COMPONENTS Interpreter)
if(Python3_FOUND)
  add_test(NAME interop_python COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tools/interop_test.py $<TARGET_FILE:interop_tool>)
  add_test(NAME control_vectors_python COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tools/control_vectors.py)
  add_test(NAME stage_plan COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tools/stage_plan_test.py $<TARGET_FILE:p2p_stage_plan>)
endif()

# ---- Fuzz targets (runtime/fuzz) --------------------------------------------------------
# Every decoder that reads bytes from a peer, a model file or an operator file has a fuzz target. Each target
# is always built as a regression replay (fuzz_<name>, any compiler) that ctest runs: seeds, truncations,
# bit flips and fixed-seed random mutations. With -DP2PGPU_FUZZ=ON (Clang only) each target is also built as a
# coverage-guided libFuzzer binary (fuzz_<name>_libfuzzer); add -fsanitize=address,undefined through
# CMAKE_CXX_FLAGS for the whole build so the runtime library is instrumented too. See docs/features/fuzzing.md.
# SECURITY: dynamic testing of every untrusted-input parser (NIST SSDF PW.8, SP 800-53 SA-11(8); CWE-20,
# CWE-125, CWE-190, CWE-409, CWE-770).
option(P2PGPU_FUZZ "Also build libFuzzer binaries for the fuzz targets (Clang only)" OFF)
set(P2PGPU_FUZZ_TARGETS plan frame messages gguf decompress)
if(P2PGPU_MTLS)
  # The text target covers the stage binaries' command lines and trust files, which need the mTLS build.
  list(APPEND P2PGPU_FUZZ_TARGETS text)
endif()
if(P2PGPU_FUZZ AND NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
  message(FATAL_ERROR "P2PGPU_FUZZ=ON needs Clang (libFuzzer)")
endif()
foreach(_f ${P2PGPU_FUZZ_TARGETS})
  add_executable(fuzz_${_f} runtime/fuzz/fuzz_${_f}.cpp runtime/fuzz/fuzz_replay_main.cpp)
  target_link_libraries(fuzz_${_f} PRIVATE p2pgpu_runtime)
  p2pgpu_harden(fuzz_${_f})
  add_test(NAME fuzz_${_f} COMMAND fuzz_${_f})
  set_tests_properties(fuzz_${_f} PROPERTIES TIMEOUT 300 PASS_REGULAR_EXPRESSION "all passed")
  if(P2PGPU_FUZZ)
    add_executable(fuzz_${_f}_libfuzzer runtime/fuzz/fuzz_${_f}.cpp)
    target_link_libraries(fuzz_${_f}_libfuzzer PRIVATE p2pgpu_runtime)
    p2pgpu_harden(fuzz_${_f}_libfuzzer)
    target_compile_options(fuzz_${_f}_libfuzzer PRIVATE -fsanitize=fuzzer)
    target_link_options(fuzz_${_f}_libfuzzer PRIVATE -fsanitize=fuzzer)
  endif()
endforeach()
