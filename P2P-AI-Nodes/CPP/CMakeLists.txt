cmake_minimum_required(VERSION 3.20)
project(p2pnode_cpp VERSION 0.1.0 LANGUAGES C CXX)

# SECURITY: pinned dependency tags (SLSA/SSDF PS.3); see docs/SECURITY-LOG.md for CVE check status.
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release)
endif()

include(FetchContent)
set(FETCHCONTENT_QUIET ON)

FetchContent_Declare(json URL https://github.com/nlohmann/json/archive/refs/tags/v3.11.3.tar.gz
  URL_HASH SHA256=0d8ef5af7f9794e3263480193c491549b2ba6cc74bb018906202ada498a79406 DOWNLOAD_EXTRACT_TIMESTAMP ON)
# cpp-httplib is header-only: fetch just httplib.h at tag v0.62.0 (2026-10-18), pinned by SHA-256 of
# the file (also equal to `git show v0.62.0:httplib.h | sha256sum`). Upgraded from 0.18.3 for
# upstream security fixes; see docs/SECURITY-LOG.md.
FetchContent_Declare(httplib URL https://raw.githubusercontent.com/yhirose/cpp-httplib/v0.62.0/httplib.h
  URL_HASH SHA256=2d02fed52c7ddc501bbc489c770bcd7e4e92cf257a59c0b9048d59133bdaf7a0 DOWNLOAD_NO_EXTRACT TRUE)
FetchContent_Declare(zlib URL https://github.com/madler/zlib/archive/refs/tags/v1.3.1.tar.gz
  URL_HASH SHA256=17e88863f3600672ab49182f217281b6fc4d3c762bde361935e436a95214d05c DOWNLOAD_EXTRACT_TIMESTAMP ON)
FetchContent_Declare(monocypher URL https://monocypher.org/download/monocypher-4.0.2.tar.gz
  URL_HASH SHA256=38d07179738c0c90677dba3ceb7a7b8496bcfea758ba1a53e803fed30ae0879c DOWNLOAD_EXTRACT_TIMESTAMP ON)

set(JSON_BuildTests OFF CACHE INTERNAL "")
set(ZLIB_BUILD_EXAMPLES OFF CACHE INTERNAL "")
set(SKIP_INSTALL_ALL ON CACHE INTERNAL "")
FetchContent_MakeAvailable(json httplib zlib monocypher)

# Monocypher is fetched as plain sources (no CMake project of its own).
add_library(monocypher STATIC ${monocypher_SOURCE_DIR}/src/monocypher.c ${monocypher_SOURCE_DIR}/src/optional/monocypher-ed25519.c)
target_include_directories(monocypher PUBLIC ${monocypher_SOURCE_DIR}/src ${monocypher_SOURCE_DIR}/src/optional)

add_library(p2pnode_lib STATIC
  src/config.cpp src/crypto.cpp src/compression.cpp src/policy.cpp src/models.cpp
  src/http.cpp src/discovery.cpp src/netpolicy.cpp src/ollama.cpp src/pull_quota.cpp src/executor.cpp src/lifecycle.cpp src/sandbox.cpp src/node.cpp
  src/selftrain.cpp src/selftrain_eval.cpp src/tool.cpp src/embed.cpp src/model_info.cpp src/breaker.cpp src/activity.cpp src/joblog.cpp src/logjson.cpp)
target_include_directories(p2pnode_lib PUBLIC src ${zlib_SOURCE_DIR} ${zlib_BINARY_DIR} ${httplib_SOURCE_DIR})
target_link_libraries(p2pnode_lib PUBLIC nlohmann_json::nlohmann_json monocypher zlibstatic)
if(WIN32)
  target_compile_definitions(p2pnode_lib PUBLIC _WIN32_WINNT=0x0A00)
  if(MINGW)
    # Static runtime so the binary runs without MinGW DLLs on PATH.
    target_link_options(p2pnode_lib PUBLIC -static)
  endif()
  # advapi32: owner-only ACL on the identity key file (crypto.cpp); user32: GetLastInputInfo for the idle detector
  # (selftrain.cpp)
  target_link_libraries(p2pnode_lib PUBLIC ws2_32 bcrypt advapi32 user32)
endif()
find_package(Threads REQUIRED)
target_link_libraries(p2pnode_lib PUBLIC Threads::Threads)

# ---- TLS to the gateway (https, optional mTLS + pin) --------------------------------
# SECURITY: enables CPPHTTPLIB_OPENSSL_SUPPORT so gateway_url may be https:// with chain + hostname
# verification always on (CWE-295/297/319, NIST SC-8). OpenSSL comes from the system (>= 3.0 for
# SSL_get1_peer_certificate); keep it patched via the OS (RHSA/USN, or `pacman -Syu` in MSYS2).
# Windows/MinGW (since 2026-11-23): the build links statically, so it needs OpenSSL's static
# libraries, for example MSYS2's mingw-w64-x86_64-openssl (libssl.a, libcrypto.a). TLS is on by
# default when they are found and off (with a message) when not; -DP2PNODE_TLS=ON makes a missing
# OpenSSL a configure error. Without a tls.ca_file, httplib checks the gateway's chain against the
# Windows certificate store (Schannel) as well as OpenSSL; with a ca_file, OpenSSL alone, so a
# private CA works without touching the Windows store.
if(MINGW)
  # SECURITY: static OpenSSL, so the binary never loads a libssl DLL found on PATH or next to it
  # (DLL search-order hijacking, CWE-427).
  set(OPENSSL_USE_STATIC_LIBS TRUE)
endif()
if(WIN32 AND NOT DEFINED P2PNODE_TLS)
  find_package(OpenSSL 3.0 QUIET)
  if(OPENSSL_FOUND)
    set(_p2pnode_tls_default ON)
  else()
    set(_p2pnode_tls_default OFF)
    message(STATUS "p2pnode: no static OpenSSL >= 3.0 found; building without TLS (install mingw-w64-x86_64-openssl)")
  endif()
elseif(WIN32)
  set(_p2pnode_tls_default OFF)
else()
  set(_p2pnode_tls_default ON)
endif()
option(P2PNODE_TLS "Build https/mTLS support for the gateway link (needs OpenSSL >= 3.0)" ${_p2pnode_tls_default})
if(P2PNODE_TLS)
  find_package(OpenSSL 3.0 REQUIRED)
  target_compile_definitions(p2pnode_lib PUBLIC CPPHTTPLIB_OPENSSL_SUPPORT)
  target_link_libraries(p2pnode_lib PUBLIC OpenSSL::SSL OpenSSL::Crypto)
  if(WIN32)
    # crypt32: httplib reads the Windows certificate store and runs the Schannel chain check;
    # static libcrypto also needs ws2_32 and crypt32 after it on the link line.
    target_link_libraries(p2pnode_lib PUBLIC crypt32 ws2_32)
  endif()
  message(STATUS "p2pnode: TLS enabled (OpenSSL ${OPENSSL_VERSION})")
else()
  message(STATUS "p2pnode: TLS disabled; https gateway_url and tls.* are rejected at config load")
endif()
# SECURITY: hardening and warnings (CWE-121/CWE-190 mitigations, STIG APSC-DV-002590)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(p2pnode_lib PRIVATE -Wall -Wextra -Wformat-security -fstack-protector-strong)
endif()

add_executable(p2pnode src/main.cpp)
target_link_libraries(p2pnode PRIVATE p2pnode_lib)

enable_testing()
add_executable(p2pnode_tests tests/unit.cpp tests/integration.cpp tests/tls.cpp tests/netpolicy.cpp tests/discovery.cpp tests/selftrain.cpp
  tests/tool.cpp tests/status_timeout.cpp tests/logjson.cpp tests/test_main.cpp)
target_link_libraries(p2pnode_tests PRIVATE p2pnode_lib)
target_compile_definitions(p2pnode_tests PRIVATE VECTORS_PATH="${CMAKE_CURRENT_SOURCE_DIR}/../spec/vectors.json" PROTOCOL_VECTORS_PATH="${CMAKE_CURRENT_SOURCE_DIR}/../../decentralized/protocol/vectors/vectors.json")
add_test(NAME p2pnode_tests COMMAND p2pnode_tests)
# Deterministic: tests must not depend on the host GPU (NVIDIA/AMD/WMI probing disabled).
set_tests_properties(p2pnode_tests PROPERTIES ENVIRONMENT "P2P_NODE_GPU_PROBE=0")
