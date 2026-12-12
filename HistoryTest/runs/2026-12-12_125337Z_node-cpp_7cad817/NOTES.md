# Notes for 2026-12-12_125337Z_node-cpp_7cad817

## 2026-12-12 12:53 UTC

Full CMake build needs FetchContent from GitHub (blocked in cloud); this compiles only src/logjson.cpp + tests/logjson.cpp + tests/test_main.cpp against system nlohmann-json 3.11.3 (same version the CMake file pins).
