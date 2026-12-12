// gguf_inference.hpp -- REAL GGUF prompt/completion inference through llama.cpp (optional build).
// Purpose: a distinct, honest inference API next to the deterministic CPU reference backend. It loads a GGUF
//   model with llama.cpp (CPU, CUDA, HIP/ROCm, Vulkan or Metal as built) and generates text for a prompt.
//   It is NOT a ComputeBackend: llama.cpp runs whole models, not pipeline stages, so stage-split execution is
//   out of scope here (load_stage-style APIs remain served by the reference backend only).
// Build: real inference needs -DP2PGPU_WITH_LLAMA=ON. Without it every load() fails with a clear error and
//   llama_build_info().llama_enabled is false. Nothing here ever substitutes a different backend than requested.
// Trust boundary: the model path/bytes and the prompt are untrusted. The file is structurally validated by the
//   bounds-checked GGUF parser (gguf.hpp) BEFORE llama.cpp sees it; an optional SHA-256 pin is verified first.
// Security: fail closed (CWE-755) -- requested backend not built / no device / load failure => error, never a
//   silent CPU fallback; bounded prompt/output/context (CWE-770); no paths in errors beyond the caller's own.
//   NIST SP 800-53 SI-10 (input validation), SA-12/SR-3 (pinned supply chain), ADR-005 (digest identity).
#pragma once
#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>
#include <vector>
#include "compute_backend.hpp"
#include "result.hpp"
#include "verified_model.hpp"

namespace p2pgpu {

// Which llama.cpp backends this binary was BUILT with. Says nothing about devices being present.
struct LlamaBuildInfo {
  bool llama_enabled = false;  // built with P2PGPU_WITH_LLAMA=ON
  bool cpu = false, cuda = false, rocm = false, vulkan = false, metal = false;
  std::string version;         // pinned llama.cpp release, empty if disabled
  bool built(BackendKind k) const;
};
LlamaBuildInfo llama_build_info();

// A device llama.cpp/ggml actually enumerated at runtime.
struct InferenceDevice {
  BackendKind kind = BackendKind::kCpu;
  std::string name;
};
// Real enumeration (empty list + no error when llama is disabled).
std::vector<InferenceDevice> enumerate_inference_devices();

// Pure decision function (testable with injected inventory): is `want` runnable given what was built and
// which devices exist? Errors are explicit and actionable. CPU needs only llama_enabled.
Status check_backend_request(const LlamaBuildInfo& info, const std::vector<InferenceDevice>& devices,
                             BackendKind want);

// Resolves (backend kind, index among that kind's devices) to the ggml device name ("CPU" for kCpu, e.g.
// "Vulkan0" for the first Vulkan device). Used by the layer-range stage executor (ggml_stage.hpp), which talks
// to ggml directly. Errors exactly like check_backend_request, plus DeviceInvalid for an index past the last
// device. SECURITY: never substitutes another backend or device (fail closed).
Result<std::string> resolve_inference_device(BackendKind want, uint32_t index);

struct InferenceConfig {
  BackendKind backend = BackendKind::kCpu;  // exact backend required; never substituted
  uint32_t gpu_device_index = 0;            // index among devices of `backend` (GPU kinds only)
  uint32_t n_ctx = 2048;                    // context tokens, 64..32768
  int32_t n_threads = 0;                    // 0 => hardware concurrency
  std::string expected_sha256;              // optional hex SHA-256 pin of the model file (ADR-005)
  uint64_t max_model_bytes = 8ull << 30;    // refuse larger files (CWE-770)
};

struct CompletionRequest {
  std::string prompt;
  uint32_t max_new_tokens = 32;  // 1..4096
};

struct CompletionResult {
  std::string text;
  uint32_t prompt_tokens = 0;
  uint32_t generated_tokens = 0;
  bool hit_eos = false;
  std::string backend;  // backend that executed (e.g. "cpu", "vulkan")
  std::string device;   // device name reported by ggml
};

class GgufInferenceEngine {
 public:
  ~GgufInferenceEngine();
  GgufInferenceEngine(const GgufInferenceEngine&) = delete;
  GgufInferenceEngine& operator=(const GgufInferenceEngine&) = delete;

  // Validates, then loads the model. Error codes: InvalidTransition (llama not built), DeviceInvalid
  // (backend not built / no device), InvalidArgument/BadMagic/Truncated/UnsupportedVersion (bad file),
  // ChecksumMismatch (digest pin), ModelNotAllowed (architecture llama.cpp rejects), ResourceExhausted.
  static Result<std::unique_ptr<GgufInferenceEngine>> load(const std::filesystem::path& model,
                                                           const InferenceConfig& cfg);
  // Greedy (deterministic) completion.
  Result<CompletionResult> complete(const CompletionRequest& req);

  const std::string& architecture() const { return arch_; }
  const std::string& backend_name() const { return backend_; }
  const std::string& device_name() const { return device_; }

 private:
  struct Impl;
  GgufInferenceEngine();
  std::unique_ptr<Impl> impl_;
  std::string arch_, backend_, device_;
};

// Pre-flight structural validation shared by load() and tests (no llama.cpp needed). Rejects non-GGUF, wrong
// version, truncated/corrupt structure, oversized files, missing architecture and digest mismatches.
Status validate_gguf_for_inference(const std::filesystem::path& model, const InferenceConfig& cfg,
                                   std::string* architecture_out = nullptr);

// Same checks on an ALREADY OPEN, hashed model (VerifiedModelFile): parses via vm.stable_path() (same inode) and
// compares cfg.expected_sha256 with the digest of the open descriptor. Use this when the caller will also load from
// vm, so hash, validation and load share one open file (CWE-367, PRC-D-06).
Status validate_gguf_for_inference(const VerifiedModelFile& vm, const InferenceConfig& cfg,
                                   std::string* architecture_out = nullptr);

}  // namespace p2pgpu
