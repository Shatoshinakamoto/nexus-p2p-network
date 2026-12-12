// gguf_inference.cpp -- implementation of the real GGUF inference engine (see gguf_inference.hpp).
// Purpose: pre-flight validation (always compiled, llama.cpp-free) + llama.cpp bridge (only with
//   P2PGPU_WITH_LLAMA). llama.cpp is used as-is for kernels (ADR-010); we only select devices and drive decode.
// Inputs/trust boundary: model file, prompt, config -- all untrusted. Outputs: generated text or an Error.
// Security: CWE-755 fail closed (no backend substitution), CWE-770 bounded sizes, CWE-20 validation before the
//   third-party parser runs, ADR-005 optional SHA-256 pin, CWE-209 no internal details beyond llama's own message.
// Dependencies: libsodium (SHA-256, already a project dependency), llama.cpp (optional, pinned in CMake).
#include "p2pgpu/gguf_inference.hpp"

#include <sodium.h>

#include <algorithm>
#include <cctype>
#include <fstream>
#include <mutex>
#include <thread>

#include "p2pgpu/gguf.hpp"
#include "p2pgpu/verified_model.hpp"

#ifdef P2PGPU_WITH_LLAMA
#include "ggml-backend.h"
#include "llama.h"
#endif

namespace p2pgpu {

namespace {
std::string lower(std::string s) {
  for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return s;
}

bool is_gpu(BackendKind k) { return k != BackendKind::kCpu; }

}  // namespace

bool LlamaBuildInfo::built(BackendKind k) const {
  if (!llama_enabled) return false;
  switch (k) {
    case BackendKind::kCpu: return cpu;
    case BackendKind::kCuda: return cuda;
    case BackendKind::kRocm: return rocm;
    case BackendKind::kVulkan: return vulkan;
    case BackendKind::kMetal: return metal;
  }
  return false;
}

LlamaBuildInfo llama_build_info() {
  LlamaBuildInfo i;
#ifdef P2PGPU_WITH_LLAMA
  i.llama_enabled = true;
  i.cpu = true;
  i.version = P2PGPU_LLAMA_VERSION_STR;
#ifdef P2PGPU_LLAMA_BUILT_CUDA
  i.cuda = true;
#endif
#ifdef P2PGPU_LLAMA_BUILT_HIP
  i.rocm = true;
#endif
#ifdef P2PGPU_LLAMA_BUILT_VULKAN
  i.vulkan = true;
#endif
#ifdef P2PGPU_LLAMA_BUILT_METAL
  i.metal = true;
#endif
#endif
  return i;
}

Status check_backend_request(const LlamaBuildInfo& info, const std::vector<InferenceDevice>& devices,
                             BackendKind want) {
  const std::string nm = backend_kind_name(want);
  if (!info.llama_enabled)
    return Err(ErrorCode::InvalidTransition,
               "real inference unavailable: built without llama.cpp (reconfigure with -DP2PGPU_WITH_LLAMA=ON)");
  if (!info.built(want))
    return Err(ErrorCode::DeviceInvalid,
               nm + " backend was not built into this binary (reconfigure with -DP2PGPU_LLAMA_" +
               (want == BackendKind::kRocm ? std::string("HIP") : [&] { std::string u = nm; for (char& c : u) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c))); return u; }()) + "=ON); refusing to fall back");
  if (!is_gpu(want)) return Ok();
  const bool have = std::any_of(devices.begin(), devices.end(),
                                [&](const InferenceDevice& d) { return d.kind == want; });
  if (!have)
    return Err(ErrorCode::DeviceInvalid, nm + " backend is built but no " + nm +
                                             " device was found at runtime (driver/hardware missing); refusing to fall back");
  return Ok();
}

Status validate_gguf_for_inference(const std::filesystem::path& model, const InferenceConfig& cfg,
                                   std::string* architecture_out) {
  if (cfg.n_ctx < 64 || cfg.n_ctx > 32768) return Err(ErrorCode::InvalidArgument, "n_ctx must be in 64..32768");
  if (cfg.n_threads < 0 || cfg.n_threads > 1024) return Err(ErrorCode::InvalidArgument, "n_threads out of range");
  std::error_code ec;
  if (!std::filesystem::is_regular_file(model, ec))
    return Err(ErrorCode::InvalidArgument, "model path is not a readable regular file");
  const auto sz = std::filesystem::file_size(model, ec);
  if (ec) return Err(ErrorCode::InvalidArgument, "cannot stat model file");
  if (sz > cfg.max_model_bytes) return Err(ErrorCode::ResourceExhausted, "model file exceeds max_model_bytes");
  // SECURITY: open ONCE; everything below (parse, hash, and for callers that use this object, the load) works on
  // this one open file, not on the path (CWE-367, PRC-D-06). The digest pin is compared after the structural
  // checks, as before, so error precedence is unchanged.
  auto vm = VerifiedModelFile::open(model, std::string(), cfg.max_model_bytes);
  if (!vm.ok()) return vm.error();
  return validate_gguf_for_inference(vm.value(), cfg, architecture_out);
}

Status validate_gguf_for_inference(const VerifiedModelFile& vm, const InferenceConfig& cfg,
                                   std::string* architecture_out) {
  if (cfg.n_ctx < 64 || cfg.n_ctx > 32768) return Err(ErrorCode::InvalidArgument, "n_ctx must be in 64..32768");
  if (cfg.n_threads < 0 || cfg.n_threads > 1024) return Err(ErrorCode::InvalidArgument, "n_threads out of range");
  if (vm.size() > cfg.max_model_bytes) return Err(ErrorCode::ResourceExhausted, "model file exceeds max_model_bytes");

  // SECURITY: the parser opens vm.stable_path(), which resolves to the SAME inode that was hashed (CWE-367).
  auto f = GGUFFile::open(vm.stable_path());
  if (!f.ok()) return Err(f.error().code, "not a valid GGUF model: " + f.error().detail);
  auto ps = f.value().parse();
  if (!ps.ok()) return Err(ps.error().code, "corrupt or unsupported GGUF: " + ps.error().detail);
  const GGUFMetadata& m = f.value().metadata();
  if (m.architecture.empty())
    return Err(ErrorCode::InvalidArgument, "GGUF has no general.architecture; cannot run");
  if (f.value().tensors().empty()) return Err(ErrorCode::InvalidArgument, "GGUF contains no tensors");

  if (!cfg.expected_sha256.empty()) {
    const std::string want = lower(cfg.expected_sha256);
    if (want.size() != 64 || !std::all_of(want.begin(), want.end(), [](unsigned char c) { return std::isxdigit(c); }))
      return Err(ErrorCode::InvalidArgument, "expected_sha256 must be 64 hex characters");
    // SECURITY: digest of the bytes read from the open descriptor, not of whatever the path names now.
    if (vm.sha256() != want) return Err(ErrorCode::ChecksumMismatch, "model SHA-256 does not match the pinned digest");
  }
  if (architecture_out) *architecture_out = m.architecture;
  return Ok();
}

#ifndef P2PGPU_WITH_LLAMA

struct GgufInferenceEngine::Impl {};
GgufInferenceEngine::GgufInferenceEngine() = default;
GgufInferenceEngine::~GgufInferenceEngine() = default;
std::vector<InferenceDevice> enumerate_inference_devices() { return {}; }
Result<std::string> resolve_inference_device(BackendKind want, uint32_t) {
  // Without llama.cpp nothing can run; report the same actionable error as the engine.
  if (auto s = check_backend_request(llama_build_info(), {}, want); !s.ok()) return s.error();
  return Err(ErrorCode::InvalidTransition, "real inference unavailable: built without llama.cpp");
}

Result<std::unique_ptr<GgufInferenceEngine>> GgufInferenceEngine::load(const std::filesystem::path& model,
                                                                      const InferenceConfig& cfg) {
  // Config/file problems are reported first so callers get the most specific error even without llama.cpp.
  if (auto s = validate_gguf_for_inference(model, cfg); !s.ok()) return s.error();
  if (auto s = check_backend_request(llama_build_info(), {}, cfg.backend); !s.ok()) return s.error();
  return Err(ErrorCode::InvalidTransition, "real inference unavailable: built without llama.cpp");
}
Result<CompletionResult> GgufInferenceEngine::complete(const CompletionRequest&) {
  return Err(ErrorCode::InvalidTransition, "real inference unavailable: built without llama.cpp");
}

#else  // ---- llama.cpp bridge ------------------------------------------------------------------

namespace {
// Only the llama.cpp path reads prompts, so the bound lives here: defined for every build, Clang's
// -Wunused-const-variable (an error under P2PGPU_WERROR) broke Clang builds without llama.cpp.
constexpr size_t kMaxPromptBytes = 1u << 20;  // SECURITY: bound untrusted prompt size (CWE-770)

std::mutex g_log_mu;
std::string g_last_error;

// SECURITY: llama logs are not forwarded wholesale; only the last error line is kept for diagnostics.
void log_cb(ggml_log_level level, const char* text, void*) {
  if (level != GGML_LOG_LEVEL_ERROR || !text) return;
  std::lock_guard<std::mutex> g(g_log_mu);
  g_last_error = text;
  while (!g_last_error.empty() && (g_last_error.back() == '\n' || g_last_error.back() == '\r')) g_last_error.pop_back();
}
std::string last_error() { std::lock_guard<std::mutex> g(g_log_mu); return g_last_error; }
void clear_error() { std::lock_guard<std::mutex> g(g_log_mu); g_last_error.clear(); }

void init_once() {
  static std::once_flag once;
  std::call_once(once, [] {
    llama_log_set(log_cb, nullptr);
    llama_backend_init();
  });
}

BackendKind kind_from_reg(const std::string& reg) {
  const std::string r = lower(reg);
  if (r.find("cuda") != std::string::npos) return BackendKind::kCuda;
  if (r.find("rocm") != std::string::npos || r.find("hip") != std::string::npos) return BackendKind::kRocm;
  if (r.find("vulkan") != std::string::npos) return BackendKind::kVulkan;
  if (r.find("metal") != std::string::npos) return BackendKind::kMetal;
  return BackendKind::kCpu;
}

struct RawDev { ggml_backend_dev_t dev; InferenceDevice info; };

std::vector<RawDev> raw_devices() {
  init_once();
  std::vector<RawDev> v;
  for (size_t i = 0; i < ggml_backend_dev_count(); ++i) {
    ggml_backend_dev_t d = ggml_backend_dev_get(i);
    const auto type = ggml_backend_dev_type(d);
    if (type != GGML_BACKEND_DEVICE_TYPE_GPU && type != GGML_BACKEND_DEVICE_TYPE_IGPU) continue;
    ggml_backend_reg_t reg = ggml_backend_dev_backend_reg(d);
    const BackendKind k = kind_from_reg(reg ? ggml_backend_reg_name(reg) : "");
    if (k == BackendKind::kCpu) continue;
    v.push_back({d, {k, ggml_backend_dev_name(d)}});
  }
  return v;
}
}  // namespace

std::vector<InferenceDevice> enumerate_inference_devices() {
  std::vector<InferenceDevice> out;
  for (const auto& r : raw_devices()) out.push_back(r.info);
  return out;
}

// See gguf_inference.hpp. Same selection rule as GgufInferenceEngine::load: the index counts only devices of the
// requested kind, in ggml's enumeration order.
// SECURITY: exact backend or an error; never substitutes CPU or another GPU kind (fail closed, CWE-636).
Result<std::string> resolve_inference_device(BackendKind want, uint32_t index) {
  const auto raw = raw_devices();
  std::vector<InferenceDevice> inv;
  for (const auto& r : raw) inv.push_back(r.info);
  if (auto s = check_backend_request(llama_build_info(), inv, want); !s.ok()) return s.error();
  if (!is_gpu(want)) return std::string("CPU");
  uint32_t seen = 0;
  for (const auto& r : raw) {
    if (r.info.kind != want) continue;
    if (seen++ == index) return r.info.name;
  }
  return Err(ErrorCode::DeviceInvalid, "gpu device index out of range for the requested backend");
}

struct GgufInferenceEngine::Impl {
  llama_model* model = nullptr;
  llama_context* ctx = nullptr;
  const llama_vocab* vocab = nullptr;
  uint32_t n_ctx = 0;
  ~Impl() {
    if (ctx) llama_free(ctx);
    if (model) llama_model_free(model);
  }
};

GgufInferenceEngine::GgufInferenceEngine() : impl_(std::make_unique<Impl>()) {}
GgufInferenceEngine::~GgufInferenceEngine() = default;

Result<std::unique_ptr<GgufInferenceEngine>> GgufInferenceEngine::load(const std::filesystem::path& model,
                                                                      const InferenceConfig& cfg) {


  // SECURITY: one open file for hash, validation and load (CWE-367, PRC-D-06): llama.cpp is handed a path that
  // resolves to the inode that was hashed, and recheck() after the load detects an in-place rewrite.
  auto vm = VerifiedModelFile::open(model, std::string(), cfg.max_model_bytes);
  if (!vm.ok()) return vm.error();
  std::string arch;
  if (auto s = validate_gguf_for_inference(vm.value(), cfg, &arch); !s.ok()) return s.error();
  const auto raw = raw_devices();
  std::vector<InferenceDevice> inv;
  for (const auto& r : raw) inv.push_back(r.info);
  if (auto s = check_backend_request(llama_build_info(), inv, cfg.backend); !s.ok()) return s.error();

  llama_model_params mp = llama_model_default_params();
  ggml_backend_dev_t devs[2] = {nullptr, nullptr};  // NULL-terminated: restrict llama.cpp to the chosen device
  std::string device_name = "cpu";
  if (is_gpu(cfg.backend)) {
    uint32_t seen = 0;
    ggml_backend_dev_t pick = nullptr;
    for (const auto& r : raw) {
      if (r.info.kind != cfg.backend) continue;
      if (seen++ == cfg.gpu_device_index) { pick = r.dev; device_name = r.info.name; break; }
    }
    if (!pick) return Err(ErrorCode::DeviceInvalid, "gpu_device_index out of range for requested backend");
    if (!llama_supports_gpu_offload())
      return Err(ErrorCode::DeviceInvalid, "llama.cpp reports no GPU offload support; refusing to fall back");
    devs[0] = pick;
    mp.n_gpu_layers = 999;
    mp.split_mode = LLAMA_SPLIT_MODE_NONE;
  } else {
    mp.n_gpu_layers = 0;  // CPU explicitly requested: devs[] holds no devices so nothing is offloaded
  }
  mp.devices = devs;

  auto eng = std::unique_ptr<GgufInferenceEngine>(new GgufInferenceEngine());
  clear_error();
  const auto u8 = vm.value().stable_path().u8string();
  const std::string path(u8.begin(), u8.end());
  eng->impl_->model = llama_model_load_from_file(path.c_str(), mp);
  if (eng->impl_->model) {
    // SECURITY: a rewrite of the verified inode while llama.cpp read it is refused (CWE-367, best effort).
    if (auto s = vm.value().recheck(); !s.ok()) return s.error();
  }
  if (!eng->impl_->model) {
    const std::string why = last_error();
    return Err(ErrorCode::ModelNotAllowed,
               "llama.cpp rejected the model (unsupported architecture/params or corrupt data)" +
                   (why.empty() ? std::string() : ": " + why));
  }
  eng->impl_->vocab = llama_model_get_vocab(eng->impl_->model);
  if (!eng->impl_->vocab || llama_vocab_n_tokens(eng->impl_->vocab) <= 0)
    return Err(ErrorCode::ModelNotAllowed, "model has no usable vocabulary");

  llama_context_params cp = llama_context_default_params();
  cp.n_ctx = cfg.n_ctx;
  cp.n_batch = std::min<uint32_t>(cfg.n_ctx, 512);
  const int32_t thr = cfg.n_threads > 0 ? cfg.n_threads
                                        : static_cast<int32_t>(std::max(1u, std::thread::hardware_concurrency()));
  cp.n_threads = thr;
  cp.n_threads_batch = thr;
  clear_error();
  eng->impl_->ctx = llama_init_from_model(eng->impl_->model, cp);
  if (!eng->impl_->ctx) {
    const std::string why = last_error();
    return Err(ErrorCode::ResourceExhausted,
               "llama.cpp could not create a context (out of memory or bad n_ctx)" +
                   (why.empty() ? std::string() : ": " + why));
  }
  eng->impl_->n_ctx = llama_n_ctx(eng->impl_->ctx);
  eng->arch_ = arch;
  eng->backend_ = backend_kind_name(cfg.backend);
  eng->device_ = device_name;
  return eng;
}

Result<CompletionResult> GgufInferenceEngine::complete(const CompletionRequest& req) {
  if (req.prompt.empty() || req.prompt.size() > kMaxPromptBytes)
    return Err(ErrorCode::InvalidArgument, "prompt must be 1..1048576 bytes");
  if (req.max_new_tokens < 1 || req.max_new_tokens > 4096)
    return Err(ErrorCode::InvalidArgument, "max_new_tokens must be in 1..4096");
  Impl& I = *impl_;

  // SECURITY: parse_special=false so prompt text cannot inject control tokens.
  const int32_t need = -llama_tokenize(I.vocab, req.prompt.data(), static_cast<int32_t>(req.prompt.size()),
                                       nullptr, 0, true, false);
  if (need <= 0) return Err(ErrorCode::InvalidArgument, "prompt could not be tokenized");
  if (static_cast<uint64_t>(need) + req.max_new_tokens > I.n_ctx)
    return Err(ErrorCode::ResourceExhausted, "prompt + max_new_tokens exceeds the context size");
  std::vector<llama_token> toks(static_cast<size_t>(need));
  if (llama_tokenize(I.vocab, req.prompt.data(), static_cast<int32_t>(req.prompt.size()), toks.data(), need,
                     true, false) != need)
    return Err(ErrorCode::InvalidArgument, "tokenization failed");

  llama_memory_clear(llama_get_memory(I.ctx), true);  // independent completions
  const int32_t chunk = static_cast<int32_t>(llama_n_batch(I.ctx));
  for (int32_t off = 0; off < need; off += chunk) {
    const int32_t n = std::min(chunk, need - off);
    if (llama_decode(I.ctx, llama_batch_get_one(toks.data() + off, n)) != 0)
      return Err(ErrorCode::ResourceExhausted, "llama_decode failed on prompt");
  }

  llama_sampler* smp = llama_sampler_chain_init(llama_sampler_chain_default_params());
  llama_sampler_chain_add(smp, llama_sampler_init_greedy());
  CompletionResult res;
  res.prompt_tokens = static_cast<uint32_t>(need);
  res.backend = backend_;
  res.device = device_;
  Status failure = Ok();
  for (uint32_t i = 0; i < req.max_new_tokens; ++i) {
    llama_token t = llama_sampler_sample(smp, I.ctx, -1);
    if (llama_vocab_is_eog(I.vocab, t)) { res.hit_eos = true; break; }
    char piece[256];
    const int32_t n = llama_token_to_piece(I.vocab, t, piece, sizeof piece, 0, false);
    if (n > 0) res.text.append(piece, static_cast<size_t>(n));
    ++res.generated_tokens;
    if (llama_decode(I.ctx, llama_batch_get_one(&t, 1)) != 0) {
      failure = Err(ErrorCode::ResourceExhausted, "llama_decode failed during generation");
      break;
    }
  }
  llama_sampler_free(smp);
  if (!failure.ok()) return failure.error();
  return res;
}

#endif  // P2PGPU_WITH_LLAMA

}  // namespace p2pgpu
