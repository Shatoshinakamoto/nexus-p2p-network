// ggml_stage.cpp -- see ggml_stage.hpp for purpose, scope and trust boundary.
// Session slots (rank 10): one executor holds the weights once and `sessions` KV caches. GgmlStageSession is the
// StageCompute view of one slot; every graph run takes Impl::mu, because the one ggml scheduler (and its compute
// buffers) is shared by all slots and is not thread-safe (CWE-362).
#include "p2pgpu/ggml_stage.hpp"
#include "p2pgpu/fair_scheduler.hpp"
#include "p2pgpu/verified_model.hpp"
#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <mutex>
#include <thread>
#include "p2pgpu/gguf_inference.hpp"
#ifdef P2PGPU_WITH_LLAMA
#include "ggml-alloc.h"
#include "ggml-backend.h"
#include "ggml-cpu.h"
#include "ggml.h"
#include "gguf.h"
#include "llama.h"
#endif

namespace p2pgpu {

// StageCompute view of one session slot of a GgmlStageExecutor: same layers and weights, its own KV cache and
// position. Holds no resources; lives inside the executor (Impl::views).
class GgmlStageSession final : public StageCompute {
 public:
  GgmlStageSession(GgmlStageExecutor& ex, uint32_t slot) : ex_(ex), slot_(slot) {}
  uint32_t layer_begin() const override { return ex_.layer_begin(); }
  uint32_t layer_end() const override { return ex_.layer_end(); }
  uint32_t n_layer() const override { return ex_.n_layer(); }
  uint32_t n_embd() const override { return ex_.n_embd(); }
  uint32_t n_ctx() const override { return ex_.n_ctx(); }
  uint32_t n_vocab() const override { return ex_.n_vocab(); }
  Status reset() override { return ex_.reset_slot(slot_); }
  Result<StageOutput> run(const StageInput& in) override { return ex_.run_slot(slot_, in); }
 private:
  GgmlStageExecutor& ex_;
  const uint32_t slot_;
};

#ifndef P2PGPU_WITH_LLAMA
struct GgmlStageExecutor::Impl {};
GgmlStageExecutor::GgmlStageExecutor() = default;
GgmlStageExecutor::~GgmlStageExecutor() = default;
Result<std::unique_ptr<GgmlStageExecutor>> GgmlStageExecutor::load(const GgmlStageConfig&) {
  return Err(ErrorCode::InvalidTransition, "built without llama.cpp/ggml (-DP2PGPU_WITH_LLAMA=ON)");
}
Result<uint32_t> ggml_stage_layer_count(const std::filesystem::path&, const std::string&, uint64_t) {
  return Err(ErrorCode::InvalidTransition, "built without llama.cpp/ggml");
}
uint32_t GgmlStageExecutor::layer_begin() const { return 0; }
uint32_t GgmlStageExecutor::layer_end() const { return 0; }
uint32_t GgmlStageExecutor::n_layer() const { return 0; }
uint32_t GgmlStageExecutor::n_embd() const { return 0; }
uint32_t GgmlStageExecutor::n_ctx() const { return 0; }
uint32_t GgmlStageExecutor::n_vocab() const { return 0; }
Status GgmlStageExecutor::reset() { return Err(ErrorCode::InvalidTransition, "disabled"); }
Result<StageOutput> GgmlStageExecutor::run(const StageInput&) { return Err(ErrorCode::InvalidTransition, "disabled"); }
Status GgmlStageExecutor::reset_slot(uint32_t) { return Err(ErrorCode::InvalidTransition, "disabled"); }
Result<StageOutput> GgmlStageExecutor::run_slot(uint32_t, const StageInput&) { return Err(ErrorCode::InvalidTransition, "disabled"); }
uint32_t GgmlStageExecutor::sessions() const { return 0; }
StageCompute* GgmlStageExecutor::session(uint32_t) { return nullptr; }
uint64_t GgmlStageExecutor::weight_bytes() const { return 0; }
uint64_t GgmlStageExecutor::kv_bytes() const { return 0; }
uint64_t GgmlStageExecutor::host_weight_bytes() const { return 0; }
std::string GgmlStageExecutor::backend_name() const { return {}; }
std::string GgmlStageExecutor::device_name() const { return {}; }
struct LlamaTokenizer::Impl {};
LlamaTokenizer::LlamaTokenizer() = default;
LlamaTokenizer::~LlamaTokenizer() = default;
Result<std::unique_ptr<LlamaTokenizer>> LlamaTokenizer::load(const std::filesystem::path&) {
  return Err(ErrorCode::InvalidTransition, "built without llama.cpp");
}
Result<std::vector<int32_t>> LlamaTokenizer::tokenize(const std::string&) const {
  return Err(ErrorCode::InvalidTransition, "disabled");
}
Result<std::vector<int32_t>> LlamaTokenizer::tokenize_chatml(const std::vector<ChatTurn>&) const {
  return Err(ErrorCode::InvalidTransition, "disabled");
}
bool LlamaTokenizer::is_eog(int32_t) const { return false; }
std::string LlamaTokenizer::piece(int32_t) const { return {}; }
#else

namespace {

// Upper bound on graph nodes (and graph tensors) per stage step: about 40 per dense layer, 64 reserved, plus for a
// MoE layer about 20 router/expert ops and two (view + add) per active expert; plus the head/tail ops.
// SECURITY: sized from the layer and active-expert counts so a long stage cannot overflow the graph (ggml aborts
// on that, CWE-617). Both inputs are bounded by read_meta (kMaxLayers, kMaxExpertsUsed).
size_t stage_nodes_per_layer(uint32_t n_expert_used) { return 64 + (n_expert_used ? 24 + 2 * size_t{n_expert_used} : 0); }
size_t stage_graph_nodes(size_t n_local_layers, uint32_t n_expert_used) {
  return 256 + n_local_layers * stage_nodes_per_layer(n_expert_used);
}

// Supported architectures. qwen3 differs from qwen2 by an RMS norm on each query and key head (before RoPE),
// no Q/K/V biases, and a head size that may differ from n_embd / n_head (attention.key_length). qwen3moe has the
// qwen3 attention block and replaces the dense FFN with a mixture of experts: a softmax router picks the top
// n_expert_used of n_expert experts per token and sums their SwiGLU outputs weighted by the renormalised router
// probabilities (the same graph as llama.cpp's build_moe_ffn for qwen3moe).
enum class Arch { kQwen2, kQwen3, kQwen3Moe };

// SECURITY: upper bounds on the MoE hyperparameters (CWE-190/CWE-770). Real Qwen3 MoE files use 128 experts with
// 8 active; the bounds leave room for larger models while keeping the per-layer graph (one view + add per active
// expert) and the router tensors small.
constexpr uint32_t kMaxExperts = 512;
constexpr uint32_t kMaxExpertsUsed = 32;

struct Meta {
  Arch arch = Arch::kQwen2;
  uint32_t n_layer = 0, n_embd = 0, n_head = 0, n_kv = 0, n_ff = 0, n_ctx_train = 0;
  uint32_t head_dim = 0;  // per-head size of Q, K and V
  uint32_t n_expert = 0, n_expert_used = 0, n_ff_exp = 0;  // qwen3moe only; zero for the dense architectures
  float expert_weights_scale = 0.f;  // qwen3moe: 0 or 1 = no scaling (llama.cpp's default)
  float eps = 1e-6f, freq_base = 10000.f;
};

bool kv_u32(const gguf_context* g, const std::string& k, uint32_t& out) {
  const int64_t id = gguf_find_key(g, k.c_str());
  if (id < 0 || gguf_get_kv_type(g, id) != GGUF_TYPE_UINT32) return false;
  out = gguf_get_val_u32(g, id);
  return true;
}
bool kv_f32(const gguf_context* g, const std::string& k, float& out) {
  const int64_t id = gguf_find_key(g, k.c_str());
  if (id < 0 || gguf_get_kv_type(g, id) != GGUF_TYPE_FLOAT32) return false;
  out = gguf_get_val_f32(g, id);
  return true;
}

Result<Meta> read_meta(const gguf_context* g) {
  const int64_t a = gguf_find_key(g, "general.architecture");
  // SECURITY: allow-list of architectures whose forward pass is implemented here; anything else is refused before
  // any tensor is touched (fail closed, CWE-20).
  if (a < 0 || gguf_get_kv_type(g, a) != GGUF_TYPE_STRING)
    return Err(ErrorCode::ModelNotAllowed, "only architectures qwen2, qwen3 and qwen3moe are supported for stage execution");
  const std::string an = gguf_get_val_str(g, a);
  Meta m;
  if (an == "qwen2") m.arch = Arch::kQwen2;
  else if (an == "qwen3") m.arch = Arch::kQwen3;
  else if (an == "qwen3moe") m.arch = Arch::kQwen3Moe;
  else return Err(ErrorCode::ModelNotAllowed, "only architectures qwen2, qwen3 and qwen3moe are supported for stage execution");
  const bool moe = m.arch == Arch::kQwen3Moe;
  const std::string p = an + ".";
  if (!kv_u32(g, p + "block_count", m.n_layer) || !kv_u32(g, p + "embedding_length", m.n_embd) ||
      !kv_u32(g, p + "attention.head_count", m.n_head) || !kv_u32(g, p + "attention.head_count_kv", m.n_kv) ||
      !kv_u32(g, p + "context_length", m.n_ctx_train))
    return Err(ErrorCode::InvalidArgument, "missing/typed-wrong " + an + " hyperparameters");
  // Dense models need feed_forward_length; MoE models need the expert counts and the per-expert FFN size instead
  // (their feed_forward_length, when present, describes no tensor this executor loads).
  if (moe) {
    if (!kv_u32(g, p + "expert_count", m.n_expert) || !kv_u32(g, p + "expert_used_count", m.n_expert_used) ||
        !kv_u32(g, p + "expert_feed_forward_length", m.n_ff_exp))
      return Err(ErrorCode::InvalidArgument, "missing/typed-wrong " + an + " expert hyperparameters");
    (void)kv_f32(g, p + "expert_weights_scale", m.expert_weights_scale);
    // SECURITY: bounds before the expert tensor shapes are derived from them (CWE-190/CWE-770); a non-finite or
    // negative scale is refused rather than propagated into the logits (CWE-20).
    if (m.n_expert == 0 || m.n_expert > kMaxExperts || m.n_expert_used == 0 ||
        m.n_expert_used > std::min(m.n_expert, kMaxExpertsUsed) || m.n_ff_exp == 0 || m.n_ff_exp > 262144 ||
        !std::isfinite(m.expert_weights_scale) || m.expert_weights_scale < 0.f)
      return Err(ErrorCode::InvalidArgument, "expert hyperparameters out of range");
    m.n_ff = m.n_ff_exp;  // only used by the range check below
  } else if (!kv_u32(g, p + "feed_forward_length", m.n_ff)) {
    return Err(ErrorCode::InvalidArgument, "missing/typed-wrong " + an + " hyperparameters");
  }
  (void)kv_f32(g, p + "attention.layer_norm_rms_epsilon", m.eps);
  (void)kv_f32(g, p + "rope.freq_base", m.freq_base);
  // Head size: attention.key_length when present (qwen3 files carry it), else n_embd / n_head. K and V heads must
  // have the same size here (this executor has one head_dim).
  uint32_t kl = 0, vl = 0;
  const bool has_kl = kv_u32(g, p + "attention.key_length", kl);
  const bool has_vl = kv_u32(g, p + "attention.value_length", vl);
  if (has_kl != has_vl || (has_kl && kl != vl)) return Err(ErrorCode::InvalidArgument, "key and value head sizes differ");
  // SECURITY: bounds before any size arithmetic (CWE-190/CWE-770).
  if (m.n_layer == 0 || m.n_layer > kMaxLayers || m.n_embd == 0 || m.n_embd > 16384 || m.n_head == 0 ||
      m.n_head > 256 || m.n_kv == 0 || m.n_kv > m.n_head || m.n_head % m.n_kv != 0 ||
      (!has_kl && m.n_embd % m.n_head != 0) || m.n_ff == 0 || m.n_ff > 262144 || !(m.eps > 0.f) ||
      !std::isfinite(m.freq_base))
    return Err(ErrorCode::InvalidArgument, "hyperparameters out of range");
  m.head_dim = has_kl ? kl : m.n_embd / m.n_head;
  if (m.head_dim == 0 || m.head_dim > 1024 || m.head_dim % 2 != 0 || static_cast<uint64_t>(m.head_dim) * m.n_head > 65536)
    return Err(ErrorCode::InvalidArgument, "head size out of range");
  return m;
}

}  // namespace

struct GgmlStageExecutor::Impl {
  Meta m;
  uint32_t lb = 0, le = 0, n_ctx = 0, n_vocab = 0, hd = 0;
  bool head = false, tail = false;
  // `backend` runs the stage and holds its weights and KV cache: a GPU device backend, or `cpu` itself.
  // `cpu` always exists: it is the scheduler's fallback for any op the GPU backend does not implement.
  ggml_backend_t backend = nullptr;
  ggml_backend_t cpu = nullptr;
  ggml_backend_sched_t sched = nullptr;
  std::string backend_name, device_name;
  ggml_context* wctx = nullptr;
  ggml_backend_buffer_t wbuf = nullptr;
  // Weights the device backend cannot use for their op (e.g. an output matrix larger than the device's largest
  // storage buffer) stay in host memory; the scheduler then runs that op on the CPU.
  ggml_context* wctx_host = nullptr;
  ggml_backend_buffer_t wbuf_host = nullptr;
  // One KV cache per session slot, each in its own context and device buffer so a slot is cleared on its own:
  // per local layer two f32 tensors [kv_dim, n_ctx] (row = position), and the slot's position.
  struct KvSlot {
    ggml_context* ctx = nullptr;
    ggml_backend_buffer_t buf = nullptr;
    std::vector<ggml_tensor*> kc, vc;  // index = local layer
    uint32_t n_past = 0;
  };
  std::vector<KvSlot> slots;
  std::vector<std::unique_ptr<GgmlStageSession>> views;  // views[i] = slot i
  // SECURITY: serializes reset and graph runs of all slots (shared scheduler, CWE-362), first come first served, so
  // concurrent sessions take turns step by step and none can keep the device to itself (CWE-400).
  TicketLock mu;
  struct Layer {
    // bq/bk/bv: qwen2 only; qn/kn (per-head Q/K RMS norm weights): qwen3 and qwen3moe; wg/wu/wd: dense FFN;
    // gi (router [n_embd, n_expert]) and ge/ue/de (stacked expert matrices): qwen3moe only. Unused ones stay null.
    ggml_tensor *an = nullptr, *wq = nullptr, *bq = nullptr, *wk = nullptr, *bk = nullptr, *wv = nullptr,
                *bv = nullptr, *wo = nullptr, *fn = nullptr, *wg = nullptr, *wu = nullptr, *wd = nullptr,
                *qn = nullptr, *kn = nullptr, *gi = nullptr, *ge = nullptr, *ue = nullptr, *de = nullptr;
  };
  std::vector<Layer> layers;
  ggml_tensor *tok_embd = nullptr, *out_norm = nullptr, *out_w = nullptr;
  uint64_t wbytes = 0, kbytes = 0, host_wbytes = 0;
  ~Impl() {
    // The scheduler refers to the backends and the buffers to their devices: free in reverse order of creation.
    if (sched) ggml_backend_sched_free(sched);
    if (wbuf) ggml_backend_buffer_free(wbuf);
    if (wbuf_host) ggml_backend_buffer_free(wbuf_host);
    for (auto& S : slots)
      if (S.buf) ggml_backend_buffer_free(S.buf);
    if (wctx) ggml_free(wctx);
    if (wctx_host) ggml_free(wctx_host);
    for (auto& S : slots)
      if (S.ctx) ggml_free(S.ctx);
    if (backend && backend != cpu) ggml_backend_free(backend);
    if (cpu) ggml_backend_free(cpu);
  }
};

GgmlStageExecutor::GgmlStageExecutor() = default;
GgmlStageExecutor::~GgmlStageExecutor() = default;
uint32_t GgmlStageExecutor::layer_begin() const { return impl_->lb; }
uint32_t GgmlStageExecutor::layer_end() const { return impl_->le; }
uint32_t GgmlStageExecutor::n_layer() const { return impl_->m.n_layer; }
uint32_t GgmlStageExecutor::n_embd() const { return impl_->m.n_embd; }
uint32_t GgmlStageExecutor::n_ctx() const { return impl_->n_ctx; }
uint32_t GgmlStageExecutor::n_vocab() const { return impl_->n_vocab; }
uint64_t GgmlStageExecutor::weight_bytes() const { return impl_->wbytes; }
uint64_t GgmlStageExecutor::kv_bytes() const { return impl_->kbytes; }
uint64_t GgmlStageExecutor::host_weight_bytes() const { return impl_->backend == impl_->cpu ? 0 : impl_->host_wbytes; }
std::string GgmlStageExecutor::backend_name() const { return impl_->backend_name; }
std::string GgmlStageExecutor::device_name() const { return impl_->device_name; }

uint32_t GgmlStageExecutor::sessions() const { return static_cast<uint32_t>(impl_->slots.size()); }
StageCompute* GgmlStageExecutor::session(uint32_t i) {
  // SECURITY: an out-of-range slot is refused, never wrapped or clamped (CWE-129).
  return i < impl_->views.size() ? impl_->views[i].get() : nullptr;
}

Status GgmlStageExecutor::reset() { return reset_slot(0); }
Result<StageOutput> GgmlStageExecutor::run(const StageInput& in) { return run_slot(0, in); }

Status GgmlStageExecutor::reset_slot(uint32_t slot) {
  if (slot >= impl_->slots.size()) return Err(ErrorCode::InvalidArgument, "session slot");
  std::lock_guard<TicketLock> lk(impl_->mu);
  auto& S = impl_->slots[slot];
  S.n_past = 0;
  // SECURITY: the slot's cached keys and values (derived from the previous session's prompt) are zeroed, so
  // the next session on this slot starts clean and nothing of the last one can leak into it (CWE-226).
  if (S.buf) ggml_backend_buffer_clear(S.buf, 0);
  return Ok();
}

namespace {

// True if `dev` can run the op that reads weight `w` with `w` in the device's own buffer type: get_rows for the
// head's embedding table, mul_mat_id for stacked expert matrices (3D, qwen3moe), mul_mat for other matrices,
// mul/add for vectors (norm weights and biases). Mirrors
// llama.cpp's weight_buft_supported. A zero-size dummy buffer marks the tensor as device-resident for the query.
bool weight_op_supported(ggml_backend_dev_t dev, const ggml_tensor* w, bool is_embedding_lookup) {
  ggml_init_params p{ggml_tensor_overhead() * 8, nullptr, true};
  ggml_context* c = ggml_init(p);
  if (!c) return false;
  ggml_tensor* t = ggml_dup_tensor(c, w);
  ggml_backend_buffer_t dummy = ggml_backend_buft_alloc_buffer(ggml_backend_dev_buffer_type(dev), 0);
  t->buffer = dummy;
  ggml_tensor* op = nullptr;
  if (ggml_n_dims(w) == 1) {
    op = ggml_mul(c, ggml_new_tensor_2d(c, GGML_TYPE_F32, w->ne[0], 1), t);
  } else if (is_embedding_lookup) {
    op = ggml_get_rows(c, t, ggml_new_tensor_1d(c, GGML_TYPE_I32, 1));
  } else if (ggml_n_dims(w) == 3) {
    // One token routed to one expert: the same probe shape llama.cpp uses for its expert buffers.
    op = ggml_mul_mat_id(c, t, ggml_new_tensor_3d(c, GGML_TYPE_F32, w->ne[0], 1, 1),
                         ggml_new_tensor_2d(c, GGML_TYPE_I32, 1, 1));
  } else {
    op = ggml_mul_mat(c, t, ggml_new_tensor_2d(c, GGML_TYPE_F32, w->ne[0], 1));
  }
  const bool ok = op && ggml_backend_dev_supports_op(dev, op);
  t->buffer = nullptr;
  if (dummy) ggml_backend_buffer_free(dummy);
  ggml_free(c);
  return ok;
}

struct GgufHandle {
  gguf_context* g = nullptr;
  ggml_context* meta = nullptr;
  ~GgufHandle() { if (g) gguf_free(g); if (meta) ggml_free(meta); }
};

Result<Unit> open_gguf(const std::filesystem::path& p, GgufHandle& h) {
  gguf_init_params ip{true, &h.meta};
  h.g = gguf_init_from_file(p.string().c_str(), ip);
  if (!h.g) return Err(ErrorCode::InvalidArgument, "ggml could not parse GGUF");
  return Ok();
}

}  // namespace

Result<uint32_t> ggml_stage_layer_count(const std::filesystem::path& model, const std::string& sha, uint64_t max_model_bytes) {
  InferenceConfig ic;
  ic.expected_sha256 = sha;
  ic.max_model_bytes = max_model_bytes;  // same bounded cap as load(); the caller chooses it
  std::string arch;
  // SECURITY: one open file for the digest check and the metadata parse (CWE-367, PRC-D-06).
  auto vmr = VerifiedModelFile::open(model, std::string(), max_model_bytes);
  if (!vmr.ok()) return vmr.error();
  if (auto s = validate_gguf_for_inference(vmr.value(), ic, &arch); !s.ok()) return s.error();
  GgufHandle h;
  if (auto s = open_gguf(vmr.value().stable_path(), h); !s.ok()) return s.error();
  auto m = read_meta(h.g);
  if (!m.ok()) return m.error();
  return m.value().n_layer;
}

Result<std::unique_ptr<GgmlStageExecutor>> GgmlStageExecutor::load(const GgmlStageConfig& cfg) {
  if (cfg.n_ctx < 16 || cfg.n_ctx > 32768 || cfg.n_threads < 0 || cfg.n_threads > 1024 ||
      cfg.layer_end <= cfg.layer_begin || cfg.sessions < 1 || cfg.sessions > kMaxStageSessions)
    return Err(ErrorCode::InvalidArgument, "stage config");
  InferenceConfig ic;
  ic.expected_sha256 = cfg.expected_sha256;
  ic.max_model_bytes = cfg.max_model_bytes;
  std::string arch;
  // SECURITY: the model is opened ONCE. The digest, the structural check, ggml's metadata parse and every tensor
  // read below use this one open file (stable_path / read_at), so the file cannot be swapped between the hash
  // and the load (CWE-367, PRC-D-06).
  auto vmr = VerifiedModelFile::open(cfg.model, std::string(), cfg.max_model_bytes);
  if (!vmr.ok()) return vmr.error();
  const VerifiedModelFile& vm = vmr.value();
  if (auto s = validate_gguf_for_inference(vm, ic, &arch); !s.ok()) return s.error();
  GgufHandle h;
  if (auto s = open_gguf(vm.stable_path(), h); !s.ok()) return s.error();
  auto meta = read_meta(h.g);
  if (!meta.ok()) return meta.error();
  const Meta m = meta.value();
  if (cfg.layer_end > m.n_layer) return Err(ErrorCode::InvalidArgument, "layer range beyond model");
  // SECURITY: resolve the EXACT requested device before allocating anything; a missing build flag, driver or
  // device index is an error, never a silent CPU fallback that would misreport this node's capacity (CWE-636).
  std::string devname = "CPU";
  if (cfg.backend != BackendKind::kCpu) {
    auto d = resolve_inference_device(cfg.backend, cfg.gpu_device_index);
    if (!d.ok()) return d.error();
    devname = d.value();
  }

  std::unique_ptr<GgmlStageExecutor> ex(new GgmlStageExecutor());
  ex->impl_ = std::make_unique<Impl>();
  Impl& I = *ex->impl_;
  I.m = m; I.lb = cfg.layer_begin; I.le = cfg.layer_end; I.n_ctx = cfg.n_ctx;
  I.hd = m.head_dim;
  I.head = cfg.layer_begin == 0;
  I.tail = cfg.layer_end == m.n_layer;
  I.cpu = ggml_backend_cpu_init();
  if (!I.cpu) return Err(ErrorCode::DeviceInvalid, "cpu backend init failed");
  const int thr = cfg.n_threads > 0 ? cfg.n_threads : static_cast<int>(std::max(1u, std::thread::hardware_concurrency()));
  ggml_backend_cpu_set_n_threads(I.cpu, thr);
  ggml_backend_dev_t gpu_dev = nullptr;
  if (cfg.backend == BackendKind::kCpu) {
    I.backend = I.cpu;
  } else {
    gpu_dev = ggml_backend_dev_by_name(devname.c_str());
    if (!gpu_dev) return Err(ErrorCode::DeviceInvalid, "gpu device disappeared after enumeration");
    I.backend = ggml_backend_dev_init(gpu_dev, nullptr);
    if (!I.backend) return Err(ErrorCode::DeviceInvalid, "gpu backend init failed for " + devname);
  }
  I.backend_name = backend_kind_name(cfg.backend);
  // SECURITY: the device name comes from the driver and is printed to logs: keep printable ASCII only, bounded
  // (CWE-117 log injection).
  for (char c : devname)
    if (c >= 0x20 && c < 0x7f && I.device_name.size() < 128) I.device_name.push_back(c);

  const uint32_t kv_dim = m.n_kv * I.hd;
  const uint32_t q_dim = m.n_head * I.hd;
  const uint32_t nl = cfg.layer_end - cfg.layer_begin;
  ggml_init_params wp{ggml_tensor_overhead() * (static_cast<size_t>(nl) * 16 + 16), nullptr, true};
  I.wctx = ggml_init(wp);
  if (!I.wctx) return Err(ErrorCode::ResourceExhausted, "ggml ctx");
  I.wctx_host = ggml_init(wp);
  if (!I.wctx_host) return Err(ErrorCode::ResourceExhausted, "ggml ctx");

  // Expected shape: ne1 == 0 means a vector of ne0; ne1 < 0 a matrix of any row count; else an ne0 x ne1 matrix,
  // or (ne2 > 0) a stack of ne2 such matrices (qwen3moe expert tensors).
  struct Want { ggml_tensor** slot; std::string name; int64_t ne0, ne1, ne2; bool optional; ggml_tensor* src; };
  std::vector<Want> wants;
  I.layers.assign(nl, Impl::Layer{});
  auto W = [&](ggml_tensor** slot, std::string name, int64_t a, int64_t b, int64_t c = 0) {
    wants.push_back({slot, std::move(name), a, b, c, false, nullptr});
  };
  for (uint32_t i = 0; i < nl; ++i) {
    const std::string b = "blk." + std::to_string(cfg.layer_begin + i) + ".";
    auto& L = I.layers[i];
    W(&L.an, b + "attn_norm.weight", m.n_embd, 0);
    W(&L.wq, b + "attn_q.weight", m.n_embd, q_dim);
    W(&L.wk, b + "attn_k.weight", m.n_embd, kv_dim);
    W(&L.wv, b + "attn_v.weight", m.n_embd, kv_dim);
    if (m.arch == Arch::kQwen2) {
      W(&L.bq, b + "attn_q.bias", q_dim, 0);
      W(&L.bk, b + "attn_k.bias", kv_dim, 0);
      W(&L.bv, b + "attn_v.bias", kv_dim, 0);
    } else {
      W(&L.qn, b + "attn_q_norm.weight", I.hd, 0);
      W(&L.kn, b + "attn_k_norm.weight", I.hd, 0);
    }
    W(&L.wo, b + "attn_output.weight", q_dim, m.n_embd);
    W(&L.fn, b + "ffn_norm.weight", m.n_embd, 0);
    if (m.arch == Arch::kQwen3Moe) {
      W(&L.gi, b + "ffn_gate_inp.weight", m.n_embd, m.n_expert);
      W(&L.ge, b + "ffn_gate_exps.weight", m.n_embd, m.n_ff_exp, m.n_expert);
      W(&L.ue, b + "ffn_up_exps.weight", m.n_embd, m.n_ff_exp, m.n_expert);
      W(&L.de, b + "ffn_down_exps.weight", m.n_ff_exp, m.n_embd, m.n_expert);
    } else {
      W(&L.wg, b + "ffn_gate.weight", m.n_embd, m.n_ff);
      W(&L.wu, b + "ffn_up.weight", m.n_embd, m.n_ff);
      W(&L.wd, b + "ffn_down.weight", m.n_ff, m.n_embd);
    }
  }
  const bool has_out = gguf_find_tensor(h.g, "output.weight") >= 0;
  if (I.head) W(&I.tok_embd, "token_embd.weight", m.n_embd, -1);
  if (I.tail) {
    W(&I.out_norm, "output_norm.weight", m.n_embd, 0);
    if (has_out) W(&I.out_w, "output.weight", m.n_embd, -1);
    else if (!I.head) W(&I.tok_embd, "token_embd.weight", m.n_embd, -1);  // tied embeddings
  }
  for (auto& w : wants) {
    ggml_tensor* src = ggml_get_tensor(h.meta, w.name.c_str());
    if (!src) return Err(ErrorCode::InvalidArgument, "missing tensor " + w.name);
    // SECURITY: shape must match the metadata (ggml asserts/aborts on mismatch otherwise, CWE-617).
    const int nd = ggml_n_dims(src);
    const bool ok = src->ne[0] == w.ne0 &&
                    (w.ne1 == 0   ? nd == 1
                     : w.ne1 < 0  ? nd == 2
                     : w.ne2 > 0  ? (nd == 3 && src->ne[1] == w.ne1 && src->ne[2] == w.ne2)
                                  : (nd == 2 && src->ne[1] == w.ne1));
    if (!ok) return Err(ErrorCode::InvalidArgument, "unexpected shape for " + w.name);
    if (src->type == GGML_TYPE_COUNT) return Err(ErrorCode::InvalidArgument, "type " + w.name);
    w.src = src;
    // On a GPU, keep the tensor in device memory only if the device can run the op that will read it (the same
    // check llama.cpp makes when it places weights); otherwise it stays in host memory (see Impl::wctx_host).
    const bool on_device = gpu_dev == nullptr || weight_op_supported(gpu_dev, src, I.head && w.name == "token_embd.weight");
    ggml_tensor* dst = ggml_dup_tensor(on_device ? I.wctx : I.wctx_host, src);
    ggml_set_name(dst, w.name.c_str());
    *w.slot = dst;
  }
  if (I.tok_embd) I.n_vocab = static_cast<uint32_t>(I.tok_embd->ne[1]);
  if (I.out_w) I.n_vocab = static_cast<uint32_t>(I.out_w->ne[1]);
  if (!I.head && !I.tail) {
    // A middle stage loads neither matrix; its vocabulary size (used to range-check the token that the next stage
    // returns) comes from the shape of the embedding table in the verified file's metadata.
    const ggml_tensor* te = ggml_get_tensor(h.meta, "token_embd.weight");
    if (!te || ggml_n_dims(te) != 2 || te->ne[0] != static_cast<int64_t>(m.n_embd))
      return Err(ErrorCode::InvalidArgument, "missing or unexpected token_embd.weight");
    I.n_vocab = static_cast<uint32_t>(std::clamp<int64_t>(te->ne[1], 0, INT32_MAX));  // range-checked below
  }
  if (I.n_vocab == 0 || I.n_vocab > (1u << 22)) return Err(ErrorCode::InvalidArgument, "vocab size");
  if (I.head && I.tail) return Err(ErrorCode::InvalidArgument, "single-stage range; use GgufInferenceEngine");
  if (!I.tail && I.n_vocab == 0) return Err(ErrorCode::InvalidArgument, "vocab");
  // SECURITY: check the device has room for this stage BEFORE allocating, and fail with a clear message instead of
  // letting a driver allocation fail half way (CWE-400/CWE-770). Need = weights + f32 KV cache + a margin for the
  // per-token compute buffers (5% + 256 MiB). Overflow-safe: every term is bounded by the checks above.
  {
    uint64_t need_w = 0;
    for (const auto& w : wants)
      if (ggml_get_tensor(I.wctx, w.name.c_str())) need_w += ggml_nbytes(w.src);  // device-resident weights only
    // Every session slot has its own KV cache (sessions <= 16, so this cannot overflow).
    const uint64_t need_kv = 2ull * nl * kv_dim * cfg.n_ctx * sizeof(float) * cfg.sessions;
    const uint64_t need = need_w + need_kv + (need_w + need_kv) / 20 + (256ull << 20);
    if (gpu_dev) {
      size_t free_b = 0, total_b = 0;
      ggml_backend_dev_memory(gpu_dev, &free_b, &total_b);
      if (free_b > 0 && need > free_b)
        return Err(ErrorCode::ResourceExhausted,
                   "stage needs about " + std::to_string(need >> 20) + " MiB on " + devname + " but only " +
                       std::to_string(static_cast<uint64_t>(free_b) >> 20) + " MiB are free (use fewer layers, fewer sessions or a smaller n_ctx)");
    }
  }
  // ggml returns no buffer for a context without tensors, so allocate each context only when it holds some.
  if (ggml_get_first_tensor(I.wctx)) {
    I.wbuf = ggml_backend_alloc_ctx_tensors(I.wctx, I.backend);
    if (!I.wbuf) return Err(ErrorCode::ResourceExhausted, "weight allocation");
  }
  if (ggml_get_first_tensor(I.wctx_host)) {
    I.wbuf_host = ggml_backend_alloc_ctx_tensors(I.wctx_host, I.cpu);
    if (!I.wbuf_host) return Err(ErrorCode::ResourceExhausted, "host weight allocation");
    for (ggml_tensor* t = ggml_get_first_tensor(I.wctx_host); t; t = ggml_get_next_tensor(I.wctx_host, t))
      I.host_wbytes += ggml_nbytes(t);
  }

  const uint64_t fsize = vm.size();  // size of the verified file, not of whatever the path names now
  const uint64_t data_off = gguf_get_data_offset(h.g);
  std::vector<uint8_t> tmp;
  for (auto& w : wants) {
    const int64_t id = gguf_find_tensor(h.g, w.name.c_str());
    const uint64_t n = ggml_nbytes(w.src);
    const uint64_t off = data_off + gguf_get_tensor_offset(h.g, id);
    // SECURITY: tensor data must lie inside the file (CWE-125); bounded by max_model_bytes via pre-validation.
    if (off > fsize || n > fsize - off) return Err(ErrorCode::Truncated, "tensor data out of file range");
    tmp.resize(static_cast<size_t>(n));
    // SECURITY: read from the verified descriptor (no second open by path, CWE-367).
    if (auto rs = vm.read_at(off, tmp.data(), tmp.size()); !rs.ok()) return Err(ErrorCode::Truncated, "tensor read");
    ggml_backend_tensor_set(*w.slot, tmp.data(), 0, tmp.size());
    I.wbytes += n;
  }
  // SECURITY: an in-place rewrite of the verified inode while tensors were read is refused (CWE-367, best effort).
  if (auto rs = vm.recheck(); !rs.ok()) return rs.error();

  // KV caches, one per session slot: per local layer two f32 tensors [kv_dim, n_ctx] (row = position).
  I.slots.resize(cfg.sessions);
  for (auto& S : I.slots) {
    ggml_init_params kp{ggml_tensor_overhead() * (static_cast<size_t>(nl) * 2 + 4), nullptr, true};
    S.ctx = ggml_init(kp);
    if (!S.ctx) return Err(ErrorCode::ResourceExhausted, "kv ctx");
    for (size_t li = 0; li < nl; ++li) {
      S.kc.push_back(ggml_new_tensor_2d(S.ctx, GGML_TYPE_F32, kv_dim, cfg.n_ctx));
      S.vc.push_back(ggml_new_tensor_2d(S.ctx, GGML_TYPE_F32, kv_dim, cfg.n_ctx));
    }
    S.buf = ggml_backend_alloc_ctx_tensors(S.ctx, I.backend);
    if (!S.buf) return Err(ErrorCode::ResourceExhausted, "kv allocation");
    ggml_backend_buffer_clear(S.buf, 0);
    I.kbytes += ggml_backend_buffer_get_size(S.buf);
  }
  for (uint32_t i = 0; i < cfg.sessions; ++i) I.views.push_back(std::make_unique<GgmlStageSession>(*ex, i));
  // One scheduler for the stage's lifetime. Order = priority: the stage's device first, the CPU last (ggml
  // requires the CPU backend last). Ops whose inputs live in device memory run on the device; ops the device
  // backend does not support are copied to the CPU and back by the scheduler.
  ggml_backend_t backs[2] = {I.backend, I.cpu};
  const int nb = I.backend == I.cpu ? 1 : 2;
  I.sched = ggml_backend_sched_new(I.backend == I.cpu ? &I.cpu : backs, nullptr, nb, stage_graph_nodes(nl, I.m.n_expert_used), false, false);
  if (!I.sched) return Err(ErrorCode::ResourceExhausted, "scheduler");
  (void)q_dim;
  return ex;
}

namespace {

// Mixture-of-experts FFN of one qwen3moe layer, for `cur` = the normed FFN input [n_embd, nt]. Returns
// [n_embd, nt] (the caller adds the residual). Same ops and order as llama.cpp's build_moe_ffn with softmax
// gating, norm_w = true and no expert biases, so a split run matches a single-node llama.cpp run:
//   probs    = softmax(router @ cur)                       [n_expert, nt]
//   selected = top-k indices of probs                      [k, nt]   (k = n_expert_used)
//   weights  = probs[selected] / max(sum, 2^-14)           [1, k, nt]
//   out      = sum_k weights_k * down_k(silu(gate_k(x)) * up_k(x))
// SECURITY: every shape here comes from tensors whose dimensions load() checked against the bounded metadata, and
// the expert indices are produced by argsort inside the graph (never taken from the peer), so mul_mat_id cannot be
// steered to read outside the expert stacks (CWE-125/CWE-129).
struct MoeWeights { ggml_tensor *gi, *ge, *ue, *de; };  // router, gate/up/down expert stacks of one layer
ggml_tensor* moe_ffn(ggml_context* ctx, ggml_cgraph* gf, const MoeWeights& L, ggml_tensor* cur, const Meta& m,
                     uint32_t nt) {
  const int64_t n_embd = m.n_embd, n_exp = m.n_expert, k = m.n_expert_used;
  ggml_tensor* probs = ggml_soft_max(ctx, ggml_mul_mat(ctx, L.gi, cur));                 // [n_exp, nt]
  ggml_tensor* selected = ggml_argsort_top_k(ctx, probs, static_cast<int>(k));            // [k, nt] i32
  ggml_tensor* weights = ggml_get_rows(ctx, ggml_reshape_3d(ctx, probs, 1, n_exp, nt), selected);  // [1, k, nt]
  weights = ggml_reshape_2d(ctx, weights, k, nt);
  // Renormalise over the chosen experts; the clamp (smallest normal f16) avoids a division by zero exactly as
  // llama.cpp does.
  ggml_tensor* wsum = ggml_clamp(ctx, ggml_sum_rows(ctx, weights), 6.103515625e-5f, INFINITY);  // [1, nt]
  weights = ggml_div(ctx, weights, wsum);
  weights = ggml_reshape_3d(ctx, weights, 1, k, nt);
  if (m.expert_weights_scale != 0.f && m.expert_weights_scale != 1.f) weights = ggml_scale(ctx, weights, m.expert_weights_scale);
  ggml_build_forward_expand(gf, weights);
  ggml_tensor* x = ggml_reshape_3d(ctx, cur, n_embd, 1, nt);
  ggml_tensor* up = ggml_mul_mat_id(ctx, L.ue, x, selected);                              // [n_ff_exp, k, nt]
  ggml_tensor* gate = ggml_mul_mat_id(ctx, L.ge, x, selected);                            // [n_ff_exp, k, nt]
  ggml_tensor* act = ggml_swiglu_split(ctx, gate, up);                                    // silu(gate) * up
  ggml_tensor* experts = ggml_mul_mat_id(ctx, L.de, act, selected);                       // [n_embd, k, nt]
  experts = ggml_mul(ctx, experts, weights);
  ggml_build_forward_expand(gf, experts);
  // Sum over the k active experts: views first, then the adds (llama.cpp orders them the same way).
  std::vector<ggml_tensor*> parts(static_cast<size_t>(k));
  for (int64_t i = 0; i < k; ++i) {
    parts[i] = ggml_view_2d(ctx, experts, n_embd, nt, experts->nb[2], static_cast<size_t>(i) * experts->nb[1]);
    ggml_build_forward_expand(gf, parts[i]);
  }
  ggml_tensor* out = parts[0];
  for (int64_t i = 1; i < k; ++i) {
    out = ggml_add(ctx, out, parts[i]);
    ggml_build_forward_expand(gf, out);
  }
  if (k == 1) out = ggml_cont(ctx, out);  // a lone view is not contiguous
  return out;
}

}  // namespace

Result<StageOutput> GgmlStageExecutor::run_slot(uint32_t slot, const StageInput& in) {
  Impl& I = *impl_;
  if (slot >= I.slots.size()) return Err(ErrorCode::InvalidArgument, "session slot");
  // SECURITY: one graph at a time on the shared scheduler and compute buffers (CWE-362). The slot's own KV
  // tensors and position are only touched under this lock too.
  std::lock_guard<TicketLock> lk(I.mu);
  Impl::KvSlot& S = I.slots[slot];
  const Meta& m = I.m;
  const uint32_t nt = I.head ? static_cast<uint32_t>(in.tokens.size()) : in.n_tokens;
  if (nt == 0 || nt > 4096) return Err(ErrorCode::InvalidArgument, "n_tokens");
  if (in.n_past != S.n_past) return Err(ErrorCode::SequenceReplay, "n_past does not match stage state");
  if (nt > I.n_ctx || S.n_past > I.n_ctx - nt) return Err(ErrorCode::ResourceExhausted, "context full");
  if (I.head) {
    for (int32_t t : in.tokens)
      if (t < 0 || static_cast<uint32_t>(t) >= I.n_vocab) return Err(ErrorCode::InvalidArgument, "token id out of range");
  } else if (in.hidden.size() != static_cast<size_t>(nt) * m.n_embd) {
    return Err(ErrorCode::InvalidArgument, "hidden size");
  }
  const uint32_t n_kv_tot = S.n_past + nt;
  const uint32_t hd = I.hd, nh = m.n_head, nkv = m.n_kv;
  const size_t row_bytes = static_cast<size_t>(nkv) * hd * sizeof(float);

  const size_t nl = I.layers.size();
  const size_t graph_nodes = stage_graph_nodes(nl, m.n_expert_used);
  std::vector<uint8_t> arena(ggml_tensor_overhead() * (nl * stage_nodes_per_layer(m.n_expert_used) + 64) + ggml_graph_overhead_custom(graph_nodes, false) + (1u << 16));
  ggml_init_params gp{arena.size(), arena.data(), true};
  ggml_context* ctx = ggml_init(gp);
  if (!ctx) return Err(ErrorCode::ResourceExhausted, "graph ctx");
  struct Free { ggml_context* c; ~Free() { ggml_free(c); } } free_ctx{ctx};
  ggml_cgraph* gf = ggml_new_graph_custom(ctx, graph_nodes, false);

  ggml_tensor* tokens = nullptr; ggml_tensor* hidden_in = nullptr;
  ggml_tensor* cur = nullptr;
  if (I.head) { tokens = ggml_new_tensor_1d(ctx, GGML_TYPE_I32, nt); ggml_set_input(tokens); cur = ggml_get_rows(ctx, I.tok_embd, tokens); }
  else { hidden_in = ggml_new_tensor_2d(ctx, GGML_TYPE_F32, m.n_embd, nt); ggml_set_input(hidden_in); cur = hidden_in; }
  ggml_tensor* pos = ggml_new_tensor_1d(ctx, GGML_TYPE_I32, nt); ggml_set_input(pos);
  ggml_tensor* mask = ggml_new_tensor_2d(ctx, GGML_TYPE_F32, n_kv_tot, nt); ggml_set_input(mask);

  for (size_t li = 0; li < nl; ++li) {
    const auto& L = I.layers[li];
    ggml_tensor* const kc = S.kc[li];  // this slot's cache of layer li
    ggml_tensor* const vc = S.vc[li];
    ggml_tensor* inp = cur;
    cur = ggml_mul(ctx, ggml_rms_norm(ctx, cur, m.eps), L.an);
    ggml_tensor* q = ggml_mul_mat(ctx, L.wq, cur);
    ggml_tensor* k = ggml_mul_mat(ctx, L.wk, cur);
    ggml_tensor* v = ggml_mul_mat(ctx, L.wv, cur);
    if (L.bq) { q = ggml_add(ctx, q, L.bq); k = ggml_add(ctx, k, L.bk); v = ggml_add(ctx, v, L.bv); }  // qwen2
    q = ggml_reshape_3d(ctx, q, hd, nh, nt);
    k = ggml_reshape_3d(ctx, k, hd, nkv, nt);
    if (L.qn) {  // qwen3: RMS norm over each head's hd values, before RoPE (as llama.cpp's qwen3 graph)
      q = ggml_mul(ctx, ggml_rms_norm(ctx, q, m.eps), L.qn);
      k = ggml_mul(ctx, ggml_rms_norm(ctx, k, m.eps), L.kn);
    }
    q = ggml_rope_ext(ctx, q, pos, nullptr, static_cast<int>(hd), GGML_ROPE_TYPE_NEOX, static_cast<int>(m.n_ctx_train), m.freq_base, 1.f, 0.f, 1.f, 32.f, 1.f);
    k = ggml_rope_ext(ctx, k, pos, nullptr, static_cast<int>(hd), GGML_ROPE_TYPE_NEOX, static_cast<int>(m.n_ctx_train), m.freq_base, 1.f, 0.f, 1.f, 32.f, 1.f);
    ggml_tensor* kdst = ggml_view_2d(ctx, kc, static_cast<int64_t>(nkv) * hd, nt, row_bytes, static_cast<size_t>(S.n_past) * row_bytes);
    ggml_tensor* vdst = ggml_view_2d(ctx, vc, static_cast<int64_t>(nkv) * hd, nt, row_bytes, static_cast<size_t>(S.n_past) * row_bytes);
    ggml_build_forward_expand(gf, ggml_cpy(ctx, ggml_reshape_2d(ctx, k, static_cast<int64_t>(nkv) * hd, nt), kdst));
    ggml_build_forward_expand(gf, ggml_cpy(ctx, v, vdst));
    ggml_tensor* qp = ggml_permute(ctx, q, 0, 2, 1, 3);                                    // [hd, nt, nh]
    ggml_tensor* K = ggml_view_3d(ctx, kc, hd, n_kv_tot, nkv, row_bytes, hd * sizeof(float), 0);  // [hd, n_kv, nkv]
    ggml_tensor* V = ggml_view_3d(ctx, vc, hd, n_kv_tot, nkv, row_bytes, hd * sizeof(float), 0);
    ggml_tensor* kq = ggml_soft_max_ext(ctx, ggml_mul_mat(ctx, K, qp), mask, 1.0f / std::sqrt(static_cast<float>(hd)), 0.f);
    ggml_tensor* Vt = ggml_cont(ctx, ggml_permute(ctx, V, 1, 0, 2, 3));                    // [n_kv, hd, nkv]
    ggml_tensor* kqv = ggml_mul_mat(ctx, Vt, kq);                                          // [hd, nt, nh]
    kqv = ggml_cont_2d(ctx, ggml_permute(ctx, kqv, 0, 2, 1, 3), static_cast<int64_t>(hd) * nh, nt);
    cur = ggml_add(ctx, ggml_mul_mat(ctx, L.wo, kqv), inp);
    ggml_tensor* ffn_inp = cur;
    cur = ggml_mul(ctx, ggml_rms_norm(ctx, cur, m.eps), L.fn);
    if (L.gi) {
      cur = moe_ffn(ctx, gf, MoeWeights{L.gi, L.ge, L.ue, L.de}, cur, m, nt);  // qwen3moe
    } else {
      cur = ggml_mul(ctx, ggml_silu(ctx, ggml_mul_mat(ctx, L.wg, cur)), ggml_mul_mat(ctx, L.wu, cur));
      cur = ggml_mul_mat(ctx, L.wd, cur);
    }
    cur = ggml_add(ctx, cur, ffn_inp);
  }
  ggml_tensor* out = nullptr;
  if (I.tail) {
    ggml_tensor* last = ggml_view_2d(ctx, cur, m.n_embd, 1, cur->nb[1], static_cast<size_t>(nt - 1) * cur->nb[1]);
    last = ggml_mul(ctx, ggml_rms_norm(ctx, last, m.eps), I.out_norm);
    out = ggml_argmax(ctx, ggml_mul_mat(ctx, I.out_w ? I.out_w : I.tok_embd, last));
  } else {
    out = cur;
  }
  ggml_set_output(out);
  ggml_build_forward_expand(gf, out);

  // The scheduler assigns each op to a backend, allocates the compute buffers and copies between devices. It is
  // reset before every graph (and after, by the guard) so no tensor of this graph outlives `ctx`.
  ggml_backend_sched_reset(I.sched);
  struct ResetSched { ggml_backend_sched_t s; ~ResetSched() { ggml_backend_sched_reset(s); } } reset_sched{I.sched};
  if (!ggml_backend_sched_alloc_graph(I.sched, gf)) return Err(ErrorCode::ResourceExhausted, "graph allocation");

  if (I.head) ggml_backend_tensor_set(tokens, in.tokens.data(), 0, static_cast<size_t>(nt) * sizeof(int32_t));
  else ggml_backend_tensor_set(hidden_in, in.hidden.data(), 0, in.hidden.size() * sizeof(float));
  std::vector<int32_t> p(nt);
  for (uint32_t i = 0; i < nt; ++i) p[i] = static_cast<int32_t>(S.n_past + i);
  ggml_backend_tensor_set(pos, p.data(), 0, p.size() * sizeof(int32_t));
  std::vector<float> mk(static_cast<size_t>(n_kv_tot) * nt);
  for (uint32_t i = 0; i < nt; ++i)
    for (uint32_t j = 0; j < n_kv_tot; ++j) mk[static_cast<size_t>(i) * n_kv_tot + j] = (j <= S.n_past + i) ? 0.f : -INFINITY;
  ggml_backend_tensor_set(mask, mk.data(), 0, mk.size() * sizeof(float));

  if (ggml_backend_sched_graph_compute(I.sched, gf) != GGML_STATUS_SUCCESS)
    return Err(ErrorCode::ResourceExhausted, "graph compute failed");
  S.n_past += nt;
  StageOutput so;
  if (I.tail) {
    int32_t t = -1;
    ggml_backend_tensor_get(out, &t, 0, sizeof t);
    if (t < 0 || static_cast<uint32_t>(t) >= I.n_vocab) return Err(ErrorCode::InvalidArgument, "argmax out of range");
    so.token = t;
  } else {
    so.hidden.resize(static_cast<size_t>(nt) * m.n_embd);
    ggml_backend_tensor_get(out, so.hidden.data(), 0, so.hidden.size() * sizeof(float));
  }
  return so;
}

// ---- Tokenizer ----------------------------------------------------------------------------------------------
struct LlamaTokenizer::Impl {
  llama_model* model = nullptr;
  const llama_vocab* vocab = nullptr;
  ~Impl() { if (model) llama_model_free(model); }
};
LlamaTokenizer::LlamaTokenizer() = default;
LlamaTokenizer::~LlamaTokenizer() = default;

Result<std::unique_ptr<LlamaTokenizer>> LlamaTokenizer::load(const std::filesystem::path& path) {
  llama_backend_init();
  llama_model_params mp = llama_model_default_params();
  mp.vocab_only = true;
  mp.n_gpu_layers = 0;
  std::unique_ptr<LlamaTokenizer> t(new LlamaTokenizer());
  t->impl_ = std::make_unique<Impl>();
  t->impl_->model = llama_model_load_from_file(path.string().c_str(), mp);
  if (!t->impl_->model) return Err(ErrorCode::ModelNotAllowed, "vocab load failed");
  t->impl_->vocab = llama_model_get_vocab(t->impl_->model);
  if (!t->impl_->vocab) return Err(ErrorCode::ModelNotAllowed, "no vocabulary");
  return t;
}

Result<std::vector<int32_t>> LlamaTokenizer::tokenize(const std::string& s) const {
  if (s.empty() || s.size() > (1u << 20)) return Err(ErrorCode::InvalidArgument, "prompt size");
  const int32_t need = -llama_tokenize(impl_->vocab, s.data(), static_cast<int32_t>(s.size()), nullptr, 0, true, false);
  if (need <= 0) return Err(ErrorCode::InvalidArgument, "tokenize");
  std::vector<llama_token> toks(static_cast<size_t>(need));
  if (llama_tokenize(impl_->vocab, s.data(), static_cast<int32_t>(s.size()), toks.data(), need, true, false) != need)
    return Err(ErrorCode::InvalidArgument, "tokenize");
  return std::vector<int32_t>(toks.begin(), toks.end());
}
namespace {
// Text to tokens without BOS and without special-token parsing (the safe form for untrusted message text).
bool tokenize_plain(const llama_vocab* v, const std::string& s, std::vector<int32_t>& out) {
  if (s.empty()) return true;
  const int32_t need = -llama_tokenize(v, s.data(), static_cast<int32_t>(s.size()), nullptr, 0, false, false);
  if (need <= 0) return false;
  std::vector<llama_token> t(static_cast<size_t>(need));
  if (llama_tokenize(v, s.data(), static_cast<int32_t>(s.size()), t.data(), need, false, false) != need) return false;
  out.insert(out.end(), t.begin(), t.end());
  return true;
}
// The id of a fixed control-token literal written in this file (never user text): it must parse to exactly one
// token that the vocabulary marks as a control token.
bool control_token(const llama_vocab* v, const char* literal, int32_t& id) {
  llama_token t[4];
  const int32_t n = llama_tokenize(v, literal, static_cast<int32_t>(std::strlen(literal)), t, 4, false, true);
  if (n != 1) return false;
  if ((llama_vocab_get_attr(v, t[0]) & LLAMA_TOKEN_ATTR_CONTROL) == 0) return false;
  id = t[0];
  return true;
}
}  // namespace

Result<std::vector<int32_t>> LlamaTokenizer::tokenize_chatml(const std::vector<ChatTurn>& turns) const {
  // SECURITY: bounded input (CWE-400/CWE-770) and an allow-list of roles (CWE-20).
  if (turns.empty() || turns.size() > 512) return Err(ErrorCode::InvalidArgument, "chat must have 1-512 turns");
  size_t total = 0;
  for (const auto& t : turns) {
    if (t.role != "system" && t.role != "user" && t.role != "assistant")
      return Err(ErrorCode::InvalidArgument, "chat role must be system, user or assistant");
    total += t.content.size();
    if (total > (1u << 20)) return Err(ErrorCode::InvalidArgument, "chat text is larger than 1 MiB");
  }
  int32_t start = -1, end = -1;
  if (!control_token(impl_->vocab, "<|im_start|>", start) || !control_token(impl_->vocab, "<|im_end|>", end))
    return Err(ErrorCode::ModelNotAllowed, "the model's vocabulary has no ChatML markers (<|im_start|>, <|im_end|>)");
  std::vector<int32_t> out;
  for (const auto& t : turns) {
    out.push_back(start);
    // SECURITY: role and content are tokenized as plain text (parse_special=false): "<|im_end|>" typed in a
    // message stays text and cannot close the turn or start a fake system turn (CWE-74).
    if (!tokenize_plain(impl_->vocab, t.role + "\n", out) || !tokenize_plain(impl_->vocab, t.content, out))
      return Err(ErrorCode::InvalidArgument, "tokenize");
    out.push_back(end);
    if (!tokenize_plain(impl_->vocab, "\n", out)) return Err(ErrorCode::InvalidArgument, "tokenize");
  }
  out.push_back(start);
  if (!tokenize_plain(impl_->vocab, "assistant\n", out)) return Err(ErrorCode::InvalidArgument, "tokenize");
  return out;
}

bool LlamaTokenizer::is_eog(int32_t t) const { return llama_vocab_is_eog(impl_->vocab, t); }
std::string LlamaTokenizer::piece(int32_t t) const {
  char buf[256];
  const int32_t n = llama_token_to_piece(impl_->vocab, t, buf, sizeof buf, 0, false);
  return n > 0 ? std::string(buf, static_cast<size_t>(n)) : std::string();
}
#endif

}  // namespace p2pgpu
