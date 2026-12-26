// stage_head_main.cpp -- `p2p_stage_head`: run the head stage of a sharded model with a gateway-signed
// plan, against the `p2p_stage_worker` of the plan's next stage over mTLS.
//
// Purpose: the head-side driver of distributed inference (REQUIREMENTS R-007). It takes the plan the gateway
//   signed (POST /v1/admin/plans, field plan_b64, saved to a file), checks it, loads only the plan's stage-0
//   layers of a pinned GGUF file plus the tokenizer, dials the tail, generates greedily and prints the text.
// Modes: one request (--plan, --prompt-file; the default) or resident (--mode serve): the layers stay loaded and
//   requests arrive on stdin in the serve protocol (stage_head.hpp), so a big model is not reloaded per request.
// Usage: see docs/commands/p2p-stage-head.md for every flag. Exit codes: 0 generated, 1 runtime error (model
//   load, connect, session failure), 2 usage, configuration or plan error (bad flags, unusable seed or trust
//   file, plan refused).
// Inputs and trust boundaries, controls: see stage_head.hpp. In short: the plan is verified (pinned gateway key,
//   lifetime, model digest, own stage) before the model is loaded or the network is touched; mTLS with the
//   tail's certificate SPIFFE peer id bound to the plan; every tail frame signed; deadlines on connect, send and receive;
//   no plaintext mode; the prompt comes from a file or stdin, never argv, and is never logged; model output is
//   filtered of terminal control characters. stdout carries only the generated text; stderr carries
//   sanitized status lines. Run it as an unprivileged user.
// Build: POSIX with OpenSSL. Real compute needs -DP2PGPU_WITH_LLAMA=ON (GgmlStageExecutor, LlamaTokenizer);
//   without it the binary still builds and exits 1 with an explicit message when it tries to load the model.
#include <atomic>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <memory>
#include <thread>
#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#include <windows.h>
#else
#include <poll.h>
#include <unistd.h>
#endif
#include <cstdio>
#include <string>
#include <vector>

#include "p2pgpu/ggml_stage.hpp"
#include "p2pgpu/stage_head.hpp"
#include "p2pgpu/stage_worker.hpp"  // load_identity_seed, load_trust_file, sanitize_for_log

using namespace p2pgpu;

namespace {
void usage() {
  std::fprintf(stderr,
               "usage: p2p_stage_head --connect IPV4:PORT --ca CA.pem --cert NODE.pem --key NODE.key [--crl CRL.pem]\n"
               "         [--trust-domain DOMAIN]\n"
               "         --peer-id ID --identity-seed SEED.hex --trust TRUST.txt --trusted-gateway ID...\n"
               "         --model MODEL.gguf --model-sha256 HEX [--prompt-format raw|chatml]\n"
               "         one request:  --plan PLAN.b64 --prompt-file PATH|-\n"
               "         resident:     --mode serve [--layers BEGIN:END]   (requests on stdin, docs/commands/p2p-stage-head.md)\n"
               "         [--stream on|off] [--protocol-range MIN:MAX] [--next PEER_ID=IPV4:PORT ...]\n"
               "         [--activation-codec none|lz4|zstd|adaptive|f16] [--probe on|off]\n"
               "         [--failover-plan PLAN.b64 ...] [--checkpoint PATH --checkpoint-key KEY.hex [--checkpoint-every N] [--resume on|off]] [--replay fast|exact]\n"
               "         [--max-new-tokens N] [--n-ctx N] [--max-model-bytes N] [--threads N] [--backend cpu|vulkan|rocm|cuda|metal] [--gpu-device N]\n"
               "         [--connect-timeout-ms N] [--recv-timeout-ms N] [--send-timeout-ms N]\n"
               "See docs/commands/p2p-stage-head.md.\n");
}

// ---- Caller-initiated cancel (PRC-E-16, PRC-F-11) -----------------------------------------------------------
// g_cancel is polled by StageHead between steps (StageHeadConfig::cancel_requested). It is set by SIGINT/SIGTERM
// (g_signal as well, so a resident head also stops after the answer) or by the stdin watcher below.
// SECURITY: the handler only stores to lock-free atomics (async-signal-safe); it does no I/O and takes no lock.
std::atomic<bool> g_cancel{false};
std::atomic<bool> g_signal{false};
static_assert(std::atomic<bool>::is_always_lock_free, "signal handler needs a lock-free flag");
extern "C" void on_cancel_signal(int) {
  g_signal.store(true);
  g_cancel.store(true);
}

// Installs the cancel handler for SIGINT and SIGTERM for one request and restores the previous dispositions after.
// SECURITY: outside a request the default action stays, so an idle or model-loading head still dies on SIGTERM
// instead of ignoring it (a handler that only sets a flag would make it unkillable while blocked in read).
class ScopedCancelSignals {
 public:
  ScopedCancelSignals() {
    g_cancel.store(false);
    g_signal.store(false);
    prev_int_ = std::signal(SIGINT, on_cancel_signal);
    prev_term_ = std::signal(SIGTERM, on_cancel_signal);
  }
  ~ScopedCancelSignals() {
    std::signal(SIGINT, prev_int_);
    std::signal(SIGTERM, prev_term_);
  }
  ScopedCancelSignals(const ScopedCancelSignals&) = delete;
  ScopedCancelSignals& operator=(const ScopedCancelSignals&) = delete;
 private:
  void (*prev_int_)(int) = SIG_DFL;
  void (*prev_term_)(int) = SIG_DFL;
};

// While one serve-mode request runs, watches the parent's stdin for the only line it may send, "P2PHEAD1 CANCEL"
// (stage_head.hpp, serve protocol). Reads one byte at a time after a bounded poll, so stop() never blocks on a
// half-written line (no deadlock with a parent that waits for the answer). EOF means the parent is gone: cancel.
// SECURITY: the line buffer is bounded by kMaxServeLineBytes (CWE-400); any other line is a desynchronized
// stream (desync) and also cancels the run, and the head then exits (fail closed).
class StdinWatcher {
 public:
  StdinWatcher(std::atomic<bool>& desync, std::atomic<bool>& gone) : desync_(desync), gone_(gone) {
    th_ = std::thread([this] { loop(); });
  }
  ~StdinWatcher() { stop(); }
  void stop() {
    done_.store(true);
    if (th_.joinable()) th_.join();
  }
 private:
  // 1 = a byte was read into c, 0 = nothing within 100 ms, -1 = EOF or error (the parent closed stdin).
  static int next_byte(char& c) {
#ifdef _WIN32
    // NOTE: not compiled in the Linux cloud build; relies on stdin being a pipe from the parent (PeekNamedPipe).
    const HANDLE h = GetStdHandle(STD_INPUT_HANDLE);
    DWORD avail = 0;
    if (!PeekNamedPipe(h, nullptr, 0, nullptr, &avail, nullptr)) return GetLastError() == ERROR_BROKEN_PIPE ? -1 : 0;
    if (avail == 0) { Sleep(100); return 0; }
    DWORD got = 0;
    if (!ReadFile(h, &c, 1, &got, nullptr) || got != 1) return -1;
    return 1;
#else
    struct pollfd pf;
    pf.fd = 0; pf.events = POLLIN; pf.revents = 0;
    const int r = poll(&pf, 1, 100);
    if (r < 0) return errno == EINTR ? 0 : -1;
    if (r == 0) return 0;
    const ssize_t n = read(0, &c, 1);
    if (n == 1) return 1;
    if (n < 0 && (errno == EINTR || errno == EAGAIN)) return 0;
    return -1;
#endif
  }
  void loop() {
    std::string line;
    while (!done_.load()) {
      char c = 0;
      const int r = next_byte(c);
      if (r == 0) continue;
      if (r < 0) { gone_.store(true); g_cancel.store(true); return; }
      if (c == '\n') {
        if (!is_serve_cancel_line(line)) desync_.store(true);
        g_cancel.store(true);  // CANCEL asks for it; anything else is a protocol error and also ends the run
        return;
      }
      if (line.size() >= kMaxServeLineBytes) { desync_.store(true); g_cancel.store(true); return; }
      line.push_back(c);
    }
  }
  std::atomic<bool>& desync_;
  std::atomic<bool>& gone_;
  std::atomic<bool> done_{false};
  std::thread th_;
};

int64_t now_s() {
  return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
}

// --probe on: one line with the measured link, no addresses (CWE-200).
void log_link(const LinkMetrics& m) {
  std::fprintf(stderr, "stage head: link bandwidth_kbps=%llu rtt_us=%u jitter_us=%u loss_ppm=%s samples=%u\n",
               static_cast<unsigned long long>(m.bandwidth_kbps), m.rtt_us, m.jitter_us,
               m.loss_known ? std::to_string(m.loss_ppm).c_str() : "unknown", m.samples);
}

// The loaded stage: exactly one layer range of the pinned model, and its tokenizer.
struct Loaded {
  std::unique_ptr<GgmlStageExecutor> compute;
  std::unique_ptr<LlamaTokenizer> tok;
};

// Loads layers [begin, end) and the tokenizer. SECURITY: the file is hashed and must match --model-sha256 (which
// every plan names) and is structurally validated before ggml parses it (CWE-494, CWE-20); bounded size (CWE-770).
Result<Loaded> load_stage(const StageHeadOptions& o, uint32_t begin, uint32_t end) {
  GgmlStageConfig gcfg;
  gcfg.model = o.model_path;
  gcfg.layer_begin = begin;
  gcfg.layer_end = end;
  gcfg.n_ctx = o.n_ctx;
  gcfg.n_threads = o.threads;
  gcfg.backend = o.backend;
  gcfg.gpu_device_index = o.gpu_device;
  gcfg.expected_sha256 = o.model_sha256;
  gcfg.max_model_bytes = o.max_model_bytes;
  auto compute = GgmlStageExecutor::load(gcfg);
  if (!compute.ok()) return Err(compute.error().code, std::string("model load failed: ") + compute.error().detail);
  // Operator-facing record of where the stage runs (no paths or secrets; device names come from the driver).
  std::fprintf(stderr, "stage layers %u:%u on %s (backend %s): weights %llu MiB (%llu MiB of them in host memory), kv cache %llu MiB\n",
               compute.value()->layer_begin(), compute.value()->layer_end(), compute.value()->device_name().c_str(),
               compute.value()->backend_name().c_str(),
               static_cast<unsigned long long>(compute.value()->weight_bytes() >> 20),
               static_cast<unsigned long long>(compute.value()->host_weight_bytes() >> 20),
               static_cast<unsigned long long>(compute.value()->kv_bytes() >> 20));
  // SECURITY-WARNING: the tokenizer opens the path again after the digest check; keep the model directory
  // writable only by its owner so the file cannot be swapped between the two opens (CWE-367).
  auto tok = LlamaTokenizer::load(o.model_path);
  if (!tok.ok()) return Err(tok.error().code, std::string("tokenizer load failed: ") + tok.error().detail);
  Loaded l;
  l.compute = std::move(compute.value());
  l.tok = std::move(tok.value());
  return l;
}

// Raw text, or chat turns rendered as ChatML with the markers inserted by token id (ggml_stage.hpp).
Result<std::vector<int32_t>> tokenize_prompt(const StageHeadOptions& o, const LlamaTokenizer& tok,
                                             const std::string& text) {
  Result<std::vector<int32_t>> prompt = Err(ErrorCode::InvalidArgument, "prompt");
  if (o.chat_prompt) {
    auto turns = parse_chat_prompt(text);
    if (!turns.ok()) return turns.error();
    std::vector<ChatTurn> chat;
    for (auto& t : turns.value()) chat.push_back({t.role, t.content});
    prompt = tok.tokenize_chatml(chat);
  } else {
    prompt = tok.tokenize(text);
  }
  if (!prompt.ok() || prompt.value().empty()) return Err(ErrorCode::InvalidArgument, "the prompt could not be tokenized");
  return prompt;
}

// Reads exactly n bytes from stdin. False on EOF or an error.
bool read_exact(std::string& out, size_t n) {
  out.resize(n);
  size_t got = 0;
  while (got < n) {
    const size_t r = std::fread(&out[got], 1, n - got, stdin);
    if (r == 0) return false;
    got += r;
  }
  return true;
}

// Reads one protocol line (without the newline) of at most kMaxServeLineBytes. 0 = line, 1 = clean EOF before any
// byte, 2 = too long or EOF inside the line. SECURITY: bounded before buffering (CWE-400).
int read_line(std::string& line) {
  line.clear();
  for (;;) {
    const int c = std::fgetc(stdin);
    if (c == EOF) return line.empty() ? 1 : 2;
    if (c == '\n') return 0;
    if (line.size() >= kMaxServeLineBytes) return 2;
    line.push_back(static_cast<char>(c));
  }
}

void write_all(const std::string& s) {
  std::fwrite(s.data(), 1, s.size(), stdout);
  std::fflush(stdout);
}

// --mode serve: keep the layers loaded and answer one request at a time from stdin (stage_head.hpp, serve
// protocol). Every request's plan is authorized exactly like a one-shot plan (pinned gateway key, lifetime, model
// digest, own stage) and must name the loaded layer range; the tail still enforces single use (CWE-294).
int serve(const StageHeadOptions& o, const NodeIdentity& identity, const Ed25519Verifier& verifier) {
#ifdef _WIN32
  // SECURITY: binary mode, so the CRT never rewrites CR/LF inside plan, prompt or answer bytes.
  _setmode(_fileno(stdin), _O_BINARY);
  _setmode(_fileno(stdout), _O_BINARY);
#endif
  // SECURITY: no read-ahead buffer on stdin, so the watcher and the request reader see the same byte stream and a
  // CANCEL line can never sit unseen inside a stdio buffer while a request runs.
  std::setvbuf(stdin, nullptr, _IONBF, 0);
  Loaded st;
  if (o.serve_preload) {
    auto l = load_stage(o, o.serve_layer_begin, o.serve_layer_end);
    if (!l.ok()) { std::fprintf(stderr, "error: %s\n", l.error().detail.c_str()); return 1; }
    st = std::move(l.value());
    if (!st.compute->is_head() || st.compute->is_tail()) {
      std::fprintf(stderr, "error: --layers must start at 0 and end before the model's last layer\n");
      return 2;
    }
  }
  write_all(serve_ready_line(st.compute ? st.compute->layer_begin() : 0, st.compute ? st.compute->layer_end() : 0));
  std::fprintf(stderr, "stage head: serving requests on stdin\n");
  std::string line, plan_text, prompt_text;
  for (;;) {
    const int lr = read_line(line);
    if (lr == 1) return 0;  // the parent closed stdin: done
    auto req = lr == 0 ? parse_serve_request(line) : Result<ServeRequest>(Err(ErrorCode::InvalidArgument, "line"));
    if (!req.ok()) {
      // SECURITY: a malformed line means the stream is out of step; stop rather than guess (fail closed).
      write_all(serve_err_message(2, "malformed request line"));
      return 2;
    }
    if (!read_exact(plan_text, req.value().plan_bytes) || !read_exact(prompt_text, req.value().prompt_bytes)) {
      std::fprintf(stderr, "error: request ended early\n");
      return 2;
    }
    auto answer_err = [&](int code, const std::string& what) {
      std::fprintf(stderr, "error: %s\n", sanitize_for_log(what).c_str());
      write_all(serve_err_message(code, what));
    };
    auto plan = decode_plan_b64(plan_text);
    if (!plan.ok()) { answer_err(2, std::string("plan refused [") + to_string(plan.error().code) + "]: " + plan.error().detail); continue; }
    const ExecutionPlan& P = plan.value();
    // SECURITY: the head authorizes every plan itself before doing any work for it (CWE-345, NIST AC-3).
    auto mine = authorize_head_plan(P, o, verifier, now_s());
    if (!mine.ok()) { answer_err(2, std::string("plan refused [") + to_string(mine.error().code) + "]: " + mine.error().detail); continue; }
    if (!st.compute) {
      auto l = load_stage(o, mine.value().layer_begin, mine.value().layer_end);
      if (!l.ok()) {
        answer_err(1, l.error().detail);
        return 1;  // nothing is loaded and the cause (file, device, memory) will not go away by itself
      }
      st = std::move(l.value());
    } else if (mine.value().layer_begin != st.compute->layer_begin() || mine.value().layer_end != st.compute->layer_end()) {
      // SECURITY: a plan is only run with exactly the layers it assigns (the tail checks its side too).
      answer_err(2, "plan refused [NotAssigned]: the plan's layer range differs from the loaded layers");
      continue;
    }
    if (st.compute->n_layer() != P.model.layer_count) { answer_err(2, "the model's layer count differs from the plan"); continue; }
    auto prompt = tokenize_prompt(o, *st.tok, prompt_text);
    if (!prompt.ok()) { answer_err(2, prompt.error().detail); continue; }
    std::fprintf(stderr, "stage head: plan_id=%llu session_id=%llu layers=%u:%u next=%s prompt_tokens=%zu\n",
                 static_cast<unsigned long long>(P.plan_id), static_cast<unsigned long long>(P.session_id),
                 mine.value().layer_begin, mine.value().layer_end, sanitize_for_log(P.stages[1].peer_id).c_str(),
                 prompt.value().size());
    StageHeadOptions run_o = o;
    run_o.max_new_tokens = req.value().max_new_tokens;
    const LlamaTokenizer& tk = *st.tok;
    // Cancel, streaming and signals live only for this request (PRC-E-16, PRC-F-11, PRC-F-10).
    const bool stream = req.value().stream;
    std::atomic<bool> desync{false}, gone{false};
    size_t streamed_bytes = 0;
    bool stream_over_cap = false;
    StageHeadHooks hooks;
    hooks.on_link = log_link;
    hooks.cancel_requested = [&] { return g_cancel.load() || stream_over_cap; };
    if (stream) {
      hooks.on_token = [&](int32_t t) {
        // SECURITY: model output is untrusted; strip terminal control sequences per piece (CWE-150), bound each
        // frame (kMaxStreamPieceBytes) and the whole request (kMaxStreamTotalBytes, CWE-770).
        const std::string piece = sanitize_model_output(tk.piece(t));
        if (piece.empty()) return;
        if (streamed_bytes + piece.size() > kMaxStreamTotalBytes) { stream_over_cap = true; return; }
        streamed_bytes += piece.size();
        write_all(serve_token_frames(piece));
      };
    }
    ScopedCancelSignals signals;  // resets g_cancel / g_signal for this request
    Result<StageGeneration> gen = Err(ErrorCode::InvalidArgument, "not run");
    {
      StdinWatcher watcher(desync, gone);
      gen = run_stage_head_session(run_o, P, identity, verifier, st.compute.get(), prompt.value(),
                                   [&tk](int32_t t) { return tk.is_eog(t); }, &hooks);
      watcher.stop();
    }
    if (desync.load()) {
      // SECURITY: the parent wrote something other than CANCEL during a request: the stream is out of step.
      write_all(serve_err_message(2, "unexpected bytes on stdin during a request"));
      return 2;
    }
    if (!gen.ok()) { answer_err(1, std::string("session failed [") + to_string(gen.error().code) + "]: " + gen.error().detail); continue; }
    std::string text;
    if (!stream) {
      for (int32_t t : gen.value().tokens) text += tk.piece(t);
      // SECURITY: model output is untrusted data; strip terminal control sequences (CWE-150).
      text = sanitize_model_output(text);
    }
    const bool was_cancelled = gen.value().cancelled;
    if (was_cancelled)
      write_all(serve_cancelled_line(text.size(), gen.value().tokens.size(), prompt.value().size()) + text);
    else
      write_all(serve_ok_line(text.size(), gen.value().tokens.size(), gen.value().hit_eos, prompt.value().size()) + text);
    std::fprintf(stderr, "stage head: %s tokens=%zu hit_eos=%s remote_steps=%llu\n", was_cancelled ? "cancelled" : "done",
                 gen.value().tokens.size(), gen.value().hit_eos ? "true" : "false",
                 static_cast<unsigned long long>(gen.value().remote_steps));
    if (g_signal.load()) return 0;  // SIGINT/SIGTERM: the request was cancelled cleanly; stop serving
  }
}
}  // namespace

int main(int argc, char** argv) {
  std::vector<std::string> args(argv + 1, argv + argc);
  if (args.empty() || (args.size() == 1 && (args[0] == "--help" || args[0] == "-h"))) {
    usage();
    return args.empty() ? 2 : 0;
  }
  auto opt = parse_stage_head_args(args);
  if (!opt.ok()) {
    std::fprintf(stderr, "error: %s\n", opt.error().detail.c_str());
    usage();
    return 2;
  }
  const StageHeadOptions& o = opt.value();

  // Keys, trust and the plan first: each is a configuration problem (exit 2) found before the slow model load.
  auto identity = load_identity_seed(o.identity_seed_path);
  if (!identity.ok()) { std::fprintf(stderr, "error: %s\n", identity.error().detail.c_str()); return 2; }
  Ed25519Verifier verifier;
  auto keys = load_trust_file(o.trust_path, verifier);
  if (!keys.ok()) { std::fprintf(stderr, "error: %s\n", keys.error().detail.c_str()); return 2; }
  for (const auto& gw : o.trusted_gateways) {
    // SECURITY: a trusted gateway without a pinned key could never verify a plan; refuse the ambiguity.
    if (!verifier.has_key(gw)) {
      std::fprintf(stderr, "error: trusted gateway '%s' has no key in the trust file\n", gw.c_str());
      return 2;
    }
  }
#ifdef SIGPIPE  // POSIX only; Windows has no SIGPIPE (a write to a closed socket just fails)
  std::signal(SIGPIPE, SIG_IGN);  // a tail or parent closing mid-write must end with an error, not kill us
#endif
  if (o.serve) return serve(o, identity.value(), verifier);
  auto plan = load_plan_file(o.plan_path);
  if (!plan.ok()) {
    std::fprintf(stderr, "error: plan refused [%s]: %s\n", to_string(plan.error().code), plan.error().detail.c_str());
    return 2;
  }
  const ExecutionPlan& P = plan.value();
  // SECURITY: the head authorizes the plan itself before doing any work for it (CWE-345, NIST AC-3).
  auto mine = authorize_head_plan(P, o, verifier, now_s());
  if (!mine.ok()) {
    std::fprintf(stderr, "error: plan refused [%s]: %s\n", to_string(mine.error().code), mine.error().detail.c_str());
    return 2;
  }
  // Failover plans are checked now, so a wrong one is found before it is needed, and once more when it is used.
  // SECURITY: the same authorization as the first plan; the layers must match what this process loads.
  std::vector<ExecutionPlan> plans{P};
  for (const auto& path : o.failover_plans) {
    auto fp = load_plan_file(path);
    auto fm = fp.ok() ? authorize_head_plan(fp.value(), o, verifier, now_s()) : Result<StageAssignment>(fp.error());
    if (fm.ok() && (fm.value().layer_begin != mine.value().layer_begin || fm.value().layer_end != mine.value().layer_end))
      fm = Err(ErrorCode::NotAssigned, "a failover plan must give this node the same layers");
    if (!fm.ok()) {
      std::fprintf(stderr, "error: failover plan refused [%s]: %s\n", to_string(fm.error().code), fm.error().detail.c_str());
      return 2;
    }
    plans.push_back(std::move(fp.value()));
  }
  CheckpointKey ckey;
  if (!o.checkpoint_path.empty()) {
    auto k = load_checkpoint_key(o.checkpoint_key_path);
    if (!k.ok()) { std::fprintf(stderr, "error: %s\n", k.error().detail.c_str()); return 2; }
    ckey.k = k.value().k;
  }
  SessionCheckpoint ckpt;
  Result<std::string> prompt_text = std::string();
  if (o.resume) {
    auto c = load_checkpoint(o, ckey);
    if (!c.ok()) { std::fprintf(stderr, "error: checkpoint refused [%s]: %s\n", to_string(c.error().code), c.error().detail.c_str()); return 2; }
    ckpt = std::move(c.value());
  } else {
    prompt_text = read_prompt(o.prompt_path);
    if (!prompt_text.ok()) { std::fprintf(stderr, "error: %s\n", prompt_text.error().detail.c_str()); return 2; }
  }

  // Exactly the plan's stage-0 layers, then the tokenizer (load_stage: digest pinned, size bounded).
  auto st = load_stage(o, mine.value().layer_begin, mine.value().layer_end);
  if (!st.ok()) { std::fprintf(stderr, "error: %s\n", st.error().detail.c_str()); return 1; }
  if (st.value().compute->n_layer() != P.model.layer_count) {
    std::fprintf(stderr, "error: the model has %u layers but the plan says %u\n", st.value().compute->n_layer(),
                 P.model.layer_count);
    return 2;
  }
  if (!o.resume) {
    auto prompt = tokenize_prompt(o, *st.value().tok, prompt_text.value());
    if (!prompt.ok()) { std::fprintf(stderr, "error: %s\n", prompt.error().detail.c_str()); return 2; }
    ckpt.model_digest = o.model_sha256;
    ckpt.max_new_tokens = o.max_new_tokens;
    ckpt.prompt = std::move(prompt.value());
  }

  std::fprintf(stderr, "stage head: plan_id=%llu session_id=%llu layers=%u:%u next=%s prompt_tokens=%zu\n",
               static_cast<unsigned long long>(P.plan_id), static_cast<unsigned long long>(P.session_id),
               mine.value().layer_begin, mine.value().layer_end, sanitize_for_log(P.stages[1].peer_id).c_str(),
               ckpt.prompt.size() + ckpt.generated.size());
  const LlamaTokenizer& tk = *st.value().tok;
  // PRC-E-16 / PRC-F-11: SIGINT or SIGTERM during the session cancel it between steps: the sealed Cancel goes to
  // the tail and the text produced so far is printed (exit 3). PRC-F-10: --stream on prints each token as it arrives.
  StageHeadHooks hooks;
  hooks.cancel_requested = [] { return g_cancel.load(); };
  hooks.on_link = log_link;
  RecoveryConfig rcfg;
  rcfg.max_attempts = static_cast<uint32_t>(plans.size());
  rcfg.checkpoint_every = o.checkpoint_every;
  rcfg.on_event = [](const std::string& line) { std::fprintf(stderr, "stage head: %s\n", line.c_str()); };
  if (!o.checkpoint_path.empty()) {
    rcfg.save = [&](const SessionCheckpoint& c) -> Status {
      auto sealed = seal_checkpoint(c, ckey);
      if (!sealed.ok()) return sealed.error();
      return write_checkpoint_file(o.checkpoint_path, sealed.value());
    };
  }
  if (o.stream) {
    rcfg.on_token = [&tk](int32_t t) {
      // SECURITY: per-piece control-character filter (CWE-150); stdout carries only generated text.
      const std::string piece = sanitize_model_output(tk.piece(t));
      std::fwrite(piece.data(), 1, piece.size(), stdout);
      std::fflush(stdout);
    };
    for (int32_t t : ckpt.generated) rcfg.on_token(t);  // --resume: stdout holds the whole answer
  }
  Result<StageGeneration> gen = Err(ErrorCode::InvalidArgument, "not run");
  {
    ScopedCancelSignals signals;
    gen = generate_with_recovery(ckpt, rcfg, [&](uint32_t a, const std::vector<int32_t>& prompt, uint32_t max_new,
                                                 const std::function<void(int32_t)>& on_token) -> Result<StageGeneration> {
      if (g_cancel.load()) { StageGeneration g; g.cancelled = true; return g; }  // stopped between two sessions
      // SECURITY: a failover plan may have expired since the start; authorize it again right before use (CWE-613).
      if (auto m = authorize_head_plan(plans[a], o, verifier, now_s()); !m.ok()) return m.error();
      StageHeadOptions run_o = o;
      run_o.max_new_tokens = max_new;
      StageHeadHooks h = hooks;
      h.on_token = on_token;
      if (o.replay_exact && prompt.size() > ckpt.prompt.size()) h.replay_from = static_cast<uint32_t>(ckpt.prompt.size());
      return run_stage_head_session(run_o, plans[a], identity.value(), verifier, st.value().compute.get(), prompt,
                                    [&tk](int32_t t) { return tk.is_eog(t); }, &h);
    });
  }
  // The answer is complete: the checkpoint holds user content and has no further use (CWE-459).
  if (gen.ok() && !gen.value().cancelled && !o.checkpoint_path.empty()) (void)std::remove(o.checkpoint_path.c_str());
  if (!gen.ok()) {
    std::fprintf(stderr, "error: session failed [%s]: %s\n", to_string(gen.error().code), gen.error().detail.c_str());
    return 1;
  }
  if (!o.stream) {
    std::string text;
    for (int32_t t : gen.value().tokens) text += tk.piece(t);
    // SECURITY: model output is untrusted data; strip terminal control sequences (CWE-150).
    const std::string out = sanitize_model_output(text);
    std::fwrite(out.data(), 1, out.size(), stdout);
  }
  std::fputc('\n', stdout);
  std::fflush(stdout);
  std::fprintf(stderr, "stage head: %s tokens=%zu hit_eos=%s remote_steps=%llu\n",
               gen.value().cancelled ? "cancelled" : "done", gen.value().tokens.size(),
               gen.value().hit_eos ? "true" : "false", static_cast<unsigned long long>(gen.value().remote_steps));
  if (gen.value().cancelled) return 3;
  return 0;
}
