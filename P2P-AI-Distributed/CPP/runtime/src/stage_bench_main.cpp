// stage_bench_main.cpp -- `p2p_stage_bench`: measures what the options of split inference cost and save.
//
// Purpose: one repeatable program behind the numbers in docs/features/split-pipeline-benchmarks.md and
//   docs/features/tensor-parallel-evaluation.md. Prints one JSON object per line.
//   --mode pipeline    a real model as head + tail over loopback: codec x activation dtype x prompt chunk size x link,
//                      the value of the KV cache, and (run once per file) the weight quantization.
//   --mode collectives ring all-reduce over loopback and emulated links, and what tensor parallelism would need.
// Links other than "loopback" are EMULATED: a wrapper sleeps for the serialization time and half a round trip before
//   each send. That is a model of a link (no loss, no competing traffic), not a measurement of one.
// Inputs and trust boundary: operator flags, validated; a model file pinned by SHA-256. Both ends run in this process on
//   127.0.0.1 with throw-away keys. INSECURE -- DEV ONLY: the transport is plaintext; nothing listens elsewhere.
// Security controls: CWE-20 (allow-listed flags), CWE-494 (model digest), CWE-319 (loopback only), CWE-770 (bounds).
// Dependencies: the runtime library; real compute needs -DP2PGPU_WITH_LLAMA=ON.
#include <sodium.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include "p2pgpu/cli_args.hpp"
#include "p2pgpu/collectives.hpp"
#include "p2pgpu/ggml_stage.hpp"
#include "p2pgpu/stage_protocol.hpp"

using namespace p2pgpu;

namespace {
using Clock = std::chrono::steady_clock;
double ms_since(Clock::time_point t) { return std::chrono::duration<double, std::milli>(Clock::now() - t).count(); }

struct Link { const char* name; double mbit; double rtt_ms; };  // mbit 0 = no shaping
const Link kLinks[] = {{"loopback", 0, 0}, {"lan-1g", 940, 0.3}, {"wifi", 200, 4}, {"wan-50m", 50, 40}};

// Emulates a link on top of a real transport (see the header).
class ShapedTransport final : public Transport {
 public:
  ShapedTransport(std::unique_ptr<Transport> t, Link l) : t_(std::move(t)), l_(l) {}
  Result<Unit> connect(const std::string&, uint16_t, int) override { return Err(ErrorCode::InvalidTransition, "wrapped"); }
  Result<std::unique_ptr<Transport>> accept() override { return Err(ErrorCode::InvalidTransition, "wrapped"); }
  Status send(const uint8_t* d, size_t n, int timeout) override {
    if (l_.mbit > 0) std::this_thread::sleep_for(std::chrono::duration<double, std::micro>(static_cast<double>(n) * 8 / l_.mbit + l_.rtt_ms * 500));
    return t_->send(d, n, timeout);
  }
  Result<size_t> recv(uint8_t* b, size_t c, int timeout) override { return t_->recv(b, c, timeout); }
  void close() override { t_->close(); }
  std::string remote_address() const override { return t_->remote_address(); }
  bool is_encrypted() const override { return false; }
 private:
  std::unique_ptr<Transport> t_;
  Link l_;
};

struct Options {
  std::string mode, model, sha;
  uint32_t tokens = 16, prompt_tokens = 128, threads = 0, ranks = 2, rounds = 20;
};

struct Keys {
  NodeIdentity gw = NodeIdentity::generate().value(), a = NodeIdentity::generate().value(), b = NodeIdentity::generate().value();
  Ed25519Verifier v;
  uint64_t next_id = 1;
  Keys() {
    (void)v.set_trusted_key("gw", gw.public_key_hex());
    (void)v.set_trusted_key("a", a.public_key_hex());
    (void)v.set_trusted_key("b", b.public_key_hex());
  }
  ExecutionPlan plan(const std::string& sha, uint32_t split, uint32_t layers) {
    ExecutionPlan p;
    p.plan_id = next_id; p.session_id = next_id++;
    p.model = {"bench", sha, layers};
    p.stages = {{0, "a", 0, 0, split}, {1, "b", 0, split, layers}};
    p.gateway_id = "gw";
    p.issued_at_s = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count() - 1;
    p.expires_at_s = p.issued_at_s + 600;
    randombytes_buf(p.nonce.data(), p.nonce.size());
    const auto s = gw.sign(canonical_bytes(p));
    p.signature.assign(s.begin(), s.end());
    return p;
  }
};

struct RunResult { double prefill_ms = 0, decode_ms = 0; uint64_t sent = 0, original = 0; std::vector<int32_t> tokens; LinkMetrics link; };

struct Codec { const char* name; CompressionAlgorithm alg; bool adaptive, f16; };
const Codec kCodecs[] = {{"none", CompressionAlgorithm::NONE, false, false}, {"lz4", CompressionAlgorithm::LZ4, false, false},
                         {"zstd", CompressionAlgorithm::ZSTD, false, false}, {"adaptive", CompressionAlgorithm::NONE, true, false},
                         {"f16", CompressionAlgorithm::NONE, false, true}};

// One session over one link: prompt in chunks of `chunk` tokens, then greedy decoding.
Result<RunResult> run_once(Keys& k, StageCompute& h, StageCompute& t, const std::string& sha, const std::vector<int32_t>& prompt,
                           uint32_t n_new, uint32_t chunk, const Codec& codec, const Link& link) {
  const auto plan = k.plan(sha, h.layer_end(), h.n_layer());
  PlainTcpListener l;
  auto port = l.listen("127.0.0.1", 0);  // SECURITY: loopback only (CWE-319, CWE-668)
  if (!port.ok()) return port.error();
  StageLimits lim;
  lim.max_ctx = h.n_ctx();
  lim.max_tokens_per_frame = std::max(lim.max_tokens_per_frame, chunk);
  Status served = Ok();
  std::thread srv([&] {
    auto c = l.accept(5000);
    if (!c.ok()) { served = c.error(); return; }
    StageServerConfig s;
    s.policy.local_peer_id = "b"; s.policy.local_device_count = 1; s.policy.allowed_digests = {sha}; s.policy.trusted_gateways = {"gw"};
    s.verifier = &k.v; s.identity = &k.b; s.compute = &t; s.limits = lim; s.recv_timeout_ms = 60000;
    s.accept_activation_compression = true; s.protocol_max = 2; s.allow_plaintext_dev_only = true;  // INSECURE -- DEV ONLY
    Channel ch(std::make_unique<ShapedTransport>(std::move(c.value()), link), 0, stage_max_payload(lim));
    served = StageServer(s).serve_session(ch);
  });
  auto body = [&]() -> Result<RunResult> {
    auto tr = std::make_unique<PlainTcpTransport>();
    if (auto s = tr->connect("127.0.0.1", port.value(), 3000); !s.ok()) return s.error();
    StageHeadConfig c;
    c.plan = plan; c.local_peer_id = "a"; c.verifier = &k.v; c.identity = &k.a; c.compute = &h; c.limits = lim;
    c.allow_plaintext_dev_only = true; c.recv_timeout_ms = 60000;
    c.negotiate_version = true; c.protocol_max = 2; c.probe_link = true;
    c.activation_compression = codec.alg; c.adaptive_compression = codec.adaptive; c.activation_f16 = codec.f16;
    RunResult r;
    c.on_link = [&](const LinkMetrics& m) { r.link = m; };
    Channel ch(std::make_unique<ShapedTransport>(std::move(tr), link), plan.session_id, stage_max_payload(lim));
    StageHead head(c);
    if (auto s = head.open(ch); !s.ok()) return s.error();
    auto t0 = Clock::now();
    int32_t tok = -1;
    for (size_t off = 0; off < prompt.size(); off += chunk) {
      StageInput in;
      in.n_past = static_cast<uint32_t>(off);
      in.tokens.assign(prompt.begin() + static_cast<std::ptrdiff_t>(off), prompt.begin() + static_cast<std::ptrdiff_t>(std::min<size_t>(prompt.size(), off + chunk)));
      in.n_tokens = static_cast<uint32_t>(in.tokens.size());
      auto s = head.step(ch, in);
      if (!s.ok()) return s.error();
      tok = s.value();
    }
    r.prefill_ms = ms_since(t0);
    r.tokens.push_back(tok);
    t0 = Clock::now();
    while (r.tokens.size() < n_new) {
      StageInput in;
      in.n_past = head.link()->position(); in.tokens = {tok}; in.n_tokens = 1;
      auto s = head.step(ch, in);
      if (!s.ok()) return s.error();
      tok = s.value();
      r.tokens.push_back(tok);
    }
    r.decode_ms = ms_since(t0);
    r.sent = head.link()->activation_bytes_sent();
    r.original = head.link()->activation_bytes_original();
    (void)head.close(ch);
    return r;
  };
  auto r = body();
  srv.join();
  if (r.ok() && !served.ok()) return served.error();
  return r;
}

int pipeline(const Options& o) {
  auto L = ggml_stage_layer_count(o.model, o.sha, 64ull << 30);
  if (!L.ok()) { std::fprintf(stderr, "error: %s\n", L.error().detail.c_str()); return 1; }
  const uint32_t n_ctx = o.prompt_tokens + o.tokens + 8;
  auto load = [&](uint32_t b, uint32_t e) {
    GgmlStageConfig c;
    c.model = o.model; c.expected_sha256 = o.sha; c.layer_begin = b; c.layer_end = e; c.n_ctx = n_ctx;
    c.n_threads = static_cast<int32_t>(o.threads); c.max_model_bytes = 64ull << 30;
    return GgmlStageExecutor::load(c);
  };
  auto h = load(0, L.value() / 2), t = load(L.value() / 2, L.value());
  auto tok = LlamaTokenizer::load(o.model);
  if (!h.ok() || !t.ok() || !tok.ok()) { std::fprintf(stderr, "error: model load failed\n"); return 1; }
  // A fixed English text, repeated to the wanted length: ordinary prose, not random ids.
  std::string text;
  while (text.size() < o.prompt_tokens * 8u)
    text += "A distributed system is a collection of independent computers that appears to its users as a single coherent system. "
            "Messages may be delayed, repeated or lost, and any part can fail while the others keep running. ";
  auto ids = tok.value()->tokenize(text);
  if (!ids.ok() || ids.value().size() < o.prompt_tokens) { std::fprintf(stderr, "error: prompt\n"); return 1; }
  std::vector<int32_t> prompt(ids.value().begin(), ids.value().begin() + o.prompt_tokens);
  std::printf("{\"kind\":\"model\",\"layers\":%u,\"split\":%u,\"n_embd\":%u,\"weight_bytes\":%llu,\"prompt_tokens\":%zu,\"new_tokens\":%u}\n", L.value(),
              L.value() / 2, h.value()->n_embd(), static_cast<unsigned long long>(h.value()->weight_bytes() + t.value()->weight_bytes()), prompt.size(), o.tokens);
  Keys k;
  std::vector<int32_t> ref;
  // The first run warms the file cache and the allocator and is not reported.
  auto report = [&](const Link& link, const Codec& codec, uint32_t chunk, bool print) -> bool {
    auto r = run_once(k, *h.value(), *t.value(), o.sha, prompt, o.tokens, chunk, codec, link);
    if (!r.ok()) { std::fprintf(stderr, "error: %s %s\n", to_string(r.error().code), r.error().detail.c_str()); return false; }
    const auto& x = r.value();
    if (ref.empty()) ref = x.tokens;
    size_t same = 0;
    while (same < ref.size() && same < x.tokens.size() && ref[same] == x.tokens[same]) ++same;
    if (print)
      std::printf("{\"kind\":\"run\",\"link\":\"%s\",\"codec\":\"%s\",\"chunk\":%u,\"prefill_ms\":%.1f,\"decode_ms_per_token\":%.2f,\"bytes_sent\":%llu,"
                  "\"bytes_f32\":%llu,\"same_tokens\":%zu,\"of\":%zu,\"probe_kbps\":%llu,\"probe_rtt_us\":%u}\n",
                  link.name, codec.name, chunk, x.prefill_ms, x.decode_ms / std::max<double>(1, static_cast<double>(x.tokens.size() - 1)),
                  static_cast<unsigned long long>(x.sent), static_cast<unsigned long long>(x.original), same, ref.size(),
                  static_cast<unsigned long long>(x.link.bandwidth_kbps), x.link.rtt_us);
    std::fflush(stdout);
    return true;
  };
  if (!report(kLinks[0], kCodecs[0], o.prompt_tokens, false)) return 1;
  for (const Link& link : kLinks)
    for (const Codec& c : kCodecs)
      if (!report(link, c, o.prompt_tokens, true)) return 1;
  for (const Link& link : {kLinks[0], kLinks[3]})  // batch size of the prompt
    for (uint32_t chunk : {8u, 32u}) if (chunk < o.prompt_tokens && !report(link, kCodecs[0], chunk, true)) return 1;
  // KV cache: the next token with the cache, and by computing the whole context again.
  auto whole = [&]() -> double {
    (void)h.value()->reset(); (void)t.value()->reset();
    const auto t0 = Clock::now();
    StageInput in; in.tokens = prompt; in.n_tokens = static_cast<uint32_t>(prompt.size());
    auto a = h.value()->run(in);
    if (!a.ok()) return -1;
    StageInput b; b.n_tokens = in.n_tokens; b.hidden = std::move(a.value().hidden);
    return t.value()->run(b).ok() ? ms_since(t0) : -1;
  };
  const double re = std::min(whole(), whole());
  double cached = 0;
  for (uint32_t i = 0; i < 8; ++i) {
    const auto t0 = Clock::now();
    StageInput in; in.n_past = o.prompt_tokens + i; in.tokens = {ref[0]}; in.n_tokens = 1;
    auto a = h.value()->run(in);
    if (!a.ok()) return 1;
    StageInput b; b.n_past = in.n_past; b.n_tokens = 1; b.hidden = std::move(a.value().hidden);
    if (!t.value()->run(b).ok()) return 1;
    cached += ms_since(t0) / 8;
  }
  std::printf("{\"kind\":\"kv_cache\",\"context\":%u,\"token_ms_with_cache\":%.2f,\"token_ms_recomputed\":%.2f,\"cache_bytes\":%llu}\n", o.prompt_tokens, cached, re,
              static_cast<unsigned long long>(h.value()->kv_bytes() + t.value()->kv_bytes()));
  return 0;
}

int collectives(const Options& o) {
  const size_t sizes[] = {896, 4096, 8192, 262144};  // hidden vectors of 0.5B, 7B and 70B class models, and a prompt batch
  double seconds[std::size(kLinks)][std::size(sizes)] = {};
  for (size_t li = 0; li < std::size(kLinks); ++li) {
    std::vector<PlainTcpListener> ls(o.ranks);
    std::vector<uint16_t> ports;
    for (auto& l : ls) {
      auto p = l.listen("127.0.0.1", 0);  // SECURITY: loopback only
      if (!p.ok()) return 1;
      ports.push_back(p.value());
    }
    std::atomic<bool> bad{false};
    std::vector<std::thread> th;
    for (uint32_t r = 0; r < o.ranks; ++r)
      th.emplace_back([&, r] {
        auto raw = std::make_unique<PlainTcpTransport>();
        if (!raw->connect("127.0.0.1", ports[(r + 1) % o.ranks], 3000).ok()) { bad = true; return; }
        auto prev = ls[r].accept(3000);
        if (!prev.ok()) { bad = true; return; }
        ShapedTransport next(std::move(raw), kLinks[li]);
        RingComm ring(r, o.ranks, &next, prev.value().get());
        for (size_t si = 0; si < std::size(sizes); ++si) {
          std::vector<float> d(sizes[si], 1.f);
          const uint32_t rounds = kLinks[li].rtt_ms > 1 ? std::min(o.rounds, 5u) : o.rounds;
          if (!ring.all_reduce(d).ok()) { bad = true; return; }  // warm-up
          const auto t0 = Clock::now();
          for (uint32_t i = 0; i < rounds; ++i)
            if (!ring.all_reduce(d).ok()) { bad = true; return; }
          if (r == 0) seconds[li][si] = ms_since(t0) / 1000 / rounds;
        }
      });
    for (auto& t : th) t.join();
    if (bad) { std::fprintf(stderr, "error: collective failed\n"); return 1; }
    for (size_t si = 0; si < std::size(sizes); ++si)
      std::printf("{\"kind\":\"all_reduce\",\"link\":\"%s\",\"ranks\":%u,\"floats\":%zu,\"us\":%.0f}\n", kLinks[li].name, o.ranks, sizes[si], seconds[li][si] * 1e6);
  }
  // A tensor-parallel transformer needs two all-reduces of one hidden vector per layer and token; a layer split of the
  // same model over the same machines needs ranks-1 hops per token.
  struct M { const char* name; uint32_t layers; size_t si; } models[] = {{"0.5B-class", 24, 0}, {"7B-class", 32, 1}, {"70B-class", 80, 2}};
  for (size_t li = 0; li < std::size(kLinks); ++li)
    for (const M& m : models) {
      const Link& l = kLinks[li];
      const double hop = l.mbit > 0 ? l.rtt_ms + static_cast<double>(sizes[m.si]) * 32 / l.mbit / 1000 : 0;
      std::printf("{\"kind\":\"tensor_parallel_estimate\",\"link\":\"%s\",\"model\":\"%s\",\"tensor_parallel_network_ms_per_token\":%.1f,"
                  "\"layer_split_network_ms_per_token\":%.1f}\n",
                  l.name, m.name, seconds[li][m.si] * 2 * m.layers * 1000, hop * (o.ranks - 1));
    }
  return 0;
}
}  // namespace

int main(int argc, char** argv) {
  Options o;
  auto usage = [] {
    std::fprintf(stderr, "usage: p2p_stage_bench --mode pipeline --model MODEL.gguf --model-sha256 HEX [--tokens 2-512] [--prompt-tokens 16-4096] [--threads 0-1024]\n"
                         "       p2p_stage_bench --mode collectives [--ranks 2-8] [--rounds 1-1000]\n");
    return 2;
  };
  for (int i = 1; i < argc; i += 2) {
    const std::string f = argv[i];
    if (i + 1 >= argc) return usage();
    const std::string v = argv[i + 1];
    uint64_t n = 0;
    // SECURITY: allow-listed flags with ranges (CWE-20); every number bounds an allocation or a loop (CWE-770).
    if (f == "--mode" && (v == "pipeline" || v == "collectives")) o.mode = v;
    else if (f == "--model") o.model = v;
    else if (f == "--model-sha256" && cli::is_hex(v, 64)) o.sha = cli::lower(v);
    else if (f == "--tokens" && cli::parse_uint(v, 2, 512, n)) o.tokens = static_cast<uint32_t>(n);
    else if (f == "--prompt-tokens" && cli::parse_uint(v, 16, 4096, n)) o.prompt_tokens = static_cast<uint32_t>(n);
    else if (f == "--threads" && cli::parse_uint(v, 0, 1024, n)) o.threads = static_cast<uint32_t>(n);
    else if (f == "--ranks" && cli::parse_uint(v, 2, 8, n)) o.ranks = static_cast<uint32_t>(n);
    else if (f == "--rounds" && cli::parse_uint(v, 1, 1000, n)) o.rounds = static_cast<uint32_t>(n);
    else return usage();
  }
  if (sodium_init() < 0) return 1;
  if (o.mode == "collectives") return collectives(o);
  if (o.mode != "pipeline" || o.model.empty() || o.sha.empty()) return usage();
  return pipeline(o);
}
