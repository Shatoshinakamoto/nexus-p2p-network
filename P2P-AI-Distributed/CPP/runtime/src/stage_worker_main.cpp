// stage_worker_main.cpp -- `p2p_stage_worker`: serve the tail or a middle stage of a sharded model over mTLS.
//
// Purpose: a long-running process for a node that holds the LAST layers of a model in sharded inference
//   (stage_protocol.hpp), or layers in the middle when --next says where the following stages listen. It loads only its layer range of a pinned GGUF file once, listens with
//   MtlsListener, and serves head sessions (one at a time, or up to --sessions at once) until SIGINT/SIGTERM (or --max-sessions).
// Usage: see docs/commands/p2p-stage-worker.md for every flag. Exit codes: 0 clean stop, 2 usage or
//   configuration error, 1 runtime error (model load, listen failure). `--print-public-key SEED` prints the
//   node's Ed25519 public key (never the seed) and exits.
// Inputs and trust boundaries, controls: see stage_worker.hpp. In short: mTLS with mandatory client
//   certificates, gateway-signed plans bound to the client certificate, persistent replay ledger, identity
//   seed permission check, deadlines on every network operation, no plaintext mode, sanitized audit log on
//   stderr (one line per security event, UTC timestamps; NIST AU-2/AU-3). Run it as an unprivileged user.
// Build: POSIX with OpenSSL. Real compute needs -DP2PGPU_WITH_LLAMA=ON (GgmlStageExecutor); without it the
//   binary still builds and exits 1 with an explicit message when it tries to load the model.
#include <csignal>
#include <cstdio>
#include <string>
#include <vector>

#include "p2pgpu/ggml_stage.hpp"
#include "p2pgpu/stage_worker.hpp"

using namespace p2pgpu;

namespace {
std::atomic<bool> g_stop{false};
// SECURITY: async-signal-safe handler: only stores to a lock-free atomic.
extern "C" void on_signal(int) { g_stop.store(true); }

void usage() {
  std::fprintf(stderr,
               "usage: p2p_stage_worker --print-public-key SEED.hex\n"
               "       p2p_stage_worker --listen IPV4:PORT --ca CA.pem --cert NODE.pem --key NODE.key [--crl CRL.pem]\n"
               "         [--trust-domain DOMAIN]\n"
               "         --peer-id ID --identity-seed SEED.hex --trust TRUST.txt --trusted-gateway ID...\n"
               "         --model MODEL.gguf --model-sha256 HEX --layers BEGIN:END --ledger PATH\n"
               "         [--allow-digest HEX] [--n-ctx N] [--max-model-bytes N] [--threads N] [--backend cpu|vulkan|rocm|cuda|metal] [--gpu-device N] [--sessions 1-16] [--max-sessions N]\n"
               "         [--recv-timeout-ms N] [--send-timeout-ms N] [--accept-timeout-ms N] [--protocol-range MIN:MAX]\n"
               "         [--next PEER_ID=IPV4:PORT ...] [--next-codec none|lz4|zstd|adaptive|f16] [--connect-timeout-ms N]\n"
               "         [--accept-compressed on|off] [--queue 0-256] [--queue-timeout-ms N] [--sessions-per-peer 0-16]\n"
               "See docs/commands/p2p-stage-worker.md.\n");
}
}  // namespace

int main(int argc, char** argv) {
  std::vector<std::string> args(argv + 1, argv + argc);
  if (args.empty() || (args.size() == 1 && (args[0] == "--help" || args[0] == "-h"))) {
    usage();
    return args.empty() ? 2 : 0;
  }
  // Key helper: print the Ed25519 public key for a seed file, so operators can add this node to the trust files
  // of its peers without another tool. Only the PUBLIC key is printed; the seed goes through the same checks
  // (regular file, 0600 or stricter, 64 hex) and is wiped as in normal start-up.
  if (args[0] == "--print-public-key") {
    if (args.size() != 2) { usage(); return 2; }
    auto id = load_identity_seed(args[1]);
    if (!id.ok()) { std::fprintf(stderr, "error: %s\n", id.error().detail.c_str()); return 2; }
    std::printf("%s\n", id.value().public_key_hex().c_str());
    return 0;
  }
  auto opt = parse_stage_worker_args(args);
  if (!opt.ok()) {
    std::fprintf(stderr, "error: %s\n", opt.error().detail.c_str());
    usage();
    return 2;
  }
  const StageWorkerOptions& o = opt.value();

  // Keys and trust first: a bad secret or trust store is a configuration error (exit 2) found before the
  // (slow) model load.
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

  GgmlStageConfig gcfg;
  gcfg.model = o.model_path;
  gcfg.layer_begin = o.layer_begin;
  gcfg.layer_end = o.layer_end;
  gcfg.n_ctx = o.n_ctx;
  gcfg.n_threads = o.threads;
  gcfg.backend = o.backend;
  gcfg.gpu_device_index = o.gpu_device;
  gcfg.expected_sha256 = o.model_sha256;
  gcfg.max_model_bytes = o.max_model_bytes;  // SECURITY: bounded file size (CWE-770)
  gcfg.sessions = o.sessions;                // SECURITY: 1-16 KV-cache slots, counted in the memory check (CWE-770)
  auto compute = GgmlStageExecutor::load(gcfg);
  if (!compute.ok()) {
    std::fprintf(stderr, "error: model load failed [%s]: %s\n", to_string(compute.error().code),
                 compute.error().detail.c_str());
    return 1;
  }
  // SECURITY: the role follows from the layers and must match the operator's intent (fail closed): a middle stage needs
  // to know where the next ones are, and a tail with --next would silently ignore it.
  if (compute.value()->is_tail() != o.next_peers.empty()) {
    std::fprintf(stderr, "error: --layers %u:%u of %u: %s\n", o.layer_begin, o.layer_end, compute.value()->n_layer(),
                 compute.value()->is_tail() ? "this is the tail, --next is not used"
                                            : "this is a middle stage, --next PEER_ID=IPV4:PORT is required");
    return 2;
  }

  // Operator-facing record of where the stage runs (no paths or secrets; device names come from the driver).
  std::fprintf(stderr, "stage layers %u:%u on %s (backend %s): weights %llu MiB (%llu MiB of them in host memory), kv cache %llu MiB for %u session(s)\n",
               compute.value()->layer_begin(), compute.value()->layer_end(), compute.value()->device_name().c_str(),
               compute.value()->backend_name().c_str(),
               static_cast<unsigned long long>(compute.value()->weight_bytes() >> 20),
               static_cast<unsigned long long>(compute.value()->host_weight_bytes() >> 20),
               static_cast<unsigned long long>(compute.value()->kv_bytes() >> 20), compute.value()->sessions());
  StageServerConfig scfg;
  scfg.policy.local_peer_id = o.peer_id;
  scfg.policy.local_device_count = 1;
  scfg.policy.allowed_digests = o.allowed_digests;
  scfg.policy.trusted_gateways = o.trusted_gateways;
  scfg.verifier = &verifier;
  scfg.identity = &identity.value();
  scfg.compute = compute.value().get();
  scfg.expected_session_id = 0;          // sessions come from each gateway-signed plan
  scfg.ledger_path = o.ledger_path;      // SECURITY: replay protection survives restarts (CWE-294)
  scfg.allow_plaintext_dev_only = false;  // SECURITY: never (CWE-319)
  scfg.recv_timeout_ms = o.recv_timeout_ms;
  scfg.send_timeout_ms = o.send_timeout_ms;
  scfg.protocol_min = o.protocol_min;  // PRC-F-09
  scfg.protocol_max = o.protocol_max;
  scfg.accept_activation_compression = o.accept_compressed;
  scfg.next_compression = o.next_codec.algorithm;
  scfg.next_adaptive_compression = o.next_codec.adaptive;
  scfg.next_f16 = o.next_codec.f16;

  MtlsTransport::Config tls;
  tls.ca_cert_path = o.ca_path;
  tls.client_cert_path = o.cert_path;
  tls.client_key_path = o.key_path;
  tls.crl_path = o.crl_path;  // a non-empty path turns CRL checking on
  tls.verify_peer = true;     // SECURITY: client certificates are mandatory (CWE-287)
  tls.trust_domain = o.trust_domain;  // empty: any trust domain under --ca
  if (!o.next_peers.empty())
    scfg.connect_next = make_mtls_next_connector(tls, o.next_peers, scfg.limits, o.connect_timeout_ms);
  MtlsListener listener;
  if (auto s = listener.listen(tls, o.bind_host, o.port); !s.ok()) {
    std::fprintf(stderr, "error: listen failed [%s]: %s\n", to_string(s.error().code), s.error().detail.c_str());
    return 1;
  }

  std::signal(SIGINT, on_signal);
  std::signal(SIGTERM, on_signal);
#ifdef SIGPIPE  // POSIX only; Windows has no SIGPIPE (a write to a closed socket just fails)
  std::signal(SIGPIPE, SIG_IGN);  // a peer closing mid-write must not kill the worker
#endif

  // One slot per --sessions: each shares the loaded weights and has its own KV cache (ggml_stage.hpp).
  std::vector<StageCompute*> slots;
  for (uint32_t i = 0; i < compute.value()->sessions(); ++i) slots.push_back(compute.value()->session(i));
  auto stats = run_stage_worker(listener, scfg, slots, o.max_sessions, o.accept_timeout_ms, g_stop,
                                [](const std::string& line) { std::fprintf(stderr, "%s\n", line.c_str()); },
                                {o.queue, o.sessions_per_peer, o.queue_timeout_ms});
  listener.close();
  if (!stats.ok()) {
    std::fprintf(stderr, "error: %s\n", stats.error().detail.c_str());
    return 1;
  }
  const auto& st = stats.value();
  std::fprintf(stderr, "stage worker stopped: sessions_ok=%llu sessions_rejected=%llu handshakes_failed=%llu steps=%llu\n",
               static_cast<unsigned long long>(st.sessions_ok), static_cast<unsigned long long>(st.sessions_failed),
               static_cast<unsigned long long>(st.handshakes_failed), static_cast<unsigned long long>(st.steps));
  return 0;
}
