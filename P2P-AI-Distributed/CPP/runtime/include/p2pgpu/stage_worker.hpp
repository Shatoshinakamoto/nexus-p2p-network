// stage_worker.hpp -- long-running worker for a tail or middle stage: StageServer behind MtlsListener.
//
// Purpose: the building blocks of the `p2p_stage_worker` binary (runtime/src/stage_worker_main.cpp), which
//   loads its layers of a model once and then serves sessions (stage_protocol.hpp) from the previous stage's
//   nodes over mutually authenticated TLS 1.3: one session at a time by default, or up to --sessions (1-16) at
//   once, each on its own KV-cache slot of the one loaded copy of the weights (rank 10). Kept as a library so the accept loop,
//   argument parsing and key/trust loading are unit-tested (runtime/tests/test_mtls.cpp) without a model.
//
// Inputs and trust boundaries:
//   * Network: every connection is untrusted until the mTLS handshake proves a CA-issued client certificate;
//     even then the client is only a candidate head. StageServer authorizes it from the gateway-signed plan
//     (signer, TTL, model digest allow-list, this node's layer range, replay ledger) and requires the
//     certificate identity to equal the plan's head peer id.
//   * Command line: operator input, validated by allow-list (formats, ranges) before use.
//   * Files: the identity seed (secret), the trust file and the TLS material are read from paths the operator
//     names. The seed file must not be readable by group or others (refused otherwise).
//
// Security controls: CWE-287/CWE-295 (mTLS with mandatory client certificates), CWE-290 (the certificate's SPIFFE
//   peer id bound to the plan), CWE-294 (one StageServer for the worker's lifetime, so the in-memory replay cache spans
//   sessions; a persistent ledger file is required so restarts do not reset it), CWE-319 (plaintext is never
//   offered: this worker has no plaintext mode), CWE-400 (accept, handshake, send and receive deadlines; at most
//   one session per slot, and no connection is accepted while every slot is busy), CWE-362 (shared replay state
//   and log output behind locks; a slot is never given to two sessions), CWE-522/CWE-732 (secret seed file permissions checked, seed buffer wiped), CWE-117
//   (peer-supplied strings sanitized before logging), NIST SP 800-53 SC-8, IA-3, AU-2/AU-3 (security events
//   logged with UTC timestamps). This is not a compliance claim.
//
// Dependencies: OpenSSL (via mtls_transport), libsodium (via the runtime's Ed25519 code). POSIX only, like
//   MtlsListener.
#pragma once
#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <vector>

#include "backend_registry.hpp"
#include "ed25519_verifier.hpp"
#include "fair_scheduler.hpp"
#include "mtls_transport.hpp"
#include "result.hpp"
#include "stage_protocol.hpp"

namespace p2pgpu {

struct PeerAddress { std::string host; uint16_t port = 0; };  // IPv4 literal and port
using PeerAddressBook = std::map<std::string, PeerAddress>;   // plan peer id -> address
constexpr size_t kMaxNextPeers = 64;

// Parses "PEER_ID=IPV4:PORT" into book. False for a bad id or address, a repeated peer or a full book.
bool parse_next_peer(const std::string& v, PeerAddressBook& book);

// A StageServerConfig::connect_next that dials the plan's next peer over mTLS at the address the OPERATOR configured
// for it. SECURITY: a peer without an entry is refused (NotAssigned), so a plan can only select among configured
// addresses (CWE-918); the certificate must name exactly that peer (CWE-287, CWE-290).
std::function<Result<Channel>(const ExecutionPlan&, const StageAssignment&)> make_mtls_next_connector(
    MtlsTransport::Config tls, PeerAddressBook book, StageLimits limits, int connect_timeout_ms);

// "none", "lz4", "zstd", "adaptive" or "f16" for --next-codec and p2p_stage_head --activation-codec.
struct ActivationCodec { CompressionAlgorithm algorithm = CompressionAlgorithm::NONE; bool adaptive = false, f16 = false; };
bool parse_activation_codec(const std::string& v, ActivationCodec& out);

// Everything the worker binary is configured with. Defaults are the secure choices.
struct StageWorkerOptions {
  std::string bind_host = "127.0.0.1";  // IPv4 literal; 0.0.0.0 to serve other machines
  uint16_t port = 0;                     // required (1..65535) for the binary
  // TLS material. verify_peer is always true; expected_peer_id stays empty because StageServer binds the
  // client certificate identity to the plan's head peer id per session.
  std::string ca_path, cert_path, key_path, crl_path;
  // SECURITY: when set, a head's SPIFFE ID must be in this trust domain (MtlsTransport::Config::trust_domain).
  std::string trust_domain;
  // This node's plan peer id: the <id> of the SPIFFE ID spiffe://<trust-domain>/peer/<id> in cert_path's URI SAN,
  // so [A-Za-z0-9._-]{1,128} (no ':').
  std::string peer_id;
  std::string identity_seed_path;      // Ed25519 seed, 64 hex characters, mode 0600 or stricter (secret)
  std::string trust_path;              // "<signer_id> <ed25519_public_key_hex>" lines (gateways and heads)
  std::set<std::string> trusted_gateways;  // gateway ids whose plans are accepted (at least one)
  std::set<std::string> allowed_digests;   // always exactly {model_sha256} after parsing (see the parser)
  std::string ledger_path;             // persistent plan ledger (required: replay protection across restarts)
  // Model and stage. layer_end is the model's last layer for a tail; a middle stage needs --next.
  std::string model_path;
  std::string model_sha256;  // required: SHA-256 of the GGUF file, verified at load; plans must name this digest
  uint32_t layer_begin = 0, layer_end = 0;
  uint32_t n_ctx = 512;
  // --max-model-bytes: the largest GGUF file this stage loads (CWE-770). Default 8 GiB; 1 MiB to 4 TiB.
  uint64_t max_model_bytes = 8ull << 30;
  int32_t threads = 0;  // 0 = hardware concurrency
  // Compute device for this stage (--backend, --gpu-device). Default CPU; a GPU kind is used exactly or the
  // binary refuses to start (ggml_stage.hpp).
  BackendKind backend = BackendKind::kCpu;
  uint32_t gpu_device = 0;  // index among devices of `backend`, 0-63
  // Limits and deadlines.
  uint32_t max_sessions = 0;  // 0 = serve until stopped
  // --sessions: sessions served at once, each on its own KV-cache slot (1-16, default 1). The weights are loaded
  // once; every slot adds one KV cache of n_ctx positions to the device memory the stage needs.
  uint32_t sessions = 1;
  // --protocol-range MIN:MAX (PRC-F-09): stage-protocol versions this tail speaks; used when a head announces a
  // range in its signed Open (legacy Opens are always served). Default 1:1.
  uint16_t protocol_min = 1, protocol_max = 1;
  // --next PEER_ID=IPV4:PORT (repeatable): where the stages that may follow this one listen. Required for a middle
  // stage (layers that do not reach the end of the model), refused for a tail.
  PeerAddressBook next_peers;
  int connect_timeout_ms = 5000;   // --connect-timeout-ms: TCP connect and TLS handshake to the next stage
  ActivationCodec next_codec;      // --next-codec: how activations go to the next stage
  bool accept_compressed = false;  // --accept-compressed on: accept lz4/zstd activations from the previous stage
  // Fair queueing (fair_scheduler.hpp). Defaults keep the old behaviour: nothing waits here, no per-peer cap.
  uint32_t queue = 0;              // --queue: authenticated connections that may wait for a slot, 0-256
  int queue_timeout_ms = 10000;    // --queue-timeout-ms: longest wait
  uint32_t sessions_per_peer = 0;  // --sessions-per-peer: running sessions of one peer, 0 = no cap
  int accept_timeout_ms = 1000;  // accept poll + handshake deadline
  int recv_timeout_ms = 10000;
  int send_timeout_ms = kDefaultSendTimeoutMs;
};

// Parses `--flag value` arguments (see docs/commands/p2p-stage-worker.md for every flag). Returns
// InvalidArgument with a message naming the offending flag; never echoes file contents.
Result<StageWorkerOptions> parse_stage_worker_args(const std::vector<std::string>& args);

// Loads an Ed25519 identity from a seed file (64 hex characters, optional trailing newline).
// SECURITY: refuses a file that is not a regular file or is readable/writable by group or others (CWE-732),
// and wipes the seed from memory after use (CWE-226).
Result<NodeIdentity> load_identity_seed(const std::string& path);

// Loads "<signer_id> <ed25519_public_key_hex>" lines into v. Blank lines and '#' comments are skipped.
// signer_id is [A-Za-z0-9._:-]{1,128}. At most 4096 entries; duplicates are rejected (an ambiguous trust
// store fails closed). Returns the number of keys loaded.
Result<size_t> load_trust_file(const std::string& path, Ed25519Verifier& v);

// Replaces control characters and non-ASCII bytes with '?', and caps the length, so peer-supplied text (for
// example a name from a certificate) cannot forge or split log lines (CWE-117).
std::string sanitize_for_log(const std::string& s, size_t max_len = 128);

struct StageWorkerStats {
  uint64_t sessions_ok = 0;         // sessions that ended with Close/Cancel
  uint64_t sessions_failed = 0;     // authenticated connections whose session was rejected or failed
  uint64_t handshakes_failed = 0;   // connections that failed the mTLS handshake
  uint64_t queue_refused = 0;       // connections closed because the queue or the peer's share of it was full
  uint64_t queue_expired = 0;       // connections closed after waiting longer than the queue timeout
  uint64_t steps = 0;               // tail compute steps served
};

// Accept loop. Serves sessions with a single StageServer (shared replay state) until `stop` is set or
// max_sessions authenticated connections have been handled (0 = no limit). A failed handshake or session is
// logged and the loop continues; it never ends the worker. `server_cfg.expected_session_id` must be 0
// (sessions are taken from each signed plan). `log` receives one line per security-relevant event; it is
// called under a lock, never from two threads at once.
// This form serves one session at a time on server_cfg.compute.
Result<StageWorkerStats> run_stage_worker(MtlsListener& listener, const StageServerConfig& server_cfg,
                                          uint32_t max_sessions, int accept_timeout_ms,
                                          const std::atomic<bool>& stop,
                                          const std::function<void(const std::string&)>& log);
// This form serves up to slots.size() sessions at once (1-16), session i on its own thread with a free slot. Each
// slot is the same tail or middle stage (e.g. GgmlStageExecutor::session(i)); server_cfg.compute may be null
// or one of them. While every slot is busy no connection is accepted (heads wait in the listen backlog or time
// out), so the worker never holds more sessions than slots (CWE-400). Returns after every session has ended.
// With queue.max_waiting > 0 up to that many authenticated connections wait here instead, and SessionScheduler picks
// the next one fairly across peers. `stop` ends the worker after the running sessions; waiting ones are closed.
Result<StageWorkerStats> run_stage_worker(MtlsListener& listener, const StageServerConfig& server_cfg,
                                          const std::vector<StageCompute*>& slots, uint32_t max_sessions,
                                          int accept_timeout_ms, const std::atomic<bool>& stop,
                                          const std::function<void(const std::string&)>& log,
                                          const SessionScheduler::Config& queue = {});

}  // namespace p2pgpu
