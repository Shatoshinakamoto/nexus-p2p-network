// stage_protocol.hpp -- authenticated layer-sharded inference protocol for a chain of 2 to 64 stages.
// Purpose: lets a head (embedding + layers [0,k)), any number of middle stages and a tail (last layers + LM head)
//   run ONE transformer's forward pass together. Only activations (f32 hidden states) flow towards the tail and a
//   sampled token id flows back, hop by hop: head -> middle -> ... -> tail. Every hop is one session of the same
//   protocol between two neighbours of the signed plan, so a two-stage plan is byte for byte what it always was.
//   A middle stage is a StageServer towards its predecessor and a StageLink towards its successor. Compute is behind StageCompute so the protocol is testable without a model (mock) and is
//   implemented for real GGUF/ggml by GgmlStageExecutor (ggml_stage.hpp).
// Trust boundary: every byte from the peer socket is untrusted. The framing CRC is accidental-corruption
//   detection ONLY, so every protocol message carries its own Ed25519 signature (libsodium) by the sending node,
//   bound to {direction, frame type, session, sequence, plan hash}. Sharding is authorized by a gateway-signed
//   ExecutionPlan (execution_plan.hpp) that the tail validates (signer, TTL, digest allow-list, own stage).
// Security controls: CWE-345/CWE-347 (signed, domain-separated messages), CWE-294 (strict per-session sequence,
//   n_past continuity, plan replay cache + persistent PlanLedger so a restart cannot re-accept a spent plan),
//   CWE-20/CWE-770 (length/range checks BEFORE allocation; per-frame token cap, context cap, finite floats),
//   CWE-319 (plaintext transports refused unless the caller opts in with allow_plaintext_dev_only),
//   CWE-287/CWE-290 (on an authenticated transport such as MtlsTransport, the transport peer identity, i.e. the
//   certificate's SPIFFE peer id, must equal the plan's peer id for the other stage, so a valid certificate for one node cannot
//   carry another node's session), CWE-400 (every send and receive has a deadline),
//   NIST SP 800-53 SC-8/SC-13/IA-3/SI-10, ASVS V4/V9. This is NOT a compliance claim.
// Non-goals: no confidentiality on PlainTcpTransport (activations leak prompt information; use mTLS in
//   production); KV state is never sent over the wire: a stage that fails is replaced by a NEW session under a new
//   plan that re-computes the KV caches from the tokens (session_checkpoint.hpp); every node needs the model file
//   (only the tensors of the assigned layers are loaded). Each stage trusts its neighbours' results: a malicious
//   middle or tail can return wrong tokens (THREAT-MODEL.md), it cannot forge another stage's messages.
#pragma once
#include <array>
#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <vector>
#include "adaptive_compression.hpp"
#include "compression.hpp"
#include "control_plane.hpp"
#include "ed25519_verifier.hpp"
#include "execution_plan.hpp"
#include "framing.hpp"
#include "link_metrics.hpp"
#include "result.hpp"
#include "tcp_channel.hpp"

namespace p2pgpu {

// ---- Stage protocol versions (PRC-F-09) ----------------------------------------------------------------------
// The head MAY announce the range of stage-protocol versions it speaks in its signed Open (opt-in, see
// StageHeadConfig::negotiate_version); the tail answers with the highest version in both ranges in its signed Ack
// (negotiate_version(), which never goes below either side's minimum, CWE-757). A head that does not opt in sends
// the legacy Open and gets the legacy Ack, so old and new builds interoperate unchanged.
//   version 1: everything up to PRC-F-11.
//   version 2: adds link probes: the upstream side may send sealed Heartbeat frames that the downstream side answers
//              (StageLink::probe), and half-precision activations: a CompressedActivation frame whose first byte is
//              kActivationF16Tag carries IEEE 754 binary16 values, half the bytes of f32. A version 1 peer loses the
//              measurement and receives f32.
constexpr uint16_t kStageVersionFloor = 1;
constexpr uint16_t kStageVersionLinkProbe = 2;   // first version with link probes
constexpr uint16_t kStageVersionF16 = 2;         // first version with f16 activations
constexpr uint16_t kStageVersionCeiling = 1000;  // same bound as the gateway's protocol_min/max (NODE-SPEC 1.1)
// Trailer appended to the plan inside the signed Open body: "P2SV" | min u16 | max u16 (8 bytes).
constexpr size_t kStageVersionTrailerBytes = 8;

struct StageLimits {
  uint32_t max_tokens_per_frame = 256;  // prompt chunk size / activation rows per frame
  uint32_t max_ctx = 2048;              // n_past + n_tokens ceiling per session
  uint32_t max_embd = 16384;            // sanity bound on hidden width
};

struct StageInput {
  uint32_t n_past = 0;
  std::vector<int32_t> tokens;  // head only
  std::vector<float> hidden;    // non-head: n_tokens * n_embd
  uint32_t n_tokens = 0;
};
struct StageOutput {
  std::vector<float> hidden;  // non-tail: n_tokens * n_embd
  int32_t token = -1;         // tail: greedy argmax of the last position
};

// One pipeline stage's compute. Stateful (KV cache for [layer_begin, layer_end)).
class StageCompute {
 public:
  virtual ~StageCompute() = default;
  virtual uint32_t layer_begin() const = 0;
  virtual uint32_t layer_end() const = 0;
  virtual uint32_t n_layer() const = 0;  // total layers of the model
  virtual uint32_t n_embd() const = 0;
  virtual uint32_t n_ctx() const = 0;
  virtual uint32_t n_vocab() const = 0;
  virtual Status reset() = 0;  // drop KV state, n_past = 0
  // Must verify in.n_past equals its own position (defense in depth) and advance it on success.
  virtual Result<StageOutput> run(const StageInput& in) = 0;
  bool is_head() const { return layer_begin() == 0; }
  bool is_tail() const { return layer_end() == n_layer(); }
  bool is_middle() const { return !is_head() && !is_tail(); }
};

// Channel payload cap sized to the limits (a full activation frame + header + signature + plan), never the 256 MiB
// default: bounds what an unauthenticated peer can make us buffer (CWE-770).
inline size_t stage_max_payload(const StageLimits& l) {
  return 16384 + 12 + 64 + static_cast<size_t>(l.max_tokens_per_frame) * l.max_embd * 4;
}

// ---- Wire helpers (exposed for tests) ----------------------------------------------------------------------
enum class StageDir : uint8_t { HeadToTail = 0, TailToHead = 1 };

std::vector<uint8_t> encode_plan(const ExecutionPlan& plan);  // canonical bytes + signature
Result<ExecutionPlan> decode_plan(const std::vector<uint8_t>& b);
std::array<uint8_t, 32> plan_hash(const ExecutionPlan& plan);  // SHA-256(encode_plan)

// body || Ed25519 signature over domain | dir | type | session | seq | plan_hash | body
std::vector<uint8_t> seal_message(const NodeIdentity& id, StageDir dir, MsgType type, uint64_t session,
                                  uint64_t seq, const std::array<uint8_t, 32>& phash,
                                  const std::vector<uint8_t>& body);
Result<std::vector<uint8_t>> open_message(const Ed25519Verifier& v, const std::string& signer_id, StageDir dir,
                                          MsgType type, uint64_t session, uint64_t seq,
                                          const std::array<uint8_t, 32>& phash,
                                          const std::vector<uint8_t>& payload);

// Error frame body (protocol-v0.2.md section 7): the ErrorCode as u16 big-endian, its enum order (append only).
// Once the head's signed Open has been verified, the tail seals this body like any other message, bound to the
// session, the sequence of the frame it answers and the plan hash, so the head can tell an authenticated refusal
// (PlanReplay, PlanExpired, ModelNotAllowed, ...) from a forged or stray one. Before that the tail sends a bare
// one-byte code that the head treats as unauthenticated. The body never carries text (CWE-209).
std::vector<uint8_t> encode_stage_error(ErrorCode c);
Result<ErrorCode> decode_stage_error(const std::vector<uint8_t>& body);  // rejects a wrong size or unknown code

std::vector<uint8_t> encode_activation(uint32_t n_past, uint32_t n_tokens, uint32_t n_embd,
                                       const std::vector<float>& hidden);
struct ActivationMsg { uint32_t n_past = 0, n_tokens = 0, n_embd = 0; std::vector<float> hidden; };
Result<ActivationMsg> decode_activation(const std::vector<uint8_t>& body, const StageLimits& lim);

// Half-precision form (stage protocol version 2): tag | n_past | n_tokens | n_embd | binary16 values. The tag cannot
// collide with a CompressionAlgorithm tag. LOSSY: values keep 11 significant bits, so a token can differ from the f32
// run where two candidates are almost equal. Returns an empty vector when a value does not fit binary16 (above 65504):
// the caller then sends f32 for that frame, so nothing is ever clipped silently.
constexpr uint8_t kActivationF16Tag = 0x16;
uint16_t float_to_half(float f);  // round to nearest even; overflow gives infinity
float half_to_float(uint16_t h);
std::vector<uint8_t> encode_activation_f16(uint32_t n_past, uint32_t n_tokens, uint32_t n_embd,
                                           const std::vector<float>& hidden);
Result<ActivationMsg> decode_activation_f16(const std::vector<uint8_t>& body, const StageLimits& lim);

// Persistent record of consumed plans: a restarted tail still rejects a replayed Open. File format is one line
// "gateway/plan_id/nonce_hex expires_s". Bounded (`cap` unexpired entries, default 4096) and fail-closed when full.
// Expired entries are dropped on load() and on add(), so a long-running worker (stage_worker.hpp) keeps
// accepting new plans: only plans that are still valid can be replayed, and only those need remembering.
class PlanLedger {
 public:
  static constexpr size_t kDefaultCap = 4096;
  explicit PlanLedger(std::string path = {}, size_t cap = kDefaultCap) : path_(std::move(path)), cap_(cap) {}
  Status load(int64_t now_s);  // no-op when path is empty (in-memory only)
  bool contains(const ExecutionPlan& p) const;
  // Records p as consumed. Drops entries that expired at or before now_s first (and rewrites the file when any
  // were dropped), then fails closed with ResourceExhausted if `cap` unexpired entries remain, or if the file
  // cannot be written (CWE-755): a plan that could not be recorded is never served.
  Status add(const ExecutionPlan& p, int64_t now_s);
  size_t size() const { return seen_.size(); }
 private:
  static std::string key(const ExecutionPlan& p);
  Status compact() const;  // atomically rewrite the file from seen_ (temp file + rename)
  std::string path_;
  size_t cap_;
  std::map<std::string, int64_t> seen_;
};

// ---- StageLink: the upstream half of one hop -----------------------------------------------------------------
// Bounds of the link probe (version 2). SECURITY: the downstream side refuses more probe frames or bytes than this in
// one session, so probing cannot be used to keep it busy or to make it buffer (CWE-400, CWE-770).
constexpr uint32_t kMaxProbeFrames = 64;
constexpr size_t kMaxProbeBytes = 256 * 1024;

struct StageLinkConfig {
  ExecutionPlan plan;          // gateway-signed; the caller has authorized it for local_index
  uint16_t local_index = 0;    // this node's stage; the peer is stage local_index + 1
  const Ed25519Verifier* verifier = nullptr;
  const NodeIdentity* identity = nullptr;
  StageLimits limits;
  uint32_t n_vocab = 0;        // token ids at or above this are refused; 0 = only negative ids are refused
  bool allow_plaintext_dev_only = false;  // INSECURE -- DEV ONLY
  int recv_timeout_ms = 10000;
  int send_timeout_ms = kDefaultSendTimeoutMs;
  CompressionAlgorithm activation_compression = CompressionAlgorithm::NONE;
  bool adaptive_compression = false;  // choose none, lz4 or zstd per frame (adaptive_compression.hpp)
  uint32_t activation_compression_min_bytes = 1024;
  bool activation_f16 = false;  // send binary16 values (needs a negotiated version >= 2, else f32)
  bool negotiate_version = false;
  uint16_t protocol_min = 1, protocol_max = 1;
};

// Sends activations to the next stage of the plan and receives the token that the rest of the chain computed. Used by
// StageHead (stage 0) and by StageServer for a middle stage. One instance per session; not thread-safe.
class StageLink {
 public:
  explicit StageLink(StageLinkConfig cfg) : cfg_(std::move(cfg)) {}
  // Checks the channel (encryption, transport identity == the plan's next peer), sends the signed Open and verifies
  // the signed Ack. Errors: the peer's authenticated refusal code, or InvalidTransition for anything unauthenticated.
  Status open(Channel& ch);
  // One step: `hidden` holds n_tokens rows of n_embd floats for positions n_past.. . Returns the sampled token.
  Result<int32_t> forward(Channel& ch, uint32_t n_past, uint32_t n_tokens, uint32_t n_embd,
                          const std::vector<float>& hidden);
  // Measures this hop with sealed Heartbeat frames: 8 small ones (round trip, jitter) and 3 bulk ones (bandwidth);
  // loss comes from the kernel's retransmission counter where the platform has one. Needs a negotiated version >= 2,
  // else UnsupportedVersion. The result is also given to the adaptive compressor.
  Result<LinkMetrics> probe(Channel& ch);
  // Ends the session with a sealed Cancel.
  Status close(Channel& ch);

  uint64_t next_seq() const { return seq_; }
  uint32_t position() const { return n_past_; }
  uint64_t steps() const { return steps_; }
  uint16_t negotiated_version() const { return negotiated_version_; }
  bool compression_negotiated() const {
    return peer_accepts_compression_ && (cfg_.adaptive_compression || cfg_.activation_compression != CompressionAlgorithm::NONE);
  }
  uint64_t compressed_frames_sent() const { return compressed_sent_; }
  uint64_t f16_frames_sent() const { return f16_sent_; }
  uint64_t activation_bytes_sent() const { return bytes_sent_; }      // bodies as sent (after compression)
  uint64_t activation_bytes_original() const { return bytes_original_; }
 private:
  // The Error frame `f` answers our frame `seq`: an authenticated refusal keeps the peer's ErrorCode, anything that
  // does not verify becomes InvalidTransition with `unsigned_detail` (CWE-345).
  Error peer_refusal(const Frame& f, uint64_t seq, const char* unsigned_detail) const;
  const std::string& peer_id() const { return cfg_.plan.stages[cfg_.local_index + 1u].peer_id; }
  StageLinkConfig cfg_;
  std::array<uint8_t, 32> phash_{};
  uint64_t seq_ = 0;
  uint32_t n_past_ = 0;
  uint64_t steps_ = 0;
  uint16_t negotiated_version_ = 1;
  bool peer_accepts_compression_ = false;  // from the peer's signed Ack
  uint64_t compressed_sent_ = 0, f16_sent_ = 0, bytes_sent_ = 0, bytes_original_ = 0;
  uint32_t probes_sent_ = 0;
  AdaptiveCompressor adaptive_;
};

struct StageServerConfig {
  WorkerPolicy policy;                     // local_peer_id, trusted gateways, digest allow-list, TTL
  const Ed25519Verifier* verifier = nullptr;  // gateway + peer keys (pinned trust store)
  const NodeIdentity* identity = nullptr;     // this node's signing key
  StageCompute* compute = nullptr;
  StageLimits limits;
  // Session the head must open. Non-zero: announced by the gateway out of band; the channel must carry the same
  // id. Zero (worker mode, see stage_worker.hpp): accept the session the gateway-signed plan names. The channel
  // must then be unbound (session 0) and is bound to the plan's session only after the plan and the head's
  // signature are verified. Session id 0 itself is never valid on the wire in worker mode.
  uint64_t expected_session_id = 0;
  std::string ledger_path;                 // optional persistent plan ledger
  // PRC-D-03: accept CompressedActivation frames from the head in this session. Default OFF (safe: the Ack stays
  // the legacy 8 bytes and a compressed frame is refused). When true the signed Ack carries a ninth byte (1) that
  // announces it; the head then MAY compress. Decompression is bounded by the activation size limits (CWE-409).
  bool accept_activation_compression = false;
  // PRC-F-09: the stage-protocol versions this tail speaks (kStageVersionFloor..kStageVersionCeiling, min <= max).
  // Used only when the head's Open carries a version range; a legacy Open is answered with the legacy Ack.
  uint16_t protocol_min = 1, protocol_max = 1;
  bool allow_plaintext_dev_only = false;   // INSECURE -- DEV ONLY: permit unencrypted transports
  int recv_timeout_ms = 10000;
  int send_timeout_ms = kDefaultSendTimeoutMs;  // per frame; a stalled head cannot block the tail (CWE-400)
  std::function<int64_t()> now_s;          // default: system clock
  // Middle stages only: dials the next stage of a plan this node has already authorized and returns a channel bound
  // to the plan's session. Empty (default) = this node serves only tail stages. SECURITY: `next.peer_id` comes from the
  // gateway-signed plan, but the ADDRESS must come from the operator's own configuration (stage_worker.hpp --next), so
  // no peer or plan can make this node connect to an address of its choice (CWE-918).
  std::function<Result<Channel>(const ExecutionPlan& plan, const StageAssignment& next)> connect_next;
  // How a middle stage sends on to the next one (same meaning as in StageHeadConfig).
  CompressionAlgorithm next_compression = CompressionAlgorithm::NONE;
  bool next_adaptive_compression = false;
  bool next_f16 = false;                // announce this node's version range to the next stage and send f16
};

// Tail or middle node (stage 1..N-1). Handles one session per call; compute state is reset before and after.
// A middle stage opens its own session to the next stage BEFORE it acknowledges its predecessor, so the head's Ack
// means that the whole chain accepted the plan; an error further down travels back as a signed Error at every hop.
// Thread safety (rank 10, several sessions per worker): serve_session may run on several threads at once, each
// with its OWN compute (a session slot of a GgmlStageExecutor that shares the weights, ggml_stage.hpp). The
// replay cache and the plan ledger are shared and guarded by one mutex; the replay check, the authorization and
// the ledger record of a plan happen under that lock as one step, so two concurrent Opens of the same plan
// cannot both pass (CWE-362, CWE-294).
class StageServer {
 public:
  explicit StageServer(StageServerConfig cfg);
  // Serves one session on cfg.compute.
  Status serve_session(Channel& ch);
  // Serves one session on `compute` (must be a tail stage, or a middle stage when cfg.connect_next is set, with
  // cfg.compute's layer range when cfg.compute is set). The caller guarantees no other session uses the same `compute` at the same time. When `steps_out` is
  // set, it receives the number of compute steps of this session.
  Status serve_session(Channel& ch, StageCompute* compute, uint64_t* steps_out = nullptr);
  uint64_t steps_served() const { return steps_.load(); }
 private:
  StageServerConfig cfg_;
  std::mutex mu_;  // guards cache_, ledger_ and ledger_loaded_
  PlanReplayCache cache_;
  PlanLedger ledger_;
  bool ledger_loaded_ = false;
  std::atomic<uint64_t> steps_{0};
};

struct StageHeadConfig {
  ExecutionPlan plan;                      // gateway-signed; stage 0 = this node, stage 1 = the next one
  std::string local_peer_id;
  const Ed25519Verifier* verifier = nullptr;
  const NodeIdentity* identity = nullptr;
  StageCompute* compute = nullptr;
  StageLimits limits;
  bool allow_plaintext_dev_only = false;
  int recv_timeout_ms = 10000;
  int send_timeout_ms = kDefaultSendTimeoutMs;  // per frame (CWE-400)
  // PRC-D-03: compress activation bodies with this codec IF the tail's signed Ack announced support. Default
  // NONE = never compress. A tail that did not announce support is never sent a compressed frame.
  CompressionAlgorithm activation_compression = CompressionAlgorithm::NONE;
  uint32_t activation_compression_min_bytes = 1024;  // smaller bodies go out uncompressed
  // true: choose none, lz4 or zstd for every frame from measured ratio, CPU cost and link speed instead of always
  // using activation_compression. Needs the same announcement from the next stage.
  bool adaptive_compression = false;
  bool activation_f16 = false;  // binary16 activations (lossy, half the bytes); needs a negotiated version >= 2
  // Measure the link once after the Open (needs a negotiated version >= 2; skipped otherwise). on_link gets the result.
  bool probe_link = false;
  std::function<void(const LinkMetrics&)> on_link;
  // PRC-F-09: opt-in version negotiation. false (default) = legacy Open, works with every tail. true = the Open
  // carries protocol_min..protocol_max and the tail must answer with a selected version; a tail built before this
  // field refuses such an Open (it does not accept trailing bytes), so enable it only against current tails.
  bool negotiate_version = false;
  uint16_t protocol_min = 1, protocol_max = 1;
  // PRC-E-16 / PRC-F-11: caller-initiated cancel. Polled by generate() BEFORE every step (never mid-frame); when
  // it returns true the head sends the sealed Cancel and generate() returns the tokens so far with
  // cancelled = true. Must be cheap and thread-safe (typically reads a std::atomic<bool> set by a signal handler
  // or the caller-protocol reader). Empty = never cancelled. A step already in flight is bounded by
  // recv_timeout_ms / send_timeout_ms (CWE-400).
  // Prompt tokens from this index on are sent one per frame, as they were when they were generated (0 = off). A resumed
  // answer then repeats the first run's arithmetic exactly; a batch is faster but rounds differently.
  uint32_t replay_from = 0;
  std::function<bool()> cancel_requested;
  // PRC-F-10: called once per generated token (EOS excluded), in order, after the tail's signed reply for it has
  // verified. At most max_new (<= 4096) calls per session. Runs on the generate() thread; must not block for long
  // (a slow consumer stalls the session, which the tail's recv timeout then ends). Empty = no streaming.
  std::function<void(int32_t)> on_token;
};

struct StageGeneration {
  std::vector<int32_t> tokens;  // generated tokens (EOS excluded)
  bool hit_eos = false;
  bool cancelled = false;       // the caller's cancel_requested() fired; `tokens` holds what was produced so far
  uint64_t remote_steps = 0;
};

class StageHead {
 public:
  explicit StageHead(StageHeadConfig cfg) : cfg_(std::move(cfg)) {}
  // Greedy generation: prompt tokens go through stage 0 locally, activations to the tail, tail returns the
  // sampled token each step. Mirrors single-node loop semantics (EOS ends; max_new bound).
  Result<StageGeneration> generate(Channel& ch, const std::vector<int32_t>& prompt, uint32_t max_new,
                                   const std::function<bool(int32_t)>& is_eos);
  // Test hooks: low-level steps so tests can inject tampered/replayed frames.
  Status open(Channel& ch);
  Result<int32_t> step(Channel& ch, const StageInput& in);
  Status close(Channel& ch);
  uint64_t next_seq() const { return link_ ? link_->next_seq() : 0; }
  // The stage-protocol version selected in open(): 1 for a legacy Open, else the next stage's signed answer.
  uint16_t negotiated_version() const { return link_ ? link_->negotiated_version() : uint16_t{1}; }
  // Test/diagnostic: did the session negotiate compression, and how many frames went out compressed?
  bool compression_negotiated() const { return link_ && link_->compression_negotiated(); }
  uint64_t compressed_frames_sent() const { return link_ ? link_->compressed_frames_sent() : 0; }
  // The hop to stage 1 (byte counters, probe); null before open().
  StageLink* link() { return link_.get(); }
 private:
  Status check_config() const;
  StageHeadConfig cfg_;
  std::unique_ptr<StageLink> link_;  // one per session, created by open()
};

}  // namespace p2pgpu
