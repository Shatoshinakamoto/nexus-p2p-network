// stage_head.hpp -- head-side driver for two-stage sharded inference: StageHead over mTLS with a
// gateway-signed plan.
//
// Purpose: the building blocks of the `p2p_stage_head` binary (runtime/src/stage_head_main.cpp). The head node
//   holds the FIRST layers of a model. Given an execution plan signed by a gateway (the Go gateway's
//   POST /v1/admin/plans answer, field plan_b64), it checks the plan itself, loads only its own layers, dials the
//   tail-stage worker (`p2p_stage_worker`) over mutually authenticated TLS 1.3, and runs greedy generation:
//   prompt tokens through its layers, activations to the tail, one sampled token back per step
//   (stage_protocol.hpp). Kept as a library so parsing, plan loading and the session are unit-tested
//   (runtime/tests/test_mtls.cpp) without a model.
//
// Inputs and trust boundaries:
//   * Plan file: untrusted bytes until decoded (bounded, canonical-only) and authorized: signer pinned in the
//     trust file and named with --trusted-gateway, signature, lifetime, model digest == --model-sha256, this node
//     is stage 0 of exactly two stages, device 0. The tail re-checks all of it and keeps the replay ledger.
//   * Network: the tail is untrusted until the mTLS handshake proves a certificate from --ca whose SPIFFE peer id equals
//     the plan's stage-1 peer id; every frame it sends must carry that peer's Ed25519 signature (trust file).
//   * Prompt: user content read from a file or stdin, never from the command line (process listings, CWE-214),
//     never logged. Output tokens come from the model's vocabulary (untrusted GGUF data) and are filtered before
//     they reach a terminal (CWE-150).
//   * Command line and files: operator input, validated by allow-list before use; the identity seed must be
//     owner-only (same loader as the worker).
//
// Security controls: CWE-345/CWE-347 (plan verified before any network or model work), CWE-294 (the plan is
//   single-use at the tail; the head never retries a plan), CWE-287/CWE-295/CWE-290 (mTLS, SPIFFE peer id bound to the plan),
//   CWE-319 (no plaintext mode), CWE-400/CWE-770 (connect, send and receive deadlines; size caps on the plan file,
//   prompt and generation), CWE-117 (peer ids sanitized before logging), CWE-532 (no prompt or output in logs),
//   NIST SP 800-53 SC-8, SC-13, IA-3, AC-3. This is not a compliance claim.
//
// Dependencies: OpenSSL (mtls_transport), libsodium (Ed25519 and strict base64 decoding). POSIX only, like the
//   listener and the worker.
#pragma once
#include <cstdint>
#include <functional>
#include <set>
#include <string>
#include <vector>

#include "backend_registry.hpp"
#include "ed25519_verifier.hpp"
#include "execution_plan.hpp"
#include "result.hpp"
#include "stage_protocol.hpp"

namespace p2pgpu {

// Everything the head binary is configured with. Defaults are the secure choices.
struct StageHeadOptions {
  std::string connect_host;  // IPv4 literal of the tail worker
  uint16_t connect_port = 0;
  std::string ca_path, cert_path, key_path, crl_path;  // TLS: this head's certificate (SPIFFE ID .../peer/<--peer-id>)
  std::string trust_domain;            // when set, the tail's SPIFFE ID must be in this trust domain
  std::string peer_id;                 // this node's plan peer id (stage 0), [A-Za-z0-9._-]{1,128}
  std::string identity_seed_path;      // Ed25519 seed, 64 hex, mode 0600 or stricter (secret)
  std::string trust_path;              // gateway keys and the tail's key ("<signer_id> <hex>" lines)
  std::set<std::string> trusted_gateways;  // gateway ids whose plans this head accepts (at least one)
  std::string plan_path;               // base64 of the encoded plan (plan_b64), at most kMaxPlanFileBytes
  std::string model_path;
  std::string model_sha256;            // lowercase hex; must equal the plan's model digest
  std::string prompt_path;             // file with the prompt, or "-" for stdin
  // --prompt-format: false = raw text (default); true = chat turns (parse_chat_prompt), sent as a ChatML prompt.
  bool chat_prompt = false;
  uint32_t max_new_tokens = 64;        // 1-4096
  uint32_t n_ctx = 512;                // 16-32768
  // --max-model-bytes: the largest GGUF file this stage loads (CWE-770). Default 8 GiB; 1 MiB to 4 TiB.
  uint64_t max_model_bytes = 8ull << 30;
  int32_t threads = 0;                 // 0 = hardware concurrency
  // Compute device for this stage (--backend, --gpu-device). Default CPU; a GPU kind is used exactly or the
  // binary refuses to start (ggml_stage.hpp).
  BackendKind backend = BackendKind::kCpu;
  uint32_t gpu_device = 0;  // index among devices of `backend`, 0-63
  // --mode serve: resident mode. The layers stay loaded and requests (plan + prompt) arrive one at a time on stdin in
  // the serve protocol below; --plan and --prompt-file are then refused. Each request's plan is authorized like
  // a one-shot plan, and must give this node the loaded layer range.
  bool serve = false;
  // --layers B:E (--mode serve only): load these layers at start instead of with the first plan.
  bool serve_preload = false;
  uint32_t serve_layer_begin = 0, serve_layer_end = 0;
  // --protocol-range MIN:MAX (PRC-F-09): announce this range of stage-protocol versions in the signed Open and
  // use the version the tail selects. Off by default: the Open is then the legacy one every tail accepts. A tail
  // built before PRC-F-09 refuses a negotiating Open, so enable it only against current tails.
  bool negotiate_version = false;
  uint16_t protocol_min = 1, protocol_max = 1;
  // --stream on|off (PRC-F-10, one-request mode): print each token's text as it arrives instead of at the end.
  bool stream = false;
  int connect_timeout_ms = 5000;       // TCP connect + TLS handshake
  int recv_timeout_ms = 30000;         // per frame from the tail (prefill of a long prompt takes time)
  int send_timeout_ms = kDefaultSendTimeoutMs;
};

constexpr size_t kMaxPlanFileBytes = 32 * 1024;     // base64 of a 16 KiB plan plus line breaks
constexpr size_t kMaxPromptBytes = 1024 * 1024;     // 1 MiB of prompt text

// ---- Serve protocol (--mode serve) ------------------------------------------------------------------------------
// Between p2p_stage_head and the program that started it (p2pshard), over the child's stdin and stdout, in binary
// mode. stdout carries only protocol lines and answer bytes; stderr carries the usual sanitized status lines.
//   head  -> parent, once:      "P2PHEAD1 READY <layer_begin> <layer_end>\n" (0 0 until the first plan loads them)
//   parent -> head, per request: "P2PHEAD1 RUN <plan_bytes> <prompt_bytes> <max_new_tokens>\n" + plan + prompt
//   head  -> parent, per request: "P2PHEAD1 OK <text_bytes> <tokens> <hit_eos 0|1> <prompt_tokens>\n" + text
//                              or "P2PHEAD1 ERR <1|2> <detail_bytes>\n" + detail  (1 runtime, 2 plan or request)
// Streaming (PRC-F-10): a request line "P2PHEAD1 RUNS <plan_bytes> <prompt_bytes> <max_new_tokens>\n" (RUNS, not RUN)
//   asks for the text token by token. The head then writes, per generated token, "P2PHEAD1 TOKEN <text_bytes>\n" +
//   text (text_bytes 1..kMaxStreamPieceBytes; a longer piece is split, an empty piece is skipped), and ends with the
//   usual OK line whose <text_bytes> is 0 (the text was already delivered). At most max_new_tokens x pieces are
//   written, and at most kMaxStreamTotalBytes of text in all (beyond that the session is cancelled).
// Cancel (PRC-E-16, PRC-F-11): while a request runs, the parent may write one line "P2PHEAD1 CANCEL\n" on the
//   head's stdin. The head stops BETWEEN steps, sends the sealed Cancel to the tail (which frees its slot) and
//   answers "P2PHEAD1 CANCELLED <text_bytes> <tokens> <prompt_tokens>\n" + text (text_bytes 0 when streaming).
//   Closing stdin during a request has the same effect (the parent is gone). Any other byte on stdin while a
//   request runs is a desynchronized stream: the run is cancelled, the head answers ERR 2 and exits 2.
// EOF on stdin ends the head with exit 0. A malformed request line is a desynchronized stream: the head answers
// ERR 2 and exits 2. SECURITY: every length is bounded before anything is read (CWE-400, CWE-770); the plan is
// verified per request (CWE-345); the parent is a local process, but its bytes are still treated as untrusted.
constexpr size_t kMaxServeLineBytes = 128;
constexpr size_t kMaxStreamPieceBytes = 256;           // one TOKEN frame's text
constexpr size_t kMaxStreamTotalBytes = 1024 * 1024;   // all streamed text of one request

struct ServeRequest {
  bool stream = false;         // RUNS: per-token TOKEN frames (PRC-F-10)
  size_t plan_bytes = 0;       // 1..kMaxPlanFileBytes
  size_t prompt_bytes = 0;     // 1..kMaxPromptBytes
  uint32_t max_new_tokens = 0; // 1..4096
};

// Parses a request line without its newline: "P2PHEAD1 RUN <plan> <prompt> <max_new>", decimal, no leading zeros
// or signs, every value in range. Returns InvalidArgument on anything else.
Result<ServeRequest> parse_serve_request(const std::string& line);

// True for exactly "P2PHEAD1 CANCEL" (no newline), the only line the parent may send while a request runs.
bool is_serve_cancel_line(const std::string& line);
// "P2PHEAD1 TOKEN <text_bytes>\n" and "P2PHEAD1 CANCELLED <text_bytes> <tokens> <prompt_tokens>\n".
std::string serve_token_line(size_t text_bytes);
std::string serve_cancelled_line(size_t text_bytes, size_t tokens, size_t prompt_tokens);
// Splits one sanitized token piece into TOKEN frames (each line + its text) of at most kMaxStreamPieceBytes;
// empty for an empty piece.
std::string serve_token_frames(const std::string& piece);

// The answer lines (with the trailing newline); the payload bytes follow them on the stream.
std::string serve_ready_line(uint32_t layer_begin, uint32_t layer_end);
std::string serve_ok_line(size_t text_bytes, size_t tokens, bool hit_eos, size_t prompt_tokens);
// detail is reduced to printable ASCII and 300 bytes first (CWE-117); the returned string holds line + detail.
std::string serve_err_message(int code, const std::string& detail);

// Parses `--flag value` arguments (see docs/commands/p2p-stage-head.md). Returns InvalidArgument naming the
// offending flag; never echoes file contents.
Result<StageHeadOptions> parse_stage_head_args(const std::vector<std::string>& args);

// Decodes plan_b64 text: strict standard base64 (RFC 4648, padding required, whitespace between characters
// allowed), then decode_plan (bounded, canonical encodings only). No signature check here.
Result<ExecutionPlan> decode_plan_b64(const std::string& text);

// Reads and decodes a plan file (regular file, at most kMaxPlanFileBytes).
Result<ExecutionPlan> load_plan_file(const std::string& path);

// The head's own authorization of a plan before it loads anything or dials the tail: authorize_plan with this
// node's policy (peer id, one device, the pinned model digest, the trusted gateways), plus: exactly two
// stages, this node is stage 0, the tail's key is in the trust store. Returns this node's assignment.
Result<StageAssignment> authorize_head_plan(const ExecutionPlan& plan, const StageHeadOptions& o,
                                            const Ed25519Verifier& verifier, int64_t now_s);

// Reads the prompt (file or "-" for stdin), at most kMaxPromptBytes, non-empty. Contents are never logged.
Result<std::string> read_prompt(const std::string& path);

// One chat turn read from a --prompt-format chatml prompt file.
struct ChatPromptTurn {
  std::string role;     // system | user | assistant
  std::string content;  // UTF-8 text, may be empty
};

// Parses a chat prompt file: one turn per line, "ROLE<TAB>BASE64(content)", roles system|user|assistant, at most
// 512 turns, standard base64 (padding required). Blank lines and a final newline are ignored; "\r\n" is accepted.
// SECURITY: strict format (CWE-20); content is carried as base64 so newlines or tabs in a message cannot forge a
// turn boundary; bounded by the prompt file's 1 MiB cap (CWE-400).
Result<std::vector<ChatPromptTurn>> parse_chat_prompt(const std::string& text);

// Makes model output safe for a terminal: drops C0 control characters except newline and tab, and DEL
// (escape sequences cannot reach the terminal, CWE-150). Bytes >= 0x80 (UTF-8) pass unchanged.
std::string sanitize_model_output(const std::string& s);

// Optional per-session hooks of the caller of run_stage_head_session (all may be empty).
struct StageHeadHooks {
  std::function<bool()> cancel_requested;  // polled before every step; true = send the sealed Cancel and stop
  std::function<void(int32_t)> on_token;   // each generated token in order (streaming)
};

// One session: dials the tail over mTLS (its SPIFFE peer id must equal stages[1].peer_id), then StageHead::generate.
// `compute` must hold exactly the plan's stage-0 layers. The plan must already be authorized.
Result<StageGeneration> run_stage_head_session(const StageHeadOptions& o, const ExecutionPlan& plan,
                                               const NodeIdentity& identity, const Ed25519Verifier& verifier,
                                               StageCompute* compute, const std::vector<int32_t>& prompt,
                                               const std::function<bool(int32_t)>& is_eos,
                                               const StageHeadHooks* hooks = nullptr);

}  // namespace p2pgpu
