// session_checkpoint.hpp -- resume a generation after a stage failed, restarted or moved to another machine.
//
// Purpose: with greedy decoding, the prompt plus the tokens generated so far determine everything a pipeline holds:
//   the KV caches are a pure function of them. So a checkpoint is just those token ids and the model's digest. To
//   recover, the head opens a NEW session under a NEW gateway-signed plan (same model, any stages), sends
//   prompt + generated tokens as the prompt, and goes on from the next token. This one mechanism covers
//     * restart of a stage or of the head,       * replacement of a failed peer by another one,
//     * planned migration of a running session (cancel, then resume elsewhere).
//   Cost: the prefill is computed again. In return no KV state (which contains the user's prompt in another form) ever
//   leaves a node, and layer ranges may change between attempts. Results are the same tokens as without a failure when
//   the arithmetic is the same; a replacement on different hardware or with another split of the prompt into batches
//   can choose differently where two tokens are almost equally likely.
// Inputs / trust boundary: a checkpoint file is untrusted until its authentication tag verifies under the operator's
//   key; it holds user content (token ids of prompt and answer), hence encrypted. Plans are verified by the callers'
//   normal path (authorize_head_plan) for every attempt: recovery adds no way around authorization.
// Security controls: CWE-311/CWE-312 (XChaCha20-Poly1305 from libsodium, random 192-bit nonce), CWE-345/CWE-354 (tag
//   covers the header), CWE-20/CWE-770 (bounded, canonical decoding), CWE-732 (0600 file, atomic replace), CWE-294 (a
//   spent plan is never retried), CWE-400 (bounded attempts), CWE-226 (keys wiped). NIST SP 800-53 SC-28, CP-10.
//   XChaCha20-Poly1305 is not FIPS-approved; in a FIPS environment do not enable checkpoints.
// Dependencies: libsodium (already used for Ed25519).
#pragma once
#include <array>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>
#include "result.hpp"
#include "stage_protocol.hpp"

namespace p2pgpu {

constexpr size_t kMaxCheckpointTokens = 65536;
constexpr uint32_t kMaxRecoveryAttempts = 8;

struct SessionCheckpoint {
  std::string model_digest;        // 64 lowercase hex; a resume with another model is refused
  uint32_t max_new_tokens = 0;     // of the whole generation, 1-4096
  std::vector<int32_t> prompt;     // at least one token
  std::vector<int32_t> generated;  // tokens already delivered, fewer than or equal to max_new_tokens
};

// A 32-byte key that wipes itself. Load it from an owner-only file (load_identity_seed's format, 64 hex characters).
struct CheckpointKey {
  std::array<uint8_t, 32> k{};
  CheckpointKey() = default;
  CheckpointKey(const CheckpointKey&) = delete;
  CheckpointKey& operator=(const CheckpointKey&) = delete;
  CheckpointKey(CheckpointKey&& o) noexcept;
  ~CheckpointKey();
};

// Encodes and encrypts. Errors: InvalidArgument for a checkpoint outside the bounds above.
Result<std::vector<uint8_t>> seal_checkpoint(const SessionCheckpoint& c, const CheckpointKey& key);
// Decrypts and decodes. BadSignature when the tag does not verify (wrong key, changed or truncated file).
Result<SessionCheckpoint> open_checkpoint(const std::vector<uint8_t>& sealed, const CheckpointKey& key);

// Writes `sealed` to path: a new file next to it with mode 0600, flushed, then renamed over the old one, so a crash
// leaves either the old or the new checkpoint and never half of one (CWE-732).
Status write_checkpoint_file(const std::string& path, const std::vector<uint8_t>& sealed);

struct RecoveryConfig {
  uint32_t max_attempts = 3;       // sessions tried in all, 1-kMaxRecoveryAttempts
  uint32_t checkpoint_every = 16;  // save after this many new tokens (and at every failure and cancel); 0 = only then
  // Persists the checkpoint; empty = keep it in memory only. A failing save is reported through on_event and does not
  // end the generation: losing the ability to resume is better than losing the answer.
  std::function<Status(const SessionCheckpoint&)> save;
  std::function<void(int32_t)> on_token;            // each NEW token, once, in order
  std::function<void(const std::string&)> on_event; // one line per failed attempt; no user content (CWE-532)
};

// Runs one session: generate up to max_new tokens after `prompt`, calling on_token for each. `attempt` counts from 0;
// the callee must use a plan it has not used before (e.g. the attempt-th plan); set max_attempts to the number of plans.
using SessionAttempt = std::function<Result<StageGeneration>(uint32_t attempt, const std::vector<int32_t>& prompt,
                                                             uint32_t max_new,
                                                             const std::function<void(int32_t)>& on_token)>;

// Generates with recovery, starting from `c` (generated may already hold tokens of an earlier process). Returns all
// tokens, those already in `c` included. `c` is up to date on every return, success or not.
Result<StageGeneration> generate_with_recovery(SessionCheckpoint& c, const RecoveryConfig& cfg,
                                               const SessionAttempt& attempt);

}  // namespace p2pgpu
