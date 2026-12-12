// framing.hpp -- data-plane frame format (protocol v0.1 section 4), CRC integrity, replay guard.
// Header (32 bytes, big-endian): magic u32 | version u16 | type u16 | session_id u64 |
//   sequence u64 | payload_len u32 | crc32 u32 (of payload).
// Trust boundary: bytes from the worker<->worker socket are untrusted.
// Security: CWE-20/CWE-130 (length validated BEFORE allocation), CWE-770 (max payload cap),
//   CWE-294 (replay: strictly monotonic per-session sequence). NOTE: CRC32 detects accidental
//   corruption ONLY. Authenticity/confidentiality MUST come from the authenticated encrypted
//   transport (TODO(security): mTLS/AEAD channel, see TODO.md); do not treat CRC as security.
#pragma once
#include <array>
#include <cstdint>
#include <map>
#include <vector>
#include "bytes.hpp"
#include "result.hpp"

namespace p2pgpu {

constexpr uint32_t kMagic = 0x50325047;  // "P2PG"
constexpr uint16_t kProtocolVersion = 1;     // highest frame version this build speaks
constexpr uint16_t kMinProtocolVersion = 1;  // lowest frame version still accepted
constexpr size_t kHeaderSize = 32;
constexpr size_t kDefaultMaxPayload = 256ull * 1024 * 1024;  // 256 MiB default cap

// Data plane 1-4; control plane 5-12 (see protocol/protocol-v0.2.md).
enum class MsgType : uint16_t {
  Activation = 1, Cancel = 2, Ack = 3, Error = 4,
  Hello = 5, Challenge = 6, Register = 7, RegisterAck = 8,
  Heartbeat = 9, Checkpoint = 10, TokenEvent = 11, Metrics = 12,
  // 13: Activation whose body is a CompressedFrame (1-byte codec tag + codec bytes). Only ever sent after the tail's
  // signed Ack announced it accepts it (per-session negotiation, PRC-D-03); default off.
  CompressedActivation = 13
};

struct FrameHeader {
  uint16_t version = kProtocolVersion;
  MsgType type = MsgType::Activation;
  uint64_t session_id = 0;
  uint64_t sequence = 0;
  uint32_t payload_len = 0;
  uint32_t crc32 = 0;
};

struct Frame {
  FrameHeader header;
  std::vector<uint8_t> payload;
  size_t consumed = 0;  // bytes of input consumed (header + payload)
};

inline uint32_t crc32(const uint8_t* d, size_t n) {
  static const std::array<uint32_t, 256> table = [] {
    std::array<uint32_t, 256> t{};
    for (uint32_t i = 0; i < 256; ++i) {
      uint32_t c = i;
      for (int k = 0; k < 8; ++k) c = (c & 1u) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
      t[i] = c;
    }
    return t;
  }();
  uint32_t c = 0xFFFFFFFFu;
  for (size_t i = 0; i < n; ++i) c = table[(c ^ d[i]) & 0xFFu] ^ (c >> 8);
  return c ^ 0xFFFFFFFFu;
}

inline bool known_type(uint16_t t) { return t >= 1 && t <= 13; }

inline Result<std::vector<uint8_t>> encode_frame(MsgType type, uint64_t session_id, uint64_t seq,
                                                 const std::vector<uint8_t>& payload,
                                                 size_t max_payload = kDefaultMaxPayload) {
  if (payload.size() > max_payload || payload.size() > 0xFFFFFFFFull)
    return Err(ErrorCode::PayloadTooLarge, "encode");
  std::vector<uint8_t> out;
  out.reserve(kHeaderSize + payload.size());
  put_u32(out, kMagic);
  put_u16(out, kProtocolVersion);
  put_u16(out, static_cast<uint16_t>(type));
  put_u64(out, session_id);
  put_u64(out, seq);
  put_u32(out, static_cast<uint32_t>(payload.size()));
  put_u32(out, crc32(payload.data(), payload.size()));
  out.insert(out.end(), payload.begin(), payload.end());
  return out;
}

inline Result<Frame> decode_frame(const uint8_t* data, size_t len,
                                  size_t max_payload = kDefaultMaxPayload) {
  if (len < kHeaderSize) return Err(ErrorCode::Truncated, "header");
  if (get_u32(data) != kMagic) return Err(ErrorCode::BadMagic);
  Frame f;
  f.header.version = get_u16(data + 4);
  if (f.header.version < kMinProtocolVersion || f.header.version > kProtocolVersion)
    return Err(ErrorCode::UnsupportedVersion);
  const uint16_t t = get_u16(data + 6);
  if (!known_type(t)) return Err(ErrorCode::UnknownMessageType);  // SECURITY: deny unknown types
  f.header.type = static_cast<MsgType>(t);
  f.header.session_id = get_u64(data + 8);
  f.header.sequence = get_u64(data + 16);
  f.header.payload_len = get_u32(data + 24);
  f.header.crc32 = get_u32(data + 28);
  // SECURITY: cap checked before any allocation or length arithmetic on attacker input.
  if (f.header.payload_len > max_payload) return Err(ErrorCode::PayloadTooLarge);
  if (len - kHeaderSize < f.header.payload_len) return Err(ErrorCode::Truncated, "payload");
  const uint8_t* p = data + kHeaderSize;
  if (crc32(p, f.header.payload_len) != f.header.crc32) return Err(ErrorCode::ChecksumMismatch);
  f.payload.assign(p, p + f.header.payload_len);
  f.consumed = kHeaderSize + f.header.payload_len;
  return f;
}

inline Result<Frame> decode_frame(const std::vector<uint8_t>& b, size_t max_payload = kDefaultMaxPayload) {
  return decode_frame(b.data(), b.size(), max_payload);
}

// Per-session strictly-sequential acceptance: duplicates/replays and gaps are rejected.
class SequenceGuard {
 public:
  explicit SequenceGuard(size_t max_sessions = 1024) : max_sessions_(max_sessions) {}
  Status accept(uint64_t session_id, uint64_t seq) {
    auto it = next_.find(session_id);
    if (it == next_.end()) {
      // SECURITY: bounded state prevents memory exhaustion from many fake sessions (CWE-770)
      if (next_.size() >= max_sessions_) return Err(ErrorCode::ResourceExhausted, "sessions");
      it = next_.emplace(session_id, 0).first;
    }
    if (seq < it->second) return Err(ErrorCode::SequenceReplay);
    if (seq > it->second) return Err(ErrorCode::SequenceGap);
    ++it->second;
    return Ok();
  }
  void end_session(uint64_t session_id) { next_.erase(session_id); }
  // Recovery: reinstate the next expected sequence for a session (checkpoint restore).
  Status restore(uint64_t session_id, uint64_t next_seq) {
    if (!next_.count(session_id) && next_.size() >= max_sessions_) return Err(ErrorCode::ResourceExhausted, "sessions");
    next_[session_id] = next_seq;
    return Ok();
  }
 private:
  size_t max_sessions_;
  std::map<uint64_t, uint64_t> next_;
};

}  // namespace p2pgpu
