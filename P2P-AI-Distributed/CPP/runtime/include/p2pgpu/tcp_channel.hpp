// tcp_channel.hpp -- TCP data channel for worker<->worker activation transfer.
//
// Purpose: provides a persistent, credit-flow-controlled byte channel between two
// workers for direct activation frame delivery. The gateway never relays tensor
// payloads (ADR-001/ADR-008). Framing (magic, version, sequence, CRC) is handled
// by framing.hpp; this layer handles transport, connection lifecycle, backpressure,
// and bounded buffering.
//
// Trust boundary: all bytes from the socket are untrusted until frame-decoded and
// sequence/CRC validated by framing.hpp. Connection endpoints must be authenticated
// via the transport implementation (see Transport interface).
//
// Security:
//   - CWE-400: bounded read/write buffers, credit-based backpressure, max message size.
//   - CWE-119: bounds-checked socket reads/writes; no fixed-stack buffers from peer input.
//   - CWE-294: sequence replay handled by framing SequenceGuard; channel enforces
//     one channel per session.
//   - CWE-319: PlainTcpTransport is plaintext and labeled DEV ONLY. The production
//     transport is MtlsTransport (mtls_transport.hpp), a drop-in Transport.
//   - CWE-287: Transport::peer_identity() exposes the authenticated peer (mTLS
//     certificate's SPIFFE peer id) so protocols can bind it to their own authorization data.
//   - CWE-400: send() and recv() both take a deadline, so a peer that stops reading or
//     writing cannot stall a worker forever.
//   - CWE-362: race conditions avoided by single-threaded event loop per channel.
//
// Dependencies: C++20 standard library only. POSIX sockets for the Linux target
// (ADR-009: Linux + GPU, NVIDIA CUDA or AMD ROCm/HIP). TLS lives in MtlsTransport, so
// the channel never depends on OpenSSL.
//
// Build: add runtime/src/tcp_channel.cpp to the Makefile test/smoke targets.
#pragma once

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <system_error>
#include <vector>

#include "framing.hpp"
#include "result.hpp"

namespace p2pgpu {

// Default deadline for one Transport::send() / Channel::send_frame() call.
inline constexpr int kDefaultSendTimeoutMs = 10000;

// Transport is the authenticated encrypted byte-stream abstraction. Implementations
// may be plaintext TCP (dev only), mTLS, or AEAD-over-QUIC. The channel does not
// know or care which transport it rides; it only sends/receives opaque byte spans.
//
// ADR-013: fail-closed verification until real crypto is wired. The only shipped
// transport is PlainTcpTransport (unencrypted); it is labeled INSECURE -- DEV ONLY.
// Loss as TCP sees it: TCP hides lost packets by sending them again, so retransmissions are the observable part.
struct TcpLossSample {
  uint64_t retransmitted_segments = 0;  // since the connection was opened
  uint32_t mss = 0;                     // bytes per segment
};
// Reads TcpLossSample for a connected TCP socket (Linux TCP_INFO); nullopt elsewhere or on error.
std::optional<TcpLossSample> tcp_loss_sample(int fd);

class Transport {
 public:
  virtual ~Transport() = default;

  // Connect to a remote peer. Returns error if the connection cannot be established.
  virtual Result<Unit> connect(const std::string& host, uint16_t port,
                               int connect_timeout_ms = 5000) = 0;

  // Accept an inbound connection on a listening socket. Derived classes manage
  // their own listen socket; this is called after a peer has been accepted.
  virtual Result<std::unique_ptr<Transport>> accept() = 0;

  // Send exactly `n` bytes (or return error). Partial sends are retried internally.
  // Bounded by max_send_bytes; callers must respect credit.
  // SECURITY: send_timeout_ms is ONE deadline for the whole call (CWE-400): a peer that
  // stops reading cannot block the sender past it. Negative = no deadline (avoid).
  // On timeout the transport is closed, because a partly written frame or TLS record
  // cannot be resumed; the caller must reconnect.
  virtual Status send(const uint8_t* data, size_t n,
                      int send_timeout_ms = kDefaultSendTimeoutMs) = 0;

  // Receive up to `capacity` bytes into `buf`. Returns bytes actually read.
  // Blocks until at least 1 byte or timeout/error.
  virtual Result<size_t> recv(uint8_t* buf, size_t capacity,
                              int recv_timeout_ms = 5000) = 0;

  // Close the transport. Idempotent.
  virtual void close() = 0;

  // Remote peer address (for logging/audit only; never used for authorization).
  virtual std::string remote_address() const = 0;

  // Returns true if the transport is encrypted/authenticated. PlainTcpTransport
  // returns false; real mTLS implementations return true.
  virtual bool is_encrypted() const = 0;

  // Authenticated identity of the remote peer (mTLS: the peer id of the verified certificate's SPIFFE ID).
  // Empty when the transport does not authenticate peers (PlainTcpTransport).
  // SECURITY: unlike remote_address(), this MAY be used for authorization, but only
  // when is_encrypted() is true; protocols bind it to their own peer ids (CWE-287).
  virtual std::string peer_identity() const { return {}; }

  // The kernel's count of retransmitted TCP segments on this connection, for link measurement only. nullopt where the
  // platform or transport has none (everything but Linux today).
  virtual std::optional<TcpLossSample> loss_sample() const { return std::nullopt; }
};

// PlainTcpTransport -- unencrypted TCP socket transport.
//
// SECURITY-WARNING: INSECURE -- DEV ONLY. No encryption, no authentication.
// Acceptable only for local testing on a trusted LAN. Replace with an mTLS/AEAD
// implementation before any untrusted network use. See TODO(security) in framing.hpp.
class PlainTcpTransport final : public Transport {
 public:
  PlainTcpTransport() = default;
  ~PlainTcpTransport() override { close(); }

  PlainTcpTransport(const PlainTcpTransport&) = delete;
  PlainTcpTransport& operator=(const PlainTcpTransport&) = delete;
  // SECURITY: moved-from object must not retain the fd (double close, CWE-675).
  PlainTcpTransport(PlainTcpTransport&& o) noexcept
      : sockfd_(o.sockfd_), remote_addr_(std::move(o.remote_addr_)) { o.sockfd_ = -1; }
  PlainTcpTransport& operator=(PlainTcpTransport&& o) noexcept {
    if (this != &o) { close(); sockfd_ = o.sockfd_; remote_addr_ = std::move(o.remote_addr_); o.sockfd_ = -1; }
    return *this;
  }
  // Wrap an already-connected socket (used by PlainTcpListener::accept).
  static std::unique_ptr<PlainTcpTransport> adopt(int fd, std::string remote);

  Result<Unit> connect(const std::string& host, uint16_t port,
                       int connect_timeout_ms = 5000) override;

  Result<std::unique_ptr<Transport>> accept() override {
    // PlainTcpTransport is connection-oriented; accept() is handled by the
    // listener. Not implemented on a connected socket.
    return Err(ErrorCode::InvalidArgument, "accept not supported on connected socket");
  }

  Status send(const uint8_t* data, size_t n,
              int send_timeout_ms = kDefaultSendTimeoutMs) override;
  Result<size_t> recv(uint8_t* buf, size_t capacity,
                      int recv_timeout_ms = 5000) override;
  void close() override;
  std::string remote_address() const override;
  bool is_encrypted() const override { return false; }
  std::optional<TcpLossSample> loss_sample() const override { return tcp_loss_sample(sockfd_); }

 private:
  int sockfd_ = -1;
  std::string remote_addr_;
};

// PlainTcpListener -- accepts inbound plain TCP connections (DEV/TEST ONLY, see above).
class PlainTcpListener {
 public:
  PlainTcpListener() = default;
  ~PlainTcpListener() { close(); }
  PlainTcpListener(const PlainTcpListener&) = delete;
  PlainTcpListener& operator=(const PlainTcpListener&) = delete;
  // Bind+listen on host:port (port 0 = ephemeral). Returns the bound port.
  Result<uint16_t> listen(const std::string& host, uint16_t port, int backlog = 16);
  // Accept one connection, waiting at most timeout_ms.
  Result<std::unique_ptr<PlainTcpTransport>> accept(int timeout_ms = 5000);
  void close();
 private:
  int fd_ = -1;
};

// Credit-based flow control window. The receiver grants credits (bytes/frames);
// the sender must stop when credits are exhausted. Prevents resource exhaustion
// (CWE-400) by bounding in-flight data per channel.
class CreditWindow {
 public:
  explicit CreditWindow(uint64_t initial_credits)
      : credits_(initial_credits), max_credits_(initial_credits) {}

  // Try to consume `bytes` credits. Returns false if insufficient credits.
  bool consume(uint64_t bytes) {
    if (bytes > credits_) return false;
    credits_ -= bytes;
    return true;
  }

  // Grant additional credits (receiver-side). Capped at max_credits_.
  void grant(uint64_t bytes) {
    if (bytes > max_credits_ - credits_) credits_ = max_credits_;
    else credits_ += bytes;
  }

  uint64_t credits() const { return credits_; }
  bool exhausted() const { return credits_ == 0; }

 private:
  uint64_t credits_;
  uint64_t max_credits_;
};

// Channel wraps a Transport with credit-based flow control and framed message
// send/receive. One Channel per session; session_id is bound at construction.
//
// Send: encode frame -> check credits -> transport.send.
// Recv: transport.recv into buffer -> framing.decode_frame -> consume credits.
class Channel {
 public:
  Channel(std::unique_ptr<Transport> transport, uint64_t session_id,
          size_t max_payload = kDefaultMaxPayload,
          uint64_t initial_credits = 16ull * 1024 * 1024)  // 16 MiB initial window
      : transport_(std::move(transport)),
        session_id_(session_id),
        max_payload_(max_payload),
        credits_(initial_credits) {}

  Channel(const Channel&) = delete;
  Channel& operator=(const Channel&) = delete;
  Channel(Channel&&) = default;
  Channel& operator=(Channel&&) = default;

  ~Channel() { close(); }

  // Send a framed message. Consumes credits equal to the encoded frame size.
  // Returns error if insufficient credits, the transport fails, or the whole frame
  // is not written within send_timeout_ms (the transport is then closed).
  Status send_frame(MsgType type, uint64_t sequence,
                    const std::vector<uint8_t>& payload,
                    int send_timeout_ms = kDefaultSendTimeoutMs);

  // Receive a framed message. Blocks until a complete frame is available or
  // an error/timeout occurs. Grants credits back to the window after decode.
  Result<Frame> recv_frame(int recv_timeout_ms = 5000);

  // Grant flow-control credits (called by the application layer when it has
  // processed received data and can accept more).
  void grant_credits(uint64_t bytes) { credits_.grant(bytes); }

  uint64_t credits() const { return credits_.credits(); }
  bool credits_exhausted() const { return credits_.exhausted(); }
  uint64_t session_id() const { return session_id_; }
  // Bind an unbound channel (constructed with session id 0) to `sid`. One-shot: fails if the channel is
  // already bound or sid is 0. Used by a long-running stage worker, which learns the session id from the
  // gateway-signed plan in the first frame. SECURITY: callers bind only AFTER that plan and the peer's
  // signature over the session id have been verified, so an unauthenticated peer cannot choose the session
  // under which this side's signed replies are sent (CWE-345).
  Status bind_session(uint64_t sid) {
    if (session_id_ != 0 || sid == 0) return Err(ErrorCode::InvalidTransition, "channel session already bound or zero");
    session_id_ = sid;
    return Ok();
  }
  bool transport_encrypted() const { return transport_->is_encrypted(); }
  // Authenticated peer identity from the transport ("" when unauthenticated).
  std::string transport_peer_identity() const { return transport_->peer_identity(); }
  std::optional<TcpLossSample> loss_sample() const { return transport_->loss_sample(); }

  void close();

 private:
  // Fill the internal read buffer from the transport. Returns bytes appended.
  Status fill_buffer(int recv_timeout_ms);

  std::unique_ptr<Transport> transport_;
  uint64_t session_id_;
  size_t max_payload_;
  CreditWindow credits_;
  std::vector<uint8_t> read_buffer_;  // accumulated but not yet frame-decoded bytes
  size_t read_offset_ = 0;            // bytes consumed from read_buffer_
};

}  // namespace p2pgpu
