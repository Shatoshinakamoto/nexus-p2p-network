// tcp_channel.cpp -- TCP data channel implementation (POSIX + Winsock).
//
// Implements PlainTcpTransport / PlainTcpListener (unencrypted -- DEV/TEST ONLY) and the
// credit-flow-controlled Channel layered on any Transport.
// Trust boundary: every byte read from a socket is untrusted.
// Security: CWE-400 (bounded buffers, credit backpressure, poll deadlines),
//   CWE-119 (bounds-checked socket I/O), CWE-319 (plaintext transport labeled DEV ONLY),
//   CWE-20 (framing errors are FATAL: the stream is never "resynced" on attacker bytes),
//   CWE-675 (fd ownership is move-safe). Errors map to the explicit Result<> taxonomy.
// Built via CMake (see BUILD.md).
#include "p2pgpu/tcp_channel.hpp"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstring>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
#endif

namespace p2pgpu {

namespace {

constexpr int kSocketSendBuf = 1 << 20;   // 1 MiB OS send buffer
constexpr int kSocketRecvBuf = 1 << 20;   // 1 MiB OS recv buffer
constexpr size_t kReadChunk = 64 * 1024;  // 64 KiB read chunks
constexpr size_t kMaxIoChunk = 1u << 30;  // socket APIs take int lengths on Windows (CWE-190)

#ifdef _WIN32
using sock_t = SOCKET;
using sock_ssize_t = int;
void ensure_net() {
  static const bool once = [] {
    WSADATA d;
    return WSAStartup(MAKEWORD(2, 2), &d) == 0;
  }();
  (void)once;
}
void close_sock(sock_t s) { closesocket(s); }
bool in_progress() {
  const int e = WSAGetLastError();
  return e == WSAEWOULDBLOCK || e == WSAEINPROGRESS;
}
bool would_block() { return WSAGetLastError() == WSAEWOULDBLOCK; }
constexpr int kSendFlags = 0;  // non-blocking is set per call in send()
bool interrupted() { return false; }
int poll_fd(sock_t s, bool write, int ms) {
  WSAPOLLFD p{};
  p.fd = s;
  p.events = static_cast<SHORT>(write ? POLLWRNORM : POLLRDNORM);
  return WSAPoll(&p, 1, ms);
}
#else
using sock_t = int;
using sock_ssize_t = ssize_t;
void ensure_net() {}
void close_sock(sock_t s) { ::close(s); }
bool in_progress() { return errno == EINPROGRESS; }
bool would_block() { return errno == EAGAIN || errno == EWOULDBLOCK; }
// SECURITY: MSG_DONTWAIT keeps send() inside its deadline; MSG_NOSIGNAL turns a write to a
// vanished peer into EPIPE instead of a process-killing SIGPIPE (CWE-400, CWE-248).
#ifdef MSG_NOSIGNAL
constexpr int kSendFlags = MSG_DONTWAIT | MSG_NOSIGNAL;
#else
constexpr int kSendFlags = MSG_DONTWAIT;
#endif
bool interrupted() { return errno == EINTR; }
int poll_fd(sock_t s, bool write, int ms) {
  pollfd p{};
  p.fd = s;
  p.events = static_cast<short>(write ? POLLOUT : POLLIN);
  return ::poll(&p, 1, ms);
}
#endif

sock_t to_sock(int fd) { return static_cast<sock_t>(fd); }

Status set_blocking(int fd, bool blocking) {
#ifdef _WIN32
  u_long mode = blocking ? 0 : 1;
  if (ioctlsocket(to_sock(fd), FIONBIO, &mode) != 0)
    return Err(ErrorCode::InvalidArgument, "ioctlsocket failed");
#else
  int flags = fcntl(fd, F_GETFL, 0);
  if (flags < 0) return Err(ErrorCode::InvalidArgument, "fcntl GETFL failed");
  flags = blocking ? (flags & ~O_NONBLOCK) : (flags | O_NONBLOCK);
  if (fcntl(fd, F_SETFL, flags) < 0) return Err(ErrorCode::InvalidArgument, "fcntl SETFL failed");
#endif
  return Ok();
}

template <typename T>
int set_opt(int fd, int level, int name, const T& v) {
  return setsockopt(to_sock(fd), level, name, reinterpret_cast<const char*>(&v), sizeof(v));
}

// Latency optimization: TCP_NODELAY (no Nagle delay on small activation frames) + big buffers.
Status tune_socket(int fd) {
  const int one = 1;
  if (set_opt(fd, IPPROTO_TCP, TCP_NODELAY, one) < 0)
    return Err(ErrorCode::InvalidArgument, "TCP_NODELAY failed");
  if (set_opt(fd, SOL_SOCKET, SO_SNDBUF, kSocketSendBuf) < 0)
    return Err(ErrorCode::InvalidArgument, "SO_SNDBUF failed");
  if (set_opt(fd, SOL_SOCKET, SO_RCVBUF, kSocketRecvBuf) < 0)
    return Err(ErrorCode::InvalidArgument, "SO_RCVBUF failed");
  return Ok();
}

}  // namespace

// ---------- PlainTcpTransport ----------

std::unique_ptr<PlainTcpTransport> PlainTcpTransport::adopt(int fd, std::string remote) {
  auto t = std::make_unique<PlainTcpTransport>();
  t->sockfd_ = fd;
  t->remote_addr_ = std::move(remote);
  (void)set_blocking(fd, true);
  (void)tune_socket(fd);
  return t;
}

Result<Unit> PlainTcpTransport::connect(const std::string& host, uint16_t port,
                                        int connect_timeout_ms) {
  if (sockfd_ >= 0) return Err(ErrorCode::InvalidArgument, "already connected");
  ensure_net();

  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  if (inet_pton(AF_INET, host.c_str(), &addr.sin_addr) <= 0)
    return Err(ErrorCode::InvalidArgument, "invalid host address");

  sockfd_ = static_cast<int>(socket(AF_INET, SOCK_STREAM, 0));
  if (sockfd_ < 0) return Err(ErrorCode::InvalidArgument, "socket() failed");

  if (auto s = set_blocking(sockfd_, false); !s.ok()) {
    close();
    return s;
  }
  remote_addr_ = host + ":" + std::to_string(port);

  int rc = ::connect(to_sock(sockfd_), reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
  if (rc < 0 && !in_progress()) {
    close();
    return Err(ErrorCode::InvalidArgument, "connect() failed");
  }
  if (rc < 0) {
    // SECURITY: bounded connect wait (CWE-400).
    if (poll_fd(to_sock(sockfd_), true, connect_timeout_ms) <= 0) {
      close();
      return Err(ErrorCode::InvalidArgument, "connect() timed out");
    }
    int so_error = 0;
    socklen_t len = sizeof(so_error);
    if (getsockopt(to_sock(sockfd_), SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&so_error), &len) < 0 ||
        so_error != 0) {
      close();
      return Err(ErrorCode::InvalidArgument, "connect() failed (SO_ERROR)");
    }
  }

  if (auto s = set_blocking(sockfd_, true); !s.ok()) {
    close();
    return s;
  }
  if (auto s = tune_socket(sockfd_); !s.ok()) {
    close();
    return s;
  }
  return Ok();
}

Status PlainTcpTransport::send(const uint8_t* data, size_t n, int send_timeout_ms) {
  if (sockfd_ < 0) return Err(ErrorCode::InvalidArgument, "not connected");
  if (n == 0) return Ok();
  if (data == nullptr) return Err(ErrorCode::InvalidArgument, "null buffer");

  // SECURITY: one overall deadline for the whole buffer (CWE-400). The socket is in
  // blocking mode, so a plain ::send() to a peer that stopped reading used to block
  // forever. Each pass waits for buffer space with poll() and then writes without
  // blocking, so the deadline is always checked.
  const bool bounded = send_timeout_ms >= 0;
  const auto deadline = std::chrono::steady_clock::now() +
                        std::chrono::milliseconds(bounded ? send_timeout_ms : 0);
  size_t sent = 0;
  bool timed_out = false;
  Status result = Ok();
  {
#ifdef _WIN32
    // Windows has no MSG_DONTWAIT: switch this socket to non-blocking for the call so a
    // full send buffer returns WSAEWOULDBLOCK instead of blocking past the deadline.
    if (auto st = set_blocking(sockfd_, false); !st.ok()) return st;
    struct RestoreBlocking {
      int fd;
      ~RestoreBlocking() { (void)set_blocking(fd, true); }
    } restore{sockfd_};
#endif
    while (sent < n) {
      int wait_ms = 1000;  // unbounded mode still re-polls once a second
      if (bounded) {
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now()).count();
        if (left <= 0) { timed_out = true; break; }
        wait_ms = static_cast<int>(std::min<long long>(left, 1000));
      }
      const int pr = poll_fd(to_sock(sockfd_), true, wait_ms);
      if (pr == 0) continue;  // no space yet: loop re-checks the deadline
      if (pr < 0) {
        if (interrupted()) continue;
        result = Err(ErrorCode::InvalidArgument, "poll() failed");
        break;
      }
      const sock_ssize_t rc = ::send(to_sock(sockfd_), reinterpret_cast<const char*>(data + sent),
                                            static_cast<int>(std::min<size_t>(n - sent, kSocketSendBuf)), kSendFlags);
      if (rc < 0) {
        if (interrupted() || would_block()) continue;
        result = Err(ErrorCode::InvalidArgument, "send() failed");
        break;
      }
      if (rc == 0) { result = Err(ErrorCode::InvalidArgument, "connection closed by peer"); break; }
      sent += static_cast<size_t>(rc);
    }
  }
  if (timed_out) {
    close();  // a partly written frame cannot be resumed; the caller must reconnect
    return Err(ErrorCode::Truncated, "send() timed out");
  }
  return result;
}

Result<size_t> PlainTcpTransport::recv(uint8_t* buf, size_t capacity, int recv_timeout_ms) {
  if (sockfd_ < 0) return Err(ErrorCode::InvalidArgument, "not connected");
  if (buf == nullptr || capacity == 0) return Err(ErrorCode::InvalidArgument, "invalid buffer");

  // SECURITY: honor the timeout so a silent peer cannot hang us forever (CWE-400).
  if (recv_timeout_ms >= 0) {
    const int pr = poll_fd(to_sock(sockfd_), false, recv_timeout_ms);
    if (pr == 0) return Err(ErrorCode::Truncated, "recv() timed out");
    if (pr < 0) return Err(ErrorCode::InvalidArgument, "poll() failed");
  }
  for (;;) {
    const sock_ssize_t rc = ::recv(to_sock(sockfd_), reinterpret_cast<char*>(buf),
                                   static_cast<int>(std::min(capacity, kMaxIoChunk)), 0);
    if (rc < 0) {
      if (interrupted()) continue;
      if (would_block()) return Err(ErrorCode::InvalidArgument, "recv() would block");
      return Err(ErrorCode::InvalidArgument, "recv() failed");
    }
    if (rc == 0) return Err(ErrorCode::InvalidArgument, "connection closed by peer");
    return static_cast<size_t>(rc);
  }
}

void PlainTcpTransport::close() {
  if (sockfd_ >= 0) {
    close_sock(to_sock(sockfd_));
    sockfd_ = -1;
  }
  remote_addr_.clear();
}

std::string PlainTcpTransport::remote_address() const { return remote_addr_; }

std::optional<TcpLossSample> tcp_loss_sample(int fd) {
#ifdef __linux__
  if (fd < 0) return std::nullopt;
  tcp_info ti{};
  socklen_t len = sizeof(ti);
  if (getsockopt(fd, IPPROTO_TCP, TCP_INFO, &ti, &len) != 0) return std::nullopt;
  // SECURITY: an old kernel may fill less than the struct; use the fields only when they were written (CWE-908).
  if (len < offsetof(tcp_info, tcpi_total_retrans) + sizeof(ti.tcpi_total_retrans)) return std::nullopt;
  return TcpLossSample{ti.tcpi_total_retrans, ti.tcpi_snd_mss};
#else
  (void)fd;
  return std::nullopt;
#endif
}

// ---------- PlainTcpListener ----------

Result<uint16_t> PlainTcpListener::listen(const std::string& host, uint16_t port, int backlog) {
  if (fd_ >= 0) return Err(ErrorCode::InvalidArgument, "already listening");
  ensure_net();
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  if (inet_pton(AF_INET, host.c_str(), &addr.sin_addr) <= 0)
    return Err(ErrorCode::InvalidArgument, "invalid bind address");
  fd_ = static_cast<int>(socket(AF_INET, SOCK_STREAM, 0));
  if (fd_ < 0) return Err(ErrorCode::InvalidArgument, "socket() failed");
  if (::bind(to_sock(fd_), reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0 ||
      ::listen(to_sock(fd_), backlog) < 0) {
    close();
    return Err(ErrorCode::InvalidArgument, "bind/listen failed");
  }
  sockaddr_in bound{};
  socklen_t len = sizeof(bound);
  if (getsockname(to_sock(fd_), reinterpret_cast<sockaddr*>(&bound), &len) < 0) {
    close();
    return Err(ErrorCode::InvalidArgument, "getsockname failed");
  }
  return static_cast<uint16_t>(ntohs(bound.sin_port));
}

Result<std::unique_ptr<PlainTcpTransport>> PlainTcpListener::accept(int timeout_ms) {
  if (fd_ < 0) return Err(ErrorCode::InvalidArgument, "not listening");
  if (poll_fd(to_sock(fd_), false, timeout_ms) <= 0)
    return Err(ErrorCode::Truncated, "accept() timed out");
  sockaddr_in peer{};
  socklen_t len = sizeof(peer);
  const sock_t c = ::accept(to_sock(fd_), reinterpret_cast<sockaddr*>(&peer), &len);
#ifdef _WIN32
  if (c == INVALID_SOCKET) return Err(ErrorCode::InvalidArgument, "accept() failed");
#else
  if (c < 0) return Err(ErrorCode::InvalidArgument, "accept() failed");
#endif
  char ip[INET_ADDRSTRLEN] = {};
  inet_ntop(AF_INET, &peer.sin_addr, ip, sizeof(ip));
  return PlainTcpTransport::adopt(static_cast<int>(c), std::string(ip) + ":" + std::to_string(ntohs(peer.sin_port)));
}

void PlainTcpListener::close() {
  if (fd_ >= 0) {
    close_sock(to_sock(fd_));
    fd_ = -1;
  }
}

// ---------- Channel ----------

Status Channel::send_frame(MsgType type, uint64_t sequence, const std::vector<uint8_t>& payload,
                           int send_timeout_ms) {
  if (payload.size() > max_payload_) return Err(ErrorCode::PayloadTooLarge, "payload exceeds channel cap");

  auto enc = encode_frame(type, session_id_, sequence, payload, max_payload_);
  if (!enc.ok()) return enc.error();
  const auto& frame = enc.value();
  const size_t frame_size = frame.size();

  // Credit check BEFORE any socket write (CWE-400).
  if (!credits_.consume(frame_size)) return Err(ErrorCode::ResourceExhausted, "insufficient flow-control credits");

  auto s = transport_->send(frame.data(), frame.size(), send_timeout_ms);
  if (!s.ok()) {
    credits_.grant(frame_size);  // refund so the connection is not stalled
    return s;
  }
  return Ok();
}

Result<Frame> Channel::recv_frame(int recv_timeout_ms) {
  for (;;) {
    const size_t available = read_buffer_.size() - read_offset_;
    if (available >= kHeaderSize) {
      const uint8_t* hdr = read_buffer_.data() + read_offset_;
      // SECURITY: any malformed header is fatal; we never resync on attacker-controlled bytes.
      if (get_u32(hdr) != kMagic) return Err(ErrorCode::BadMagic, "bad frame magic");
      const uint16_t version = get_u16(hdr + 4);
      if (version < kMinProtocolVersion || version > kProtocolVersion)
        return Err(ErrorCode::UnsupportedVersion, "unsupported frame version");
      const uint32_t payload_len = get_u32(hdr + 24);
      if (payload_len > max_payload_) return Err(ErrorCode::PayloadTooLarge, "frame payload exceeds cap");
      const size_t frame_size = kHeaderSize + static_cast<size_t>(payload_len);
      if (available >= frame_size) {
        auto dec = decode_frame(hdr, available, max_payload_);
        if (!dec.ok()) return dec.error();
        read_offset_ += dec.value().consumed;
        if (read_offset_ > read_buffer_.size() / 2) {
          read_buffer_.erase(read_buffer_.begin(), read_buffer_.begin() + static_cast<std::ptrdiff_t>(read_offset_));
          read_offset_ = 0;
        }
        credits_.grant(dec.value().header.payload_len);
        return dec.value();
      }
    }
    if (auto s = fill_buffer(recv_timeout_ms); !s.ok()) return s.error();
  }
}

Status Channel::fill_buffer(int recv_timeout_ms) {
  if (read_offset_ > 0) {
    read_buffer_.erase(read_buffer_.begin(), read_buffer_.begin() + static_cast<std::ptrdiff_t>(read_offset_));
    read_offset_ = 0;
  }
  const size_t before = read_buffer_.size();
  read_buffer_.resize(before + kReadChunk);
  auto res = transport_->recv(read_buffer_.data() + before, kReadChunk, recv_timeout_ms);
  if (!res.ok()) {
    read_buffer_.resize(before);
    return res.error();
  }
  read_buffer_.resize(before + res.value());
  return Ok();
}

void Channel::close() {
  if (transport_) {
    transport_->close();
    transport_.reset();
  }
  read_buffer_.clear();
  read_offset_ = 0;
}

}  // namespace p2pgpu
