// mtls_transport.hpp -- mTLS/AEAD transport using OpenSSL TLS 1.3.
//
// Purpose: production-grade authenticated encrypted transport for worker-to-
// worker activation transfer. Replaces PlainTcpTransport (DEV ONLY) with
// TLS 1.3 mutual authentication. Both peers verify each other's certificates
// and bind to enrolled peer identities.
//
// Trust boundary: certificates are loaded from pinned trust configuration.
// Peer identity is verified against the enrollment context, not just TLS
// success. Transport layer authenticity is separate from plan authorization
// (defense in depth).
//
// Security:
//   - NIST SC-13: TLS 1.3 via OpenSSL (vetted library).
//   - CWE-319: encrypted and authenticated transport, not plaintext.
//   - CWE-293: peer authentication via mutual TLS.
//   - CWE-321: keys/certs loaded from config, never hard-coded.
//   - CWE-310: certificate validation including expiry, chain, revocation.
//
// ADR-008: control/data plane separation -- this transport carries data plane
// activation frames; control plane uses separate channel.
// ADR-013: enabled by configuration; PlainTcpTransport remains as fallback
// for development only.
//
// Dependencies: OpenSSL >= 3.0 (TLS 1.3 support). Link with -lssl -lcrypto.
//   See BUILD.md for build instructions.
//
// Build example:
// Built via CMake (see BUILD.md).
#pragma once

#include <memory>
#include <string>
#include <vector>

#if __has_include(<openssl/ssl.h>)
#include <openssl/ssl.h>
#endif

#include "tcp_channel.hpp"

namespace p2pgpu {

// MtlsTransport is a TLS 1.3 transport with mutual authentication.
//
// Both client and server present certificates. The peer's certificate is
// verified against a pinned trust store, and the peer identity is taken from
// the certificate's one URI SAN, a SPIFFE ID spiffe://<trust-domain>/peer/<id>
// (spiffe_id.hpp), and checked against the expected peer ID. The subject CN is
// not an identity (RFC 9525).
//
// SECURITY: a certificate without exactly one URI SAN, or whose URI SAN is not
// such a SPIFFE ID (in the configured trust domain, when one is set), fails
// the handshake (CWE-295, CWE-290, NIST IA-3).
//
// SECURITY: This is the production transport. PlainTcpTransport remains for
// development only and must not be used on untrusted networks.
class MtlsTransport final : public Transport {
 public:
  // Configuration for mTLS transport.
  struct Config {
    std::string ca_cert_path;       // trusted CA certificate file
    std::string client_cert_path;   // this peer's certificate
    std::string client_key_path;    // this peer's private key
    std::string expected_peer_id;   // expected peer identity (for auth)
    // SECURITY: when non-empty, the peer's SPIFFE ID must be in this trust domain
    // ([a-z0-9._-]{1,255}). Empty accepts any trust domain under the pinned CA,
    // which is enough when that CA serves one network only.
    std::string trust_domain;
    std::string crl_path;           // certificate revocation list (PEM, optional)
    bool verify_peer = true;        // require peer certificate verification
    // SECURITY: when true, crl_path is required and the leaf certificate is
    // checked against it (X509_V_FLAG_CRL_CHECK). A non-empty crl_path also
    // turns the check on, so a configured CRL is never silently ignored.
    bool check_crl = false;
  };

  MtlsTransport() = default;
  ~MtlsTransport() override;

  MtlsTransport(const MtlsTransport&) = delete;
  MtlsTransport& operator=(const MtlsTransport&) = delete;
  // SECURITY: not movable. A defaulted move copied the raw socket fd, so the
  // moved-from object's destructor closed a descriptor still in use (CWE-672).
  // Hold the transport through std::unique_ptr instead.
  MtlsTransport(MtlsTransport&&) = delete;
  MtlsTransport& operator=(MtlsTransport&&) = delete;

  // Initialize OpenSSL and load configuration. Must be called before connect/accept.
  Status initialize(const Config& config);

  // Transport interface.
  Result<Unit> connect(const std::string& host, uint16_t port,
                       int connect_timeout_ms = 5000) override;

  Result<std::unique_ptr<Transport>> accept() override;

  // SECURITY: one deadline for the whole buffer (CWE-400); on timeout the TLS session
  // is closed because a partly written record cannot be abandoned and resumed.
  Status send(const uint8_t* data, size_t n,
              int send_timeout_ms = kDefaultSendTimeoutMs) override;

  Result<size_t> recv(uint8_t* buf, size_t capacity,
                      int recv_timeout_ms = 5000) override;

  void close() override;

  std::string remote_address() const override;

  bool is_encrypted() const override { return true; }

  // Returns true if the transport is initialized and ready.
  bool is_initialized() const { return initialized_; }

  // Returns the verified peer identity: the <id> of the SPIFFE ID in the URI SAN of the
  // peer certificate that chained to ca_cert_path (empty until the handshake completes). Protocols bind it to their own
  // peer ids, e.g. the stage protocol requires it to equal the plan's peer (CWE-287).
  std::string peer_identity() const override { return peer_identity_; }

  std::optional<TcpLossSample> loss_sample() const override { return tcp_loss_sample(sockfd_); }

 private:
  // OpenSSL types managed with RAII.
  struct SslDeleter { void operator()(SSL* s) const { if (s) SSL_free(s); } };
  struct BioDeleter { void operator()(BIO* b) const { if (b) BIO_free_all(b); } };
  struct SslCtxDeleter { void operator()(SSL_CTX* c) const { if (c) SSL_CTX_free(c); } };

  using SslPtr = std::unique_ptr<SSL, SslDeleter>;
  using BioPtr = std::unique_ptr<BIO, BioDeleter>;
  using SslCtxPtr = std::unique_ptr<SSL_CTX, SslCtxDeleter>;

  friend class MtlsListener;

  Status setup_client_ctx();
  Status verify_peer_certificate(SSL* ssl);
  // Server side: run the TLS handshake on an accepted socket. Takes ownership
  // of `fd` and shares `ctx` (reference counted) with the listener.
  Status adopt_accepted(int fd, SSL_CTX* ctx, const std::string& remote,
                        int handshake_timeout_ms);
  // The peer id from the peer certificate's SPIFFE ID, or an error (spiffe_id.hpp rules).
  Result<std::string> extract_peer_identity(SSL* ssl) const;

  Config config_;
  bool initialized_ = false;
  bool is_server_ = false;
  SslCtxPtr ctx_;
  SslPtr ssl_;
  BioPtr bio_;
  int sockfd_ = -1;
  std::string remote_addr_;
  std::string peer_identity_;
};

// MtlsListener is the server side of MtlsTransport. It binds a TCP socket,
// accepts connections, and returns a transport only after a TLS 1.3 handshake
// in which the client presented a certificate that chains to the configured CA
// (and, when configured, matches expected_peer_id and is not revoked).
//
// Usage:
//   MtlsListener l;
//   l.listen(cfg, "127.0.0.1", 0);          // port 0 = ephemeral; see port()
//   auto conn = l.accept(5000);             // verified peer or error
//   conn.value()->peer_identity();          // SPIFFE peer id, for authorization
//
// SECURITY:
//   - Client certificates are mandatory (SSL_VERIFY_FAIL_IF_NO_PEER_CERT); the
//     listener refuses to start with verify_peer=false (CWE-287, NIST IA-3).
//   - The handshake is bounded by a timeout so a silent or slow client cannot
//     pin the accept loop (CWE-400, NIST SC-5).
//   - expected_peer_id empty means "any CA-issued peer"; the caller must then
//     authorize peer_identity() itself (ASVS V4.1.1 deny by default).
class MtlsListener {
 public:
  MtlsListener() = default;
  ~MtlsListener();

  MtlsListener(const MtlsListener&) = delete;
  MtlsListener& operator=(const MtlsListener&) = delete;
  MtlsListener(MtlsListener&&) = delete;
  MtlsListener& operator=(MtlsListener&&) = delete;

  // Load certificates and start listening on bind_host:port (IPv4 literal).
  // Port 0 picks an ephemeral port, reported by port().
  Status listen(const MtlsTransport::Config& config, const std::string& bind_host,
                uint16_t port, int backlog = 16);

  // Wait up to timeout_ms for a client, then complete the mTLS handshake
  // (bounded by the same timeout). Errors: Truncated on timeout,
  // InvalidArgument on handshake or verification failure.
  Result<std::unique_ptr<MtlsTransport>> accept(int timeout_ms = 5000);

  uint16_t port() const { return port_; }
  void close();

 private:
  MtlsTransport::Config config_;
  MtlsTransport::SslCtxPtr ctx_;
  int listen_fd_ = -1;
  uint16_t port_ = 0;
};

}  // namespace p2pgpu
