// compression.cpp -- NONE / zstd / lz4 codecs and the adaptive CompressionEngine.
//
// Purpose: produces a self-describing wire payload: [1-byte algorithm tag][codec body].
//   lz4 bodies carry a big-endian u32 original size.
// Trust boundary: compressed bytes from peers are untrusted; output is bounded.
// Security: CWE-409/CWE-770 decompression-bomb cap checked BEFORE allocating output;
//   CWE-20 input validation; CWE-190 range checks before lz4's int-based API.
// Dependencies: libzstd (HAVE_ZSTD), liblz4 (HAVE_LZ4), both optional; the engine
//   falls back to NONE so the uncompressed path always works.
#include "p2pgpu/compression.hpp"

#include <algorithm>
#include <cmath>
#include <cstring>
#include <limits>

#include "p2pgpu/bytes.hpp"

#ifdef HAVE_ZSTD
#include <zstd.h>
#endif
#ifdef HAVE_LZ4
#include <lz4.h>
#include <lz4hc.h>
#endif

namespace p2pgpu {

namespace {
CompressedPayload passthrough(const uint8_t* in, size_t n) {
  CompressedPayload p;
  if (n > 0) p.data.assign(in, in + n);
  p.algorithm = CompressionAlgorithm::NONE;
  p.original_size = n;
  p.compressed_size = n;
  return p;
}

CompressedPayload tagged(CompressedPayload p) {
  p.data.insert(p.data.begin(), static_cast<uint8_t>(p.algorithm));
  p.compressed_size = p.data.size();
  return p;
}
}  // namespace

// ---------- NoCompression ----------

Result<CompressedPayload> NoCompression::compress(const uint8_t* input, size_t input_size,
                                                  const CompressionConfig&) {
  if (input == nullptr && input_size > 0) return Err(ErrorCode::InvalidArgument, "null input");
  return passthrough(input, input_size);
}

Result<DecompressedPayload> NoCompression::decompress(const uint8_t* input, size_t input_size,
                                                      const CompressionConfig& config) {
  if (input == nullptr && input_size > 0) return Err(ErrorCode::InvalidArgument, "null input");
  if (input_size > config.max_decompressed_bytes)  // SECURITY: cap before copy (CWE-770)
    return Err(ErrorCode::PayloadTooLarge, "input exceeds decompression cap");
  DecompressedPayload p;
  if (input_size > 0) p.data.assign(input, input + input_size);
  p.original_size = input_size;
  return p;
}

// ---------- ZstdCompression ----------

Result<CompressedPayload> ZstdCompression::compress(const uint8_t* input, size_t input_size,
                                                    const CompressionConfig& config) {
#ifndef HAVE_ZSTD
  (void)input; (void)input_size; (void)config;
  return Err(ErrorCode::InvalidArgument, "zstd not compiled in");
#else
  if (input == nullptr && input_size > 0) return Err(ErrorCode::InvalidArgument, "null input");
  const int level = std::clamp(static_cast<int>(config.compression_level), 1, 22);
  std::vector<uint8_t> out(ZSTD_compressBound(input_size));
  const size_t n = ZSTD_compress(out.data(), out.size(), input, input_size, level);
  if (ZSTD_isError(n)) return Err(ErrorCode::InvalidArgument, "zstd compress failed");
  out.resize(n);
  CompressedPayload p;
  p.data = std::move(out);
  p.algorithm = CompressionAlgorithm::ZSTD;
  p.original_size = input_size;
  p.compressed_size = n;
  return p;
#endif
}

Result<DecompressedPayload> ZstdCompression::decompress(const uint8_t* input, size_t input_size,
                                                        const CompressionConfig& config) {
#ifndef HAVE_ZSTD
  (void)input; (void)input_size; (void)config;
  return Err(ErrorCode::InvalidArgument, "zstd not compiled in");
#else
  if (input == nullptr || input_size == 0) return Err(ErrorCode::Truncated, "empty zstd body");
  const unsigned long long declared = ZSTD_getFrameContentSize(input, input_size);
  // SECURITY: frames without a declared size are refused (we always emit sized frames).
  if (declared == ZSTD_CONTENTSIZE_ERROR || declared == ZSTD_CONTENTSIZE_UNKNOWN)
    return Err(ErrorCode::InvalidArgument, "zstd frame size undeclared");
  if (declared > config.max_decompressed_bytes)  // CWE-409
    return Err(ErrorCode::PayloadTooLarge, "declared size exceeds cap");
  std::vector<uint8_t> out(static_cast<size_t>(declared));
  const size_t n = ZSTD_decompress(out.data(), out.size(), input, input_size);
  if (ZSTD_isError(n) || n != out.size()) return Err(ErrorCode::InvalidArgument, "zstd decompress failed");
  DecompressedPayload p;
  p.data = std::move(out);
  p.original_size = n;
  return p;
#endif
}

// ---------- Lz4Compression ----------

Result<CompressedPayload> Lz4Compression::compress(const uint8_t* input, size_t input_size,
                                                   const CompressionConfig& config) {
#ifndef HAVE_LZ4
  (void)input; (void)input_size; (void)config;
  return Err(ErrorCode::InvalidArgument, "lz4 not compiled in");
#else
  if (input == nullptr && input_size > 0) return Err(ErrorCode::InvalidArgument, "null input");
  if (input_size > static_cast<size_t>(LZ4_MAX_INPUT_SIZE))
    return Err(ErrorCode::PayloadTooLarge, "lz4 input too large");
  // SECURITY: lz4 subtracts up to 12 from the input pointer even when the size is 0, which is undefined for a null
  // pointer (CWE-476; found by UBSan). An empty input points at the end of a small array; nothing is read from it.
  static constexpr uint8_t kEmptyInput[64] = {};
  if (input == nullptr) input = kEmptyInput + sizeof(kEmptyInput);
  const int bound = LZ4_compressBound(static_cast<int>(input_size));
  std::vector<uint8_t> out;
  put_u32(out, static_cast<uint32_t>(input_size));
  const size_t hdr = out.size();
  out.resize(hdr + static_cast<size_t>(bound));
  int n = 0;
  if (config.compression_level <= 2) {  // fast path: lowest latency
    n = LZ4_compress_default(reinterpret_cast<const char*>(input),
                             reinterpret_cast<char*>(out.data() + hdr),
                             static_cast<int>(input_size), bound);
  } else {
    n = LZ4_compress_HC(reinterpret_cast<const char*>(input), reinterpret_cast<char*>(out.data() + hdr),
                        static_cast<int>(input_size), bound,
                        std::clamp(static_cast<int>(config.compression_level), 3, 12));
  }
  if (n <= 0 && input_size > 0) return Err(ErrorCode::InvalidArgument, "lz4 compress failed");
  out.resize(hdr + static_cast<size_t>(std::max(n, 0)));
  CompressedPayload p;
  p.compressed_size = out.size();
  p.data = std::move(out);
  p.algorithm = CompressionAlgorithm::LZ4;
  p.original_size = input_size;
  return p;
#endif
}

Result<DecompressedPayload> Lz4Compression::decompress(const uint8_t* input, size_t input_size,
                                                       const CompressionConfig& config) {
#ifndef HAVE_LZ4
  (void)input; (void)input_size; (void)config;
  return Err(ErrorCode::InvalidArgument, "lz4 not compiled in");
#else
  if (input == nullptr || input_size < 4) return Err(ErrorCode::Truncated, "lz4 header");
  const uint32_t declared = get_u32(input);
  if (declared > config.max_decompressed_bytes)  // CWE-409
    return Err(ErrorCode::PayloadTooLarge, "declared size exceeds cap");
  if (input_size - 4 > static_cast<size_t>(std::numeric_limits<int>::max()) ||
      declared > static_cast<uint32_t>(std::numeric_limits<int>::max()))
    return Err(ErrorCode::PayloadTooLarge, "lz4 API limit");
  std::vector<uint8_t> out(declared);
  // SECURITY: a peer may declare size 0. lz4 then subtracts 32 from the output pointer, which is undefined for the null
  // pointer of an empty vector (CWE-476; found by UBSan). The end of a small array takes its place; the capacity is
  // 0, so nothing is written to it.
  uint8_t empty_output[64];
  uint8_t* dst = out.empty() ? empty_output + sizeof(empty_output) : out.data();
  const int n = LZ4_decompress_safe(reinterpret_cast<const char*>(input + 4), reinterpret_cast<char*>(dst),
                                    static_cast<int>(input_size - 4), static_cast<int>(declared));
  if (n < 0 || static_cast<uint32_t>(n) != declared)
    return Err(ErrorCode::InvalidArgument, "lz4 decompress failed");
  DecompressedPayload p;
  p.data = std::move(out);
  p.original_size = declared;
  return p;
#endif
}

// ---------- CompressionEngine ----------

CompressionEngine::CompressionEngine() {
  algorithms_.push_back(std::make_unique<NoCompression>());
  algorithms_.push_back(std::make_unique<ZstdCompression>());
  algorithms_.push_back(std::make_unique<Lz4Compression>());
}

Codec* CompressionEngine::find(CompressionAlgorithm a) {
  const char* want = a == CompressionAlgorithm::NONE   ? "none"
                     : a == CompressionAlgorithm::ZSTD ? "zstd"
                     : a == CompressionAlgorithm::LZ4  ? "lz4"
                                                       : nullptr;
  if (!want) return nullptr;
  for (auto& c : algorithms_)
    if (c->name() == want) return c.get();
  return nullptr;
}

Result<CompressedPayload> CompressionEngine::compress(const uint8_t* input, size_t input_size,
                                                      CompressionAlgorithm preferred,
                                                      const CompressionConfig& config) {
  if (input == nullptr && input_size > 0) return Err(ErrorCode::InvalidArgument, "null input");
  if (input_size > config.max_decompressed_bytes)  // receiver would reject it anyway
    return Err(ErrorCode::PayloadTooLarge, "input exceeds cap");
  if (input_size < config.min_compress_bytes || preferred == CompressionAlgorithm::NONE)
    return tagged(passthrough(input, input_size));
  Codec* c = find(preferred);
  if (c == nullptr || !c->is_available()) return tagged(passthrough(input, input_size));
  auto r = c->compress(input, input_size, config);
  if (!r.ok() || r.value().compressed_size + 1 >= input_size)
    return tagged(passthrough(input, input_size));  // not beneficial
  return tagged(std::move(r.value()));
}

double CompressionEngine::estimate_entropy_bits(const uint8_t* data, size_t n) {
  if (n == 0) return 0.0;
  const size_t sample = std::min<size_t>(n, 4096);
  size_t hist[256] = {};
  for (size_t i = 0; i < sample; ++i) ++hist[data[i]];
  double h = 0.0;
  for (size_t c : hist) {
    if (!c) continue;
    const double p = static_cast<double>(c) / static_cast<double>(sample);
    h -= p * std::log2(p);
  }
  return h;
}

CompressionAlgorithm CompressionEngine::choose_algorithm(const uint8_t* data, size_t n,
                                                         const LinkHint& link) {
  if (n < config_.min_compress_bytes) return CompressionAlgorithm::NONE;
  if (estimate_entropy_bits(data, n) > 7.5) return CompressionAlgorithm::NONE;  // incompressible
  if (link.bandwidth_kbps >= 10'000'000u) return CompressionAlgorithm::NONE;    // CPU > transfer savings
  Codec* l = find(CompressionAlgorithm::LZ4);
  const bool lz4 = l && l->is_available();
  if ((link.bandwidth_kbps >= 500'000u || link.rtt_ms <= 2) && lz4) return CompressionAlgorithm::LZ4;
  Codec* z = find(CompressionAlgorithm::ZSTD);
  if (z && z->is_available()) return CompressionAlgorithm::ZSTD;
  return lz4 ? CompressionAlgorithm::LZ4 : CompressionAlgorithm::NONE;
}

Result<CompressedPayload> CompressionEngine::compress_adaptive(const uint8_t* input, size_t input_size,
                                                               const LinkHint& link,
                                                               const CompressionConfig& config) {
  if (input == nullptr && input_size > 0) return Err(ErrorCode::InvalidArgument, "null input");
  const auto saved = config_;
  config_ = config;
  const auto alg = choose_algorithm(input, input_size, link);
  config_ = saved;
  return compress(input, input_size, alg, config);
}

Result<DecompressedPayload> CompressionEngine::decompress(const std::vector<uint8_t>& compressed,
                                                          const CompressionConfig& config) {
  if (compressed.empty()) return Err(ErrorCode::Truncated, "missing compression tag");
  // SECURITY: oversized blobs never reach a codec (CWE-409).
  if (compressed.size() > static_cast<size_t>(config.max_decompressed_bytes) + 64)
    return Err(ErrorCode::PayloadTooLarge, "compressed input exceeds cap");
  const uint8_t tag = compressed[0];
  Codec* c = tag <= static_cast<uint8_t>(CompressionAlgorithm::LZ4)
                 ? find(static_cast<CompressionAlgorithm>(tag))
                 : nullptr;
  if (c == nullptr) return Err(ErrorCode::InvalidArgument, "unknown compression algorithm");
  if (!c->is_available()) return Err(ErrorCode::InvalidArgument, "compression algorithm unavailable");
  return c->decompress(compressed.data() + 1, compressed.size() - 1, config);
}

// ---------- CompressedFrame wire format ----------

Result<std::vector<uint8_t>> encode_compressed_frame(const CompressedFrame& f) {
  std::vector<uint8_t> out;
  out.reserve(1 + f.payload.size());
  out.push_back(f.algorithm_tag);
  out.insert(out.end(), f.payload.begin(), f.payload.end());
  return out;
}

Result<CompressedFrame> decode_compressed_frame(const std::vector<uint8_t>& wire) {
  if (wire.empty()) return Err(ErrorCode::Truncated, "empty wire frame");
  CompressedFrame f;
  f.algorithm_tag = wire[0];
  f.payload.assign(wire.begin() + 1, wire.end());
  return f;
}

double compression_savings_percent(uint64_t original, uint64_t compressed) {
  if (original == 0) return 0.0;
  const double ratio = static_cast<double>(compressed) / static_cast<double>(original);
  return std::max(0.0, (1.0 - ratio) * 100.0);
}

}  // namespace p2pgpu
