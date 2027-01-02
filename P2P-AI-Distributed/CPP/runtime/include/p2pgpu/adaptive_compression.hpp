// adaptive_compression.hpp -- picks the codec for each activation frame from what it measures while running.
//
// Purpose: whether compressing activations helps depends on the link (slow links gain) and on the data (hidden states
//   barely compress), so no fixed choice is right. AdaptiveCompressor keeps, per codec and per size class, the ratio
//   and the CPU cost it really saw, and picks the codec with the lowest estimated delivery time on this link:
//       cost(codec) = compress time * kRoundTripFactor + compressed bytes / measured bandwidth
//   "none" has no CPU cost and the full size. A codec without a measurement is tried once; every kReprobeEvery frames
//   the losers are tried again, so a change of data or load is noticed.
// Inputs / trust boundary: sizes, timings and link figures from this process only; nothing from the peer. The peer's
//   signed Ack decides separately IF compression may be used at all (stage_protocol.hpp).
// Security controls: CWE-369/CWE-190 (bounded arithmetic in double, no division by zero), CWE-400 (fixed-size state).
// Thread safety: none; one instance belongs to one StageLink and one thread.
// Dependencies: C++20 standard library and compression.hpp (the codec names).
#pragma once
#include <array>
#include <cstdint>
#include "compression.hpp"

namespace p2pgpu {

class AdaptiveCompressor {
 public:
  // Decompression runs on the peer and is not measured here. zstd and lz4 both decompress faster than they compress,
  // so half the compress time is a conservative stand-in (it can only make compression look slightly worse).
  static constexpr double kRoundTripFactor = 1.5;
  static constexpr uint32_t kReprobeEvery = 128;
  static constexpr size_t kLargeFrameBytes = 64 * 1024;  // prompt chunks above, single-token frames below

  // bandwidth_kbps: the measured goodput of the link; 0 = unknown, then 100 Mbit/s is assumed.
  explicit AdaptiveCompressor(uint64_t bandwidth_kbps = 0) { set_bandwidth(bandwidth_kbps); }
  void set_bandwidth(uint64_t kbps) { bytes_per_us_ = static_cast<double>(kbps ? kbps : 100'000u) / 8000.0; }

  // The codec to try for a frame of n bytes. NONE, LZ4 or ZSTD.
  CompressionAlgorithm pick(size_t n) {
    auto& c = classes_[n > kLargeFrameBytes ? 1 : 0];
    ++c.frames;
    // Losers are measured again now and then, one codec per re-probe round.
    if (c.frames % kReprobeEvery == 0) c.codec[(c.frames / kReprobeEvery) % kCodecs].known = false;
    for (size_t i = 0; i < kCodecs; ++i)
      if (!c.codec[i].known) return kNames[i];
    CompressionAlgorithm best = CompressionAlgorithm::NONE;
    double best_us = static_cast<double>(n) / bytes_per_us_;
    for (size_t i = 0; i < kCodecs; ++i) {
      const double us = c.codec[i].us_per_byte * static_cast<double>(n) * kRoundTripFactor +
                        c.codec[i].ratio * static_cast<double>(n) / bytes_per_us_;
      if (us < best_us) { best_us = us; best = kNames[i]; }
    }
    return best;
  }

  // Records one real compression: in/out bytes and the time it took. out >= in means "did not help".
  void observe(CompressionAlgorithm a, size_t in, size_t out, double us) {
    if (in == 0 || us < 0) return;
    auto& c = classes_[in > kLargeFrameBytes ? 1 : 0];
    for (size_t i = 0; i < kCodecs; ++i) {
      if (kNames[i] != a) continue;
      auto& s = c.codec[i];
      const double r = static_cast<double>(out) / static_cast<double>(in), t = us / static_cast<double>(in);
      // Exponential average, so one slow frame (a scheduler pause) does not decide alone.
      s.ratio = s.known ? 0.75 * s.ratio + 0.25 * r : r;
      s.us_per_byte = s.known ? 0.75 * s.us_per_byte + 0.25 * t : t;
      s.known = true;
    }
  }

 private:
  static constexpr size_t kCodecs = 2;
  static constexpr std::array<CompressionAlgorithm, kCodecs> kNames{CompressionAlgorithm::LZ4, CompressionAlgorithm::ZSTD};
  struct Seen { bool known = false; double ratio = 1.0, us_per_byte = 0.0; };
  struct SizeClass { uint32_t frames = 0; std::array<Seen, kCodecs> codec; };
  std::array<SizeClass, 2> classes_;
  double bytes_per_us_ = 12.5;
};

}  // namespace p2pgpu
