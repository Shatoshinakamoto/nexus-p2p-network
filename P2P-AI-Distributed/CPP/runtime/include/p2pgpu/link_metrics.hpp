// link_metrics.hpp -- measured properties of one network link between two pipeline stages.
//
// Purpose: one small value type shared by the code that MEASURES a link (StageLink::probe in stage_protocol.hpp), the
//   code that ADAPTS to it (adaptive_compression.hpp) and the code that PLANS with it (link_planner.hpp), so all three
//   agree on units. Also turns raw probe samples into the figures (summarize_probes), which is pure and unit-tested.
// Inputs / trust boundary: the samples are taken by this process with its own monotonic clock around authenticated
//   frames. A peer can still answer late on purpose, which only makes ITS OWN link look worse; it can never make a
//   link look faster than the time this process really waited (the reply is signed and bound to the probe's sequence).
// Security controls: CWE-190/CWE-369 (bounded inputs, no division by zero), CWE-20 (validate_link rejects absurd
//   values before a planner uses them), NIST SP 800-53 SI-10. Not a compliance claim.
// Dependencies: C++20 standard library only.
#pragma once
#include <algorithm>
#include <cstdint>
#include <vector>
#include "result.hpp"

namespace p2pgpu {

struct LinkMetrics {
  uint64_t bandwidth_kbps = 0;  // payload goodput towards the peer; 0 = not measured
  uint32_t rtt_us = 0;          // smallest round trip of a small probe (network plus the peer's signature work)
  uint32_t jitter_us = 0;       // mean absolute difference of consecutive small-probe round trips (RFC 3550 idea)
  uint32_t loss_ppm = 0;        // retransmitted TCP segments per million sent; valid only when loss_known
  bool loss_known = false;      // the operating system reported retransmissions (Linux TCP_INFO)
  uint32_t samples = 0;         // small probes behind rtt/jitter; 0 = nothing measured
};

// Upper bounds of a believable measurement: 10 Tbit/s, 60 s, 100 % loss.
constexpr uint64_t kMaxLinkKbps = 10'000'000'000ull;
constexpr uint32_t kMaxLinkUs = 60'000'000u;

// Rejects a measurement a planner must not use: nothing measured, zero bandwidth or values out of range.
inline Status validate_link(const LinkMetrics& m) {
  if (m.samples == 0 || m.bandwidth_kbps == 0) return Err(ErrorCode::InvalidArgument, "link not measured");
  if (m.bandwidth_kbps > kMaxLinkKbps || m.rtt_us > kMaxLinkUs || m.jitter_us > kMaxLinkUs || m.loss_ppm > 1'000'000u)
    return Err(ErrorCode::InvalidArgument, "link measurement out of range");
  return Ok();
}

// Turns probe timings into LinkMetrics.
//   small_us:  round trips of small probes, in order (at least one).
//   big_us:    round trips of the bulk probes; big_bytes: payload bytes of each bulk probe.
// Bandwidth = bulk bytes / (fastest bulk round trip - smallest small round trip): the subtraction removes latency and
// the peer's fixed work, so what is left is transfer time. The fastest run is used because queueing by other traffic
// or a busy CPU can only add time, never remove it.
inline Result<LinkMetrics> summarize_probes(const std::vector<uint64_t>& small_us, const std::vector<uint64_t>& big_us,
                                            uint64_t big_bytes) {
  if (small_us.empty() || big_us.empty() || big_bytes == 0 || big_bytes > (1ull << 30))
    return Err(ErrorCode::InvalidArgument, "probe samples");
  LinkMetrics m;
  const uint64_t rtt = *std::min_element(small_us.begin(), small_us.end());
  uint64_t jitter = 0;
  for (size_t i = 1; i < small_us.size(); ++i)
    jitter += small_us[i] > small_us[i - 1] ? small_us[i] - small_us[i - 1] : small_us[i - 1] - small_us[i];
  if (small_us.size() > 1) jitter /= small_us.size() - 1;
  const uint64_t big = *std::min_element(big_us.begin(), big_us.end());
  // SECURITY: a bulk probe that was not slower than a small one would divide by zero or go negative (CWE-369,
  // CWE-191); one microsecond is the clock's resolution, so that is the fastest transfer that can be claimed.
  const uint64_t transfer_us = big > rtt ? big - rtt : 1;
  m.bandwidth_kbps = std::clamp<uint64_t>(big_bytes * 8 * 1000 / transfer_us, 1, kMaxLinkKbps);
  m.rtt_us = static_cast<uint32_t>(std::min<uint64_t>(rtt, kMaxLinkUs));
  m.jitter_us = static_cast<uint32_t>(std::min<uint64_t>(jitter, kMaxLinkUs));
  m.samples = static_cast<uint32_t>(std::min<size_t>(small_us.size(), 0xFFFFFFFFu));
  return m;
}

}  // namespace p2pgpu
