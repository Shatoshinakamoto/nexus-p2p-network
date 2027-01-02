// link_planner.hpp -- places the stages of a model on devices using MEASURED links, and refuses impractical ones.
//
// Purpose: plan_pipeline (pipeline_planner.hpp) shares layers by memory and knows only a latency cap. This planner also
//   uses bandwidth, round-trip time, jitter and loss of every pair of devices (link_metrics.hpp, StageLink::probe) and
//   the speed of every device, estimates the time of one generated token and of the prompt, and picks the fastest
//   placement. A plan that misses the caller's limits is refused with a reason instead of being run slowly.
// Cost model of one generated token over a chain of stages (sequential, as the stage protocol works):
//     sum over stages of layers * us_per_layer  +  sum over hops of hop time
//     hop time = rtt + jitter * kJitterSigmas + bytes / bandwidth_eff
//     bandwidth_eff = min(measured, 1.22 * MSS / (rtt * sqrt(loss)))   (Mathis et al. 1997, TCP under random loss)
//   The token travels back over the same hops; its 100-odd bytes are inside the measured round trip.
// Search: the head is fixed (it holds the prompt and starts the chain). Orders of the other devices are tried
//   exhaustively up to kMaxExact devices (at most 1,957 orders), which is exact for this cost model; more devices are
//   refused. Fewer stages win automatically whenever a hop costs more than the compute it saves.
// Inputs / trust boundary: device sizes and link figures come from peers or measurements and may be wrong or
//   malicious; everything is range-checked and the result is advisory: workers re-validate the signed plan (ADR-006).
// Security controls: CWE-190/CWE-369/CWE-20 (bounded inputs, no zero division, finite results), CWE-400 (bounded
//   search). Dependencies: C++20 standard library.
#pragma once
#include <algorithm>
#include <cmath>
#include <cstdint>
#include <map>
#include <string>
#include <utility>
#include <vector>
#include "execution_plan.hpp"
#include "link_metrics.hpp"
#include "result.hpp"

namespace p2pgpu {

struct LinkPlannerDevice {
  std::string peer_id;
  uint32_t device_index = 0;
  uint64_t free_vram_bytes = 0;
  double us_per_layer_token = 100.0;  // measured compute time of one layer for one token
};

struct LinkPlannerInput {
  uint32_t layer_count = 0;
  uint64_t bytes_per_layer = 0;          // weights + KV cache at the planned context
  uint64_t runtime_overhead_bytes = 0;   // per device
  uint32_t reserve_permille = 50;
  uint32_t n_embd = 0;
  uint32_t bytes_per_value = 4;          // 4 = f32, 2 = f16 activations
  std::vector<LinkPlannerDevice> devices;  // [0] is the head
  std::map<std::pair<size_t, size_t>, LinkMetrics> links;  // {a, b} with a < b; a missing pair cannot be a hop
  double max_token_ms = 1000.0;          // slowest acceptable generated token
  uint32_t max_loss_ppm = 50'000;        // links above 5 % loss are not used at all
};

struct LinkPlan {
  std::vector<StageAssignment> stages;
  double token_ms = 0;     // estimated time of one generated token
  double network_ms = 0;   // the part of token_ms spent on hops
};

constexpr size_t kMaxExact = 7;  // devices, head included
constexpr double kJitterSigmas = 2.0;

// Estimated one-way-and-back time in microseconds of a hop that carries `bytes`.
inline double hop_us(const LinkMetrics& m, uint64_t bytes) {
  double bytes_per_us = static_cast<double>(m.bandwidth_kbps) / 8000.0;
  if (m.loss_known && m.loss_ppm > 0 && m.rtt_us > 0) {
    // SECURITY: rtt and loss are non-zero here, so the divisor cannot be zero (CWE-369).
    const double mathis = 1.22 * 1448.0 / (static_cast<double>(m.rtt_us) * std::sqrt(m.loss_ppm / 1e6));
    bytes_per_us = std::min(bytes_per_us, mathis);
  }
  return m.rtt_us + kJitterSigmas * m.jitter_us + static_cast<double>(bytes) / bytes_per_us;
}

inline Result<LinkPlan> plan_over_links(const LinkPlannerInput& in) {
  if (in.layer_count == 0 || in.layer_count > kMaxLayers) return Err(ErrorCode::InvalidArgument, "layer_count");
  if (in.devices.empty() || in.devices.size() > kMaxExact) return Err(ErrorCode::InvalidArgument, "1-7 devices");
  if (in.reserve_permille >= 1000 || in.bytes_per_layer == 0 || in.bytes_per_layer > (1ull << 50) ||
      in.n_embd == 0 || in.n_embd > (1u << 20) || (in.bytes_per_value != 4 && in.bytes_per_value != 2) ||
      !std::isfinite(in.max_token_ms) || in.max_token_ms <= 0)
    return Err(ErrorCode::InvalidArgument, "planner input");
  const size_t n = in.devices.size();
  std::vector<uint32_t> cap(n);
  uint64_t total = 0;
  for (size_t i = 0; i < n; ++i) {
    const auto& d = in.devices[i];
    if (d.peer_id.empty() || d.free_vram_bytes > (1ull << 50) || !std::isfinite(d.us_per_layer_token) ||
        d.us_per_layer_token <= 0 || d.us_per_layer_token > 1e9)
      return Err(ErrorCode::InvalidArgument, "device");
    for (size_t k = 0; k < i; ++k)  // the stage protocol needs a different peer at every stage
      if (in.devices[k].peer_id == d.peer_id) return Err(ErrorCode::InvalidArgument, "peer listed twice");
    uint64_t usable = d.free_vram_bytes / 1000 * (1000 - in.reserve_permille);
    usable = usable > in.runtime_overhead_bytes ? usable - in.runtime_overhead_bytes : 0;
    cap[i] = static_cast<uint32_t>(std::min<uint64_t>(usable / in.bytes_per_layer, in.layer_count));
    total += cap[i];
  }
  if (total < in.layer_count) return Err(ErrorCode::InsufficientCapacity, "model does not fit");
  for (const auto& [k, m] : in.links)
    if (k.first >= k.second || k.second >= n || !validate_link(m).ok()) return Err(ErrorCode::InvalidArgument, "link");

  const uint64_t hop_bytes = 12 + 64 + 24 + static_cast<uint64_t>(in.n_embd) * in.bytes_per_value;
  LinkPlan best;
  double best_us = 0;
  std::vector<size_t> chain{0};
  std::vector<bool> used(n, false);
  used[0] = true;
  // For a fixed set of stages the cheapest layer split fills the fastest devices first, with one layer everywhere.
  auto consider = [&](double net_us) {
    uint32_t left = in.layer_count;
    std::vector<uint32_t> give(chain.size(), 1);
    for (size_t i : chain) if (cap[i] == 0) return;
    if (left < chain.size()) return;
    left -= static_cast<uint32_t>(chain.size());
    std::vector<size_t> order(chain.size());
    for (size_t i = 0; i < order.size(); ++i) order[i] = i;
    std::stable_sort(order.begin(), order.end(), [&](size_t a, size_t b) {
      return in.devices[chain[a]].us_per_layer_token < in.devices[chain[b]].us_per_layer_token; });
    double us = net_us;
    for (size_t o : order) {
      const uint32_t more = std::min(left, cap[chain[o]] - 1);
      give[o] += more;
      left -= more;
      us += give[o] * in.devices[chain[o]].us_per_layer_token;
    }
    if (left != 0 || (!best.stages.empty() && us >= best_us)) return;
    best_us = us;
    best.stages.clear();
    uint32_t at = 0;
    for (size_t i = 0; i < chain.size(); ++i) {
      const auto& d = in.devices[chain[i]];
      best.stages.push_back({static_cast<uint16_t>(i), d.peer_id, d.device_index, at, at + give[i]});
      at += give[i];
    }
    best.token_ms = us / 1000.0;
    best.network_ms = net_us / 1000.0;
  };
  // Depth-first over all orders of all subsets that start at the head. Bounded by kMaxExact (CWE-400).
  auto walk = [&](auto&& self, double net_us) -> void {
    consider(net_us);
    for (size_t j = 1; j < n; ++j) {
      if (used[j]) continue;
      const size_t i = chain.back();
      auto it = in.links.find({std::min(i, j), std::max(i, j)});
      if (it == in.links.end() || (it->second.loss_known && it->second.loss_ppm > in.max_loss_ppm)) continue;
      used[j] = true; chain.push_back(j);
      self(self, net_us + hop_us(it->second, hop_bytes));
      chain.pop_back(); used[j] = false;
    }
  };
  walk(walk, 0.0);
  if (best.stages.empty()) return Err(ErrorCode::InsufficientCapacity, "no chain over usable links holds the model");
  if (best.token_ms > in.max_token_ms)
    return Err(ErrorCode::LatencyTooHigh, "fastest placement needs about " + std::to_string(static_cast<long long>(best.token_ms)) +
                                              " ms per token, of which " + std::to_string(static_cast<long long>(best.network_ms)) + " ms network");
  return best;
}

}  // namespace p2pgpu
