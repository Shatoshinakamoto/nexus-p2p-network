// stage_plan_main.cpp -- `p2p_stage_plan`: chooses the machines, their order and their layers from measured links.
//
// Purpose: the operator's way to use link_planner.hpp. It takes the memory and speed of every machine and the links that
//   `p2p_stage_head --probe on` reported, and prints the `stages` list for the gateway's pipelines file, or refuses with
//   the reason when no placement is fast enough. Page: docs/commands/p2p-stage-plan.md.
// Inputs and trust boundary: command-line text from the operator, untrusted until checked. Reads no file, opens no
//   connection, needs no key. The result is advice: the gateway checks its file again and every stage checks the signed plan.
// Security controls: CWE-20 (allow-listed flags, ids and ranges), CWE-190 (checked numbers), CWE-116 (ids cannot hold a
//   quote or a backslash, so the printed JSON cannot be broken), CWE-400 (at most 7 machines, bounded search).
// Dependencies: the runtime's headers and the C++20 standard library.
#include <cstdio>
#include <string>
#include <vector>

#include "p2pgpu/cli_args.hpp"
#include "p2pgpu/link_planner.hpp"

using namespace p2pgpu;

namespace {

// Splits s at every `sep`; empty parts are kept so that the number checks refuse them.
std::vector<std::string> split(const std::string& s, char sep) {
  std::vector<std::string> out(1);
  for (char c : s) {
    if (c == sep) out.emplace_back();
    else out.back() += c;
  }
  return out;
}

// The gateway's pipelines file allows no colon in a peer id, unlike the stage programs' own flags.
bool valid_peer(const std::string& s) { return cli::valid_id(s) && s.find(':') == std::string::npos; }

int usage(const char* why) {
  std::fprintf(stderr,
               "p2p_stage_plan: %s\n"
               "usage: p2p_stage_plan --layers N --layer-mib N --n-embd N\n"
               "         --device ID=FREE_MIB:US_PER_LAYER ...   (1-7 times, the first is the head)\n"
               "         --link A,B=KBPS:RTT_US:JITTER_US[:LOSS_PPM] ...\n"
               "         [--overhead-mib N] [--activation f32|f16] [--max-token-ms N]\n",
               why);
  return 2;
}

// ID=FREE_MIB:US_PER_LAYER. False when any part is malformed or out of range.
bool parse_device(const std::string& v, LinkPlannerInput& in) {
  const auto kv = split(v, '=');
  if (kv.size() != 2 || !valid_peer(kv[0])) return false;
  const auto f = split(kv[1], ':');
  uint64_t mib = 0, us = 0;
  if (f.size() != 2 || !cli::parse_uint(f[0], 1, 1ull << 30, mib) || !cli::parse_uint(f[1], 1, 1'000'000'000, us)) return false;
  LinkPlannerDevice d;
  d.peer_id = kv[0];
  d.free_vram_bytes = mib << 20;
  d.us_per_layer_token = static_cast<double>(us);
  in.devices.push_back(d);
  return true;
}

// A,B=KBPS:RTT_US:JITTER_US[:LOSS_PPM]; LOSS_PPM may be "unknown", as the probe prints it. Needs every device first.
bool parse_link(const std::string& v, LinkPlannerInput& in) {
  const auto kv = split(v, '=');
  if (kv.size() != 2) return false;
  const auto ends = split(kv[0], ',');
  const auto f = split(kv[1], ':');
  uint64_t kbps = 0, rtt = 0, jitter = 0, loss = 0;
  if (ends.size() != 2 || f.size() < 3 || f.size() > 4 || !cli::parse_uint(f[0], 1, kMaxLinkKbps, kbps) ||
      !cli::parse_uint(f[1], 0, kMaxLinkUs, rtt) || !cli::parse_uint(f[2], 0, kMaxLinkUs, jitter))
    return false;
  LinkMetrics m;
  m.loss_known = f.size() == 4 && f[3] != "unknown";
  if (m.loss_known && !cli::parse_uint(f[3], 0, 1'000'000, loss)) return false;
  size_t a = in.devices.size(), b = a;
  for (size_t i = 0; i < in.devices.size(); ++i) {
    if (in.devices[i].peer_id == ends[0]) a = i;
    if (in.devices[i].peer_id == ends[1]) b = i;
  }
  if (a == b || a == in.devices.size() || b == in.devices.size()) return false;  // unknown machine, or a link to itself
  m.bandwidth_kbps = kbps;
  m.rtt_us = static_cast<uint32_t>(rtt);
  m.jitter_us = static_cast<uint32_t>(jitter);
  m.loss_ppm = static_cast<uint32_t>(loss);
  m.samples = 1;  // the operator states that it was measured
  return in.links.emplace(std::minmax(a, b), m).second;  // a second figure for the same pair is a mistake
}

}  // namespace

int main(int argc, char** argv) {
  LinkPlannerInput in;
  std::vector<std::string> links;
  for (int i = 1; i < argc; i += 2) {
    const std::string f = argv[i];
    if (i + 1 >= argc) return usage("a flag has no value");
    const std::string v = argv[i + 1];
    uint64_t n = 0;
    // SECURITY: allow-listed flags with ranges (CWE-20); the value is not repeated in the message (CWE-117).
    if (f == "--layers" && cli::parse_uint(v, 1, kMaxLayers, n)) in.layer_count = static_cast<uint32_t>(n);
    else if (f == "--layer-mib" && cli::parse_uint(v, 1, 1u << 20, n)) in.bytes_per_layer = n << 20;
    else if (f == "--overhead-mib" && cli::parse_uint(v, 0, 1u << 20, n)) in.runtime_overhead_bytes = n << 20;
    else if (f == "--n-embd" && cli::parse_uint(v, 1, 1u << 20, n)) in.n_embd = static_cast<uint32_t>(n);
    else if (f == "--activation" && (v == "f32" || v == "f16")) in.bytes_per_value = v == "f16" ? 2 : 4;
    else if (f == "--max-token-ms" && cli::parse_uint(v, 1, 3'600'000, n)) in.max_token_ms = static_cast<double>(n);
    else if (f == "--device" && in.devices.size() < kMaxExact) { if (!parse_device(v, in)) return usage("bad --device"); }
    else if (f == "--link" && links.size() < kMaxExact * (kMaxExact - 1) / 2) links.push_back(v);
    else return usage("unknown flag, value out of range, or too many machines or links");
  }
  if (in.layer_count == 0 || in.bytes_per_layer == 0 || in.n_embd == 0 || in.devices.empty())
    return usage("--layers, --layer-mib, --n-embd and --device are required");
  for (const auto& l : links)  // after the loop, so that the order of the flags does not matter
    if (!parse_link(l, in)) return usage("bad --link");

  const auto r = plan_over_links(in);
  if (!r.ok()) {
    std::fprintf(stderr, "p2p_stage_plan: refused: %s: %s\n", to_string(r.error().code), r.error().detail.c_str());
    return 1;
  }
  const LinkPlan& p = r.value();
  std::printf("{\n  \"stages\": [\n");
  for (size_t i = 0; i < p.stages.size(); ++i) {
    const auto& s = p.stages[i];
    std::printf("    {\"peer_id\": \"%s\", \"device_index\": %u, \"layer_begin\": %u, \"layer_end\": %u}%s\n", s.peer_id.c_str(),
                s.device_index, s.layer_begin, s.layer_end, i + 1 < p.stages.size() ? "," : "");
  }
  std::printf("  ],\n  \"token_ms\": %.1f,\n  \"network_ms\": %.1f\n}\n", p.token_ms, p.network_ms);
  if (p.stages.size() == 1) std::fprintf(stderr, "p2p_stage_plan: the head alone is fastest; a split pipeline is not needed\n");
  return 0;
}
