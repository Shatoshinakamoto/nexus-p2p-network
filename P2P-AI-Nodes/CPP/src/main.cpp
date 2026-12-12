// CLI: p2pnode --config node.json [--once] [--print-capabilities] [--version]. Exit: 0 ok, 1 runtime failure, 2 bad config/usage.
//
// Shutdown (NODE-SPEC section 11): SIGINT and SIGTERM (Windows: Ctrl+C and Ctrl+Break) ask the node to stop. The
// run loop then ends every running job with "unavailable" and waits at most the grace period (5 s). When a job is
// still stuck waiting for Ollama after that, the process exits at once without joining it.
//
// SECURITY: the signal handler only does a lock-free atomic store (async-signal-safe, CWE-479, CWE-364).
#include <algorithm>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <iostream>
#include <thread>
#include "p2p.hpp"

static std::atomic<p2p::Node*> g_node{nullptr};
static std::atomic<bool> g_signalled{false};
static const int64_t RESELECT_EVERY_S = 15 * 60;
static void on_signal(int) {
  g_signalled = true;
  // SECURITY: only atomic loads and stores here (Node::stop is a std::atomic<bool> store).
  if (auto n = g_node.load()) n->stop();
}

int main(int argc, char** argv) {
  std::string cfg_path;
  bool once = false, caps = false, disc = false, log_json = false;
  for (int i = 1; i < argc; i++) {
    std::string a = argv[i];
    if (a == "--version") { std::cout << "p2pnode-cpp " << p2p::VERSION << "\n"; return 0; }
    else if (a == "--config" && i + 1 < argc) cfg_path = argv[++i];
    else if (a == "--once") once = true;
    else if (a == "--print-capabilities") caps = true;
    else if (a == "--discover") disc = true;
    else if (a == "--log-json") log_json = true;
    else { std::cerr << "usage: p2pnode --config <file> [--once] [--print-capabilities] [--discover] [--log-json] [--version]\n"; return 2; }
  }
  // SECURITY: JSON mode escapes control characters in every log line (CWE-117).
  p2p::set_json_logs(p2p::json_logs_wanted(log_json, std::getenv("P2P_NODE_LOG_JSON")));
  if (disc) {
    // Suggest mode only: list, never connect (docs/features/node-discovery.md).
    try {
      p2p::Config cfg = p2p::load_config(cfg_path);
      if (cfg.discovery != "suggest" && cfg.discovery != "auto") { std::cerr << "discovery is off: set \"discovery\": \"suggest\" and \"discovery_directories\" in the config\n"; return 2; }
      std::cout << p2p::discover(cfg, (int64_t)std::time(nullptr), p2p::real_fetch(false)).dump(1) << "\n";
      return 0;
    } catch (const std::exception& e) { std::cerr << "config error: " << e.what() << "\n"; return 2; }
  }
  p2p::Config cfg;
  try {
    cfg = p2p::load_config(cfg_path);
  } catch (const std::exception& e) {
    std::cerr << "config error: " << e.what() << "\n";
    return 2;
  }
  std::signal(SIGINT, on_signal);
  std::signal(SIGTERM, on_signal);
#ifdef SIGBREAK
  std::signal(SIGBREAK, on_signal);  // Windows Ctrl+Break
#endif
  const bool autod = cfg.discovery == "auto";
  p2p::Fetch fetch = autod ? p2p::real_fetch(false) : p2p::Fetch();
  std::string current;
  if (autod) {
    // Retry with backoff (5 s doubling to 5 min) until a verified open gateway qualifies.
    int wait = 5;
    while (!g_signalled) {
      p2p::Config resolved;
      std::string gid, err;
      double ms = 0;
      err = p2p::resolve_auto(cfg, (int64_t)std::time(nullptr), fetch, resolved, gid, ms);
      if (err.empty()) { p2p::log_printf("discovery auto: gateway %s (%d ms)", gid.c_str(), (int)ms); cfg = resolved; current = gid; break; }
      p2p::log_printf("discovery auto: %s; retrying in %d s", err.c_str(), wait);
      for (int i = 0; i < wait && !g_signalled; i++) std::this_thread::sleep_for(std::chrono::seconds(1));
      wait = std::min(wait * 2, 300);
    }
    if (g_signalled) return 0;
  }
  for (;;) {
    std::unique_ptr<p2p::Node> node;
    try {
      node.reset(new p2p::Node(cfg));
    } catch (const std::exception& e) {
      std::cerr << "config error: " << e.what() << "\n";
      return 2;
    }
    if (caps) { std::cout << node->capabilities().dump(2) << "\n"; return 0; }
    // load_model/unload_model run on their own thread, so a long pull never stops the heartbeats (NODE-SPEC 3.2).
    node->start_model_worker();
    g_node = node.get();
    // Re-selection (auto mode): every 15 minutes re-run discovery; when a clearly better open gateway exists, or the
    // current one left the verified list, stop cleanly (running jobs are answered "unavailable") and join the better one.
    // A failed discovery never switches.
    std::atomic<bool> done{false}, switched{false};
    p2p::Config next;
    std::thread watcher;
    if (autod) {
      watcher = std::thread([&] {
        int64_t last = (int64_t)std::time(nullptr);
        while (!done && !g_signalled) {
          std::this_thread::sleep_for(std::chrono::milliseconds(200));
          if ((int64_t)std::time(nullptr) - last < RESELECT_EVERY_S) continue;
          last = (int64_t)std::time(nullptr);
          p2p::Config c;
          std::string gid, err;
          double ms = 0;
          bool changed = false;
          err = p2p::resolve_auto(cfg, last, fetch, c, gid, ms, current, &changed);
          if (!err.empty() || !changed || done || g_signalled) continue;
          p2p::log_printf("discovery auto: switching to gateway %s (%d ms)", gid.c_str(), (int)ms);
          next = c;
          current = gid;
          switched = true;
          node->stop();
          return;
        }
      });
    }
    int code = node->run(once);
    done = true;
    if (watcher.joinable()) watcher.join();
    if (!node->drained()) {
      // A job is still blocked inside an Ollama call: joining its thread could take minutes, so exit now
      // (NODE-SPEC 11 step 3). _Exit skips destructors, so flush the output streams first.
      std::cout.flush();
      std::cerr.flush();
      std::fflush(nullptr);
      std::_Exit(code);
    }
    node->wait_jobs();
    g_node = nullptr;
    if (switched && !g_signalled) { cfg = next; continue; }
    return code;
  }
}
