// fair_scheduler.hpp -- who runs next when more sessions want a stage worker than it has slots.
//
// Purpose: two small pieces used by the stage worker.
//   * SessionScheduler decides which waiting session gets the next free slot, and which connection may wait at all.
//     Rule: only peers below their session cap are considered; the peer with the fewest running sessions goes first,
//     then the one served longest ago, then first come first served. One busy head therefore cannot starve another.
//   * TicketLock hands a shared executor to the session slots in arrival order, step by step. A std::mutex gives no
//     order: a slot that releases and re-takes it in a loop can keep the others out for a long time.
// Inputs / trust boundary: peer names come from verified client certificates (stage_worker.cpp), so a peer cannot
//   claim another's share. Session counts and times are this process's own.
// Security controls: CWE-770 (queue length, waiting time and per-peer share are bounded), CWE-400 (no starvation),
//   CWE-362 (TicketLock), NIST SP 800-53 SC-5 (resource availability). Not a compliance claim.
// Thread safety: SessionScheduler is not synchronized (the worker calls it under its own lock); TicketLock is a lock.
// Dependencies: C++20 standard library only.
#pragma once
#include <algorithm>
#include <condition_variable>
#include <cstdint>
#include <list>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

namespace p2pgpu {

// FIFO lock. Meets BasicLockable, so std::lock_guard works. SECURITY: waiting is strictly in ticket order, so every
// slot's step starts after at most (slots - 1) other steps (CWE-400).
class TicketLock {
 public:
  void lock() {
    std::unique_lock<std::mutex> lk(m_);
    const uint64_t mine = next_++;
    cv_.wait(lk, [&] { return serving_ == mine; });
  }
  void unlock() {
    { std::lock_guard<std::mutex> lk(m_); ++serving_; }
    cv_.notify_all();  // at most 16 slots wait, so waking all of them is cheap
  }
  // Threads that hold a ticket and still wait. Only the holder of the lock may rely on it: the count can grow while
  // the lock is held, but not shrink. For tests and measurements; it takes no part in who goes next.
  uint64_t waiting() const {
    std::lock_guard<std::mutex> lk(m_);
    return next_ > serving_ ? next_ - serving_ - 1 : 0;
  }
 private:
  mutable std::mutex m_;
  std::condition_variable cv_;
  uint64_t next_ = 0, serving_ = 0;  // 64-bit: cannot wrap in practice (CWE-190)
};

class SessionScheduler {
 public:
  struct Config {
    size_t max_waiting = 0;          // connections that may wait for a slot; 0 = none wait here
    uint32_t max_per_peer = 0;       // running sessions per peer; 0 = no cap
    int64_t max_wait_ms = 10000;     // a waiting connection older than this is dropped
  };
  enum class Admission { Queued, QueueFull, PeerShareFull };

  explicit SessionScheduler(Config c) : cfg_(c) {}

  // Adds a waiting session. `ticket` is the caller's handle, returned by next() or expire().
  // SECURITY: when more than one connection may wait, one peer holds at most half of the queue, so it cannot fill it
  // and lock others out (CWE-770). direct = a slot is free right now, so the queue bounds do not apply.
  Admission admit(uint64_t ticket, const std::string& peer, int64_t now_ms, bool direct = false) {
    if (!direct) {
      if (waiting_.size() >= cfg_.max_waiting) return Admission::QueueFull;
      const auto mine = static_cast<size_t>(std::count_if(waiting_.begin(), waiting_.end(), [&](const W& w) { return w.peer == peer; }));
      if (mine >= std::max<size_t>(1, cfg_.max_waiting / 2)) return Admission::PeerShareFull;
    }
    waiting_.push_back({ticket, peer, now_ms});
    return Admission::Queued;
  }

  // Takes the next session to run, or nullopt when nothing may run now. The caller must call finished(peer) after it.
  std::optional<uint64_t> next() {
    auto best = waiting_.end();
    for (auto it = waiting_.begin(); it != waiting_.end(); ++it) {
      const P& p = peers_[it->peer];
      if (cfg_.max_per_peer != 0 && p.active >= cfg_.max_per_peer) continue;
      if (best == waiting_.end()) { best = it; continue; }
      const P& b = peers_[best->peer];
      // Fewest running, then least recently started; the list order keeps first come first served for ties.
      if (p.active < b.active || (p.active == b.active && p.last_started < b.last_started)) best = it;
    }
    if (best == waiting_.end()) { prune(); return std::nullopt; }
    const uint64_t t = best->ticket;
    P& p = peers_[best->peer];
    ++p.active;
    p.last_started = ++clock_;
    waiting_.erase(best);
    prune();
    return t;
  }

  void finished(const std::string& peer) {
    auto it = peers_.find(peer);
    if (it != peers_.end() && it->second.active > 0) --it->second.active;
    prune();
  }

  // Removes and returns the tickets that waited longer than max_wait_ms.
  std::vector<uint64_t> expire(int64_t now_ms) {
    std::vector<uint64_t> out;
    for (auto it = waiting_.begin(); it != waiting_.end();) {
      if (now_ms - it->since_ms > cfg_.max_wait_ms) { out.push_back(it->ticket); it = waiting_.erase(it); }
      else ++it;
    }
    return out;
  }

  size_t waiting() const { return waiting_.size(); }
  uint32_t active(const std::string& peer) const {
    auto it = peers_.find(peer);
    return it == peers_.end() ? 0 : it->second.active;
  }

 private:
  struct W { uint64_t ticket; std::string peer; int64_t since_ms; };
  struct P { uint32_t active = 0; uint64_t last_started = 0; };
  // SECURITY: the history of idle peers is dropped once it grows, so many different certificates cannot grow it
  // without bound (CWE-770). Forgetting an idle peer only makes it count as "never served", i.e. first in line.
  void prune() {
    if (peers_.size() <= 1024) return;
    for (auto it = peers_.begin(); it != peers_.end();) it = it->second.active == 0 ? peers_.erase(it) : std::next(it);
  }
  Config cfg_;
  std::list<W> waiting_;
  std::map<std::string, P> peers_;
  uint64_t clock_ = 0;
};

}  // namespace p2pgpu
