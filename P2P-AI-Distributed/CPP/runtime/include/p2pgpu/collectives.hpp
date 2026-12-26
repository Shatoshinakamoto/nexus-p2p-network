// collectives.hpp -- ring all-reduce, all-gather and reduce-scatter over Transport, to EVALUATE tensor parallelism.
//
// Purpose: splitting a model by layers (stage_protocol.hpp) sends one hidden vector per hop and token. Tensor
//   parallelism splits every matrix instead and needs collective operations in every layer. This file implements the
//   collectives correctly enough to measure them on a real link (p2p_stage_bench --mode collectives) and to test them;
//   docs/features/tensor-parallel-evaluation.md holds the result and the decision. Nothing in the serving path uses it.
// Algorithm: bandwidth-optimal ring (Patarasu & Yuan 2009). N ranks, each sends only to rank+1 and receives only from
//   rank-1; all-reduce = reduce-scatter (N-1 steps) + all-gather (N-1 steps), 2(N-1)/N of the data per rank.
// Inputs / trust boundary: the two transports of a rank. EVALUATION ONLY: messages carry a length and sequence check,
//   but no signatures. Use mTLS transports outside a test (CWE-319, CWE-345).
// Security controls: CWE-20/CWE-130 (length and sequence of every message checked before use), CWE-400/CWE-770
//   (deadline and size cap), CWE-833 (send and receive run at the same time, so a full ring cannot deadlock).
// Dependencies: C++20 threads, tcp_channel.hpp (Transport).
#pragma once
#include <cstdint>
#include <cstring>
#include <thread>
#include <vector>
#include "result.hpp"
#include "tcp_channel.hpp"

namespace p2pgpu {

class RingComm {
 public:
  static constexpr size_t kMaxElements = 1u << 28;  // 1 GiB of floats
  // next/prev are connected transports to rank+1 and rank-1 (mod size); the caller keeps them alive.
  RingComm(uint32_t rank, uint32_t size, Transport* next, Transport* prev, int timeout_ms = 10000)
      : rank_(rank), size_(size), next_(next), prev_(prev), timeout_ms_(timeout_ms) {}

  // data becomes the element-wise sum over all ranks. Every rank must pass the same length.
  Status all_reduce(std::vector<float>& data) {
    if (auto s = reduce_scatter(data); !s.ok()) return s;
    return gather_chunks(data);
  }
  // After the call, chunk [begin(rank), end(rank)) of data holds the sum; the rest is scratch.
  Status reduce_scatter(std::vector<float>& data) {
    if (auto s = check(data.size()); !s.ok()) return s;
    for (uint32_t step = 0; step + 1 < size_; ++step) {
      const uint32_t out = (rank_ + size_ - step + size_ - 1) % size_, in = (out + size_ - 1) % size_;
      if (auto s = exchange(data, out, in, true); !s.ok()) return s;
    }
    return Ok();
  }
  // Each rank contributes chunk begin(rank)..end(rank) of data; afterwards data is complete on every rank.
  Status all_gather(std::vector<float>& data) {
    if (auto s = check(data.size()); !s.ok()) return s;
    return gather_chunks(data);
  }
  size_t begin(uint32_t r, size_t n) const { return n / size_ * r + std::min<size_t>(r, n % size_); }
  size_t end(uint32_t r, size_t n) const { return begin(r + 1, n); }

 private:
  Status check(size_t n) const {
    if (size_ < 2 || size_ > 64 || rank_ >= size_ || !next_ || !prev_ || n == 0 || n > kMaxElements)
      return Err(ErrorCode::InvalidArgument, "ring");
    return Ok();
  }
  Status gather_chunks(std::vector<float>& data) {
    for (uint32_t step = 0; step + 1 < size_; ++step) {
      const uint32_t out = (rank_ + size_ - step) % size_, in = (out + size_ - 1) % size_;
      if (auto s = exchange(data, out, in, false); !s.ok()) return s;
    }
    return Ok();
  }
  // Sends chunk `out` to the next rank while receiving chunk `in` from the previous one; adds or replaces.
  Status exchange(std::vector<float>& data, uint32_t out, uint32_t in, bool add) {
    const size_t n = data.size();
    const size_t ob = begin(out, n), on = end(out, n) - ob, ib = begin(in, n), cnt = end(in, n) - ib;
    const uint64_t seq = seq_++;
    std::vector<uint8_t> msg(16 + on * 4);
    const uint64_t len = on;
    std::memcpy(msg.data(), &seq, 8);
    std::memcpy(msg.data() + 8, &len, 8);
    if (on) std::memcpy(msg.data() + 16, data.data() + ob, on * 4);
    Status sent = Ok();
    // SECURITY: sending on its own thread: if every rank sent first and received later, chunks larger than the
    // socket buffers would block the whole ring until the deadline (CWE-833).
    std::thread tx([&] { sent = next_->send(msg.data(), msg.size(), timeout_ms_); });
    std::vector<uint8_t> got(16 + cnt * 4);
    size_t have = 0;
    Status rs = Ok();
    while (have < got.size()) {
      auto r = prev_->recv(got.data() + have, got.size() - have, timeout_ms_);
      if (!r.ok()) { rs = r.error(); break; }
      have += r.value();
    }
    tx.join();
    if (!rs.ok()) return rs;
    if (!sent.ok()) return sent;
    uint64_t pseq = 0, plen = 0;
    std::memcpy(&pseq, got.data(), 8);
    std::memcpy(&plen, got.data() + 8, 8);
    if (pseq != seq) return Err(ErrorCode::SequenceReplay, "ring step");
    if (plen != cnt) return Err(ErrorCode::InvalidArgument, "ring length");
    for (size_t i = 0; i < cnt; ++i) {
      float v;
      std::memcpy(&v, got.data() + 16 + i * 4, 4);
      data[ib + i] = add ? data[ib + i] + v : v;
    }
    return Ok();
  }
  uint32_t rank_, size_;
  Transport *next_, *prev_;
  int timeout_ms_;
  uint64_t seq_ = 0;
};

}  // namespace p2pgpu
