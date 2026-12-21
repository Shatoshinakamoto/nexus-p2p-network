// Package gateway — diag_benchmark.go
//
// Purpose: produce the local node's REAL, measured bandwidth spec for the
// public opt-in diagnostics/benchmarks feed (GET /v1/p2p/diagnostics/public),
// replacing the previously hard-coded fantasy "sample peer" (VramBwGBs: 800)
// whose predicted throughput was published as if measured. This is the P09
// "Diag-Benchmarks-Public / Zero-Central-Diag-Scrape" truth fix: a published
// benchmark must describe THIS machine and must never fabricate hardware it
// does not have.
//
// Inputs / outputs / trust boundary: no external input. Reads the local host's
// own memory (an in-process streaming micro-benchmark) and, on Linux, the
// kernel-exported /proc/meminfo. The result is published to untrusted peers
// over the diagnostics endpoint, so every field carries an explicit
// measured/absent flag — a consumer can tell a measurement from an unknown,
// and we never emit a guessed number dressed up as a measurement.
//
// Security controls:
//   - No fabrication of hardware (CWE-1390 trust/authenticity of published data;
//     ties to the audit's "evidence-before-done" / honesty requirement). VRAM and
//     NVMe are reported as absent/unmeasured unless a real probe fills them, so
//     the feed never claims a GPU or an NVMe bandwidth the node cannot back up.
//   - Bounded work (CWE-400 resource exhaustion): the micro-benchmark is capped
//     by buffer size, iteration count and a wall-clock budget, and it runs AT
//     MOST ONCE per process (sync.Once cache); the public handler only ever reads
//     the cached result, so a flood of diagnostics GETs cannot trigger repeated
//     benchmarking.
//   - Bounded, shell-free file read (CWE-78 / CWE-400): /proc/meminfo is read
//     with io.LimitReader; no command is executed and no path is taken from input.
//   - No secrets, paths or PII in the output (CWE-200 / CWE-532): only numeric
//     hardware figures and boolean flags are published.
//
// Dependencies: Go standard library only (os, bufio, io, runtime, strconv,
// strings, sync, time). No new third-party dependency is introduced — the same
// minimal-dependency posture as bandwidth_peer_ranker.go, whose
// PeerBandwidthSpec / PredictPeerMoETokPerSec this file feeds.
package gateway

import (
	"bufio"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Bounds for the local memory-bandwidth micro-benchmark. These keep the probe
// cheap and strictly terminating (CWE-400): a few MiB moved for a short budget
// is enough to estimate effective streaming bandwidth without stalling startup.
const (
	// benchBufBytes is the size of each of the two streaming buffers. 8 MiB is
	// large enough to spill the L2/L3 cache on typical servers (so the figure
	// reflects memory, not cache, bandwidth) yet small enough to allocate safely.
	benchBufBytes = 8 << 20 // 8 MiB
	// benchMaxIters caps the copy loop so the probe terminates even on a very
	// fast machine where the time budget would otherwise allow huge iteration
	// counts (defence-in-depth against an unbounded loop, CWE-835).
	benchMaxIters = 4096
	// benchBudget bounds the wall-clock time the probe may spend.
	benchBudget = 150 * time.Millisecond
	// bytesPerGB is 1e9 (decimal GB), matching how memory bandwidth is quoted
	// (GB/s) in bandwidth_peer_ranker.go and vendor datasheets.
	bytesPerGB = 1_000_000_000.0
	// meminfoReadCap bounds the /proc/meminfo read (CWE-400). The file is a few
	// KiB in practice; 64 KiB is a generous ceiling.
	meminfoReadCap = 64 << 10
	// kibPerGB converts /proc/meminfo's kB figure to GB (binary GiB is what the
	// kernel reports as "kB"; we report GB using 1024^2 kB per GiB then treat it
	// as GB for the coarse spec — the exact unit is documented on the field).
	kibPerGB = 1024.0 * 1024.0
)

// MeasuredPeerSpec is the local node's bandwidth spec with provenance flags.
// Every numeric field in Spec is either a real measurement (its *Measured flag
// true) or a safe absent value (the flag false); nothing here is fabricated.
type MeasuredPeerSpec struct {
	Spec            PeerBandwidthSpec // the spec fed to PredictPeerMoETokPerSec
	RAMSizeMeasured bool              // RamGB came from the OS (Linux /proc/meminfo)
	RAMBwMeasured   bool              // RamBwGBs came from the in-process micro-benchmark
	VRAMPresent     bool              // a real GPU probe filled VramGB/VramBwGBs (false => none)
	NVMeMeasured    bool              // NvmeBwGBs came from a real disk probe (false => not probed)
	Basis           string            // human-readable description of what was measured
	MeasuredAtUnix  int64             // when the measurement was taken (unix seconds)
}

// measureMemBandwidthGBs estimates effective memory streaming bandwidth in GB/s
// by repeatedly copying one buffer into another and timing it.
//
// Returns the measured GB/s, or 0 if the probe could not run (it never fails
// loudly — a zero result is reported as "unmeasured" by the caller, never as a
// fabricated figure).
//
// Security: strictly bounded by benchBufBytes, benchMaxIters and benchBudget
// (CWE-400/CWE-835). The running XOR sink prevents the compiler from eliding the
// copy, so the figure reflects real work. No input, no I/O, no allocation beyond
// the two fixed buffers.
func measureMemBandwidthGBs() float64 {
	src := make([]byte, benchBufBytes)
	dst := make([]byte, benchBufBytes)
	// Touch the source so the pages are faulted in before timing (otherwise the
	// first copy would also pay page-fault cost and understate bandwidth).
	for i := range src {
		src[i] = byte(i)
	}
	var sink byte
	start := time.Now()
	var moved int64
	for iter := 0; iter < benchMaxIters; iter++ {
		copy(dst, src)
		// Read one byte back into a sink the compiler cannot prove is unused, so
		// the copy is not optimised away.
		sink ^= dst[iter&(benchBufBytes-1)]
		moved += int64(benchBufBytes)
		if time.Since(start) >= benchBudget {
			break
		}
	}
	elapsed := time.Since(start).Seconds()
	// Keep the sink observable (a no-op branch) so it is genuinely live.
	if sink == 0xFF && moved < 0 {
		return 0
	}
	if elapsed <= 0 || moved <= 0 {
		return 0
	}
	// copy() moves benchBufBytes read + benchBufBytes written per iteration; we
	// count the moved bytes once (the conservative, lower bandwidth figure).
	return float64(moved) / elapsed / bytesPerGB
}

// readLinuxMemTotalGB reads total physical RAM from /proc/meminfo on Linux.
//
// Returns (gb, true) when MemTotal was parsed, or (0, false) on any other OS or
// on any read/parse problem (fail-closed: an unknown RAM size is reported as
// unmeasured, never guessed).
//
// Security: Linux-only; opens a fixed kernel path (no input-derived path,
// CWE-22/CWE-78 n/a) and reads at most meminfoReadCap bytes (CWE-400).
func readLinuxMemTotalGB() (float64, bool) {
	if runtime.GOOS != "linux" {
		return 0, false
	}
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0, false
	}
	defer f.Close()
	sc := bufio.NewScanner(io.LimitReader(f, meminfoReadCap))
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "MemTotal:") {
			continue
		}
		fields := strings.Fields(line) // ["MemTotal:", "<kB>", "kB"]
		if len(fields) < 2 {
			return 0, false
		}
		kb, err := strconv.ParseFloat(fields[1], 64)
		if err != nil || kb <= 0 {
			return 0, false
		}
		return kb / kibPerGB, true
	}
	return 0, false
}

// measureLocalPeerSpec performs the real measurements (RAM bandwidth + size).
// It is the uncached worker; callers use localMeasuredPeerSpec for the cached,
// at-most-once result.
//
// VRAM and NVMe are intentionally left absent/unmeasured: this gateway does not
// ship a GPU or disk bandwidth probe, and fabricating those numbers is exactly
// the defect this file fixes. A future real probe can populate them and set the
// corresponding flags.
func measureLocalPeerSpec() MeasuredPeerSpec {
	ms := MeasuredPeerSpec{MeasuredAtUnix: time.Now().Unix()}
	bw := measureMemBandwidthGBs()
	if bw > 0 {
		ms.Spec.RamBwGBs = bw
		ms.RAMBwMeasured = true
	}
	if gb, ok := readLinuxMemTotalGB(); ok {
		ms.Spec.RamGB = gb
		ms.RAMSizeMeasured = true
	}
	// VRAM / NVMe: not probed here -> left at the zero value, flags false. No
	// fabrication (the whole point of the fix).
	ms.Basis = describeBasis(ms)
	return ms
}

// describeBasis returns a short, honest sentence naming exactly what was and was
// not measured, so the published feed is self-describing (CWE-1390 authenticity).
func describeBasis(ms MeasuredPeerSpec) string {
	parts := make([]string, 0, 4)
	if ms.RAMBwMeasured {
		parts = append(parts, "ram_bandwidth=measured(in-process memcpy)")
	} else {
		parts = append(parts, "ram_bandwidth=unmeasured")
	}
	if ms.RAMSizeMeasured {
		parts = append(parts, "ram_size=measured(/proc/meminfo)")
	} else {
		parts = append(parts, "ram_size=unmeasured")
	}
	parts = append(parts, "vram=absent(no gpu probe)")
	parts = append(parts, "nvme=unmeasured(no disk probe)")
	return strings.Join(parts, "; ")
}

var (
	localSpecOnce sync.Once
	localSpecVal  MeasuredPeerSpec
)

// localMeasuredPeerSpec returns the process-cached measured spec, running the
// micro-benchmark at most once (sync.Once) regardless of how many diagnostics
// requests arrive. peerID (the node's public subject id) is stamped on every
// returned copy without re-running the probe.
//
// Security: the at-most-once guarantee is the DoS control (CWE-400) — a public
// GET handler must never be able to trigger repeated benchmarking.
func localMeasuredPeerSpec(peerID string) MeasuredPeerSpec {
	localSpecOnce.Do(func() {
		localSpecVal = measureLocalPeerSpec()
	})
	out := localSpecVal
	out.Spec.PeerID = peerID
	return out
}

// predictFromMeasured computes the 3-tier Colibri MoE tok/s estimate from a
// MEASURED spec, handling a GPU-less node honestly.
//
// PredictPeerMoETokPerSec floors a zero VramBwGBs at 1 GB/s, which would make a
// CPU-only node look absurdly slow (as if a 1 GB/s "VRAM" served the hot tier).
// On a node with no GPU the hot tier is simply served from RAM, so we feed the
// hot bytes at the measured RAM bandwidth. This keeps the published prediction
// physically honest instead of applying a fictitious VRAM floor.
func predictFromMeasured(ms MeasuredPeerSpec, hotGB, warmGB, coldGB float64) float64 {
	p := ms.Spec
	if !ms.VRAMPresent {
		// No GPU: the hot tier lives in RAM. Fold it into the RAM term by giving
		// the predictor a VRAM bandwidth equal to the measured RAM bandwidth.
		p.VramBwGBs = p.RamBwGBs
	}
	return PredictPeerMoETokPerSec(p, hotGB, warmGB, coldGB)
}
