package gateway

import (
	"runtime"
	"testing"
)

// measureMemBandwidthGBs must return a positive, finite figure and must be
// bounded (it returns quickly thanks to the time/iteration caps).
func TestMeasureMemBandwidthIsPositiveAndBounded(t *testing.T) {
	bw := measureMemBandwidthGBs()
	if bw <= 0 {
		t.Fatalf("expected positive measured bandwidth, got %v", bw)
	}
	// A sanity ceiling: no commodity machine streams > 10 TB/s; a figure above
	// this would signal the timing/accounting is wrong rather than a real probe.
	if bw > 10000 {
		t.Fatalf("implausible bandwidth %v GB/s suggests a measurement bug", bw)
	}
}

// On Linux the RAM size must be read from /proc/meminfo; elsewhere it must
// fail closed (0,false) rather than guess.
func TestReadLinuxMemTotal(t *testing.T) {
	gb, ok := readLinuxMemTotalGB()
	if runtime.GOOS == "linux" {
		if !ok || gb <= 0 {
			t.Fatalf("on linux expected a positive measured RAM size, got gb=%v ok=%v", gb, ok)
		}
	} else if ok {
		t.Fatalf("on %s RAM size must be reported unmeasured, got ok=true gb=%v", runtime.GOOS, gb)
	}
}

// measureLocalPeerSpec must measure what it can and FABRICATE NOTHING: VRAM and
// NVMe are absent/unmeasured, and their numeric fields stay zero.
func TestMeasureLocalPeerSpecFabricatesNothing(t *testing.T) {
	ms := measureLocalPeerSpec()
	if !ms.RAMBwMeasured || ms.Spec.RamBwGBs <= 0 {
		t.Fatalf("RAM bandwidth should be measured positive, got %+v", ms)
	}
	if ms.VRAMPresent {
		t.Fatalf("no GPU probe exists; VRAMPresent must be false, got true")
	}
	if ms.Spec.VramGB != 0 || ms.Spec.VramBwGBs != 0 {
		t.Fatalf("VRAM must not be fabricated, got VramGB=%v VramBwGBs=%v", ms.Spec.VramGB, ms.Spec.VramBwGBs)
	}
	if ms.NVMeMeasured || ms.Spec.NvmeBwGBs != 0 {
		t.Fatalf("NVMe must be unmeasured and zero, got measured=%v nvme=%v", ms.NVMeMeasured, ms.Spec.NvmeBwGBs)
	}
	if ms.Basis == "" {
		t.Fatalf("Basis must describe what was measured")
	}
	if runtime.GOOS == "linux" && (!ms.RAMSizeMeasured || ms.Spec.RamGB <= 0) {
		t.Fatalf("on linux RAM size should be measured positive, got %+v", ms)
	}
}

// localMeasuredPeerSpec must cache: two calls return the same measurement
// (same MeasuredAtUnix and RamBwGBs) with only PeerID stamped per call.
func TestLocalMeasuredPeerSpecIsCachedAndStampsPeerID(t *testing.T) {
	a := localMeasuredPeerSpec("peer-a")
	b := localMeasuredPeerSpec("peer-b")
	if a.MeasuredAtUnix != b.MeasuredAtUnix || a.Spec.RamBwGBs != b.Spec.RamBwGBs {
		t.Fatalf("expected one cached measurement, got a=%+v b=%+v", a, b)
	}
	if a.Spec.PeerID != "peer-a" || b.Spec.PeerID != "peer-b" {
		t.Fatalf("PeerID must be stamped per call, got %q and %q", a.Spec.PeerID, b.Spec.PeerID)
	}
}

// predictFromMeasured must NOT apply the predictor's 1 GB/s VRAM floor to a
// GPU-less node: with the hot tier served from RAM, the estimate must be
// strictly higher than what the raw predictor yields when VramBwGBs is left 0
// (and thus floored to 1 GB/s), given a realistic RAM bandwidth > 1 GB/s.
func TestPredictFromMeasuredAvoidsFakeVramFloor(t *testing.T) {
	ms := MeasuredPeerSpec{
		Spec:          PeerBandwidthSpec{RamGB: 64, RamBwGBs: 50, NvmeBwGBs: 0},
		RAMBwMeasured: true,
		VRAMPresent:   false,
	}
	honest := predictFromMeasured(ms, 12.0, 0.75, 0.05)
	flooredRaw := PredictPeerMoETokPerSec(ms.Spec, 12.0, 0.75, 0.05) // VramBwGBs 0 -> floored to 1
	if honest <= 0 {
		t.Fatalf("expected a positive honest prediction, got %v", honest)
	}
	if !(honest > flooredRaw) {
		t.Fatalf("honest RAM-served prediction (%v) should beat the 1 GB/s-floored raw (%v)", honest, flooredRaw)
	}
}

// When a GPU IS present, predictFromMeasured must use the real VRAM bandwidth,
// not override it, matching the raw predictor exactly.
func TestPredictFromMeasuredUsesRealVramWhenPresent(t *testing.T) {
	ms := MeasuredPeerSpec{
		Spec:          PeerBandwidthSpec{VramGB: 24, VramBwGBs: 900, RamGB: 64, RamBwGBs: 50, NvmeBwGBs: 6},
		RAMBwMeasured: true,
		VRAMPresent:   true,
	}
	got := predictFromMeasured(ms, 12.0, 0.75, 0.05)
	want := PredictPeerMoETokPerSec(ms.Spec, 12.0, 0.75, 0.05)
	if got != want {
		t.Fatalf("with a real GPU, prediction must equal the raw predictor: got %v want %v", got, want)
	}
}
