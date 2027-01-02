package netbalance

import (
	"math"
	"testing"
)

func TestCheckMG1QueueWait(t *testing.T) {
	mm1, err := CheckMG1QueueWait(0.80, 4.0, 1.0)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if mm1.MeanWaitSec != 16.0 || mm1.MM1WaitSec != 16.0 || !mm1.Stable || !mm1.Saturated {
		t.Fatalf("unexpected mm1: %+v", mm1)
	}
	det, err := CheckMG1QueueWait(0.80, 4.0, 0.0)
	if err != nil || det.MeanWaitSec != 8.0 {
		t.Fatalf("unexpected det: %+v err=%v", det, err)
	}
	heavy, err := CheckMG1QueueWait(0.80, 4.0, 5.06)
	if err != nil || heavy.MeanWaitSec < 48.0 || heavy.MeanWaitSec > 49.0 {
		t.Fatalf("unexpected heavy-tail wait: %+v err=%v", heavy, err)
	}
	unstable, err := CheckMG1QueueWait(1.0, 4.0, 1.0)
	if err != nil || unstable.Stable || !unstable.Saturated || unstable.MeanWaitSec != -1 {
		t.Fatalf("unexpected unstable: %+v err=%v", unstable, err)
	}
	if _, err := CheckMG1QueueWait(-0.1, 4.0, 1.0); err == nil {
		t.Fatal("expected error for negative rho")
	}
	if _, err := CheckMG1QueueWait(math.NaN(), 4.0, 1.0); err == nil {
		t.Fatal("expected error for NaN rho")
	}
}

func TestShouldShipKVCacheAndRANSCostGate(t *testing.T) {
	r3060, err := ShouldShipKVCache(57344, 654, 1.0)
	if err != nil || !r3060.ShipWins || r3060.BreakevenGbps < 0.29 || r3060.BreakevenGbps > 0.31 {
		t.Fatalf("unexpected rtx3060 KV gate: %+v err=%v", r3060, err)
	}
	r4090, err := ShouldShipKVCache(57344, 9400, 1.0)
	if err != nil || r4090.ShipWins || r4090.BreakevenGbps < 4.2 {
		t.Fatalf("unexpected rtx4090 KV gate: %+v err=%v", r4090, err)
	}
	nvme, err := EvaluateRANSCostGate(1800, 450, 0.663)
	if err != nil || nvme.RANSWins || nvme.BreakevenBandwidthMBs < 150 || nvme.BreakevenBandwidthMBs > 155 {
		t.Fatalf("unexpected NVMe rANS gate: %+v err=%v", nvme, err)
	}
	slow, err := EvaluateRANSCostGate(100, 450, 0.663)
	if err != nil || !slow.RANSWins {
		t.Fatalf("expected slow disk to benefit from rANS: %+v err=%v", slow, err)
	}
	if _, err := EvaluateRANSCostGate(100, 450, 1.0); err == nil {
		t.Fatal("expected error for ratio=1")
	}
}
