package gateway

import "testing"

func TestBandwidthPeerRankerPrefersBandwidthOverRawRAM(t *testing.T) {
	fast12 := PeerBandwidthSpec{PeerID: "rtx3060-12gb", VramGB: 12, VramBwGBs: 360, RamGB: 64, RamBwGBs: 80, NvmeBwGBs: 6.5}
	slow16 := PeerBandwidthSpec{PeerID: "narrow-16gb", VramGB: 16, VramBwGBs: 288, RamGB: 128, RamBwGBs: 38, NvmeBwGBs: 3.5}
	if PredictPeerMoETokPerSec(fast12, 3.5, 4.5, 0.05) <= PredictPeerMoETokPerSec(slow16, 3.5, 4.5, 0.05) {
		t.Fatalf("expected 12GB high-bandwidth peer to outrank 16GB narrow-bus slow-RAM peer")
	}
}
