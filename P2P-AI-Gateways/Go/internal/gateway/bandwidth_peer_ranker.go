package gateway

// PeerBandwidthSpec advertises effective memory bandwidth (GB/s), not just raw RAM/VRAM GB.
type PeerBandwidthSpec struct {
	PeerID      string
	VramGB      float64
	VramBwGBs   float64
	RamGB       float64
	RamBwGBs    float64
	NvmeBwGBs   float64
}

// PredictPeerMoETokPerSec estimates 3-tier Colibri MoE decode speed (tok/s) from bandwidth.
func PredictPeerMoETokPerSec(p PeerBandwidthSpec, hotGB, warmGB, coldGB float64) float64 {
	if p.VramBwGBs <= 0 {
		p.VramBwGBs = 1
	}
	if p.RamBwGBs <= 0 {
		p.RamBwGBs = 1
	}
	if p.NvmeBwGBs <= 0 {
		p.NvmeBwGBs = 0.5
	}
	t := (hotGB / p.VramBwGBs) + (warmGB / p.RamBwGBs) + (coldGB / p.NvmeBwGBs)
	if t <= 0 {
		return 0
	}
	return 1.0 / t
}
