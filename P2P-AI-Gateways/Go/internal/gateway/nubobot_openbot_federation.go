package gateway

import "errors"

// ColibriExpertAdvert lets volunteer peers advertise Hot-GPU / Warm-RAM / Cold-NVMe
// expert residency and NorthPole batch-amortization capacity.
type ColibriExpertAdvert struct {
	PeerID          string
	HotGpuExperts   int
	WarmRamExperts  int
	ColdNvmeExperts int
	MaxBatchUsers   int
}

// ScoreNorthPoleLocality ranks peers higher when hot experts stay load-once in VRAM
// and batch concurrency amortizes memory-bandwidth traffic.
func ScoreNorthPoleLocality(ad ColibriExpertAdvert) int {
	if ad.MaxBatchUsers < 1 {
		ad.MaxBatchUsers = 1
	}
	return ad.HotGpuExperts*100 + ad.WarmRamExperts*20 + ad.ColdNvmeExperts*2 + ad.MaxBatchUsers*15
}

// NuboBotWorkstationSpec defines an isolated per-bot virtual workstation hosted on an opted-in peer.
type NuboBotWorkstationSpec struct {
	BotID     string
	ModelTier string // "fast" | "advanced" | "expert"
	Sandboxed bool
}

func ValidateNuboBotHost(spec NuboBotWorkstationSpec, uacl *UACLPolicy) error {
	if uacl == nil {
		return errors.New("missing UACL policy")
	}
	if spec.ModelTier != "fast" && spec.ModelTier != "advanced" && spec.ModelTier != "expert" {
		return errors.New("invalid NuboBot model tier")
	}
	if spec.Sandboxed && !uacl.IsAllowed(UaclSandboxExec) {
		return errors.New("sandboxed NuboBot requires UACL sandbox_exec")
	}
	if !spec.Sandboxed && !uacl.IsAllowed(UaclOutOfSandboxProcessExec) {
		return errors.New("out-of-sandbox NuboBot requires explicit UACL out_of_sandbox_process_exec")
	}
	return nil
}
