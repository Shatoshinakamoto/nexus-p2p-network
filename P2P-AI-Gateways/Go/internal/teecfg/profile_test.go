package teecfg

import (
	"errors"
	"testing"
)

func TestValidateProfileCatchesBounceBufferTrap(t *testing.T) {
	// Optimal B200 CC profile accepted.
	ok, err := ValidateProfile(Profile{
		Enabled: true, GPUClass: "b200-cc", AsyncStaging: true, CommandBatching: true, AttestationRequired: true,
	})
	if err != nil || !ok.Accepted || len(ok.Warnings) != 0 || !ok.RequiresHardwareVerify {
		t.Fatalf("expected optimal b200-cc accepted, got err=%v v=%+v", err, ok)
	}

	// Synchronous bounce-buffer trap rejected.
	trap, err := ValidateProfile(Profile{
		Enabled: true, GPUClass: "h100-cc", AsyncStaging: false, SyncBounceBuffers: true, AttestationRequired: true,
	})
	if err != nil || trap.Accepted || len(trap.Warnings) == 0 {
		t.Fatalf("expected bounce-buffer trap refused, got err=%v v=%+v", err, trap)
	}

	// Unknown GPU class or missing attestation rejected.
	if _, err := ValidateProfile(Profile{Enabled: true, GPUClass: "gtx-1060", AttestationRequired: true}); !errors.Is(err, ErrInvalidProfile) {
		t.Fatalf("expected ErrInvalidProfile for unknown gpu, got %v", err)
	}
	if _, err := ValidateProfile(Profile{Enabled: true, GPUClass: "h100-cc", AsyncStaging: true, AttestationRequired: false}); !errors.Is(err, ErrInvalidProfile) {
		t.Fatalf("expected ErrInvalidProfile without attestation, got %v", err)
	}
}
