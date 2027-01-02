package stagegate

import (
	"errors"
	"testing"
)

func TestRefusedStageIsNeverContacted(t *testing.T) {
	calls := 0
	fn := func() error {
		calls++
		return nil
	}
	for _, bad := range []StagePolicy{
		{StageKind: "draft", LicenceOK: false, TrustOK: true},
		{StageKind: "embed", LicenceOK: true, TrustOK: false},
		{StageKind: "draft", LicenceOK: false, TrustOK: false},
	} {
		contacted, err := DispatchIfAllowed(bad, fn)
		if contacted || !errors.Is(err, ErrStageRefused) {
			t.Fatalf("expected refusal with zero contact for %+v, got contacted=%v err=%v", bad, contacted, err)
		}
	}
	if calls != 0 {
		t.Fatalf("refused stages must make 0 calls, made %d", calls)
	}
	contacted, err := DispatchIfAllowed(StagePolicy{StageKind: "draft", LicenceOK: true, TrustOK: true}, fn)
	if !contacted || err != nil || calls != 1 {
		t.Fatalf("allowed stage should contact once, got contacted=%v calls=%d err=%v", contacted, calls, err)
	}
}
