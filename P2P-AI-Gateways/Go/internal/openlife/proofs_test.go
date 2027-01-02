package openlife

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestRecomputeEffectiveGrantNarrowing(t *testing.T) {
	eff := RecomputeEffectiveGrant(RecomputeGrantRequest{
		WorkerCeiling: []string{"fs.read", "fs.meta", "fs.write", "net.http"},
		EEChain: [][]string{
			{"fs.read", "fs.meta", "fs.write"},
			{"fs.read", "fs.meta", "net.http"},
		},
		RunBindings: []string{"fs.read"},
		Requested:   []string{"fs.read", "fs.meta", "fs.write", "net.http", "proc.exec"},
	})
	if len(eff.Granted) != 1 || eff.Granted[0] != "fs.read" {
		t.Fatalf("expected [fs.read], got %v", eff.Granted)
	}
	if len(eff.Refusals) != 4 {
		t.Fatalf("expected 4 refusals, got %+v", eff.Refusals)
	}
	if eff.Refusals[0].NarrowedAtLayer != "run_bindings" || eff.Refusals[3].NarrowedAtLayer != "worker_ceiling" {
		t.Fatalf("unexpected refusal layers: %+v", eff.Refusals)
	}
}

func TestProofInlineBlobAndTamperDetection(t *testing.T) {
	root := t.TempDir()
	small := []byte("small-inline-proof")
	envSmall, err := WriteProof(root, small)
	if err != nil || envSmall.Mode != "inline" {
		t.Fatalf("inline failed: %+v %v", envSmall, err)
	}
	gotSmall, err := ReadAndVerifyProof(root, envSmall)
	if err != nil || !bytes.Equal(gotSmall, small) {
		t.Fatalf("inline verify failed: %v", err)
	}

	large := bytes.Repeat([]byte("A"), MaxInlineProofBytes+128)
	envLarge, err := WriteProof(root, large)
	if err != nil || envLarge.Mode != "blob_ref" {
		t.Fatalf("blob failed: %+v %v", envLarge, err)
	}
	gotLarge, err := ReadAndVerifyProof(root, envLarge)
	if err != nil || !bytes.Equal(gotLarge, large) {
		t.Fatalf("blob verify failed: %v", err)
	}

	// Tamper blob byte and confirm fail-closed verification.
	p := filepath.Join(root, envLarge.SHA256)
	raw, _ := os.ReadFile(p)
	raw[0] = 'B'
	_ = os.WriteFile(p, raw, 0o600)
	if _, err := ReadAndVerifyProof(root, envLarge); err == nil {
		t.Fatal("expected tamper error")
	}

	ce, err := NewCaptureErrorRecord(99, "bad json")
	if err != nil || ce.BlocksQueue || ce.EmitsSuccessMark || ce.Kind != "memory.capture.error" {
		t.Fatalf("unexpected capture error: %+v %v", ce, err)
	}
}
