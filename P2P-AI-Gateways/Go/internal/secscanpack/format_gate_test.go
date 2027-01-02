package secscanpack

import (
	"errors"
	"testing"
)

func TestCheckModelFormatAllowList(t *testing.T) {
	for _, okName := range []string{
		"models/qwen2.5-3b.gguf",
		"weights/model.safetensors",
		"packs/llama.nexus",
		"adapters/lora.nxu",
		"index/store.nxdb",
	} {
		if _, err := CheckModelFormatAllowList(okName); err != nil {
			t.Errorf("expected allowed %q, got %v", okName, err)
		}
	}
	for _, badName := range []string{
		"model.pt",
		"pytorch_model.bin",
		"weights.pkl",
		"checkpoint.ckpt",
		"../secret.gguf",
		"unknown.onnx",
	} {
		if _, err := CheckModelFormatAllowList(badName); !errors.Is(err, ErrUnsafeModelFormat) {
			t.Errorf("expected ErrUnsafeModelFormat for %q, got %v", badName, err)
		}
	}
}
