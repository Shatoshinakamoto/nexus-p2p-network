package umfs

import (
	"strings"
	"testing"
)

func TestValidateUMFSv1(t *testing.T) {
	h := strings.Repeat("a", 64)
	valid := Manifest{
		Schema:              SchemaV1,
		ModelID:             "gemma-3-12b-it",
		FileSHA256:          h,
		ChunkMerkleRoot:     h,
		Tail4KNonZero:       true,
		OutputNormCheckOK:   true,
		SerializationSafety: "tensors_only_no_pickle",
		LicenseSPDX:         "Apache-2.0",
		CommercialOK:        true,
		Modification: ModificationReceipt{
			Kind:                  "abliterated_heretic",
			RefusalRateBPS:        300,
			KLDivergenceMilli:     160,
			ToolVersion:           "heretic-1.4.0",
			SuperWeightsPreserved: true,
		},
	}
	if err := Validate(valid); err != nil {
		t.Fatalf("expected valid UMFS-v1 manifest, got %v", err)
	}
	badPickle := valid
	badPickle.SerializationSafety = "pickle"
	if err := Validate(badPickle); err == nil {
		t.Fatal("pickle format must be rejected")
	}
	badTail := valid
	badTail.Tail4KNonZero = false
	if err := Validate(badTail); err == nil {
		t.Fatal("zero-tail blob must be rejected")
	}
	badSuper := valid
	badSuper.Modification.SuperWeightsPreserved = false
	if err := Validate(badSuper); err == nil {
		t.Fatal("missing super_weights_preserved attestation must be rejected")
	}
}
