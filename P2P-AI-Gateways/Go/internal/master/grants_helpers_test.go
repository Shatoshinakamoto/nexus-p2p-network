package master

import (
	"strings"
	"testing"
)

func TestParseGrantKeysAndStrangerOrigin(t *testing.T) {
	k1 := strings.Repeat("11", 32)
	k2 := strings.Repeat("22", 32)
	keys, err := ParseGrantKeys(k1 + ", " + strings.ToUpper(k2))
	if err != nil || len(keys) != 2 {
		t.Fatalf("expected 2 keys, got %d err=%v", len(keys), err)
	}
	for _, bad := range []string{"", "zz", k1 + "," + k1, k1 + "," + k2 + "," + strings.Repeat("33", 32)} {
		if _, err := ParseGrantKeys(bad); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
	if !StrangerOrigin("public", "public", "master") ||
		!StrangerOrigin("master", "public", "master") ||
		StrangerOrigin("", "public", "master") {
		t.Fatal("StrangerOrigin mismatch")
	}
}
