package teleport

// scanfile_test.go -- ScanFile finds a secret by name and by content and never returns the content (CWE-532).

import (
	"fmt"
	"strings"
	"testing"
)

func TestScanFile(t *testing.T) {
	if f := ScanFile("js/app.js", []byte("let a = 1")); len(f) != 0 {
		t.Errorf("a clean file was stopped: %v", f)
	}
	if f := ScanFile("keys/id_ed25519", nil); len(f) != 1 || !f[0].Name {
		t.Errorf("name: %v", f)
	}
	key := "-----BEGIN " + "PRIVATE KEY-----\n" + strings.Repeat("QUJD", 20)
	if f := ScanFile("a.txt", []byte("\n"+key)); len(f) != 1 || f[0].Line != 2 || strings.Contains(fmt.Sprint(f), "QUJD") {
		t.Errorf("content: %v", f)
	}
}
