package sharestore

// list_test.go -- List and Size name only this store's own blocks, never another file in the folder (CWE-73).

import (
	"os"
	"path/filepath"
	"testing"
)

func TestListAndSize(t *testing.T) {
	d := t.TempDir()
	s, err := Open(d, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	b := []byte("block")
	c := CIDOf(CodecRaw, b)
	if err := s.Write(c, b); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, "holiday.jpg"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	l, err := s.List()
	if err != nil || len(l) != 1 || l[0].CID != c || l[0].Size != 5 {
		t.Fatalf("%v %v", l, err)
	}
	if n, ok := s.Size(c); !ok || n != 5 {
		t.Error("wrong size")
	}
	if _, ok := s.Size(CIDOf(CodecRaw, nil)); ok {
		t.Error("a block that is not held has a size")
	}
}
