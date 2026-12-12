package backupcrypt

import (
	"bytes"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func mk(t *testing.T) (dir string, big []byte) {
	t.Helper()
	dir = t.TempDir()
	big = make([]byte, 2*ChunkSize+123) // several chunks
	rand.Read(big)
	os.WriteFile(filepath.Join(dir, "gateway_data.tar.gz"), big, 0o600)
	os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(`{"a":1}`), 0o600)
	os.WriteFile(filepath.Join(dir, "SHA256SUMS"), nil, 0o600)
	return
}

func key() []byte { k := make([]byte, KeySize); rand.Read(k); return k }

func TestRoundTripAndTamper(t *testing.T) {
	dir, big := mk(t)
	os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte("x"), 0o600)
	k := key()
	var buf bytes.Buffer
	if err := Seal(&buf, dir, k, "k1"); err != nil {
		t.Fatal(err)
	}
	sealed := buf.Bytes()
	if bytes.Contains(sealed, big[:64]) {
		t.Fatal("plaintext visible")
	}
	if id, _ := KeyID(bytes.NewReader(sealed)); id != "k1" {
		t.Fatalf("key id %q", id)
	}
	out := filepath.Join(t.TempDir(), "o")
	if err := Open(bytes.NewReader(sealed), out, k); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(filepath.Join(out, "gateway_data.tar.gz"))
	if !bytes.Equal(got, big) {
		t.Fatal("content differs")
	}
	// Wrong key, flipped bytes (header, body, tail), truncation, appended data: all ErrOpen, no output dir left.
	bad := map[string][]byte{}
	bad["flip-header"] = append([]byte(nil), sealed...)
	bad["flip-header"][8] ^= 1
	bad["flip-body"] = append([]byte(nil), sealed...)
	bad["flip-body"][len(sealed)/2] ^= 1
	bad["flip-tail"] = append([]byte(nil), sealed...)
	bad["flip-tail"][len(sealed)-1] ^= 1
	bad["truncate"] = sealed[:len(sealed)-20]
	bad["append"] = append(append([]byte(nil), sealed...), 1, 2, 3)
	// Drop the first data chunk (reordering/dropping).
	hl := len(header("k1", ChunkSize))
	cl := 12 + 4 + ChunkSize + 16
	bad["drop-chunk"] = append(append([]byte(nil), sealed[:hl]...), sealed[hl+cl:]...)
	for name, b := range bad {
		o := filepath.Join(t.TempDir(), "o")
		if err := Open(bytes.NewReader(b), o, k); !errors.Is(err, ErrOpen) {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := os.Stat(o); err == nil {
			t.Errorf("%s: partial output left", name)
		}
	}
	o := filepath.Join(t.TempDir(), "o")
	if err := Open(bytes.NewReader(sealed), o, key()); !errors.Is(err, ErrOpen) {
		t.Fatalf("wrong key: %v", err)
	}
	if err := Open(bytes.NewReader(sealed), t.TempDir(), k); err == nil {
		t.Fatal("existing dest accepted")
	}
}

func TestNoncesDifferAndBadInputs(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "manifest.json"), []byte("{}"), 0o600)
	k := key()
	var a, b bytes.Buffer
	Seal(&a, dir, k, "k1")
	Seal(&b, dir, k, "k1")
	if bytes.Equal(a.Bytes(), b.Bytes()) {
		t.Fatal("deterministic output: nonce reuse")
	}
	if Seal(&a, dir, k[:16], "k1") == nil || Seal(&a, dir, k, "bad id!") == nil {
		t.Fatal("bad key or id accepted")
	}
	os.Symlink("/etc/passwd", filepath.Join(dir, "link"))
	if Seal(&a, dir, k, "k1") == nil {
		t.Fatal("symlink sealed")
	}
}
