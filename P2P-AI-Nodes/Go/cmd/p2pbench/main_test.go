package main

// main_test.go — tests for readAdvertKey (NBS-16): an owner-only Ed25519 PKCS#8 file (DER as nexus-bench writes it,
// or PEM) is read; a group-readable file, a link, a non-Ed25519 key and junk are refused. And for --stop-with-stdin.

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestReadAdvertKey(t *testing.T) {
	dir := t.TempDir()
	_, priv, _ := ed25519.GenerateKey(nil)
	der, _ := x509.MarshalPKCS8PrivateKey(priv)
	write := func(name string, b []byte, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, p := range []string{write("k.pk8", der, 0o600),
		write("k.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600)} {
		k, err := readAdvertKey(p)
		if err != nil || !k.Equal(priv) {
			t.Fatalf("%s: %v", p, err)
		}
	}
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecDER, _ := x509.MarshalPKCS8PrivateKey(ec)
	bad := []string{write("ec.pk8", ecDER, 0o600), write("junk", []byte("not a key"), 0o600),
		filepath.Join(dir, "missing")}
	if runtime.GOOS != "windows" {
		bad = append(bad, write("open.pk8", der, 0o644))
		link := filepath.Join(dir, "link.pk8")
		if err := os.Symlink(filepath.Join(dir, "k.pk8"), link); err == nil {
			bad = append(bad, link)
		}
	}
	for _, p := range bad {
		if _, err := readAdvertKey(p); err == nil {
			t.Fatalf("%s accepted", filepath.Base(p))
		}
	}
}

// --stop-with-stdin: the run ends when the program that holds the other end of the pipe closes it or ends itself.
func TestUntilClosed(t *testing.T) {
	r, w := io.Pipe()
	ctx, stop := untilClosed(context.Background(), r)
	defer stop()
	if _, err := w.Write([]byte("anything that is written means nothing\n")); err != nil || ctx.Err() != nil {
		t.Fatalf("write: %v, context: %v", err, ctx.Err())
	}
	w.Close()
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the context did not end with the pipe")
	}
}
