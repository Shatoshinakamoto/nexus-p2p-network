package main

// main_test.go — tests for readAdvertKey (NBS-16): an owner-only Ed25519 PKCS#8 file (DER as nexus-bench writes it,
// or PEM) is read; a group-readable file, a link, a non-Ed25519 key and junk are refused. For the loop
// that asks for work and what it says, and for --stop-with-stdin.

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/benchprov"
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

// A person who starts p2pbench must see that the gateway answers, once and not every few minutes, and every error.
func TestWorkSaysWhenItIsConnected(t *testing.T) {
	synctest.Test(t, func(t *testing.T) { // a clock of its own, so the pauses take no time
		idle, fail, done := benchprov.Outcome{Idle: true}, benchprov.Outcome{Err: errors.New("no gateway")}, benchprov.Outcome{Job: "j"}
		steps := []benchprov.Outcome{fail, idle, idle, done, idle, fail, idle, idle}
		ctx, stop := context.WithCancel(context.Background())
		defer stop()
		begin, asked, lines := time.Now(), []time.Duration{}, []string{}
		work(ctx, func(context.Context) benchprov.Outcome {
			asked = append(asked, time.Since(begin))
			if len(asked) == len(steps) {
				stop()
			}
			return steps[len(asked)-1]
		}, func(f string, a ...any) { lines = append(lines, fmt.Sprintf(f, a...)) })
		yes, no := "bench: connected; the gateway has no work for this computer now", "bench: no gateway"
		if want := []string{no, yes, yes, no, yes}; !slices.Equal(lines, want) {
			t.Errorf("lines %q, want %q", lines, want)
		}
		// 30 s, 60 s, 120 s; at once after a shard; then from the start again.
		if want := []time.Duration{0, 30, 90, 210, 210, 240, 300, 420}; !slices.EqualFunc(asked, want,
			func(a, b time.Duration) bool { return a == b*time.Second }) {
			t.Errorf("asked at %v, want %v seconds", asked, want)
		}
	})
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
