package zcodec

import (
	"bytes"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	in := bytes.Repeat([]byte("hello nexus "), 500)
	for _, alg := range []string{Gzip, Zstd} {
		c, err := Compress(alg, in)
		if err != nil || len(c) >= len(in) {
			t.Fatalf("%s: compress err=%v len=%d", alg, err, len(c))
		}
		out, err := Decompress(alg, c, len(in))
		if err != nil || !bytes.Equal(out, in) {
			t.Fatalf("%s: round trip failed: %v", alg, err)
		}
	}
}

// A 64 MiB run of zeros compresses to a few KiB; decoding it with a 1 MiB cap must fail (CWE-409).
func TestBombRefused(t *testing.T) {
	bomb := make([]byte, 64<<20)
	for _, alg := range []string{Gzip, Zstd} {
		c, _ := Compress(alg, bomb)
		if len(c) > 1<<20 {
			t.Fatalf("%s: bomb not small: %d", alg, len(c))
		}
		if _, err := Decompress(alg, c, 1<<20); err == nil {
			t.Fatalf("%s: bomb accepted", alg)
		}
	}
}

func TestExactLimitAndOver(t *testing.T) {
	in := bytes.Repeat([]byte("a"), 1000)
	c, _ := Compress(Zstd, in)
	if _, err := Decompress(Zstd, c, 1000); err != nil {
		t.Fatal("exact limit refused")
	}
	if _, err := Decompress(Zstd, c, 999); err == nil {
		t.Fatal("over limit accepted")
	}
}

func TestGarbageAndUnknown(t *testing.T) {
	for _, alg := range []string{Gzip, Zstd} {
		if _, err := Decompress(alg, []byte("not compressed at all"), 1<<20); err == nil {
			t.Fatalf("%s: garbage accepted", alg)
		}
		if _, err := Decompress(alg, nil, 10); err == nil && alg == Gzip {
			t.Fatal("empty gzip accepted")
		}
	}
	if _, err := Compress("lz4", []byte("x")); err == nil {
		t.Fatal("unknown alg compressed")
	}
	if _, err := Decompress("lz4", []byte("x"), 10); err == nil {
		t.Fatal("unknown alg decompressed")
	}
	if _, err := Decompress(Zstd, []byte{0x28, 0xb5, 0x2f, 0xfd, 0xff, 0xff}, 10); err == nil {
		t.Fatal("truncated zstd accepted")
	}
}

func TestOfferedHas(t *testing.T) {
	if Has(Offered(false), Zstd) || !Has(Offered(true), Zstd) || !Has([]any{"gzip", "zstd"}, Zstd) || Has(nil, Zstd) {
		t.Fatal("offered/has")
	}
}
