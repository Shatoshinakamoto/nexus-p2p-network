package compneg

import (
	"bytes"
	"compress/gzip"
	"errors"
	"math"
	"strings"
	"testing"
)

func gzipBytes(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(data); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

func TestIntersectPreferenceAndUnknownRemote(t *testing.T) {
	common, err := Intersect(
		[]Codec{CodecIdentity, CodecGzip, CodecZstd},
		[]Codec{Codec("FUTURE-9"), CodecGzip, CodecLZ4, CodecZstd},
		nil,
	)
	if err != nil {
		t.Fatalf("Intersect failed: %v", err)
	}
	want := []Codec{CodecZstd, CodecGzip}
	if len(common) != len(want) || common[0] != want[0] || common[1] != want[1] {
		t.Fatalf("got %v, want %v", common, want)
	}

	// Custom preference order puts lz4 ahead of zstd.
	custom, err := Intersect(
		[]Codec{CodecZstd, CodecLZ4, CodecGzip},
		[]Codec{CodecZstd, CodecLZ4, CodecGzip},
		[]Codec{CodecLZ4, CodecZstd, CodecLZ4},
	)
	if err != nil {
		t.Fatalf("Intersect custom failed: %v", err)
	}
	if len(custom) != 2 || custom[0] != CodecLZ4 || custom[1] != CodecZstd {
		t.Fatalf("got %v, want [lz4 zstd]", custom)
	}
}

func TestNegotiateThresholdAndFallback(t *testing.T) {
	pol := DefaultPolicy()
	// Below 512 B stays identity.
	dec, err := Negotiate(Request{
		LocalCodecs:  []Codec{CodecZstd, CodecGzip, CodecIdentity},
		RemoteCodecs: []Codec{CodecZstd, CodecGzip, CodecIdentity},
		PayloadBytes: 511,
	}, pol)
	if err != nil {
		t.Fatalf("Negotiate <512B failed: %v", err)
	}
	if dec.Codec != CodecIdentity || dec.Reason != "below_size_threshold" {
		t.Fatalf("unexpected decision for 511B: %+v", dec)
	}

	// At exact 512 B negotiates best mutual codec.
	dec, err = Negotiate(Request{
		LocalCodecs:  []Codec{CodecZstd, CodecLZ4, CodecGzip, CodecIdentity},
		RemoteCodecs: []Codec{CodecLZ4, CodecGzip, CodecIdentity},
		PayloadBytes: 512,
	}, pol)
	if err != nil {
		t.Fatalf("Negotiate 512B failed: %v", err)
	}
	if dec.Codec != CodecLZ4 || dec.Reason != "negotiated" {
		t.Fatalf("unexpected decision for 512B: %+v", dec)
	}

	// Already compressed payload stays identity.
	dec, err = Negotiate(Request{
		LocalCodecs:       []Codec{CodecZstd, CodecIdentity},
		RemoteCodecs:      []Codec{CodecZstd, CodecIdentity},
		PayloadBytes:      4096,
		AlreadyCompressed: true,
	}, pol)
	if err != nil {
		t.Fatalf("Negotiate already-compressed failed: %v", err)
	}
	if dec.Codec != CodecIdentity || dec.Reason != "already_compressed" {
		t.Fatalf("unexpected decision for already-compressed: %+v", dec)
	}

	// Disjoint peer codecs fail closed.
	_, err = Negotiate(Request{
		LocalCodecs:  []Codec{CodecZstd},
		RemoteCodecs: []Codec{CodecLZ4},
		PayloadBytes: 1024,
	}, pol)
	if !errors.Is(err, ErrNoCommonCodec) {
		t.Fatalf("got %v, want ErrNoCommonCodec", err)
	}
}

func TestNegotiateValidationBounds(t *testing.T) {
	pol := DefaultPolicy()
	if _, err := Negotiate(Request{
		LocalCodecs:  []Codec{CodecGzip},
		RemoteCodecs: []Codec{CodecGzip},
		PayloadBytes: -1,
	}, pol); !errors.Is(err, ErrInvalidPayload) {
		t.Fatalf("negative payload: got %v", err)
	}
	if _, err := Negotiate(Request{
		LocalCodecs:  []Codec{CodecGzip},
		RemoteCodecs: []Codec{CodecGzip},
		PayloadBytes: pol.MaxPayloadBytes + 1,
	}, pol); !errors.Is(err, ErrInvalidPayload) {
		t.Fatalf("oversized payload: got %v", err)
	}
	tooMany := make([]Codec, MaxAdvertisedCodecs+1)
	for i := range tooMany {
		tooMany[i] = CodecGzip
	}
	if _, err := Negotiate(Request{
		LocalCodecs:  tooMany,
		RemoteCodecs: []Codec{CodecGzip},
		PayloadBytes: 1024,
	}, pol); !errors.Is(err, ErrInvalidCodecList) {
		t.Fatalf("too many codecs: got %v", err)
	}
	if _, err := Negotiate(Request{
		LocalCodecs:  []Codec{Codec("gzip\n")},
		RemoteCodecs: []Codec{CodecGzip},
		PayloadBytes: 1024,
	}, pol); !errors.Is(err, ErrInvalidCodecList) {
		t.Fatalf("control char codec: got %v", err)
	}
	badPol := DefaultPolicy()
	badPol.Preference = []Codec{Codec("unknown")}
	if _, err := Negotiate(Request{
		LocalCodecs:  []Codec{CodecGzip},
		RemoteCodecs: []Codec{CodecGzip},
		PayloadBytes: 1024,
	}, badPol); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("unknown policy preference: got %v", err)
	}
}

func TestBombGuardAndSafeGzipDecompress(t *testing.T) {
	guard := DefaultBombGuard()
	if err := guard.CheckDecompression(CodecZstd, 1000, 10000); err != nil {
		t.Fatalf("valid 10x rejected: %v", err)
	}
	if err := guard.CheckDecompression(CodecZstd, 100, 2500); !errors.Is(err, ErrDecompressionBomb) {
		t.Fatalf("25x ratio: got %v, want ErrDecompressionBomb", err)
	}
	if err := guard.CheckDecompression(CodecGzip, 0, 1); !errors.Is(err, ErrDecompressionBomb) {
		t.Fatalf("0->1 expansion: got %v", err)
	}
	if err := guard.CheckDecompression(CodecIdentity, 100, 101); !errors.Is(err, ErrDecompressionBomb) {
		t.Fatalf("identity mismatch: got %v", err)
	}
	badGuard := BombGuard{
		MaxCompressedBytes:   1024,
		MaxDecompressedBytes: 2048,
		MaxExpansionRatio:    math.NaN(),
	}
	if err := badGuard.CheckDecompression(CodecGzip, 10, 20); !errors.Is(err, ErrBombGuardConfig) {
		t.Fatalf("NaN ratio: got %v", err)
	}

	// Valid gzip round-trip under guard.
	plain := []byte("hello world hello world hello world hello world")
	gz := gzipBytes(t, plain)
	out, err := SafeGzipDecompress(gz, BombGuard{
		MaxCompressedBytes:   4096,
		MaxDecompressedBytes: 4096,
		MaxExpansionRatio:    10.0,
	})
	if err != nil {
		t.Fatalf("SafeGzipDecompress valid failed: %v", err)
	}
	if !bytes.Equal(out, plain) {
		t.Fatalf("round-trip mismatch")
	}

	// Crafted highly compressible gzip bomb must be rejected.
	bomb := gzipBytes(t, []byte(strings.Repeat("A", 128*1024)))
	if _, err := SafeGzipDecompress(bomb, BombGuard{
		MaxCompressedBytes:   16 * 1024,
		MaxDecompressedBytes: 256 * 1024,
		MaxExpansionRatio:    20.0,
	}); !errors.Is(err, ErrDecompressionBomb) {
		t.Fatalf("gzip bomb: got %v, want ErrDecompressionBomb", err)
	}

	// Corrupted stream returns ErrInvalidCompressedStream.
	if _, err := SafeGzipDecompress([]byte("not-gzip"), guard); !errors.Is(err, ErrInvalidCompressedStream) {
		t.Fatalf("corrupt stream: got %v", err)
	}
}
