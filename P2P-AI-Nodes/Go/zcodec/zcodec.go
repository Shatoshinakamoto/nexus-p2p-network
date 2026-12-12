// Package zcodec is the bounded gzip/zstd codec shared by the Go node and the Go gateway (PRC-G-12).
//
// Purpose: one place for "compress this" and "decompress this, but never past a cap", so the node and the
// gateway cannot drift apart. zstd is opt-in and negotiated per peer by the callers (node caps
// "compression", gateway accept_compression); gzip stays the always-available default.
// Inputs/outputs: raw bytes in, compressed bytes out (and back). Compressed input is UNTRUSTED (a peer sent it).
// Security controls: CWE-409 (decompression bomb: hard output cap, decoder memory and window caps),
// CWE-400 (single-threaded decoder, no unbounded buffers), CWE-20 (closed allow-list of algorithm names),
// NIST SC-5, SI-10; ASVS V12.1. Hash checks of the decoded bytes stay with the callers (CWE-345).
// Dependencies: github.com/klauspost/compress v1.20.5 (zstd; pure Go, no cgo, well maintained; checked against
// OSV 2026-12-12: no open advisory for 1.20.5, the two earlier ones are fixed in 1.20.2 and 1.18.7).
// lz4 is deliberately not offered: it would add a second dependency for a small gain (docs/features/compression.md).
package zcodec

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"sync"

	"github.com/klauspost/compress/zstd"
)

// Algorithm names on the wire (closed allow-list).
const (
	Gzip = "gzip"
	Zstd = "zstd"
)

// ErrCodec is the only error callers see (no internals, CWE-209).
var ErrCodec = errors.New("compression error")

// maxWindow caps the zstd back-reference window a frame may ask the decoder to hold (CWE-409): 8 MiB.
const maxWindow = 8 << 20

// Known reports whether name is an algorithm this package implements.
func Known(name string) bool { return name == Gzip || name == Zstd }

// Offered lists the algorithms to advertise: gzip always, zstd only when enabled.
func Offered(zstdOn bool) []string {
	if zstdOn {
		return []string{Gzip, Zstd}
	}
	return []string{Gzip}
}

// Has reports whether list (a decoded JSON array of strings) names alg.
func Has(list any, alg string) bool {
	items, _ := list.([]any)
	for _, v := range items {
		if s, _ := v.(string); s == alg {
			return true
		}
	}
	if ss, ok := list.([]string); ok {
		for _, s := range ss {
			if s == alg {
				return true
			}
		}
	}
	return false
}

var encPool = sync.Pool{New: func() any {
	// SECURITY: a bounded encoder window (CWE-400); level "default" is a speed/ratio balance.
	e, _ := zstd.NewWriter(nil, zstd.WithEncoderConcurrency(1), zstd.WithWindowSize(1<<20), zstd.WithEncoderLevel(zstd.SpeedDefault))
	return e
}}

// Compress encodes data with alg ("gzip" or "zstd"). An unknown alg is an error (fail closed).
func Compress(alg string, data []byte) ([]byte, error) {
	switch alg {
	case Gzip:
		var buf bytes.Buffer
		w := gzip.NewWriter(&buf)
		if _, err := w.Write(data); err != nil {
			return nil, ErrCodec
		}
		if err := w.Close(); err != nil {
			return nil, ErrCodec
		}
		return buf.Bytes(), nil
	case Zstd:
		e := encPool.Get().(*zstd.Encoder)
		defer encPool.Put(e)
		return e.EncodeAll(data, nil), nil
	}
	return nil, ErrCodec
}

// Decompress decodes data with alg and refuses to produce more than limit bytes.
//
// Security: the decoder reads through a LimitReader at limit+1, so a bomb costs at most limit+1 bytes of output
// (CWE-409); zstd additionally has a memory cap and a window cap, and one decoding goroutine. Any failure, an
// over-limit result or an unknown alg returns ErrCodec.
func Decompress(alg string, data []byte, limit int) ([]byte, error) {
	if limit < 0 {
		return nil, ErrCodec
	}
	var r io.Reader
	switch alg {
	case Gzip:
		zr, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, ErrCodec
		}
		defer zr.Close()
		r = zr
	case Zstd:
		d, err := zstd.NewReader(bytes.NewReader(data), zstd.WithDecoderConcurrency(1),
			zstd.WithDecoderMaxWindow(maxWindow), zstd.WithDecoderMaxMemory(uint64(limit)+1<<20))
		if err != nil {
			return nil, ErrCodec
		}
		defer d.Close()
		r = d
	default:
		return nil, ErrCodec
	}
	out, err := io.ReadAll(io.LimitReader(r, int64(limit)+1))
	if err != nil || len(out) > limit {
		return nil, ErrCodec
	}
	return out, nil
}
