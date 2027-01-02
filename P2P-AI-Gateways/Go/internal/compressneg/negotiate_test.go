package compressneg

import "testing"

func TestNegotiateOptInAndPreference(t *testing.T) {
	def := DefaultPolicy()
	if got := Negotiate(def, []string{"zstd", "lz4", "gzip"}, 4096, "application/json", nil); got != CodecGzip {
		t.Fatalf("default policy must select gzip only, got %q", got)
	}
	if got := Negotiate(def, []string{"zstd", "lz4"}, 4096, "application/json", nil); got != CodecNone {
		t.Fatalf("disabled zstd/lz4 must never be selected, got %q", got)
	}
	all := def
	all.AllowZstd = true
	all.AllowLZ4 = true
	if got := Negotiate(all, []string{"gzip", "lz4", "zstd"}, 4096, "text/plain", nil); got != CodecZstd {
		t.Fatalf("expected zstd preferred, got %q", got)
	}
	if got := Negotiate(all, []string{"gzip", "lz4"}, 4096, "text/plain", nil); got != CodecLZ4 {
		t.Fatalf("expected lz4 preferred over gzip, got %q", got)
	}
}

func TestNegotiateBoundsAndMIMEAndUnknowns(t *testing.T) {
	all := Policy{AllowGzip: true, AllowZstd: true, AllowLZ4: true, MinBytes: 1024}
	if got := Negotiate(all, []string{"zstd"}, 1023, "text/plain", nil); got != CodecNone {
		t.Fatalf("below MinBytes must return none, got %q", got)
	}
	if got := Negotiate(all, []string{"zstd"}, 10000, "image/png; charset=binary", nil); got != CodecNone {
		t.Fatalf("image/png must skip compression, got %q", got)
	}
	if got := Negotiate(all, []string{"video/mp4", "brotli", "../gzip", "deflate"}, 10000, "application/json", nil); got != CodecNone {
		t.Fatalf("unknown/injected codecs must fail closed, got %q", got)
	}
	// Oversized capability list truncates to MaxAdvertisedCodecs (8).
	many := []string{"a", "b", "c", "d", "e", "f", "g", "h", "zstd"}
	if adv := ParseAdvertised(many); len(adv) != 0 {
		t.Fatalf("codec past MaxAdvertisedCodecs must be ignored, got %v", adv)
	}
}

func TestHysteresisBackoffAndRecovery(t *testing.T) {
	p := Policy{AllowGzip: true, AllowZstd: true, MinBytes: 512}
	h := Hysteresis{Threshold: 0.95, BackoffTurns: 2}
	if got := Negotiate(p, []string{"zstd"}, 2048, "application/json", &h); got != CodecZstd {
		t.Fatalf("initial probe expected zstd, got %q", got)
	}
	// Poor compression ratio (98%) triggers 2 skipped turns.
	h.Observe(2048, 2007)
	for i := 0; i < 2; i++ {
		if got := Negotiate(p, []string{"zstd"}, 2048, "application/json", &h); got != CodecNone {
			t.Fatalf("backoff turn %d expected none, got %q", i, got)
		}
	}
	// Third call probes compression again.
	if got := Negotiate(p, []string{"zstd"}, 2048, "application/json", &h); got != CodecZstd {
		t.Fatalf("recovery probe expected zstd, got %q", got)
	}
	// Good compression clears backoff.
	h.Observe(2048, 400)
	if got := Negotiate(p, []string{"zstd"}, 2048, "application/json", &h); got != CodecZstd {
		t.Fatalf("healthy ratio expected zstd, got %q", got)
	}
}
