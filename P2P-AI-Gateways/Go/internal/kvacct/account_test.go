package kvacct

import (
	"errors"
	"math"
	"testing"
)

func TestAccountExactFallbackAndOverflow(t *testing.T) {
	est, err := Account(32768, 4096, 2, 512*1024*1024)
	if err != nil || est.UsedFallback || !est.Fits || est.TotalBytes != 268435456 {
		t.Fatalf("unexpected exact estimate: %+v err=%v", est, err)
	}
	fb, err := Account(0, 1000, 1, 1000)
	if err != nil || !fb.UsedFallback || fb.Fits {
		t.Fatalf("expected fallback not fitting, got %+v err=%v", fb, err)
	}
	if _, err := Account(math.MaxInt64/2, 4, 1, math.MaxInt64); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected overflow error, got %v", err)
	}
}
