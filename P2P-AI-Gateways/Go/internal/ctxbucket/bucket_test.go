package ctxbucket

import (
	"errors"
	"testing"
)

func TestSelectAvoidsReloadChurnWithoutTruncation(t *testing.T) {
	b1, err := Select(8000, nil)
	if err != nil {
		t.Fatal(err)
	}
	b2, err := Select(8192, nil)
	if err != nil {
		t.Fatal(err)
	}
	if b1 != 8192 || b2 != 8192 {
		t.Fatalf("expected both 8000 and 8192 to map to 8192, got %d and %d", b1, b2)
	}
	if _, err := Select(0, nil); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("expected ErrInvalidRequest for 0, got %v", err)
	}
	if _, err := Select(200000, nil); !errors.Is(err, ErrExceedsMax) {
		t.Fatalf("expected ErrExceedsMax above 131072, got %v", err)
	}
}
