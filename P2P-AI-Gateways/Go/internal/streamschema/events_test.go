package streamschema

import (
	"errors"
	"strings"
	"testing"
)

func TestValidateEventAndOrdering(t *testing.T) {
	if err := ValidateEvent(TokenEvent{SessionID: "s1", Seq: 1, Kind: EventToken, Text: "hi"}, false, 0); err != nil {
		t.Fatalf("valid token event failed: %v", err)
	}
	if err := ValidateEvent(TokenEvent{SessionID: "s1", Seq: 1, Kind: EventToken, Text: "dup"}, true, 1); !errors.Is(err, ErrOutOfOrder) {
		t.Fatalf("duplicate seq expected ErrOutOfOrder, got %v", err)
	}
	if err := ValidateEvent(TokenEvent{SessionID: "s1", Seq: 2, Kind: EventToken, Text: strings.Repeat("a", MaxTokenChunkBytes+1)}, true, 1); !errors.Is(err, ErrInvalidEvent) {
		t.Fatalf("oversized token expected ErrInvalidEvent, got %v", err)
	}
	if err := ValidateEvent(TokenEvent{SessionID: "s1", Seq: 2, Kind: EventToken, Text: string([]byte{0xff, 0xfe})}, true, 1); !errors.Is(err, ErrInvalidEvent) {
		t.Fatalf("invalid utf8 expected ErrInvalidEvent, got %v", err)
	}
	if err := ValidateEvent(TokenEvent{SessionID: "s1", Seq: 2, Kind: EventDone, FinishReason: "stop"}, true, 1); err != nil {
		t.Fatalf("valid done event failed: %v", err)
	}
	if err := ValidateEvent(TokenEvent{SessionID: "s1", Seq: 2, Kind: EventError, ErrorCode: "bad\nlog"}, true, 1); !errors.Is(err, ErrInvalidEvent) {
		t.Fatalf("control-char error code expected ErrInvalidEvent, got %v", err)
	}
	if err := ValidateEvent(TokenEvent{SessionID: "s1", Seq: 2, Kind: EventHeartbeat}, true, 1); err != nil {
		t.Fatalf("valid heartbeat failed: %v", err)
	}
	if err := ValidateEvent(TokenEvent{SessionID: "s1", Seq: 2, Kind: EventKind("shell")}, true, 1); !errors.Is(err, ErrInvalidEvent) {
		t.Fatalf("unknown event kind expected ErrInvalidEvent, got %v", err)
	}
}

func TestValidatePolicyBounds(t *testing.T) {
	good := ResourcePolicy{MaxVRAMMB: 8192, MaxRAMMB: 16384, MaxCPUPercent: 80, MaxConcurrency: 4, MaxWallSeconds: 600}
	if err := ValidatePolicy(good); err != nil {
		t.Fatalf("valid policy failed: %v", err)
	}
	for _, bad := range []ResourcePolicy{
		{MaxVRAMMB: 0, MaxRAMMB: 1024, MaxCPUPercent: 50, MaxConcurrency: 1, MaxWallSeconds: 10},
		{MaxVRAMMB: 1024, MaxRAMMB: MaxResourceRAMMB + 1, MaxCPUPercent: 50, MaxConcurrency: 1, MaxWallSeconds: 10},
		{MaxVRAMMB: 1024, MaxRAMMB: 1024, MaxCPUPercent: 101, MaxConcurrency: 1, MaxWallSeconds: 10},
		{MaxVRAMMB: 1024, MaxRAMMB: 1024, MaxCPUPercent: 50, MaxConcurrency: 0, MaxWallSeconds: 10},
		{MaxVRAMMB: 1024, MaxRAMMB: 1024, MaxCPUPercent: 50, MaxConcurrency: 1, MaxWallSeconds: MaxWallSeconds + 1},
	} {
		if err := ValidatePolicy(bad); !errors.Is(err, ErrInvalidPolicy) {
			t.Fatalf("expected ErrInvalidPolicy for %+v, got %v", bad, err)
		}
	}
}
