package agent

import "testing"

func TestAutopilotHelpers(t *testing.T) {
	if got := EscalationFactor(-2); got != 1 {
		t.Fatalf("EscalationFactor(-2) = %d, want 1", got)
	}
	if got := EscalationFactor(0); got != 1 {
		t.Fatalf("EscalationFactor(0) = %d, want 1", got)
	}
	if got := EscalationFactor(2); got != 4 {
		t.Fatalf("EscalationFactor(2) = %d, want 4", got)
	}
	if got := EscalationFactor(99); got != 8 {
		t.Fatalf("EscalationFactor(99) = %d, want 8", got)
	}

	if got := StallLimit(3, 0); got != 4 {
		t.Fatalf("StallLimit(3,0) = %d, want 4", got)
	}
	if got := StallLimit(3, 3); got != 25 {
		t.Fatalf("StallLimit(3,3) = %d, want 25", got)
	}

	sizes := ParseModelSizes("qwen2.5:14b=14, bad, zero=0, huge=10001, =3, custom = 7.5 ")
	if len(sizes) != 2 || sizes["qwen2.5:14b"] != 14 || sizes["custom"] != 7.5 {
		t.Fatalf("unexpected sizes: %#v", sizes)
	}

	if ToInt(7) != 7 || ToInt(int64(9)) != 9 || ToInt(float64(11)) != 11 || ToInt("12") != -1 {
		t.Fatalf("unexpected ToInt conversions")
	}

	if got := TailUTF8("abc", 10); got != "abc" {
		t.Fatalf("TailUTF8 short = %q", got)
	}
	// Two-byte UTF-8 rune "é" (0xC3 0xA9): "abéx" is 5 bytes; last 2 bytes land on 0xA9 and must advance.
	if got := TailUTF8("abéx", 2); got != "[...]x" {
		t.Fatalf("TailUTF8 rune boundary = %q, want %q", got, "[...]x")
	}
	if got := TailUTF8("abéx", 3); got != "[...]éx" {
		t.Fatalf("TailUTF8 exact rune = %q, want %q", got, "[...]éx")
	}
}
