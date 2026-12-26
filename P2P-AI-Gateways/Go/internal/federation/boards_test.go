package federation

import (
	"regexp"
	"testing"
)

func TestNextBoardSeq(t *testing.T) {
	if got := NextBoardSeq(100, 50); got != 101 {
		t.Fatalf("expected 101, got %d", got)
	}
	if got := NextBoardSeq(100, 250); got != 250 {
		t.Fatalf("expected 250, got %d", got)
	}
}

func TestParseBoardItems(t *testing.T) {
	re := regexp.MustCompile(`^[a-z0-9-]{1,32}$`)
	items, ok := ParseBoardItems([]byte(`{"boards":[{"name":"roadmap","digest":"abc"}]}`), re, 2)
	if !ok || len(items) != 1 || items[0].Name != "roadmap" {
		t.Fatalf("unexpected: %+v ok=%v", items, ok)
	}
	for _, bad := range []string{
		`{"boards":[{"name":"a"},{"name":"a"}]}`,
		`{"boards":[{"name":"BAD"}]}`,
		`{"boards":[],"extra":1}`,
		`{"boards":[{"name":"a"},{"name":"b"},{"name":"c"}]}`,
		`{"boards":[]} {}`,
	} {
		if _, ok := ParseBoardItems([]byte(bad), re, 2); ok {
			t.Fatalf("expected %s rejected", bad)
		}
	}
}
