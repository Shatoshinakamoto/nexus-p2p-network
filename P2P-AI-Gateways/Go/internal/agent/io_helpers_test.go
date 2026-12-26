package agent

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadCapped(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "ok.txt")
	if err := os.WriteFile(p, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadCapped(p, 5)
	if err != nil || string(got) != "hello" {
		t.Fatalf("unexpected: %q %v", string(got), err)
	}
	if _, err := ReadCapped(p, 4); err == nil {
		t.Fatal("expected size error")
	}
}

func TestReadAgentEvents(t *testing.T) {
	raw := "{\"sequence\":1,\"type\":\"ok\"}\n{\"sequence\":2,\"type\":\"drop\"}\nbad\n{\"sequence\":3,\"type\":\"ok\"}\n"
	allowed := map[string]bool{"ok": true}
	var seqs []int
	read, err := ReadAgentEvents(bufio.NewReader(strings.NewReader(raw)), 4, allowed, func(_ []byte, seq int, typ string) error {
		if typ != "ok" {
			t.Fatalf("unexpected type %q", typ)
		}
		seqs = append(seqs, seq)
		return nil
	})
	if err != nil || read != 4 || len(seqs) != 2 || seqs[0] != 1 || seqs[1] != 3 {
		t.Fatalf("unexpected: read=%d seqs=%v err=%v", read, seqs, err)
	}
}

func TestParseBoundedInt(t *testing.T) {
	if n, err := ParseBoundedInt("", 1, 10, 5); err != nil || n != 5 {
		t.Fatalf("expected default 5, got %d %v", n, err)
	}
	if n, err := ParseBoundedInt("7", 1, 10, 5); err != nil || n != 7 {
		t.Fatalf("expected 7, got %d %v", n, err)
	}
	for _, bad := range []string{"0", "11", "abc"} {
		if _, err := ParseBoundedInt(bad, 1, 10, 5); err == nil {
			t.Fatalf("expected %q rejected", bad)
		}
	}
}
