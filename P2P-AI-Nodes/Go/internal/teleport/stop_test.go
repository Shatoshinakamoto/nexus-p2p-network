// stop_test.go: a run that is stopped at any moment ends (SHP-N7). Trust boundary: none, local test repositories.
// Security: CWE-400, CWE-833 (a stopped run must not hang).
package teleport

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// Stops the tree count at many moments: it must return each time, also when git is killed between a question and its
// answer.
func TestStoppedTreeCountEnds(t *testing.T) {
	isolate(t)
	dir := t.TempDir()
	tgit(t, dir, "init", "-q")
	for i := range 60 {
		put(t, dir, fmt.Sprintf("d%02d/e/f.txt", i), fmt.Sprint(i))
	}
	tgit(t, dir, "add", "-A")
	tgit(t, dir, "commit", "-qm", "many folders")
	g, err := openRepo(context.Background(), dir, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if err := checkTreeLimit(context.Background(), g, "HEAD"); err != nil {
		t.Fatal(err)
	}
	whole := time.Since(start)
	for i := range 200 {
		ctx, cancel := context.WithTimeout(context.Background(), whole*time.Duration(i%100)/100)
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = checkTreeLimit(ctx, g, "HEAD")
		}()
		select {
		case <-done:
		case <-time.After(30 * time.Second):
			cancel()
			t.Fatalf("try %d: the stopped count did not end", i)
		}
		cancel()
	}
}
