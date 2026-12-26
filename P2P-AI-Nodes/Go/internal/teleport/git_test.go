package teleport

// git_test.go -- the reading of objects from git: a slow reader loses nothing, and a stopped run says that it was stopped.

import (
	"context"
	"io"
	"os"
	"strings"
	"testing"
	"time"
)

// A caller that takes longer than the wait delay, while git has ended and its answer still waits in the pipe, gets every
// object whole. This was "an object of the repository ends early" for a checkout with many new files.
func TestObjectsSlowReader(t *testing.T) {
	isolate(t)
	repo := t.TempDir()
	tgit(t, repo, "init", "-q")
	var ids []string
	for _, c := range []string{"a", "b", "c", "d"} {
		put(t, repo, c+".txt", strings.Repeat(c, 30<<10))
		ids = append(ids, tgit(t, repo, "hash-object", "-w", c+".txt"))
	}
	g, err := newGit(context.Background(), repo, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	old := gitWaitDelay
	gitWaitDelay = 100 * time.Millisecond
	t.Cleanup(func() { gitWaitDelay = old })
	seen := 0
	err = g.objects(context.Background(), ids, func(i int, _ string, size int64, r io.Reader) error {
		if i == 0 {
			time.Sleep(time.Second)
		}
		b, err := io.ReadAll(r)
		if int64(len(b)) != size || size != 30<<10 {
			t.Errorf("object %d: %d of %d bytes", i, len(b), size)
		}
		seen++
		return err
	})
	if err != nil || seen != len(ids) {
		t.Fatalf("%d of %d objects: %v", seen, len(ids), err)
	}
}

// A run that is already stopped does not claim that git could not be started.
func TestStoppedBeforeStart(t *testing.T) {
	isolate(t)
	g, err := newGit(context.Background(), t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err = g.run(ctx, nil, os.Stderr, "version")
	if err == nil || !strings.Contains(err.Error(), "stopped") {
		t.Fatalf("err = %v", err)
	}
}

// Whatever step notices that the run was stopped, the reason given is that it was stopped.
func TestStoppedNamesNoOtherReason(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	other := refuse(RefusedFailed, "x is not a git checkout")
	if got := stoppedInstead(ctx, other); got != other {
		t.Fatalf("running: %v", got)
	}
	cancel()
	if got := stoppedInstead(ctx, other); got == nil || !strings.Contains(got.Error(), "stopped") {
		t.Fatalf("stopped: %v", got)
	}
	if got := stoppedInstead(ctx, nil); got != nil {
		t.Fatalf("no failure: %v", got)
	}
	isolate(t)
	if _, err := Prepare(ctx, Options{Dir: t.TempDir()}); err == nil || !strings.Contains(err.Error(), "stopped") {
		t.Fatalf("pack: %v", err)
	}
}

// A changed batch file keeps its Windows line ends, also where core.autocrlf is on.
func TestBatchFilesKeepLineEnds(t *testing.T) {
	for name, want := range map[string]bool{"a.bat": true, "dir/B.CMD": true, "a.txt": false, "bat": false, "a.bat.txt": false} {
		if batchFile(name) != want {
			t.Errorf("%s: %v", name, !want)
		}
	}
}
