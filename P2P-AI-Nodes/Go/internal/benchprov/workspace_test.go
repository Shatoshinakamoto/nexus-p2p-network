package benchprov

// workspace_test.go — workspaces of running programs stay, those of crashed programs go (workspace.go; CWE-362,
// CWE-459). The crash is a real one: this test starts its own program again as a second process and kills it.
//
// Dependencies: Go standard library.

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSweepLeavesTheJobOfAnotherProgram(t *testing.T) {
	if scratch := os.Getenv("NBS17_CHILD_SCRATCH"); scratch != "" { // the second program: works until it is killed
		ws, err := makeWorkspace(scratch)
		if err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(ws.dir, "questions.jsonl"), []byte("{}"), 0o600)
		fmt.Println("CHILD-WORKS-IN", filepath.Base(ws.dir))
		time.Sleep(time.Minute)
		return
	}
	scratch := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^TestSweepLeavesTheJobOfAnotherProgram$")
	cmd.Env = append(os.Environ(), "NBS17_CHILD_SCRATCH="+scratch)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	name := ""
	for sc := bufio.NewScanner(out); name == "" && sc.Scan(); {
		name, _ = strings.CutPrefix(sc.Text(), "CHILD-WORKS-IN ")
	}
	if !workspaceRe.MatchString(name) {
		t.Fatalf("the second program made no workspace: %q", name)
	}
	c, file := &Config{ScratchRoot: scratch}, filepath.Join(scratch, name, "questions.jsonl")

	if n := c.SweepStale(); n != 0 {
		t.Fatalf("removed %d workspace(s) of a running program", n)
	}
	if _, err := os.Stat(file); err != nil {
		t.Fatal("the running job lost its files")
	}

	_ = cmd.Process.Kill() // no chance to clean up, like a crash
	_ = cmd.Wait()
	if n := c.SweepStale(); n != 1 {
		t.Fatalf("removed %d workspaces after the crash, want 1", n)
	}
	if l := leftovers(t, scratch); len(l) != 0 {
		t.Fatalf("left behind: %v", l)
	}
}

func TestSweepTouchesOnlyItsOwnNames(t *testing.T) {
	scratch, elsewhere := t.TempDir(), t.TempDir()
	at := func(n string) string { return filepath.Join(scratch, n) }
	keep := []string{ // in the order of a folder listing
		"nexus-bench-0000000000000001",            // a link to a folder
		"nexus-bench-0000000000000002.lock",       // a link to a file
		"nexus-bench-0000000000000003",            // a file
		"nexus-bench-0000000000000004.lock",       // a folder
		"nexus-bench-0000000000000005.lock.lock",  // twice
		"nexus-bench-0000000000000006.lock-notes", // the operator's
		"nexus-bench-000000000000007.lock",        // one digit short
	}
	target := filepath.Join(elsewhere, "notes")
	for _, err := range []error{
		os.WriteFile(target, []byte("x"), 0o600),
		os.Symlink(elsewhere, at(keep[0])),
		os.Symlink(target, at(keep[1])),
		os.WriteFile(at(keep[2]), nil, 0o600),
		os.Mkdir(at(keep[3]), 0o700),
		os.WriteFile(at(keep[4]), nil, 0o600),
		os.WriteFile(at(keep[5]), nil, 0o600),
		os.WriteFile(at(keep[6]), nil, 0o600),
		// Leftovers: a folder without a lock file, one with it, and a lock file whose program died before the folder.
		os.Mkdir(at("nexus-bench-000000000000000a"), 0o700),
		os.Mkdir(at("nexus-bench-000000000000000b"), 0o700),
		os.WriteFile(at("nexus-bench-000000000000000b.lock"), nil, 0o600),
		os.WriteFile(at("nexus-bench-000000000000000c.lock"), nil, 0o600),
	} {
		if err != nil {
			t.Skip("this system lets us make no links here:", err)
		}
	}
	if n := (&Config{ScratchRoot: scratch}).SweepStale(); n != 2 {
		t.Fatalf("removed %d workspaces, want 2", n)
	}
	if got := strings.Join(leftovers(t, scratch), " "); got != strings.Join(keep, " ") {
		t.Fatalf("left: %s", got)
	}
	if b, err := os.ReadFile(target); err != nil || string(b) != "x" {
		t.Fatal("the target of a link was changed")
	}
}

// A program that starts can take a lock file away in the moment between its creation and the lock. Then the new
// workspace needs another name.
func TestWorkspaceNoticesThatItsLockIsGone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nexus-bench-000000000000000d.lock")
	f, err := openLock(path, os.O_CREATE|os.O_EXCL)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	other, err := openLock(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, busy := tryLock(other); busy {
		t.Fatal("nobody has this lock yet")
	}
	if owns(f) {
		t.Fatal("owns a lock that another program has")
	}
	_ = other.Close() // gives the lock back
	if !owns(f) {
		t.Fatal("the lock is free and the file in its place")
	}
	if err := os.Remove(path); err != nil {
		t.Skip("this system removes no open file:", err)
	}
	if owns(f) {
		t.Fatal("owns a lock file that nobody can find any more")
	}
}

// Programs that start while others begin and end their jobs: no job may lose its folder, and nothing stays.
func TestSweepWhileJobsBeginAndEnd(t *testing.T) {
	scratch := t.TempDir()
	stop, swept := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(swept)
		for {
			select {
			case <-stop:
				return
			default:
				(&Config{ScratchRoot: scratch}).SweepStale()
			}
		}
	}()
	var jobs sync.WaitGroup
	for range 4 {
		jobs.Go(func() {
			for range 200 {
				ws, err := makeWorkspace(scratch)
				if err != nil {
					t.Error(err)
					return
				}
				file := filepath.Join(ws.dir, "run")
				if err := os.WriteFile(file, nil, 0o600); err != nil {
					t.Error("the job lost its folder:", err)
				}
				time.Sleep(50 * time.Microsecond)
				if _, err := os.Stat(file); err != nil {
					t.Error("the job lost its files:", err)
				}
				if err := ws.remove(); err != nil {
					t.Error(err)
				}
			}
		})
	}
	jobs.Wait()
	close(stop)
	<-swept
	(&Config{ScratchRoot: scratch}).SweepStale()
	if l := leftovers(t, scratch); len(l) != 0 {
		t.Fatalf("left behind: %v", l)
	}
}
