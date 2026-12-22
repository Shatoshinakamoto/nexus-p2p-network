package teleport

// roundtrip_test.go -- a checkout goes from one machine to another and is the same there: commits, branch, changed, new,
// deleted and executable files; with the whole history, on top of a clone, and with nothing to carry but changes. The
// checkout that is packed is only read.

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// big makes a bare "origin", a checkout with pushed and unpushed commits and every kind of uncommitted change, and a clone
// for the other machine that only has what was pushed.
func big(t *testing.T, a, b *machine) (repo, clone string) {
	t.Helper()
	origin := filepath.Join(a.dir, "origin.git")
	tgit(t, a.dir, "init", "-q", "--bare", origin)
	repo, clone = filepath.Join(a.dir, "Mein Projekt"), filepath.Join(b.dir, "clone")
	tgit(t, a.dir, "init", "-q", repo)
	put(t, repo, "README.md", "one\n")
	put(t, repo, "src/main.go", "package main\n")
	put(t, repo, "src/deep/er/gone.txt", "bye\n")
	put(t, repo, "same.txt", "never touched\n")
	put(t, repo, "docs/ünï cödé – 漢字.txt", "ü\n")
	put(t, repo, "data.bin", "\x00\r\n\r\x01\xff\n")
	put(t, repo, "tool.sh", "#!/bin/sh\n")
	put(t, repo, "run.sh", "#!/bin/sh\n")
	put(t, repo, ".gitattributes", "*.win text eol=crlf\n*.x filter=nothere\n")
	put(t, repo, "a.win", "one\r\ntwo\r\n")
	put(t, repo, "b.x", "x\n")
	put(t, repo, ".gitignore", "*.log\nbuild/\n")
	setExec(t, repo, "run.sh", true)
	commit(t, repo, "first")
	tgit(t, repo, "remote", "add", "origin", origin)
	tgit(t, repo, "push", "-q", "origin", "main")
	tgit(t, b.dir, "clone", "-q", origin, clone)

	tgit(t, repo, "switch", "-q", "-c", "feature/größer")
	put(t, repo, "src/second.go", "package main // 2\n")
	commit(t, repo, "second")
	tgit(t, repo, "switch", "-q", "-c", "side", "HEAD~1")
	put(t, repo, "side.txt", "side\n")
	commit(t, repo, "side")
	tgit(t, repo, "switch", "-q", "feature/größer")
	tgit(t, repo, "merge", "-q", "--no-ff", "-m", "merge side", "side")

	put(t, repo, "src/main.go", "package main\n\nfunc main() {}\n")
	put(t, repo, "notes/to do.txt", "write tests\n")
	put(t, repo, "empty", "")
	put(t, repo, "staged.txt", "staged\n")
	put(t, repo, "forced.log", "kept although *.log is ignored\n")
	tgit(t, repo, "add", "staged.txt")
	tgit(t, repo, "add", "-f", "forced.log")
	remove(t, repo, "src/deep/er/gone.txt")
	setExec(t, repo, "tool.sh", true)
	put(t, repo, "debug.log", "ignored\n")
	put(t, repo, "build/out", "ignored\n")
	return repo, clone
}

// same compares the workspace at got with the checkout it came from. Ignored files are not expected.
func same(t *testing.T, repo, got string) {
	t.Helper()
	remove(t, repo, "debug.log")
	remove(t, repo, "build/out")
	if a, b := snapshot(t, repo, false), snapshot(t, got, false); a != b {
		t.Fatalf("the files differ:\n%s\n--- got\n%s", a, b)
	}
	for _, args := range [][]string{{"rev-parse", "HEAD"}, {"symbolic-ref", "HEAD"}, {"log", "--format=%H %s"}, {"diff", "HEAD", "--", ":!staged.txt", ":!forced.log"},
		{"ls-files", "--others", "--exclude-standard"}, {"ls-files", "--deleted"}} {
		if a, b := tgit(t, repo, args...), tgit(t, got, args...); a != b {
			t.Fatalf("git %q differs:\n%s\n--- got\n%s", args, a, b)
		}
	}
	// New files that "git add" was used on are known to git again; what exactly was staged does not travel.
	if s := tgit(t, got, "status", "--porcelain", "staged.txt", "forced.log"); s != " A forced.log\n A staged.txt" {
		t.Fatalf("added files: %q", s)
	}
	tgit(t, got, "fsck", "--strict")
}

func TestRoundTrip(t *testing.T) {
	ms := newFleet(t, 2)
	a, b := ms[0], ms[1]
	repo, clone := big(t, a, b)
	before := snapshot(t, repo, true)

	// 1. Without anything on the other machine: the whole history travels.
	p, whole := pack(t, a, options(a, b, repo))
	changes := 7
	if !haveExec {
		changes-- // tool.sh got nothing but the mark for programs
	}
	if m := p.Manifest; m.Commits != 4 || len(m.Base) != 0 || len(m.Files) != changes || m.Repo != "Mein Projekt" || m.Branch != "feature/größer" || m.Remote != "" || p.RemoteKept {
		t.Fatalf("manifest: %+v, remote kept: %t", m, p.RemoteKept)
	}
	if snapshot(t, repo, true) != before {
		t.Fatal("making a pack changed the checkout or its git folder")
	}
	arr := mustUnpack(t, b.receiver(), whole)
	if filepath.Base(arr.Folder) != "Mein Projekt" || arr.Receipt.Folder != "Mein Projekt" {
		t.Fatalf("folder: %q, receipt: %q", arr.Folder, arr.Receipt.Folder)
	}

	// 2. With a clone of what was pushed: only the new commits travel, and the result is the same.
	o := options(a, b, repo)
	o.Have = append(b.receiver(clone).Have(context.Background()), strings.Repeat("ab", 20), "--all", "HEAD")
	p2, thin := pack(t, a, o)
	if m := p2.Manifest; m.Commits != 3 || len(m.Base) != 1 || len(thin) >= len(whole) {
		t.Fatalf("manifest: %+v, %d bytes against %d", m, len(thin), len(whole))
	}
	r := b.receiver(filepath.Join(b.dir, "no such clone"), clone)
	r.Name = "second"
	arr2 := mustUnpack(t, r, thin)

	// 3. The person names what the other machine has.
	o = options(a, b, repo)
	o.Base = []string{"origin/main"}
	if p, _ := pack(t, a, o); p.Manifest.Commits != 3 || len(p.Manifest.Base) != 1 {
		t.Fatalf("manifest: %+v", p.Manifest)
	}

	same(t, repo, arr.Folder)
	put(t, repo, "debug.log", "")
	put(t, repo, "build/out", "")
	same(t, repo, arr2.Folder)
	if left := listing(t, b.into); strings.Join(left, "|") != "Mein Projekt|second" {
		t.Fatalf("in the target folder: %q", left)
	}
	// The new checkout does not depend on the clone it was built from.
	if err := os.RemoveAll(clone); err != nil {
		t.Fatal(err)
	}
	tgit(t, arr2.Folder, "fsck", "--full", "--strict")
	if _, err := os.Stat(filepath.Join(arr2.Folder, ".git", "objects", "info", "alternates")); err == nil {
		t.Fatal("the new checkout borrows objects from the clone")
	}
}

func TestNothingToCarryButChanges(t *testing.T) {
	ms := newFleet(t, 2)
	a, b := ms[0], ms[1]
	repo := small(t, a.dir)
	clone := filepath.Join(b.dir, "clone")
	tgit(t, b.dir, "clone", "-q", repo, clone)
	tgit(t, repo, "remote", "add", "origin", "https://example.invalid/me/project.git")
	o := options(a, b, repo)
	o.Have = b.receiver(clone).Have(context.Background())
	p, raw := pack(t, a, o)
	if m := p.Manifest; m.Commits != 0 || m.Bundle.Size != 0 || len(m.Base) != 1 || m.Base[0] != m.Head {
		t.Fatalf("manifest: %+v", m)
	}
	// Each side reads it from its own place.
	if text := p.Manifest.Describe("home", false); !strings.Contains(text, "nothing to carry, the other machine has every commit") {
		t.Error(text)
	}
	if text := p.Manifest.Describe("work", true); !strings.Contains(text, "this machine must have "+p.Manifest.Head[:12]+" already") || strings.Contains(text, "the other machine") {
		t.Error(text)
	}
	arr := mustUnpack(t, b.receiver(clone), raw)
	if got := tgit(t, arr.Folder, "diff", "--stat"); !strings.Contains(got, "README.md | 1 +") {
		t.Fatalf("diff: %s", got)
	}
	if got := tgit(t, arr.Folder, "remote", "get-url", "origin"); got != "https://example.invalid/me/project.git" {
		t.Fatalf("origin: %s", got)
	}
	// Without the clone the same pack has nothing to build on.
	p2, raw2 := pack(t, a, o)
	_, err := unpack(b.receiver(), raw2)
	refusedAs(t, err, RefusedBaseMissing)
	if _, err := unpack(b.receiver(clone), raw2); err != nil {
		t.Fatalf("a refusal must not use up the pack: %v", err)
	}
	if got := listing(t, b.into); strings.Join(got, "|") != "project|project-"+p2.Manifest.PackID[:8] {
		t.Fatalf("in the target folder: %q", got)
	}
}

// A checkout where a file became a folder and a folder became a file.
func TestFileAndFolderChangePlaces(t *testing.T) {
	ms := newFleet(t, 2)
	a, b := ms[0], ms[1]
	repo := filepath.Join(a.dir, "swap")
	put(t, repo, "x", "a file\n")
	put(t, repo, "y/one", "1\n")
	put(t, repo, "y/two", "2\n")
	tgit(t, repo, "init", "-q")
	commit(t, repo, "first")
	remove(t, repo, "x")
	put(t, repo, "x/now/a", "folder\n")
	if err := os.RemoveAll(filepath.Join(repo, "y")); err != nil {
		t.Fatal(err)
	}
	put(t, repo, "y", "now a file\n")
	_, raw := pack(t, a, options(a, b, repo))
	arr := mustUnpack(t, b.receiver(), raw)
	if x, y := snapshot(t, repo, false), snapshot(t, arr.Folder, false); x != y {
		t.Fatalf("differs:\n%s\n--- got\n%s", x, y)
	}
}

// Windows line ends that git made count as unchanged, and a real change in such a file travels with plain line ends.
func TestWindowsLineEnds(t *testing.T) {
	ms := newFleet(t, 2)
	a, b := ms[0], ms[1]
	repo := filepath.Join(a.dir, "ends")
	put(t, repo, "same.txt", "a\nb\n")
	put(t, repo, "edit.txt", "a\nb\n")
	put(t, repo, "mixed.txt", "a\r\nb\n")
	tgit(t, repo, "-c", "core.autocrlf=false", "init", "-q")
	commit(t, repo, "first")
	put(t, repo, "same.txt", "a\r\nb\r\n")
	put(t, repo, "edit.txt", "a\r\nb\r\nc\r\n")
	put(t, repo, "new.txt", "n\r\n")

	// Without the setting, the bytes on disk are what counts.
	if p, _ := pack(t, a, options(a, b, repo)); len(p.Manifest.Files) != 3 || p.Notes.LineEnds != 0 {
		t.Fatalf("files: %+v", p.Manifest.Files)
	}
	put(t, os.Getenv("HOME"), ".gitconfig", "[core]\n\tautocrlf = true\n")
	p, raw := pack(t, a, options(a, b, repo))
	if len(p.Manifest.Files) != 2 || p.Notes.LineEnds != 1 {
		t.Fatalf("files: %+v, notes: %+v", p.Manifest.Files, p.Notes)
	}
	arr := mustUnpack(t, b.receiver(), raw)
	for name, want := range map[string]string{"same.txt": "a\nb\n", "edit.txt": "a\nb\nc\n", "mixed.txt": "a\r\nb\n", "new.txt": "n\r\n"} {
		if got, _ := os.ReadFile(filepath.Join(arr.Folder, name)); string(got) != want {
			t.Fatalf("%s: %q, want %q", name, got, want)
		}
	}
}

// What does not travel is counted, so that the person can read it before saying yes.
func TestNotesAndLeaveOut(t *testing.T) {
	ms := newFleet(t, 2)
	a, b := ms[0], ms[1]
	repo := small(t, a.dir)
	put(t, repo, "hidden.txt", "1\n")
	put(t, repo, "both.txt", "1\n")
	commit(t, repo, "second")
	put(t, repo, "README.md", "stash me\n")
	tgit(t, repo, "stash", "-q")
	tgit(t, repo, "branch", "other")
	tgit(t, repo, "switch", "-q", "other")
	put(t, repo, "o.txt", "o\n")
	commit(t, repo, "on other")
	tgit(t, repo, "switch", "-q", "main")
	tgit(t, repo, "update-index", "--assume-unchanged", "hidden.txt")
	put(t, repo, "hidden.txt", "2\n")
	put(t, repo, "both.txt", "staged\n")
	tgit(t, repo, "add", "both.txt")
	put(t, repo, "both.txt", "on disk\n")
	put(t, repo, "tmp/a", "a\n")
	put(t, repo, "tmp/b", "b\n")
	put(t, repo, "keep.txt", "k\n")
	put(t, os.Getenv("HOME"), ".config/git/ignore", "*.swp\n")
	put(t, repo, "x.swp", "the person never sees this file in git status\n")

	o := options(a, b, repo)
	o.LeaveOut = []string{"tmp/"}
	p, raw := pack(t, a, o)
	n := p.Notes
	if n.Stashes != 1 || n.OtherCommits != 1 || n.StagedDiffers != 1 || strings.Join(n.Hidden, "|") != "hidden.txt" {
		t.Fatalf("notes: %+v", n)
	}
	var got []string
	for _, f := range p.Manifest.Files {
		got = append(got, f.State+" "+f.Path)
	}
	if strings.Join(got, "|") != "changed both.txt|new keep.txt" || strings.Join(p.Manifest.LeftOut, "|") != "tmp/a|tmp/b" {
		t.Fatalf("files %q, left out %q", got, p.Manifest.LeftOut)
	}
	text := p.Manifest.Describe("work", false) + n.Describe()
	for _, want := range []string{`Workspace "project", branch "main"`, "(work)", "changed  both.txt", "2 change(s) that stay here by choice", "tmp/b",
		"files that git ignores", `1 entry or entries of "git stash"`, "1 commit(s) on other branches", "hidden.txt"} {
		if !strings.Contains(text, want) {
			t.Errorf("the text for the person lacks %q:\n%s", want, text)
		}
	}
	arr := mustUnpack(t, b.receiver(), raw)
	if s := tgit(t, arr.Folder, "status", "--porcelain"); s != " M both.txt\n?? keep.txt" {
		t.Fatalf("status: %q", s)
	}
	o.LeaveOut = []string{"nothing.txt"}
	_, err := Prepare(context.Background(), o)
	refusedAs(t, err, RefusedBadName)
}

// A disk that does not keep the mark for programs (core.fileMode=false): git's own record counts.
func TestFileModeOff(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows never keeps the mark")
	}
	ms := newFleet(t, 2)
	a, b := ms[0], ms[1]
	repo := small(t, a.dir)
	put(t, repo, "run.sh", "1\n")
	setExec(t, repo, "run.sh", true)
	commit(t, repo, "second")
	tgit(t, repo, "config", "core.fileMode", "false")
	setExec(t, repo, "run.sh", false)
	put(t, repo, "run.sh", "2\n")
	p, raw := pack(t, a, options(a, b, repo))
	if f := p.Manifest.Files; len(f) != 1 || !f[0].Exec {
		t.Fatalf("files: %+v", f)
	}
	arr := mustUnpack(t, b.receiver(), raw)
	if st, err := os.Stat(filepath.Join(arr.Folder, "run.sh")); err != nil || st.Mode()&0o100 == 0 {
		t.Fatal("the mark is lost", err)
	}
}

// The limits a person chooses count for the bundle and the files together.
func TestMaxBytes(t *testing.T) {
	ms := newFleet(t, 2)
	a, b := ms[0], ms[1]
	repo := small(t, a.dir)
	put(t, repo, "blob", strings.Repeat("0123456789abcdef", 1<<12))
	o := options(a, b, repo)
	o.MaxBytes = 60 << 10
	_, err := Prepare(context.Background(), o)
	refusedAs(t, err, RefusedTooLarge)
	o.MaxBytes = DefaultMaxPack
	_, raw := pack(t, a, o)
	r := b.receiver()
	r.MaxBytes = 60 << 10
	_, err = unpack(r, raw)
	refusedAs(t, err, RefusedTooLarge)
	if left := listing(t, b.into); len(left) != 0 {
		t.Fatalf("left behind: %q", left)
	}
}

// A run that is stopped leaves nothing, on either side.
func TestStoppedRunLeavesNothing(t *testing.T) {
	ms := newFleet(t, 2)
	a, b := ms[0], ms[1]
	repo := small(t, a.dir)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Prepare(ctx, options(a, b, repo)); err == nil {
		t.Fatal("a stopped run made a pack")
	}
	p, raw := pack(t, a, options(a, b, repo))
	r := b.receiver()
	in, err := r.Accept(context.Background(), strings.NewReader(string(raw)), "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := in.Unpack(ctx, strings.NewReader(string(raw[len(p.Head()):]))); err == nil {
		t.Fatal("a stopped run made a workspace")
	}
	if left := listing(t, b.into); len(left) != 0 {
		t.Fatalf("left behind: %q", left)
	}
	if arr := mustUnpack(t, r, raw); arr.Folder == "" { // and the pack is not used up
		t.Fatal(arr)
	}
}

// A killed run cannot clean up: the next one does it. It leaves alone what a living run holds, what has not been marked yet
// and what belongs to somebody else.
func TestKilledRunIsCleanedUp(t *testing.T) {
	if parent := os.Getenv("TELEPORT_TEST_KILLED"); parent != "" { // this is the run that ends without a word
		dir, _, err := privateFolder(parent)
		if err != nil {
			t.Fatal(err)
		}
		put(t, dir, "repo/secret plan.txt", "x")
		os.Exit(3)
	}
	parent := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^TestKilledRunIsCleanedUp$")
	cmd.Env = append(os.Environ(), "TELEPORT_TEST_KILLED="+parent)
	_ = cmd.Run()
	left := listing(t, parent)
	if len(left) != 1 || cmd.ProcessState.ExitCode() != 3 {
		t.Fatalf("the killed run (exit %d) left %q", cmd.ProcessState.ExitCode(), left)
	}
	alive, stop, err := privateFolder(parent)
	if err != nil {
		t.Fatal(err)
	}
	if got := listing(t, parent); !slices.Equal(got, []string{filepath.Base(alive)}) {
		t.Fatalf("after the next run: %q", got)
	}

	keep := []string{filepath.Base(alive), "teleport-1", ".teleport-x"}
	put(t, parent, "teleport-1/ready", "") // other names
	put(t, parent, ".teleport-x/ready", "")
	put(t, parent, ".teleport-2/lock", "") // a run that is just making its folder
	keep = append(keep, ".teleport-2")
	put(t, parent, ".teleport-3/repo/file", "x") // no mark at all
	keep = append(keep, ".teleport-3")
	put(t, parent, ".teleport-4", "") // not a folder
	keep = append(keep, ".teleport-4")
	if err := os.Symlink(filepath.Join(parent, "teleport-1"), filepath.Join(parent, ".teleport-5")); err == nil {
		keep = append(keep, ".teleport-5")
	}
	put(t, parent, ".teleport-6/ready", "")
	if os.Chown(filepath.Join(parent, ".teleport-6"), 54321, 54321) == nil { // needs root: another account's folder
		keep = append(keep, ".teleport-6")
	}
	put(t, parent, ".teleport-7/ready", "") // abandoned: this one goes
	_, stop2, err := privateFolder(parent)
	if err != nil {
		t.Fatal(err)
	}
	stop2()
	got := listing(t, parent)
	slices.Sort(keep)
	if slices.Sort(got); !slices.Equal(got, keep) {
		t.Fatalf("there: %q\nwant:  %q", got, keep)
	}
	stop()
	if _, err := os.Stat(alive); err == nil {
		t.Fatal("a run that ended left its folder")
	}
}

// A file that somebody has open when a run ends, as a virus scanner does, does not keep its folder: Windows does not remove
// the file at that moment, so the run tries again.
func TestEndOfARunWaitsForReaders(t *testing.T) {
	parent := t.TempDir()
	dir, done, err := privateFolder(parent)
	if err != nil {
		t.Fatal(err)
	}
	put(t, dir, "repo/file", "x")
	for _, n := range []string{"repo/file", readyName} {
		f, err := os.Open(filepath.Join(dir, filepath.FromSlash(n)))
		if err != nil {
			t.Fatal(err)
		}
		time.AfterFunc(300*time.Millisecond, func() { _ = f.Close() })
	}
	done()
	if left := listing(t, parent); len(left) != 0 {
		t.Fatalf("left behind: %q", left)
	}
}

// Runs that start and end at the same moment take nothing from each other: the cleaning up once removed a folder in the
// moment between its making and its lock.
func TestRunsLeaveEachOtherAlone(t *testing.T) {
	parent := t.TempDir()
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 300 {
				dir, done, err := privateFolder(parent)
				if err != nil {
					t.Error(err)
					return
				}
				name := filepath.Join(dir, "mine")
				if err := os.WriteFile(name, []byte("x"), 0o600); err != nil {
					t.Errorf("the folder of a living run is gone: %v", err)
				} else if _, err := os.Stat(name); err != nil {
					t.Errorf("a file of a living run is gone: %v", err)
				}
				done()
			}
		})
	}
	wg.Wait()
	if left := listing(t, parent); len(left) != 0 {
		t.Fatalf("left behind: %q", left)
	}
}
