package teleport

// source.go -- reading a checkout: what is committed, what is not, and whether it can travel.
//
// Purpose: Look reads the state of a checkout. The machine that makes a pack uses it to decide what goes in, the same
// machine uses it again after the pack arrived to see whether anything changed since, and the receiving machine uses it
// on the finished folder to compare the result with the manifest. All three read the disk with the same code.
//
// What counts as changed: git names the candidates, this file compares them. A file on disk is "changed" when its bytes
// or its executable mark differ from the last commit, "new" when the last commit does not have it, "deleted" when it is
// gone. What git has staged is not looked at: the files on disk travel. Everything that stays behind is counted (Notes).
//
// Inputs / trust boundaries: the repository and the disk, both untrusted (git.go). Outputs: a Look, refusals for a state
// that cannot be packed. Nothing is ever written to the checkout, not even git's own index.
//
// Security controls: CWE-59 / CWE-61 (every folder on the way to a file is looked at without following links; a link, a
// device or a pipe is refused; files are opened through os.Root), CWE-22 (CheckPath on every name), CWE-829 (a repository
// whose settings name filter programs is refused before git reads a file), CWE-367 (what was scanned is what is stored:
// the bytes go from one read to the scan, the hash and the spool), CWE-400 / CWE-770 (caps on files, sizes, entries).
//
// Dependencies: Go standard library; git (git.go).

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
)

// treeFile is one committed file.
type treeFile struct {
	path string
	exec bool
	id   string // git's name of the content
	size int64
}

// Notes counts what does not travel. A person reads it before a pack is made.
type Notes struct {
	Stashes       int      `json:"stashes"`        // entries of "git stash"
	OtherCommits  int      `json:"other_commits"`  // commits on other branches that no remote has
	StagedDiffers int      `json:"staged_differs"` // files whose staged version is not the one on disk
	Hidden        []string `json:"hidden"`         // changed files git was told not to report (assume-unchanged, skip-worktree)
	LineEnds      int      `json:"line_ends"`      // files that differ from the last commit by Windows line ends only
}

// Look is a checkout as it is now.
type Look struct {
	Dir     string // absolute path of its top folder
	Branch  string
	Head    string // commit
	Files   []File // uncommitted changes, sorted by path
	LeftOut []string
	Notes   Notes

	git  *git
	tree []treeFile
}

// lookOptions says how to read a checkout.
type lookOptions struct {
	leaveOut []string // paths, or folders with a "/" at the end
	loose    bool     // a path in leaveOut that did not change is no error
	also     []string // paths to compare even if git does not name them
	outside  []string // files the caller is going to write; one inside the checkout is refused
	// commitOnly reads the commit and the state of the checkout, and no uncommitted change.
	commitOnly bool
	person     bool // use the person's own list of ignored files and their line-end setting (the sending machine)
	// each gets every changed and new file with the bytes that travel, in the order of Files.
	each func(f File, content []byte) error
}

// states are files and folders in git's own folder that exist while something is half done.
var states = map[string]string{"MERGE_HEAD": "a merge", "CHERRY_PICK_HEAD": "a cherry-pick", "REVERT_HEAD": "a revert",
	"BISECT_LOG": "a bisect", "rebase-merge": "a rebase", "rebase-apply": "a rebase", "sequencer": "a cherry-pick or revert"}

// openRepo checks that dir is the top of an ordinary checkout and returns git for it.
//
// Security: CWE-829; the repository's own settings are read first, and filters end it here: git would run them while it
// compares files.
func openRepo(ctx context.Context, dir, private string) (*git, error) {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return nil, refuse(RefusedFailed, "the folder cannot be found")
	}
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		return nil, refuse(RefusedState, "%s is not a folder", dir)
	}
	g, err := newGit(ctx, dir, private)
	if err != nil {
		return nil, err
	}
	keys, err := g.out(ctx, "config", "--list", "--name-only", "--show-scope", "-z")
	if err != nil {
		return nil, refuse(RefusedState, "%s is not a git checkout this account may use", dir)
	}
	for f := strings.Split(strings.TrimSuffix(string(keys), "\x00"), "\x00"); len(f) > 1; f = f[2:] {
		key := strings.ToLower(f[1])
		if f[0] != "local" && f[0] != "worktree" {
			continue // the pinned settings of this program
		}
		if strings.HasPrefix(key, "filter.") {
			return nil, refuse(RefusedState, "the repository's settings name a filter program (Git LFS or another); such a checkout cannot be carried")
		}
		if key == "extensions.partialclone" || (strings.HasPrefix(key, "remote.") && strings.HasSuffix(key, ".promisor")) {
			return nil, refuse(RefusedState, "the checkout is a partial clone: files of its history are missing here")
		}
	}
	return g, nil
}

// within reports whether the file name lies in the folder top or deeper. The file itself need not exist; links and other
// spellings of the same folder (upper and lower case on Windows and macOS) are followed.
func within(name, top string) bool {
	t, err := os.Stat(top)
	if err != nil {
		return false
	}
	d, err := filepath.Abs(filepath.Dir(name))
	if err != nil {
		return false
	}
	if real, err := filepath.EvalSymlinks(d); err == nil {
		d = real
	}
	for {
		if s, err := os.Stat(d); err == nil && os.SameFile(s, t) {
			return true
		}
		up := filepath.Dir(d)
		if up == d {
			return false
		}
		d = up
	}
}

// look reads the checkout of g.
//
// Errors: a state that cannot travel (no commit, no branch, a merge under way, a shallow clone, SHA-256 ids, a bare
// repository), a link, a submodule, a repository inside the repository, a name that is not allowed, a size over a limit.
func look(ctx context.Context, g *git, o lookOptions) (*Look, error) {
	top, err := g.line(ctx, "rev-parse", "--show-toplevel")
	if err != nil {
		return nil, refuse(RefusedState, "%s is not a git checkout", g.dir)
	}
	a, aerr := os.Stat(top)
	b, berr := os.Stat(g.dir)
	if aerr != nil || berr != nil || !os.SameFile(a, b) {
		return nil, refuse(RefusedState, "%s is not the top folder of a git checkout", g.dir)
	}
	for _, name := range o.outside {
		// A file of this program in the checkout would be a change made after packing, and Settle would never call the
		// workspace moved. Said now, before anybody answers a question.
		if name != "" && within(name, g.dir) {
			return nil, refuse(RefusedBadName, "%s lies in the checkout: choose a place outside of it", name)
		}
	}
	facts, err := g.line(ctx, "rev-parse", "--is-shallow-repository", "--show-object-format", "--absolute-git-dir")
	f := strings.SplitN(facts, "\n", 3)
	if err != nil || len(f) != 3 {
		return nil, refuse(RefusedState, "git cannot read this checkout")
	}
	if f[0] != "false" {
		return nil, refuse(RefusedState, "the checkout is a shallow clone: run \"git fetch --unshallow\" first")
	}
	if f[1] != "sha1" {
		return nil, refuse(RefusedState, "repositories with %s object ids are not supported yet", cleanLine(f[1]))
	}
	for name, what := range states {
		if _, err := os.Lstat(filepath.Join(filepath.FromSlash(f[2]), name)); err == nil {
			return nil, refuse(RefusedState, "%s is under way in this checkout: finish it or abort it first", what)
		}
	}
	l := &Look{Dir: g.dir, git: g, Files: []File{}, LeftOut: []string{}}
	l.Notes.Hidden = []string{}
	ref, err := g.line(ctx, "symbolic-ref", "--quiet", "HEAD")
	branch, ok := strings.CutPrefix(ref, "refs/heads/")
	if err != nil || !ok {
		return nil, refuse(RefusedState, "no branch is checked out: switch to one first")
	}
	if err := checkBranch(branch); err != nil {
		return nil, err
	}
	l.Branch = branch
	if l.Head, err = g.line(ctx, "rev-parse", "--verify", "--quiet", "HEAD^{commit}"); err != nil || !isHex(l.Head, 40) {
		return nil, refuse(RefusedState, "the branch has no commit yet")
	}
	if l.tree, err = readTree(ctx, g, l.Head); err != nil {
		return nil, err
	}
	if o.commitOnly {
		return l, nil
	}
	return l, l.changes(ctx, o)
}

// readTree lists the files of a commit and refuses what cannot be carried to every system.
func readTree(ctx context.Context, g *git, commit string) ([]treeFile, error) {
	if err := checkTreeLimit(ctx, g, commit); err != nil {
		return nil, err
	}
	out, err := g.out(ctx, "ls-tree", "-r", "-l", "-z", "--full-tree", commit)
	if err != nil {
		return nil, err
	}
	var files []treeFile
	names, total := nameSet{}, int64(0)
	for _, e := range strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00") {
		if e == "" {
			break // a commit without files
		}
		meta, p, ok := strings.Cut(e, "\t")
		f := strings.Fields(meta)
		if !ok || len(f) != 4 || !isHex(f[2], 40) {
			return nil, refuse(RefusedBundle, "git's list of files cannot be read")
		}
		// SECURITY: CWE-59; no link and no submodule is ever written by a pack. The names are checked first, so a refusal
		// can show them.
		if err := CheckPath(p); err != nil {
			return nil, named(err, p)
		}
		switch f[0] {
		case "100644", "100664", "100755":
		case "120000":
			return nil, refuse(RefusedLink, "%s is a symbolic link; links are not carried", p)
		case "160000":
			return nil, refuse(RefusedSubmodule, "%s is a submodule; submodules are not carried", p)
		default:
			return nil, refuse(RefusedBundle, "%s has a type git does not write", p)
		}
		size, err := strconv.ParseInt(f[3], 10, 64)
		if err != nil || size < 0 {
			return nil, refuse(RefusedBundle, "%s has no size", p)
		}
		if size > maxFileBytes {
			return nil, refuse(RefusedTooLarge, "%s is larger than %d MiB", p, maxFileBytes>>20)
		}
		if total += size; total > maxTreeBytes || len(files) >= maxTreeFiles {
			return nil, refuse(RefusedTooLarge, "the workspace has more than %d files or %d GiB", maxTreeFiles, maxTreeBytes>>30)
		}
		if err := names.add(p); err != nil {
			return nil, err
		}
		files = append(files, treeFile{path: p, exec: f[0] == "100755", id: f[2], size: size})
	}
	return files, nil
}

// checkTreeLimit bounds expanded file count across shared tree DAG entries before git ls-tree -r traverses every path.
// Security: CWE-400; ten nested folders pointing ten times to the same subtree would expand to 10^10 entries in ls-tree.
func checkTreeLimit(ctx context.Context, g *git, commit string) error {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	// git's own pipes are used, with no copy in between. A copy from a pipe of ours would still be waiting for the next
	// question after git was stopped, Wait would wait for it, and we would wait for git's answer: for ever (CWE-833).
	args := []string{"cat-file", "--batch"}
	cmd, errText := g.prepare(runCtx, nil, args)
	inW, err := cmd.StdinPipe()
	if err != nil {
		return notStarted(ctx)
	}
	outR, err := cmd.StdoutPipe()
	if err != nil || cmd.Start() != nil {
		return notStarted(ctx)
	}
	abort := func(err error) error {
		cancel()
		_ = g.ended(runCtx, cmd, errText, args)
		return err
	}
	br := bufio.NewReaderSize(outR, 64<<10)
	readTreeObj := func(query string) (string, []byte, error) {
		if _, err := fmt.Fprintf(inW, "%s\n", query); err != nil {
			return "", nil, refuse(RefusedFailed, "git could not read the tree")
		}
		head, err := br.ReadString('\n')
		if err != nil {
			return "", nil, refuse(RefusedBundle, "git's list of files cannot be read")
		}
		f := strings.Fields(head)
		if len(f) != 3 || !isHex(f[0], 40) || f[1] != "tree" {
			return "", nil, refuse(RefusedBundle, "git's list of files cannot be read")
		}
		sz, err := strconv.ParseInt(f[2], 10, 64)
		if err != nil || sz < 0 {
			return "", nil, refuse(RefusedBundle, "git's list of files cannot be read")
		}
		if sz > maxGitOutput {
			return "", nil, refuse(RefusedTooLarge, "the repository has more entries than can be handled")
		}
		raw := make([]byte, sz)
		if _, err := io.ReadFull(br, raw); err != nil {
			return "", nil, refuse(RefusedBundle, "git's list of files cannot be read")
		}
		if nl, err := br.ReadByte(); err != nil || nl != '\n' {
			return "", nil, refuse(RefusedBundle, "git's list of files cannot be read")
		}
		return f[0], raw, nil
	}

	rootID, rootRaw, err := readTreeObj(commit + "^{tree}")
	if err != nil {
		return abort(err)
	}
	memo := make(map[string]int)
	visiting := make(map[string]bool)

	var count func(id string, preloaded []byte) (int, error)
	count = func(id string, preloaded []byte) (int, error) {
		if n, ok := memo[id]; ok {
			return n, nil
		}
		if visiting[id] {
			return 0, refuse(RefusedBundle, "git's list of files contains a cycle")
		}
		if len(memo)+len(visiting) >= maxTreeFiles {
			return 0, refuse(RefusedTooLarge, "the workspace has more than %d files or %d GiB", maxTreeFiles, maxTreeBytes>>30)
		}
		visiting[id] = true
		raw := preloaded
		if raw == nil {
			var gotID string
			var rerr error
			gotID, raw, rerr = readTreeObj(id)
			if rerr != nil {
				return 0, rerr
			}
			id = gotID
		}
		total := 0
		var subs []string
		for off := 0; off < len(raw); {
			sp := bytes.IndexByte(raw[off:], ' ')
			if sp <= 0 {
				return 0, refuse(RefusedBundle, "git's list of files cannot be read")
			}
			modeStr := string(raw[off : off+sp])
			off += sp + 1
			nul := bytes.IndexByte(raw[off:], 0)
			if nul < 0 || off+nul+1+20 > len(raw) {
				return 0, refuse(RefusedBundle, "git's list of files cannot be read")
			}
			oidStart := off + nul + 1
			subID := hex.EncodeToString(raw[oidStart : oidStart+20])
			off = oidStart + 20
			if modeStr == "40000" || modeStr == "040000" {
				subs = append(subs, subID)
			} else {
				total++
				if total > maxTreeFiles {
					return 0, refuse(RefusedTooLarge, "the workspace has more than %d files or %d GiB", maxTreeFiles, maxTreeBytes>>30)
				}
			}
		}
		for _, sub := range subs {
			n, cerr := count(sub, nil)
			if cerr != nil {
				return 0, cerr
			}
			total += n
			if total > maxTreeFiles {
				return 0, refuse(RefusedTooLarge, "the workspace has more than %d files or %d GiB", maxTreeFiles, maxTreeBytes>>30)
			}
		}
		delete(visiting, id)
		memo[id] = total
		return total, nil
	}

	if _, err := count(rootID, rootRaw); err != nil {
		return abort(err)
	}
	if err := inW.Close(); err != nil {
		return abort(err)
	}
	_, _ = io.Copy(io.Discard, br)
	return g.ended(runCtx, cmd, errText, args)
}

// named puts the path into a refusal about its name.
func named(err error, p string) error {
	if r, ok := err.(*Refusal); ok {
		return refuse(r.Word, "%s: %s", cleanLine(p), r.Detail)
	}
	return err
}

// lfsPointers are the first lines of a Git LFS pointer file.
var lfsPointers = [][]byte{[]byte("version https://git-lfs.github.com/spec/"), []byte("version https://hawser.github.com/spec/")}

func lfsPointer(b []byte) bool {
	return len(b) < 1024 && slices.ContainsFunc(lfsPointers, func(p []byte) bool { return bytes.HasPrefix(b, p) })
}

// describeTree reads every committed file once and returns the description that goes into the manifest: the SHA-256 is
// over one line per file (mode, size, SHA-256 of the content, path, NUL), in git's order.
//
// Security: this is the check of the committed files that does not rely on SHA-1, the hash behind git's ids (NIST SP
// 800-131A). It also finds LFS pointers: a pack with only the pointer would look complete and not be.
func describeTree(ctx context.Context, g *git, files []treeFile) (Tree, error) {
	ids := make([]string, len(files))
	for i, f := range files {
		ids[i] = f.id
	}
	t, sum := Tree{Files: len(files)}, sha256.New()
	err := g.objects(ctx, ids, func(i int, kind string, size int64, r io.Reader) error {
		f := files[i]
		if kind != "blob" || size != f.size {
			return refuse(RefusedBundle, "%s is not a file in the repository", f.path)
		}
		h, br := sha256.New(), bufio.NewReader(r)
		if start, _ := br.Peek(1023); size < 1024 && lfsPointer(start) {
			return refuse(RefusedLFS, "%s is stored with Git LFS; the pack would hold a pointer instead of the file", f.path)
		}
		if _, err := io.Copy(h, br); err != nil {
			return err
		}
		t.Bytes += size
		fmt.Fprintf(sum, "%s %d %x %s\x00", mode(f.exec), size, h.Sum(nil), f.path)
		return nil
	})
	t.SHA256 = hex.EncodeToString(sum.Sum(nil))
	return t, err
}

func mode(exec bool) string {
	if exec {
		return "755"
	}
	return "644"
}

// candidate is a path that git, or the manifest, names as different from the last commit.
type candidate struct {
	path   string
	tree   int // index in Look.tree, or -1
	added  bool
	hidden bool
	onDisk bool
	exec   bool
}

// changes fills Files, LeftOut and Notes.
func (l *Look) changes(ctx context.Context, o lookOptions) error {
	g := l.git
	windowsEnds := false
	fileMode := haveExec
	if s, err := g.line(ctx, "config", "--type=bool", "--get", "core.filemode"); err == nil && s == "false" {
		fileMode = false // this disk does not keep the mark (a memory stick, a Windows disk): git's own record counts
	}
	if o.person {
		// The person's own ignore list decides what is new; a file they never see in "git status" must not travel.
		if g.exclude = g.personalSetting(ctx, "core.excludesFile", "path"); g.exclude == "" {
			g.exclude = defaultExcludes()
		}
		s := strings.ToLower(g.personalSetting(ctx, "core.autocrlf", ""))
		windowsEnds = s == "input" || s == "true" || s == "yes" || s == "on" || s == "1"
	}
	inTree := make(map[string]int, len(l.tree))
	for i, f := range l.tree {
		inTree[f.path] = i
	}
	cands, err := l.candidates(ctx, inTree, o)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(l.Dir)
	if err != nil {
		return refuse(RefusedFailed, "cannot open %s", l.Dir)
	}
	defer root.Close()

	// 1. Look at each candidate without following a link, and drop the ones that are left out.
	var want []candidate
	var ids []string
	leave := map[string]bool{}
	for _, c := range cands {
		if hit := slices.IndexFunc(o.leaveOut, func(p string) bool {
			return p == c.path || (strings.HasSuffix(p, "/") && strings.HasPrefix(c.path, p))
		}); hit >= 0 && !c.hidden {
			leave[o.leaveOut[hit]] = true
			l.LeftOut = append(l.LeftOut, c.path)
			continue
		}
		if err := CheckPath(c.path); err != nil {
			return named(err, c.path)
		}
		if c.onDisk, c.exec, err = onDisk(root, c.path); err != nil {
			return err
		}
		if !fileMode && c.onDisk {
			c.exec = c.tree >= 0 && l.tree[c.tree].exec
		}
		if c.tree >= 0 && c.onDisk {
			ids = append(ids, l.tree[c.tree].id)
		}
		want = append(want, c)
	}
	for _, p := range o.leaveOut {
		if !leave[p] && !o.loose {
			return refuse(RefusedBadName, "%s is not one of the changed or new files, so it cannot be left out", cleanLine(p))
		}
	}

	// 2. Read and compare them, in order. The committed version comes from one git process.
	next := 0
	take := func(c candidate, committed []byte) error {
		f := File{Path: c.path, Exec: c.exec, State: StateNew, Added: c.added}
		if !c.onDisk {
			if c.tree < 0 || c.hidden {
				return nil // never committed and gone again, or left out of a sparse checkout
			}
			l.Files = append(l.Files, File{Path: c.path, State: StateDeleted})
			return nil
		}
		b, err := readFile(root, c.path)
		if err != nil {
			return err
		}
		if c.tree >= 0 {
			f.State, f.Added = StateChanged, false
			if windowsEnds && !batchFile(c.path) {
				if as, ok := asCommitted(committed, b); ok {
					if b = as; bytes.Equal(b, committed) && c.exec == l.tree[c.tree].exec {
						l.Notes.LineEnds++
					}
				}
			}
			if c.exec == l.tree[c.tree].exec && bytes.Equal(b, committed) {
				return nil
			}
			if c.hidden {
				l.Notes.Hidden = append(l.Notes.Hidden, c.path)
				return nil
			}
		}
		if lfsPointer(b) {
			return refuse(RefusedLFS, "%s is a Git LFS pointer, not the file itself", c.path)
		}
		if len(l.Files) >= MaxFiles {
			return refuse(RefusedTooLarge, "more than %d uncommitted files", MaxFiles)
		}
		sum := sha256.Sum256(b)
		f.Size, f.SHA256 = int64(len(b)), hex.EncodeToString(sum[:])
		l.Files = append(l.Files, f)
		if o.each != nil {
			return o.each(f, b)
		}
		return nil
	}
	upTo := func(tracked bool) error { // the candidates before the next one that has a committed version
		for ; next < len(want) && !(tracked && want[next].tree >= 0 && want[next].onDisk); next++ {
			if err := take(want[next], nil); err != nil {
				return err
			}
		}
		return nil
	}
	err = g.objects(ctx, ids, func(_ int, _ string, size int64, r io.Reader) error {
		if err := upTo(true); err != nil {
			return err
		}
		committed, err := io.ReadAll(io.LimitReader(r, maxFileBytes+1))
		if err != nil || int64(len(committed)) != size {
			return refuse(RefusedFailed, "cannot read the committed version of %s", want[next].path)
		}
		next++
		return take(want[next-1], committed)
	})
	if err == nil {
		err = upTo(false)
	}
	if err != nil {
		return err
	}

	// 3. SECURITY: the names of the result as a whole: the committed files that stay, and the new ones (CWE-178).
	gone, names := map[string]bool{}, nameSet{}
	for _, f := range l.Files {
		gone[f.Path] = f.State == StateDeleted
	}
	for _, f := range l.tree {
		if !gone[f.path] {
			if err := names.add(f.path); err != nil {
				return err
			}
		}
	}
	for _, f := range l.Files {
		if f.State == StateNew {
			if err := names.add(f.Path); err != nil {
				return err
			}
		}
	}
	return nil
}

// candidates asks git which paths may differ from the last commit, and adds the ones the caller names.
func (l *Look) candidates(ctx context.Context, inTree map[string]int, o lookOptions) ([]candidate, error) {
	g := l.git
	out, err := g.out(ctx, "status", "--porcelain=v2", "-z", "--untracked-files=all", "--ignore-submodules=none", "--no-renames")
	if err != nil {
		return nil, err
	}
	byPath := map[string]candidate{}
	enter := func(p string, added, hidden bool) {
		c, ok := byPath[p]
		if !ok {
			c = candidate{path: p, tree: -1, hidden: hidden}
			if i, in := inTree[p]; in {
				c.tree = i
			}
		}
		c.added, c.hidden = c.added || added, c.hidden && hidden
		byPath[p] = c
	}
	for _, e := range strings.Split(string(out), "\x00") {
		switch {
		case e == "":
		case strings.HasPrefix(e, "? "):
			p := e[2:]
			if strings.HasSuffix(p, "/") {
				if slices.ContainsFunc(o.leaveOut, func(x string) bool { return x == p }) {
					enter(p, false, false) // named by the person: it stays behind as a whole
					continue
				}
				return nil, refuse(RefusedSubmodule, "%s is a git repository of its own inside this one; leave it out by name (%s) or move it away", cleanLine(p), cleanLine(p))
			}
			enter(p, false, false)
		case strings.HasPrefix(e, "1 "):
			f := strings.SplitN(e, " ", 9)
			if len(f) != 9 || len(f[1]) != 2 {
				return nil, refuse(RefusedFailed, "git's list of changes cannot be read")
			}
			if f[2] != "N..." {
				return nil, refuse(RefusedSubmodule, "%s is a submodule; submodules are not carried", cleanLine(f[8]))
			}
			if f[1][0] != '.' && f[1][1] != '.' {
				l.Notes.StagedDiffers++
			}
			enter(f[8], f[4] != "000000", false)
		case strings.HasPrefix(e, "u "):
			return nil, refuse(RefusedState, "a merge conflict is open in this checkout: resolve it first")
		default:
			return nil, refuse(RefusedFailed, "git's list of changes cannot be read")
		}
	}
	// Files git was told to ignore the changes of: status is silent about them, so they are compared here.
	out, err = g.out(ctx, "ls-files", "-v", "-z")
	if err != nil {
		return nil, err
	}
	for _, e := range strings.Split(string(out), "\x00") {
		if len(e) > 2 && (e[0] == 'S' || (e[0] >= 'a' && e[0] <= 'z')) {
			enter(e[2:], true, true)
		}
	}
	for _, p := range o.also {
		enter(p, false, false)
	}
	if len(byPath) > maxTreeFiles {
		return nil, refuse(RefusedTooLarge, "too many changed files")
	}
	list := make([]candidate, 0, len(byPath))
	for _, c := range byPath {
		list = append(list, c)
	}
	slices.SortFunc(list, func(a, b candidate) int { return strings.Compare(a.path, b.path) })
	return list, nil
}

// defaultExcludes is the list of ignored files git uses when the person set none.
func defaultExcludes() string {
	base := os.Getenv("XDG_CONFIG_HOME")
	if base == "" {
		home := os.Getenv("HOME") // git looks here first, on Windows too, where Go does not
		if home == "" {
			home, _ = os.UserHomeDir()
		}
		base = filepath.Join(home, ".config")
	}
	if filepath.IsAbs(base) {
		if _, ok := plainFile(base, "git/ignore"); ok {
			return filepath.Join(base, "git", "ignore")
		}
	}
	return ""
}

// onDisk looks at one path below root without following a link.
//
// Security: CWE-59 / CWE-61; every folder on the way must be a real folder. A folder where a file was committed counts as
// "not there": its files have entries of their own.
func onDisk(root *os.Root, p string) (there, exec bool, err error) {
	parts := strings.Split(p, "/")
	for i := range parts {
		st, err := root.Lstat(filepath.FromSlash(strings.Join(parts[:i+1], "/")))
		if err != nil {
			return false, false, nil
		}
		last, m := i == len(parts)-1, st.Mode()
		switch {
		case m&fs.ModeSymlink != 0 || (runtime.GOOS == "windows" && m&fs.ModeIrregular != 0):
			return false, false, refuse(RefusedLink, "%s is a link, or lies behind one; links are not carried", p)
		case last && m.IsRegular():
			return true, m.Perm()&0o100 != 0, nil
		case !last && m.IsRegular():
			return false, false, nil // a file where the path has a folder
		case !m.IsDir():
			return false, false, refuse(RefusedLink, "%s is not a plain file", p)
		}
	}
	return false, false, nil
}

// readFile reads one file below root, at most maxFileBytes.
func readFile(root *os.Root, p string) ([]byte, error) {
	f, err := root.Open(filepath.FromSlash(p))
	if err != nil {
		return nil, refuse(RefusedFailed, "cannot read %s", p)
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return nil, refuse(RefusedLink, "%s is not a plain file", p)
	} else if st.Size() > maxFileBytes {
		return nil, refuse(RefusedTooLarge, "%s is larger than %d MiB", p, maxFileBytes>>20)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		return nil, refuse(RefusedFailed, "cannot read %s", p)
	}
	if len(b) > maxFileBytes {
		return nil, refuse(RefusedTooLarge, "%s is larger than %d MiB", p, maxFileBytes>>20)
	}
	return b, nil
}

// batchFile reports whether cmd.exe runs the file: such a file can break without its Windows line ends, so it travels as it is.
func batchFile(p string) bool {
	e := strings.ToLower(path.Ext(p))
	return e == ".bat" || e == ".cmd"
}

// asCommitted returns work with plain line ends when every line of it ends the Windows way and the committed version has
// no such line: that is what git makes of a text file with core.autocrlf on, and what it would undo in the next commit.
func asCommitted(committed, work []byte) ([]byte, bool) {
	ends := bytes.Count(work, []byte("\r\n"))
	if ends == 0 || bytes.Count(work, []byte("\r")) != ends || bytes.Count(work, []byte("\n")) != ends ||
		bytes.IndexByte(work, 0) >= 0 || bytes.IndexByte(committed, '\r') >= 0 {
		return nil, false
	}
	return bytes.ReplaceAll(work, []byte("\r\n"), []byte("\n")), true
}
