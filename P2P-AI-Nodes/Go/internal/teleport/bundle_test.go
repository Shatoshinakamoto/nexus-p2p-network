package teleport

// bundle_test.go -- the git part of a hostile pack: bundles with other refs or commits than the manifest names, damaged and
// incomplete object packs, and trees made by hand with links, submodules, git's own folder and names no system should
// write. Also: nothing of a pack, and no setting of the person who receives it, is run.

import (
	"bytes"
	"context"
	"crypto/sha1" // #nosec G505 -- git's own format, see TestMemoryBombs
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// treeEntry is one entry of a tree object, as it is stored.
func treeEntry(mode, name, id string) string {
	raw, err := hex.DecodeString(id)
	if err != nil {
		panic(err)
	}
	return mode + " " + name + "\x00" + string(raw)
}

// rawTree stores a tree object without any check of its names, and rawCommit a commit on it.
func rawTree(t *testing.T, repo string, entries ...string) string {
	t.Helper()
	return tgitIn(t, repo, strings.Join(entries, ""), "hash-object", "-t", "tree", "-w", "--literally", "--stdin")
}

func rawCommit(t *testing.T, repo, tree string) string {
	t.Helper()
	return tgitIn(t, repo, "tree "+tree+"\nauthor T <t@example.invalid> 1700000000 +0000\ncommitter T <t@example.invalid> 1700000000 +0000\n\nx\n", "hash-object", "-t", "commit", "-w", "--literally", "--stdin")
}

// bundleOf writes a bundle by hand: the header lines, then a pack with the given objects.
func bundleOf(t *testing.T, repo string, header string, objects ...string) []byte {
	t.Helper()
	out := tgitIn(t, repo, strings.Join(objects, "\n")+"\n", "pack-objects", "--stdout", "-q")
	return []byte(header + "\n" + out + trailing(t, repo, objects))
}

// trailing gives back the line end tgit cut off when the pack's own checksum ends with one.
func trailing(t *testing.T, repo string, objects []string) string {
	t.Helper()
	name := filepath.Join(t.TempDir(), "p")
	id := tgitIn(t, repo, strings.Join(objects, "\n")+"\n", "pack-objects", "-q", name)
	b, err := os.ReadFile(name + "-" + id + ".pack")
	if err != nil {
		t.Fatal(err)
	}
	return strings.Repeat("\n", len(b)-len(bytes.TrimRight(b, "\n")))
}

// history describes the head commit of repo in d, with a bundle made by hand.
func (d *draft) history(head string, base []string, commits int, bundle []byte) {
	d.m.Head, d.m.Base, d.m.Commits, d.bundle, d.m.Bundle = head, base, commits, bundle, blob(bundle)
	d.m.Files, d.files = []File{}, nil
}

func TestHostileBundle(t *testing.T) {
	ms := newFleet(t, 2)
	a, b := ms[0], ms[1]
	repo := small(t, a.dir)
	head := tgit(t, repo, "rev-parse", "HEAD")
	put(t, repo, "second.txt", "2\n")
	second := commit(t, repo, "second")
	tgit(t, repo, "branch", "evil")
	tgit(t, repo, "tag", "-a", "-m", "a tag", "v1")
	tag := tgit(t, repo, "rev-parse", "v1")
	file := func(args ...string) []byte {
		t.Helper()
		name := filepath.Join(t.TempDir(), "b")
		tgit(t, repo, append([]string{"bundle", "create", "-q", "--version=2", name}, args...)...)
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	objects := strings.Fields(tgit(t, repo, "rev-list", "--objects", "--no-object-names", "HEAD"))
	good := file("HEAD")
	_, body, _ := bytes.Cut(good, []byte("\n\n"))
	blobID := tgit(t, repo, "rev-parse", "HEAD:second.txt")
	treeID := tgit(t, repo, "rev-parse", "HEAD^{tree}")
	honest := newDraft(t, a, b, repo)
	clean := untouched(t, b)

	h := "# v2 git bundle\n"
	for name, d := range map[string]struct {
		head    string
		base    []string
		commits int
		raw     []byte
	}{
		"a second ref":                 {second, []string{}, 2, file("HEAD", "evil")},
		"only another ref":             {second, []string{}, 2, file("evil")},
		"HEAD twice":                   {second, []string{}, 2, append([]byte(h+second+" HEAD\n"+second+" HEAD\n\n"), body...)},
		"another head than described":  {second, []string{}, 2, append([]byte(h+head+" HEAD\n\n"), body...)},
		"no ref":                       {second, []string{}, 2, append([]byte(h+"\n"), body...)},
		"a ref with a path in it":      {second, []string{}, 2, append([]byte(h+second+" refs/heads/../../config\n\n"), body...)},
		"version 3":                    {second, []string{}, 2, append([]byte("# v3 git bundle\n@object-format=sha1\n"+second+" HEAD\n\n"), body...)},
		"a base nobody described":      {second, []string{}, 1, file("HEAD", "^"+head)},
		"not a bundle":                 {second, []string{}, 2, []byte("GIF89a")},
		"a line without end":           {second, []string{}, 2, []byte(h + strings.Repeat("a", 1<<20))},
		"cut off, with the right hash": {second, []string{}, 2, good[:len(good)-30]},
		"a changed byte, right hash":   {second, []string{}, 2, func() []byte { x := bytes.Clone(good); x[len(x)-40] ^= 4; return x }()},
		"bytes after the pack":         {second, []string{}, 2, append(bytes.Clone(good), "PACKPACK"...)},
		"a missing file":               {second, []string{}, 2, bundleOf(t, repo, h+second+" HEAD\n", remaining(objects, blobID)...)},
		"a missing folder":             {second, []string{}, 2, bundleOf(t, repo, h+second+" HEAD\n", remaining(objects, treeID)...)},
		"a missing commit":             {second, []string{}, 2, bundleOf(t, repo, h+second+" HEAD\n", remaining(objects, head)...)},
		"the head itself is missing":   {second, []string{}, 2, bundleOf(t, repo, h+second+" HEAD\n", remaining(objects, second)...)},
		"the head is a tag":            {tag, []string{}, 2, bundleOf(t, repo, h+tag+" HEAD\n", append(objects, tag)...)},
		"the head is a file":           {blobID, []string{}, 2, bundleOf(t, repo, h+blobID+" HEAD\n", objects...)},
		"one commit, two described":    {second, []string{}, 3, good},
	} {
		t.Run(name, func(t *testing.T) {
			x := honest.again(t)
			x.history(d.head, d.base, d.commits, d.raw)
			_, err := unpack(b.receiver(), x.bytes(t, a.key))
			refusedAs(t, err, RefusedBundle)
			clean(t)
		})
	}
}

// remaining is list without one entry.
func remaining(list []string, without string) []string {
	var out []string
	for _, s := range list {
		if s != without {
			out = append(out, s)
		}
	}
	return out
}

// Trees made by hand. The pack is honest about them, so only the rules for names and types stand in the way. Each tree is
// tried as a whole pack, and once more on readTree alone, which must not depend on git's own checks.
func TestHostileTree(t *testing.T) {
	ms := newFleet(t, 2)
	a, b := ms[0], ms[1]
	repo := small(t, a.dir)
	text := tgitIn(t, repo, "evil\n", "hash-object", "-w", "--stdin")
	target := tgitIn(t, repo, "/etc/passwd", "hash-object", "-w", "--stdin")
	sub := rawTree(t, repo, treeEntry("100644", "x", text))
	commitID := tgit(t, repo, "rev-parse", "HEAD")
	honest := newDraft(t, a, b, repo)
	clean := untouched(t, b)
	cases := map[string]struct {
		word    string
		entries []string
	}{
		"a link":                {RefusedLink, []string{treeEntry("120000", "link", target)}},
		"a submodule":           {RefusedSubmodule, []string{treeEntry("160000", "sub", commitID)}},
		"two names, one file":   {RefusedCaseClash, []string{treeEntry("100644", "A.txt", text), treeEntry("100644", "a.txt", text)}},
		"two names, one folder": {RefusedCaseClash, []string{treeEntry("40000", "Dir", sub), treeEntry("40000", "dir", sub)}},
		"the same name twice":   {RefusedCaseClash, []string{treeEntry("100644", "a", text), treeEntry("100644", "a", text)}},
	}
	for _, n := range []string{"..", ".", ".git", ".GIT", "git~1", ".git ", ".git.", ".g\u200cit", "/etc", `..\x`, `C:\x`, "a:b", "nul", "x\x1b[2J", "a\nb"} {
		cases[fmt.Sprintf("file %q", n)] = struct {
			word    string
			entries []string
		}{RefusedBadName, []string{treeEntry("100644", n, text)}}
	}
	// git's list shows this name like the file b in a folder a, so only its check of the objects can see it.
	cases["a path as one name"] = struct {
		word    string
		entries []string
	}{RefusedBundle, []string{treeEntry("100644", "a/b", text)}}
	for _, n := range []string{"..", ".git", ".Git", "aux"} {
		cases[fmt.Sprintf("folder %q", n)] = struct {
			word    string
			entries []string
		}{RefusedBadName, []string{treeEntry("40000", n, sub)}}
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			tree := rawTree(t, repo, tc.entries...)
			head := rawCommit(t, repo, tree)
			private := t.TempDir()
			g, err := newGit(context.Background(), repo, private)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = readTree(context.Background(), g, head); tc.word != RefusedBundle {
				refusedAs(t, err, tc.word)
			}

			d := honest.again(t)
			objects := []string{head, tree, text}
			if strings.Contains(strings.Join(tc.entries, ""), "40000 ") {
				objects = append(objects, sub)
			}
			if tc.word == RefusedLink {
				objects = append(objects, target)
			}
			d.history(head, []string{}, 1, bundleOf(t, repo, "# v2 git bundle\n"+head+" HEAD\n", objects...))
			_, err = unpack(b.receiver(), d.bytes(t, a.key))
			if w := Word(err); w != tc.word && w != RefusedBundle { // git's own check may be the first to say no
				t.Fatalf("got %v, want %s or %s", err, tc.word, RefusedBundle)
			}
			clean(t)
		})
	}
}

// A few bytes that ask git for any amount of memory: with the size of one object, or with the number of them. The word has
// to be too_large: another one means that git took the memory first and noticed later that the rest is missing.
func TestMemoryBombs(t *testing.T) {
	ms := newFleet(t, 2)
	a, b := ms[0], ms[1]
	repo := small(t, a.dir)
	head := strings.Repeat("1", 40)
	entry := func(kind byte, size uint64) []byte { // the start of an object in a pack: kind and size, then compressed bytes
		out := []byte{kind<<4 | byte(size&15)}
		for size >>= 4; size > 0; size >>= 7 {
			out[len(out)-1] |= 0x80
			out = append(out, byte(size&0x7f))
		}
		return append(out, 0x78, 0x9c, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01)
	}
	objects := func(count uint32, first []byte) []byte {
		raw := append(binary.BigEndian.AppendUint32([]byte("PACK\x00\x00\x00\x02"), count), first...)
		sum := sha1.Sum(raw) // #nosec G401 -- the checksum at the end of git's pack format
		return append(raw, sum[:]...)
	}
	honest := newDraft(t, a, b, repo)
	clean := untouched(t, b)
	for name, bomb := range map[string]struct {
		raw  []byte
		long bool // a size of more than 32 bits
	}{
		"a commit of 300 MiB":     {objects(1, entry(1, 300<<20)), false},
		"a folder of 1 TiB":       {objects(1, entry(2, 1<<40)), true},
		"a tag of 8 EiB":          {objects(1, entry(4, 1<<63)), true},
		"a hundred million files": {objects(100_000_000, entry(3, 0)), false},
	} {
		t.Run(name, func(t *testing.T) {
			d := honest.again(t)
			d.history(head, []string{}, 1, append([]byte("# v2 git bundle\n"+head+" HEAD\n\n"), bomb.raw...))
			_, err := unpack(b.receiver(), d.bytes(t, a.key))
			if bomb.long && runtime.GOOS == "windows" && Word(err) == RefusedBundle {
				clean(t)
				return // an older git counts in 32 bits there: it takes the size for a small one and finds the object damaged
			}
			refusedAs(t, err, RefusedTooLarge)
			clean(t)
		})
	}
}

// Ten folders in each of ten folders, ten times over: eleven small objects that stand for ten thousand million files. Both
// sides have to stop counting.
func TestTreeBomb(t *testing.T) {
	ms := newFleet(t, 2)
	a, b := ms[0], ms[1]
	repo := small(t, a.dir)
	id := tgitIn(t, repo, "x\n", "hash-object", "-w", "--stdin")
	objects, mode := []string{id}, "100644"
	for range 10 {
		var entries []string
		for _, n := range strings.Split("abcdefghij", "") {
			entries = append(entries, treeEntry(mode, n, id))
		}
		id, mode = rawTree(t, repo, entries...), "40000"
		objects = append(objects, id)
	}
	head := rawCommit(t, repo, id)
	start := time.Now()
	g, err := newGit(context.Background(), repo, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	_, err = readTree(context.Background(), g, head)
	refusedAs(t, err, RefusedTooLarge)

	d := newDraft(t, a, b, repo)
	d.history(head, []string{}, 1, bundleOf(t, repo, "# v2 git bundle\n"+head+" HEAD\n", append(objects, head)...))
	clean := untouched(t, b)
	_, err = unpack(b.receiver(), d.bytes(t, a.key))
	refusedAs(t, err, RefusedTooLarge)
	clean(t)
	if took := time.Since(start); took > time.Minute {
		t.Errorf("it took %s to say no", took)
	}
}

// An old history with objects that "git fsck --strict" objects to does not travel as a whole. The work on top of it does,
// when the other machine has a clone (section 6 of the feature page).
func TestOldHistory(t *testing.T) {
	ms := newFleet(t, 2)
	a, b := ms[0], ms[1]
	repo := small(t, a.dir)
	text := tgitIn(t, repo, "old\n", "hash-object", "-w", "--stdin")
	sub := rawTree(t, repo, treeEntry("100644", "x.txt", text))
	old := rawCommit(t, repo, rawTree(t, repo, treeEntry("040000", "dir", sub))) // the zero in front is what some old tools wrote
	tgit(t, repo, "reset", "-q", "--hard", old)
	clone := filepath.Join(b.dir, "clone")
	tgit(t, b.dir, "clone", "-q", "--no-hardlinks", repo, clone)
	put(t, repo, "new.txt", "1\n")
	commit(t, repo, "on top")
	put(t, repo, "dir/x.txt", "changed\n")

	clean := untouched(t, b)
	_, raw := pack(t, a, options(a, b, repo))
	_, err := unpack(b.receiver(clone), raw)
	refusedAs(t, err, RefusedBundle)
	clean(t)

	o := options(a, b, repo)
	o.Base = []string{old}
	_, raw = pack(t, a, o)
	arr := mustUnpack(t, b.receiver(clone), raw)
	if x, y := snapshot(t, repo, false), snapshot(t, arr.Folder, false); x != y {
		t.Fatalf("the files differ:\n%s\n--- got\n%s", x, y)
	}
	if x, y := tgit(t, repo, "log", "--format=%H"), tgit(t, arr.Folder, "log", "--format=%H"); x != y {
		t.Fatalf("the history differs:\n%s\n--- got\n%s", x, y)
	}
}

// Small in the pack, huge on the disk: the size is known before anything is written out.
func TestCompressedGiants(t *testing.T) {
	ms := newFleet(t, 2)
	a, b := ms[0], ms[1]
	repo := small(t, a.dir)
	f, err := os.Create(filepath.Join(repo, "zeros"))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(maxFileBytes + 1); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	_, err = Prepare(context.Background(), options(a, b, repo)) // not committed: refused where it is read
	refusedAs(t, err, RefusedTooLarge)
	head := commit(t, repo, "zeros")
	_, err = Prepare(context.Background(), options(a, b, repo))
	refusedAs(t, err, RefusedTooLarge)

	remove(t, repo, "zeros")
	tgit(t, repo, "switch", "-q", "-c", "ok", "HEAD~1")
	d := newDraft(t, a, b, repo)
	objects := strings.Fields(tgit(t, repo, "rev-list", "--objects", "--no-object-names", head))
	d.history(head, []string{}, 2, bundleOf(t, repo, "# v2 git bundle\n"+head+" HEAD\n", objects...))
	if d.m.Bundle.Size > 1<<20 {
		t.Fatalf("the bundle has %d bytes, this test wants a small one", d.m.Bundle.Size)
	}
	clean := untouched(t, b)
	_, err = unpack(b.receiver(), d.bytes(t, a.key))
	refusedAs(t, err, RefusedTooLarge)
	clean(t)
}

// Programs named by the person's own settings, by the repository or by a pack: none is started, on neither side.
func TestNothingIsRun(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the traps are shell scripts")
	}
	ms := newFleet(t, 2)
	a, b := ms[0], ms[1]
	traps := t.TempDir()
	sprung := filepath.Join(traps, "sprung")
	trap := filepath.Join(traps, "trap.sh")
	if err := os.WriteFile(trap, []byte("#!/bin/sh\necho \"$0 $*\" >> '"+sprung+"'\ncat\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	hooks := filepath.Join(traps, "hooks")
	names := []string{"post-checkout", "pre-commit", "post-index-change", "reference-transaction", "post-merge", "pre-auto-gc", "fsmonitor-watchman", "post-rewrite", "update", "post-update", "pre-receive", "post-receive"}
	for _, n := range names {
		put(t, hooks, n, "#!/bin/sh\necho hook "+n+" >> '"+sprung+"'\n")
		setExec(t, hooks, n, true)
		put(t, traps, "template/hooks/"+n, "#!/bin/sh\necho template "+n+" >> '"+sprung+"'\n")
		setExec(t, traps, "template/hooks/"+n, true)
	}

	repo := small(t, a.dir)
	put(t, repo, ".gitattributes", "* filter=evil diff=evil merge=evil\n")
	put(t, repo, ".gitconfig", "[core]\n\tfsmonitor = "+trap+"\n")
	put(t, repo, ".githooks/post-checkout", "#!/bin/sh\necho repo hook >> '"+sprung+"'\n")
	setExec(t, repo, ".githooks/post-checkout", true)
	commit(t, repo, "traps")
	put(t, repo, "new.txt", "n\n")
	settings := "[core]\n\tfsmonitor = " + trap + "\n\thooksPath = " + hooks + "\n\tpager = " + trap + "\n\teditor = " + trap + "\n\tsshCommand = " + trap +
		"\n\taskPass = " + trap + "\n\talternateRefsCommand = " + trap + "\n\tgitProxy = " + trap + "\n[init]\n\ttemplateDir = " + filepath.Join(traps, "template") +
		"\n[diff]\n\texternal = " + trap + "\n[diff \"evil\"]\n\tcommand = " + trap + "\n\ttextconv = " + trap + "\n[merge \"evil\"]\n\tdriver = " + trap +
		"\n[credential]\n\thelper = " + trap + "\n[gpg]\n\tprogram = " + trap + "\n[log]\n\tshowSignature = true\n[commit]\n\tgpgSign = true\n[alias]\n\tstatus = !" + trap +
		"\n\trev-parse = !" + trap + "\n[uploadpack]\n\tpackObjectsHook = " + trap + "\n[pager]\n\tstatus = " + trap + "\n[sequence]\n\teditor = " + trap + "\n"
	filter := "[filter \"evil\"]\n\tclean = " + trap + "\n\tsmudge = " + trap + "\n\tprocess = " + trap + "\n\trequired = true\n"
	// The person's own settings may name filters; the repository's own may not (next test).
	put(t, os.Getenv("HOME"), ".gitconfig", settings+filter)
	conf, err := os.OpenFile(filepath.Join(repo, ".git", "config"), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conf.WriteString(settings); err != nil {
		t.Fatal(err)
	}
	_ = conf.Close()
	for _, n := range names {
		put(t, repo, ".git/hooks/"+n, "#!/bin/sh\necho own hook "+n+" >> '"+sprung+"'\n")
		setExec(t, repo, ".git/hooks/"+n, true)
	}
	// Variables of the shell that would redirect git, and a program called git in the workspace itself.
	put(t, repo, "git", "#!/bin/sh\necho planted git >> '"+sprung+"'\n")
	setExec(t, repo, "git", true)
	path := os.Getenv("PATH")
	t.Setenv("PATH", repo+":.:"+path)
	for _, v := range []string{"GIT_SSH_COMMAND", "GIT_EXTERNAL_DIFF", "GIT_ASKPASS", "GIT_PAGER", "GIT_EDITOR", "GIT_PROXY_COMMAND"} {
		t.Setenv(v, trap)
	}
	t.Setenv("GIT_DIR", filepath.Join(traps, "elsewhere"))
	t.Setenv("GIT_INDEX_FILE", filepath.Join(traps, "index"))
	t.Setenv("GIT_CONFIG_COUNT", "1")
	t.Setenv("GIT_CONFIG_KEY_0", "core.fsmonitor")
	t.Setenv("GIT_CONFIG_VALUE_0", trap)

	p, raw := pack(t, a, options(a, b, repo))
	t.Setenv("PATH", path) // the other machine
	arr := mustUnpack(t, b.receiver(), raw)
	t.Setenv("PATH", repo+":.:"+path)
	r := arr.Receipt
	if s, err := Settle(context.Background(), a.log, &r, a.pub, "work", options(a, b, repo).Now); err != nil || s.State != StateMoved {
		t.Fatalf("settled: %+v %v", s, err)
	}
	if text, err := os.ReadFile(sprung); err == nil {
		t.Fatalf("something was run:\n%s", text)
	}
	if len(p.Manifest.Files) != 2 {
		t.Fatalf("files: %+v", p.Manifest.Files)
	}
	// The new checkout has no hook and no setting of the old one.
	if _, err := os.Stat(filepath.Join(arr.Folder, ".git", "hooks")); err == nil {
		t.Fatal("the new checkout has hooks")
	}
	conf2, err := os.ReadFile(filepath.Join(arr.Folder, ".git", "config"))
	if err != nil || strings.Contains(string(conf2), "trap") || strings.Contains(string(conf2), "hooksPath") {
		t.Fatalf("settings: %s %v", conf2, err)
	}
	// Nor does its history say on which machine or account it was made.
	if logText, err := os.ReadFile(filepath.Join(arr.Folder, ".git", "logs", "HEAD")); err != nil || !strings.Contains(string(logText), "p2pnode teleport <teleport@p2pnode.invalid>") {
		t.Fatalf("log: %s %v", logText, err)
	}
}

func TestBrokenClassifiesPlatformObjectSizeAsTooLarge(t *testing.T) {
	err := &gitError{
		Refusal: Refusal{
			Word:   RefusedFailed,
			Detail: "git index-pack: fatal: object size too large for this platform",
		},
	}
	if got := Word(broken(err)); got != RefusedTooLarge {
		t.Fatalf("platform object-size refusal = %s, want %s", got, RefusedTooLarge)
	}
}
