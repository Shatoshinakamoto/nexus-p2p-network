package teleport

// hostile_test.go -- packs that a stolen or infected machine of the fleet could make (it holds a real key), packs of
// strangers, and packs that were changed on the way. Every one is refused with its fixed word, and afterwards the
// receiving machine looks as it did before: no folder, no temporary file, nothing outside.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
)

// sealRaw puts the frame around any bytes, signed with key.
func sealRaw(key ed25519.PrivateKey, raw []byte) []byte {
	b := []byte(magic)
	b = append(b, key.Public().(ed25519.PublicKey)...)
	b = append(b, ed25519.Sign(key, append([]byte(packDomain), raw...))...)
	b = binary.BigEndian.AppendUint32(b, uint32(len(raw)))
	return append(b, raw...)
}

// draft is a pack in parts, to be changed by a test.
type draft struct {
	m      Manifest
	bundle []byte
	files  []string // content of the files that are not deleted
}

func (d *draft) bytes(t *testing.T, key ed25519.PrivateKey) []byte {
	t.Helper()
	raw, err := json.Marshal(&d.m)
	if err != nil {
		t.Fatal(err)
	}
	return append(append(sealRaw(key, raw), d.bundle...), strings.Join(d.files, "")...)
}

func blob(b []byte) Blob {
	sum := sha256.Sum256(b)
	return Blob{Size: int64(len(b)), SHA256: hex.EncodeToString(sum[:])}
}

// file adds an uncommitted file. The list is kept in order.
func (d *draft) file(p, state, content string) {
	f := File{Path: p, State: state}
	i := 0
	if state != StateDeleted {
		b := blob([]byte(content))
		f.Size, f.SHA256 = b.Size, b.SHA256
	}
	for _, o := range d.m.Files {
		if o.Path < p && o.State != StateDeleted {
			i++
		}
	}
	if state != StateDeleted {
		d.files = slices.Insert(d.files, i, content)
	}
	d.m.Files = append(d.m.Files, f)
	slices.SortStableFunc(d.m.Files, func(a, b File) int { return strings.Compare(a.Path, b.Path) })
}

// newDraft makes an honest pack of a small checkout from a to b, taken apart, with an id of its own.
func newDraft(t *testing.T, a, b *machine, repo string) *draft {
	t.Helper()
	p, err := Prepare(context.Background(), options(a, b, repo))
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	raw := packBytes(t, p)[len(p.Head()):]
	d := &draft{m: p.Manifest, bundle: raw[:p.Manifest.Bundle.Size]}
	rest := raw[p.Manifest.Bundle.Size:]
	for _, f := range d.m.Files {
		if f.State != StateDeleted {
			d.files = append(d.files, string(rest[:f.Size]))
			rest = rest[f.Size:]
		}
	}
	return d
}

// again is d once more, with an id of its own: one honest pack serves all cases of a test.
func (d *draft) again(t *testing.T) *draft {
	c := &draft{m: d.m, bundle: d.bundle, files: slices.Clone(d.files)}
	c.m.Files, c.m.PackID = slices.Clone(d.m.Files), newID(t)
	return c
}

func newID(t *testing.T) string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

// untouched returns a function that fails a test when anything in m's folders changed since.
func untouched(t *testing.T, m *machine) func(t *testing.T) {
	t.Helper()
	look := func(t *testing.T) string {
		t.Helper()
		var out []string
		for _, l := range strings.Split(snapshot(t, m.dir, true), "\n") {
			if !strings.HasPrefix(l, "teleport-log.json") && !strings.HasPrefix(l, "fleet.json") {
				out = append(out, l)
			}
		}
		return strings.Join(append(out, listing(t, m.into)...), "\n")
	}
	before := look(t)
	return func(t *testing.T) {
		t.Helper()
		if after := look(t); after != before {
			t.Fatalf("a refused pack left something behind:\n%s\n--- before\n%s", after, before)
		}
	}
}

func TestHostileManifest(t *testing.T) {
	ms := newFleet(t, 3)
	a, b, c := ms[0], ms[1], ms[2]
	stranger := newMachine(t)
	repo := small(t, a.dir)
	put(t, b.into, "mine/keep.txt", "this folder was here first\n")
	clean := untouched(t, b)
	now := time.Now().UTC().Truncate(time.Second)
	stamp := func(d time.Duration) string { return now.Add(d).Format(time.RFC3339) }

	// The unchanged draft is a good pack, so every refusal below comes from the one thing the case changes.
	good := newDraft(t, a, b, repo)
	good.m.PackID = newID(t)
	arr := mustUnpack(t, b.receiver(), good.bytes(t, a.key))
	if err := os.RemoveAll(arr.Folder); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name, word string
		change     func(d *draft)
	}{
		{"other schema", RefusedMalformed, func(d *draft) { d.m.Schema = "nexus-teleport/2" }},
		{"pack id with a path", RefusedMalformed, func(d *draft) { d.m.PackID = "../../../../../../../../../etc/pa" }},
		{"for another device", RefusedNotForMe, func(d *draft) { d.m.To = c.pub }},
		{"to the sender itself", RefusedMalformed, func(d *draft) { d.m.To = a.pub }},
		{"another fleet", RefusedOtherFleet, func(d *draft) { d.m.FleetID = strings.Repeat("ab", 32) }},
		{"names another sender", RefusedForged, func(d *draft) { d.m.From = c.pub }},
		{"made in the future", RefusedTime, func(d *draft) { d.m.Created, d.m.Expires = stamp(10*time.Minute), stamp(time.Hour) }},
		{"run out", RefusedTime, func(d *draft) { d.m.Created, d.m.Expires = stamp(-2*time.Hour), stamp(-time.Second) }},
		{"valid for too long", RefusedTime, func(d *draft) { d.m.Expires = stamp(MaxLifetime + time.Minute) }},
		{"valid for ever", RefusedTime, func(d *draft) { d.m.Expires = "9999-12-31T23:59:59Z" }},
		{"ends before it starts", RefusedTime, func(d *draft) { d.m.Created, d.m.Expires = stamp(0), stamp(-time.Minute) }},
		{"a date in another form", RefusedMalformed, func(d *draft) { d.m.Expires = now.Add(time.Hour).In(time.FixedZone("x", 3600)).Format(time.RFC3339) }},
		{"head is no commit id", RefusedMalformed, func(d *draft) { d.m.Head = "--upload-pack=evil" }},
		{"head is another commit", RefusedBundle, func(d *draft) { d.m.Head = strings.Repeat("1", 40) }},
		{"base that nobody has", RefusedBaseMissing, func(d *draft) { d.m.Base = []string{strings.Repeat("1", 40)} }},
		{"base is an option", RefusedMalformed, func(d *draft) { d.m.Base = []string{"--all"} }},
		{"wrong number of commits", RefusedBundle, func(d *draft) { d.m.Commits = 7 }},
		{"no commits, but a bundle", RefusedMalformed, func(d *draft) { d.m.Commits = 0 }},
		{"negative number of commits", RefusedMalformed, func(d *draft) { d.m.Commits = -1 }},
		{"other committed files", RefusedMismatch, func(d *draft) { d.m.Tree.SHA256 = strings.Repeat("0", 64) }},
		{"other number of committed files", RefusedMismatch, func(d *draft) { d.m.Tree.Files++ }},

		{"bundle of 4 EiB", RefusedTooLarge, func(d *draft) { d.m.Bundle.Size = 1 << 62 }},
		{"bundle of negative size", RefusedTooLarge, func(d *draft) { d.m.Bundle.Size = -1 }},
		{"bundle larger than it is", RefusedForged, func(d *draft) { d.m.Bundle.Size++ }},
		{"bundle smaller than it is", RefusedForged, func(d *draft) { d.m.Bundle.Size-- }},
		{"committed files of 1 EiB", RefusedTooLarge, func(d *draft) { d.m.Tree.Bytes = 1 << 60 }},
		{"a billion committed files", RefusedTooLarge, func(d *draft) { d.m.Tree.Files = 1e9 }},
		{"file of 4 EiB", RefusedTooLarge, func(d *draft) { d.m.Files[0].Size = 1 << 62 }},
		{"file of negative size", RefusedTooLarge, func(d *draft) { d.m.Files[0].Size = -5 }},
		{"file larger than it is", RefusedCut, func(d *draft) { d.m.Files[0].Size += 100 }},
		{"files that add up to too much", RefusedTooLarge, func(d *draft) {
			for i := range 6 {
				d.m.Files = append(d.m.Files, File{Path: fmt.Sprintf("z%d", i), State: StateNew, Size: maxFileBytes, SHA256: strings.Repeat("0", 64)})
			}
		}},
		{"too many files", RefusedTooLarge, func(d *draft) {
			d.m.Files = nil
			for i := range MaxFiles + 1 {
				d.m.Files = append(d.m.Files, File{Path: fmt.Sprintf("f%06d", i), State: StateNew, SHA256: strings.Repeat("0", 64)})
			}
		}},
		{"other content than the hash says", RefusedForged, func(d *draft) { d.files[0] = "one\nTWO\n" }},
		{"other bundle than the hash says", RefusedForged, func(d *draft) { d.bundle = bytes.Clone(d.bundle); d.bundle[len(d.bundle)/2] ^= 1 }},

		{"same file twice", RefusedMalformed, func(d *draft) { d.file("new.txt", StateNew, "1"); d.file("new.txt", StateNew, "2") }},
		{"files not in order", RefusedMalformed, func(d *draft) { d.file("new.txt", StateNew, "1"); slices.Reverse(d.m.Files) }},
		{"unknown state", RefusedMalformed, func(d *draft) { d.m.Files[0].State = "link" }},
		{"deleted file with content", RefusedMalformed, func(d *draft) { d.m.Files[0].State = StateDeleted }},
		{"deleted file that was never there", RefusedMismatch, func(d *draft) { d.file("x", StateDeleted, "") }},
		{"changed file that was never there", RefusedMismatch, func(d *draft) { d.file("x", StateChanged, "1") }},
		{"new file that is committed", RefusedMismatch, func(d *draft) { d.m.Files[0].State = StateNew }},
		{"changed file that is not changed", RefusedMismatch, func(d *draft) {
			d.files[0] = "one\n"
			d.m.Files[0].Size, d.m.Files[0].SHA256 = blob([]byte("one\n")).Size, blob([]byte("one\n")).SHA256
		}},
		{"two files that differ by case", RefusedCaseClash, func(d *draft) { d.file("New.txt", StateNew, "1"); d.file("new.TXT", StateNew, "2") }},
		{"a committed file in another case", RefusedCaseClash, func(d *draft) { d.file("readme.md", StateNew, "1") }},
		{"two folders that differ by case", RefusedCaseClash, func(d *draft) { d.file("Dir/a", StateNew, "1"); d.file("dir/b", StateNew, "2") }},
		{"a file and a folder at once", RefusedCaseClash, func(d *draft) { d.file("x", StateNew, "1"); d.file("x/y", StateNew, "2") }},
		{"a file below a committed file", RefusedCaseClash, func(d *draft) { d.file("README.md/y", StateNew, "2") }},
		{"an LFS pointer", RefusedLFS, func(d *draft) {
			d.file("x", StateNew, "version https://git-lfs.github.com/spec/v1\noid sha256:0\nsize 1\n")
		}},

		{"left out with a colour code", RefusedMalformed, func(d *draft) { d.m.LeftOut = []string{"\x1b[31mred"} }},
		{"no lists", RefusedMalformed, func(d *draft) { d.m.LeftOut = nil }},
	}
	for _, n := range []string{"..", ".", "", "a/b", `a\b`, ".git", ".GIT", "git~1", ".teleport-1", ".Teleport-x", "CON", "nul.txt", "a:b", "x.", "x ", "\u202egnp.exe", strings.Repeat("n", 256)} {
		cases = append(cases, struct {
			name, word string
			change     func(d *draft)
		}{fmt.Sprintf("folder %q", n), RefusedBadName, func(d *draft) { d.m.Repo = n }})
	}
	for _, n := range []string{"", "-x", "../x", "a..b", "a/.b", "x.lock", "a b", "a~1", "@", "a@{1}", "x/", "/x", "a\x00b", "a\nb", strings.Repeat("b", 201)} {
		cases = append(cases, struct {
			name, word string
			change     func(d *draft)
		}{fmt.Sprintf("branch %q", n), RefusedBadName, func(d *draft) { d.m.Branch = n }})
	}
	for _, n := range []string{"ext::sh -c touch% x", "--upload-pack=x", "file:///etc", "/etc", "https://me:pw@example.invalid/x", "http://example.invalid/x", "a\nb"} {
		cases = append(cases, struct {
			name, word string
			change     func(d *draft)
		}{fmt.Sprintf("remote %q", n), RefusedMalformed, func(d *draft) { d.m.Remote = n }})
	}
	for _, n := range badPaths {
		cases = append(cases, struct {
			name, word string
			change     func(d *draft)
		}{fmt.Sprintf("path %q", n), RefusedBadName, func(d *draft) { d.file(n, StateNew, "x") }})
	}
	base := newDraft(t, a, b, repo)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := base.again(t)
			tc.change(d)
			_, err := unpack(b.receiver(), d.bytes(t, a.key))
			refusedAs(t, err, tc.word)
			clean(t)
		})
	}

	t.Run("a stranger", func(t *testing.T) {
		d := newDraft(t, a, b, repo)
		d.m.From = stranger.pub
		_, err := unpack(b.receiver(), d.bytes(t, stranger.key))
		refusedAs(t, err, RefusedNotMember)
		_, err = unpack(b.receiver(), newDraft(t, a, b, repo).bytes(t, stranger.key)) // names a member, signed by nobody we know
		refusedAs(t, err, RefusedForged)
		_, err = unpack(stranger.receiver(), d.bytes(t, a.key))
		if Word(err) != RefusedForged && Word(err) != RefusedSelf {
			t.Fatal(err)
		}
	})
	t.Run("text that is not what this program writes", func(t *testing.T) {
		raw, _ := json.Marshal(&newDraft(t, a, b, repo).m)
		for name, change := range map[string]func(s string) string{
			"a space":         func(s string) string { return strings.Replace(s, `":`, `": `, 1) },
			"an extra field":  func(s string) string { return strings.Replace(s, `{`, `{"evil":1,`, 1) },
			"a doubled field": func(s string) string { return strings.Replace(s, `{`, `{"to":"`+c.pub+`",`, 1) },
			"another case":    func(s string) string { return strings.Replace(s, `"pack_id"`, `"PACK_ID"`, 1) },
			"text after it":   func(s string) string { return s + "{}" },
			"no JSON":         func(string) string { return "\x00\x01" },
			"an array":        func(s string) string { return "[" + s + "]" },
			"null":            func(string) string { return "null" },
			"a deep nest":     func(string) string { return strings.Repeat("[", 100000) },
		} {
			_, err := unpack(b.receiver(), sealRaw(a.key, []byte(change(string(raw)))))
			if Word(err) != RefusedMalformed && Word(err) != RefusedForged {
				t.Errorf("%s: %v", name, err)
			}
		}
		clean(t)
	})
	if _, err := os.Stat(filepath.Join(b.into, "mine", "keep.txt")); err != nil {
		t.Fatal(err)
	}
	if rs, err := b.log.Records(); err != nil || len(rs) != 1 {
		t.Fatalf("a refused pack is in the log: %+v %v", rs, err)
	}
}

// badPaths may not appear in a pack: they leave the folder, stand for git's own folder, or mean something else on another
// system.
var badPaths = []string{"../x", "a/../../x", "..", "/etc/passwd", "//host/share", `C:\x`, "C:x", `..\x`, `a\b`, "a//b", "a/", "/", "", ".", "./x",
	".git/hooks/post-checkout", ".git", ".GIT/config", ".gIt/x", "sub/.git/config", "git~1/config", "GIT~1/x", ".git./x", ".git /x", ".git\u200c/config", ".g\u200dit/config",
	"a\x00b", "a\nb", "a\x1b[2Jb", "a\u202eb", "a\u2066b", "a\xffb", "aux", "AUX.txt", "x/com1", "x/lpt9.log", "nul", "conin$", "a:stream", "a*b", "a?b", `a"b`, "a|b", "a<b", "x.", "x ", "x/y./z",
	strings.Repeat("n", 256), strings.Repeat("d/", 512) + "x"}

// Bytes that change on the way: wherever one byte flips, the pack is refused; wherever it is cut, too.
func TestChangedAndCutPacks(t *testing.T) {
	ms := newFleet(t, 2)
	a, b := ms[0], ms[1]
	p, raw := pack(t, a, options(a, b, small(t, a.dir)))
	clean := untouched(t, b)
	head := len(p.Head())
	places := []int{0, len(magic) - 1, len(magic), len(magic) + 31, len(magic) + 32, len(magic) + 95, len(magic) + 96, len(magic) + 99, len(magic) + 100, head - 1, head, head + 20, head + int(p.Manifest.Bundle.Size) - 1, len(raw) - 1}
	for i := 7; i < len(raw); i += len(raw)/40 + 1 {
		places = append(places, i)
	}
	for _, i := range places {
		bad := bytes.Clone(raw)
		bad[i] ^= 0x20
		if _, err := unpack(b.receiver(), bad); err == nil || Word(err) == RefusedFailed {
			t.Fatalf("byte %d of %d changed: %v", i, len(raw), err)
		}
		if _, err := unpack(b.receiver(), raw[:i]); Word(err) != RefusedCut {
			t.Fatalf("cut after %d of %d bytes: %v", i, len(raw), err)
		}
	}
	_, err := unpack(b.receiver(), append(bytes.Clone(raw), 0))
	refusedAs(t, err, RefusedCut)
	clean(t)
	mustUnpack(t, b.receiver(), raw)
}

func TestMembershipIsAskedAgain(t *testing.T) {
	ms := newFleet(t, 3)
	a, b, c := ms[0], ms[1], ms[2]
	repo := small(t, a.dir)
	clean := untouched(t, b)
	_, raw := pack(t, a, options(a, b, repo))
	p2, raw2 := pack(t, a, options(a, b, repo))
	in, err := b.receiver().Accept(context.Background(), bytes.NewReader(raw2), "")
	if err != nil {
		t.Fatal(err)
	}
	// The person removes the lost machine a, from c; b hears of it while a pack of a is on its way.
	c.op(fleet.KindRemove, a.pub, "")
	c.sync(b)
	_, err = unpack(b.receiver(), raw)
	refusedAs(t, err, RefusedRemoved)
	_, err = in.Unpack(context.Background(), bytes.NewReader(raw2[len(p2.Head()):]))
	refusedAs(t, err, RefusedRemoved)
	clean(t)
	if rs, _ := b.log.Records(); len(rs) != 0 {
		t.Fatalf("log: %+v", rs)
	}
	// A machine that was removed itself takes nothing in, and nobody makes a pack for it.
	_, _, err = Members(a.keeper, time.Now(), a.pub, b.pub)
	if err != nil {
		t.Fatalf("a does not know yet: %v", err)
	}
	c.sync(a)
	_, _, err = Members(a.keeper, time.Now(), a.pub, b.pub)
	refusedAs(t, err, RefusedSelf)
	_, _, err = Members(c.keeper, time.Now(), c.pub, a.pub)
	refusedAs(t, err, RefusedRemoved)
}

// A fleet log that is damaged, or that somebody else can write, stops everything.
func TestBrokenFleetLog(t *testing.T) {
	ms := newFleet(t, 2)
	a, b := ms[0], ms[1]
	_, raw := pack(t, a, options(a, b, small(t, a.dir)))
	if err := os.WriteFile(b.keeper.Path(), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := unpack(b.receiver(), raw)
	refusedAs(t, err, RefusedFailed)
	remove(t, b.dir, "fleet.json")
	_, err = unpack(b.receiver(), raw)
	refusedAs(t, err, RefusedSelf)
}

func TestReplay(t *testing.T) {
	ms := newFleet(t, 2)
	a, b := ms[0], ms[1]
	_, raw := pack(t, a, options(a, b, small(t, a.dir)))
	first := mustUnpack(t, b.receiver(), raw)
	r := b.receiver()
	r.Name = "again"
	_, err := unpack(r, raw)
	refusedAs(t, err, RefusedReplay)
	// Not even when the first workspace is gone.
	if err := os.RemoveAll(first.Folder); err != nil {
		t.Fatal(err)
	}
	_, err = unpack(b.receiver(), raw)
	refusedAs(t, err, RefusedReplay)
	if left := listing(t, b.into); len(left) != 0 {
		t.Fatalf("left: %q", left)
	}

	// Many at the same time: one wins.
	_, raw = pack(t, a, options(a, b, filepath.Join(a.dir, "project")))
	var wg sync.WaitGroup
	words := make(chan string, 6)
	for range cap(words) {
		wg.Go(func() {
			_, err := unpack(b.receiver(), raw)
			words <- Word(err)
		})
	}
	wg.Wait()
	close(words)
	count := map[string]int{}
	for w := range words {
		count[w]++
	}
	if count[""] != 1 || count[RefusedReplay] != 5 {
		t.Fatalf("results: %v", count)
	}
	if left := listing(t, b.into); len(left) != 1 {
		t.Fatalf("in the target folder: %q", left)
	}
}

// Whatever has the name already stays as it is: a folder, an empty folder, a file, a link, also one that points nowhere.
func TestNeverOverSomethingThatExists(t *testing.T) {
	ms := newFleet(t, 2)
	a, b := ms[0], ms[1]
	repo := small(t, a.dir)
	put(t, b.into, "project/mine.txt", "mine\n")
	if err := os.Mkdir(filepath.Join(b.into, "empty"), 0o755); err != nil {
		t.Fatal(err)
	}
	put(t, b.into, "file", "mine\n")
	taken := []string{"project", "empty", "file"}
	if canLink(t) {
		for link, target := range map[string]string{"link": filepath.Join(b.into, "empty"), "dangling": filepath.Join(b.into, "nowhere")} {
			if err := os.Symlink(target, filepath.Join(b.into, link)); err != nil {
				t.Fatal(err)
			}
			taken = append(taken, link)
		}
	}
	clean := untouched(t, b)
	p, raw := pack(t, a, options(a, b, repo)) // a refusal does not use it up
	for _, n := range taken {
		r := b.receiver()
		r.Name = n
		_, err := unpack(r, raw)
		refusedAs(t, err, RefusedExists)
	}
	for _, n := range []string{"../out", "a/b", ".git", ".teleport-9", ".."} {
		r := b.receiver()
		r.Name = n
		_, err := unpack(r, raw)
		refusedAs(t, err, RefusedBadName)
	}
	clean(t)
	// The name is taken after Accept looked: the last step still sees it.
	r := b.receiver()
	r.Name = "late"
	src := bytes.NewReader(raw)
	in, err := r.Accept(context.Background(), src, "")
	if err != nil {
		t.Fatal(err)
	}
	put(t, b.into, "late/mine.txt", "mine\n")
	_, err = in.Unpack(context.Background(), src)
	refusedAs(t, err, RefusedExists)
	if got := listing(t, filepath.Join(b.into, "late")); len(got) != 1 {
		t.Fatalf("late: %q", got)
	}
	if rs, _ := b.log.Records(); len(rs) != 0 {
		t.Fatalf("log: %+v", rs)
	}
	// Without a chosen name, a pack goes beside a folder of the same name; when that is taken as well, nowhere.
	put(t, b.into, "project-"+p.Manifest.PackID[:8]+"/x", "mine\n")
	_, err = unpack(b.receiver(), raw)
	refusedAs(t, err, RefusedExists)
	_, raw = pack(t, a, options(a, b, repo))
	if arr := mustUnpack(t, b.receiver(), raw); !strings.HasPrefix(filepath.Base(arr.Folder), "project-") {
		t.Fatal(arr.Folder)
	}
}
