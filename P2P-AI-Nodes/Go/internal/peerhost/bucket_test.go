package peerhost

// bucket_test.go -- the promises of buckets: limits hold under parallel use, a broken upload goes on and a crashed one ends,
// providers get and drop what they should, and one secret brings everything back on an empty computer.

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"
)

const owner1 = "key-1"

func openBuckets(t *testing.T, h *Home, mod func(*BucketOptions)) *Buckets {
	t.Helper()
	o := BucketOptions{FileBytes: 16 << 20, OwnerBytes: 32 << 20, TotalBytes: 64 << 20, OwnerBuckets: 5, Logf: t.Logf}
	if mod != nil {
		mod(&o)
	}
	b, err := h.OpenBuckets(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Close)
	return b
}

func mustBucket(t *testing.T, b *Buckets, name string) Bucket {
	t.Helper()
	m, err := b.Create(owner1, name, false)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func put(t *testing.T, b *Buckets, id, name string, data []byte) {
	t.Helper()
	if _, err := b.Put(t.Context(), id, name, bytes.NewReader(data), PutOptions{Length: int64(len(data))}); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
}

func read(t *testing.T, b *Buckets, id, name string) []byte {
	t.Helper()
	r, _, err := b.Open(t.Context(), id, name)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	defer r.Close()
	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return out
}

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func blocksOnDisk(t *testing.T, h *Home) int {
	t.Helper()
	l, err := h.store.List()
	if err != nil {
		t.Fatal(err)
	}
	return len(l)
}

func TestBucketSizesAndReader(t *testing.T) {
	b := openBuckets(t, newHome(t), nil)
	id := mustBucket(t, b, "a").ID
	for _, n := range []int{0, 1, sealPlain - 1, sealPlain, sealPlain + 1, 2 * sealPlain} {
		data := randomBytes(t, n)
		put(t, b, id, "known", data)
		if !bytes.Equal(read(t, b, id, "known"), data) {
			t.Fatalf("%d bytes came back wrong", n)
		}
		if _, err := b.Put(t.Context(), id, "unknown", iotest.HalfReader(bytes.NewReader(data)), PutOptions{Length: -1}); err != nil {
			t.Fatal(err)
		}
		r, f, err := b.Open(t.Context(), id, "unknown")
		if err != nil || f.Size != int64(n) || f.Key != nil {
			t.Fatalf("%+v %v", f, err)
		}
		if err := iotest.TestReader(r, data); n < 10 && err != nil {
			t.Fatal(err)
		}
		if n > sealPlain {
			if _, err := r.Seek(sealPlain-1, io.SeekStart); err != nil {
				t.Fatal(err)
			}
			two := make([]byte, 2)
			if _, err := io.ReadFull(r, two); err != nil || !bytes.Equal(two, data[sealPlain-1:sealPlain+1]) {
				t.Fatalf("%v", err)
			}
		}
		_ = r.Close()
	}
	// Replaced files left nothing behind: 2 files of 2 blocks, and the list of buckets.
	if n := blocksOnDisk(t, b.h); n != 5 {
		t.Fatalf("%d blocks", n)
	}
}

func TestBucketReaderSurvivesDelete(t *testing.T) {
	b := openBuckets(t, newHome(t), nil)
	id, data := mustBucket(t, b, "a").ID, randomBytes(t, 3<<20)
	put(t, b, id, "f", data)
	r, _, err := b.Open(t.Context(), id, "f")
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Delete(id, "f"); err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(r); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("a running download broke: %v", err)
	}
	if b.Used(owner1) == 0 {
		t.Fatal("blocks in use are not counted")
	}
	_ = r.Close()
	_ = r.Close()
	if n := b.Used(owner1); n != 0 || blocksOnDisk(t, b.h) != 1 {
		t.Fatalf("%d bytes stay", n)
	}
}

func TestBucketLimits(t *testing.T) {
	b := openBuckets(t, newHome(t), func(o *BucketOptions) { o.FileBytes, o.OwnerBytes, o.TotalBytes = 4<<20, 8<<20, 10<<20 })
	id := mustBucket(t, b, "a").ID
	put := func(name string, n int, o PutOptions) error {
		o.Length = -1
		_, err := b.Put(t.Context(), id, name, bytes.NewReader(make([]byte, n)), o)
		return err
	}
	if err := put("big", 5<<20, PutOptions{}); !errors.Is(err, ErrFileTooBig) {
		t.Fatalf("%v", err)
	}
	if err := put("max", 11, PutOptions{Max: 10}); !errors.Is(err, ErrFileTooBig) {
		t.Fatalf("%v", err)
	}
	// SECURITY: many uploads at once must not pass the limit together (CWE-367).
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() { _ = put(fmt.Sprint("p", i), 3<<20, PutOptions{}) })
	}
	wg.Wait()
	if n := b.Used(owner1); n > 8<<20 || n%(3<<20+4*tagSize) != 0 {
		t.Fatalf("%d bytes used", n)
	}
	for _, f := range b.List(owner1) {
		if f.Files > 2 {
			t.Fatalf("%+v", f)
		}
	}
	if err := b.Remove(id, true); err != nil {
		t.Fatal(err)
	}
	if b.Used(owner1) != 0 || b.total != 0 {
		t.Fatal("the count is wrong after a delete")
	}
	b.free = func(string) int64 { return -1 } // unknown free space counts as none
	id = mustBucket(t, b, "b").ID
	if err := put("x", 1, PutOptions{}); !errors.Is(err, ErrStoreFull) {
		t.Fatalf("%v", err)
	}
	for i := range 5 {
		_, err := b.Create(owner1, fmt.Sprint("n", i), false)
		if (i < 4) != (err == nil) {
			t.Fatalf("bucket %d: %v", i, err)
		}
	}
	if _, err := b.Create("../x", "a", false); !errors.Is(err, ErrOwner) {
		t.Fatalf("%v", err)
	}
}

func TestBucketPages(t *testing.T) {
	b := openBuckets(t, newHome(t), nil)
	id := mustBucket(t, b, "a").ID
	names := []string{"a.txt", "b/1", "b/2", "b/c/3", "b0", "c/x", "d"}
	for _, n := range names {
		put(t, b, id, n, []byte("x"))
	}
	walk := func(prefix string, folders bool) string {
		var got []string
		for after, i := "", 0; ; i++ {
			p, err := b.Files(id, prefix, after, folders, 1)
			if err != nil || i > 20 {
				t.Fatal(err)
			}
			for _, f := range p.Files {
				got = append(got, f.Name)
			}
			got = append(got, p.Folders...)
			if after = p.Next; after == "" {
				return strings.Join(got, " ")
			}
		}
	}
	for _, c := range []struct {
		prefix  string
		folders bool
		want    string
	}{{"", false, strings.Join(names, " ")}, {"", true, "a.txt b/ b0 c/ d"}, {"b/", true, "b/1 b/2 b/c/"}, {"b", true, "b/ b0"}, {"zz", true, ""}} {
		if got := walk(c.prefix, c.folders); got != c.want {
			t.Errorf("%q %v: %q, want %q", c.prefix, c.folders, got, c.want)
		}
	}
}

func TestBucketFileCheck(t *testing.T) {
	var seen []byte
	b := openBuckets(t, newHome(t), func(o *BucketOptions) {
		o.Check = func(_ context.Context, r io.Reader) error {
			seen, _ = io.ReadAll(r)
			if bytes.Contains(seen, []byte("bad")) {
				return ErrRefused
			}
			return nil
		}
	})
	id := mustBucket(t, b, "a").ID
	put(t, b, id, "good", []byte("good"))
	if _, err := b.Put(t.Context(), id, "good", strings.NewReader("bad"), PutOptions{Length: -1}); !errors.Is(err, ErrRefused) {
		t.Fatalf("%v", err)
	}
	if string(seen) != "bad" || string(read(t, b, id, "good")) != "good" {
		t.Fatal("a refused file replaced the old one")
	}
	token, _, err := b.StartUpload(t.Context(), id, "up", PutOptions{Length: 3})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Append(t.Context(), token, 0, 3, strings.NewReader("bad")); !errors.Is(err, ErrRefused) {
		t.Fatalf("%v", err)
	}
	if n := b.Used(owner1); n != 4+tagSize {
		t.Fatalf("%d bytes used", n)
	}
}

func TestUploadBreaksAndRestarts(t *testing.T) {
	h := newHome(t)
	b := openBuckets(t, h, nil)
	id, data := mustBucket(t, b, "a").ID, randomBytes(t, 5<<19)
	token, _, err := b.StartUpload(t.Context(), id, "f", PutOptions{Length: int64(len(data))})
	if err != nil {
		t.Fatal(err)
	}
	// The connection breaks in the second block: the first is kept.
	broken := io.MultiReader(bytes.NewReader(data[:sealPlain+99]), iotest.ErrReader(io.ErrUnexpectedEOF))
	st, err := b.Append(t.Context(), token, 0, -1, broken)
	if err != nil || st.Offset != sealPlain || st.Done {
		t.Fatalf("%+v %v", st, err)
	}
	// Nothing in the home folder gives the token away. Closed first: Windows lets nobody read the lock file while it is held.
	b.Close()
	if err := filepath.WalkDir(h.dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, err := os.ReadFile(p)
		if strings.Contains(p, token) || bytes.Contains(raw, []byte(token)) {
			t.Errorf("the token is in %s", p)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// A new start of the program goes on at the same place, and the hash covers both parts.
	b = openBuckets(t, h, nil)
	if st, err = b.Upload(token); err != nil || st.Offset != sealPlain {
		t.Fatalf("%+v %v", st, err)
	}
	if st, err = b.Append(t.Context(), token, sealPlain, -1, bytes.NewReader(data[sealPlain:])); err != nil || !st.Done {
		t.Fatalf("%+v %v", st, err)
	}
	put(t, b, id, "whole", data)
	p, err := b.Files(id, "", "", false, 10)
	if err != nil || p.Files[0].SHA256 != p.Files[1].SHA256 || !bytes.Equal(read(t, b, id, "f"), data) {
		t.Fatalf("%+v %v", p, err)
	}
	// The program ends in the middle of a piece: that upload is over, and its blocks are gone after the next start.
	token, _, err = b.StartUpload(t.Context(), id, "g", PutOptions{Length: int64(len(data))})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = b.Append(t.Context(), token, 0, sealPlain, bytes.NewReader(data[:sealPlain])); err != nil {
		t.Fatal(err)
	}
	u := b.uploads[tokenID(token)]
	u.Open = true
	if err := b.saveUpload(u); err != nil {
		t.Fatal(err)
	}
	b.Close()
	n := blocksOnDisk(t, h)
	b = openBuckets(t, h, nil)
	if _, err := b.Upload(token); !errors.Is(err, ErrNoUpload) || blocksOnDisk(t, h) >= n {
		t.Fatalf("%v, %d blocks after %d", err, blocksOnDisk(t, h), n)
	}
}

func TestUploadEndsInTime(t *testing.T) {
	b := openBuckets(t, newHome(t), nil)
	id := mustBucket(t, b, "a").ID
	token, _, err := b.StartUpload(t.Context(), id, "f", PutOptions{Length: 5 << 20})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Append(t.Context(), token, 0, sealPlain, bytes.NewReader(make([]byte, sealPlain))); err != nil {
		t.Fatal(err)
	}
	// A bucket that is deleted while a piece arrives takes the upload with it, and no byte stays counted.
	pr, pw := io.Pipe()
	done := make(chan error)
	go func() { _, err := b.Append(context.Background(), token, sealPlain, -1, pr); done <- err }()
	if _, err := pw.Write(make([]byte, 10)); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Upload(token); !errors.Is(err, ErrUploadBusy) {
		t.Fatalf("%v", err)
	}
	if err := b.Remove(id, true); err != nil {
		t.Fatal(err)
	}
	_ = pw.Close()
	if err := <-done; !errors.Is(err, ErrNoUpload) || b.Used(owner1) != 0 {
		t.Fatalf("%v, %d bytes", err, b.Used(owner1))
	}
	id = mustBucket(t, b, "b").ID
	if token, _, err = b.StartUpload(t.Context(), id, "f", PutOptions{Length: 5 << 20}); err != nil {
		t.Fatal(err)
	}
	b.h.now = func() time.Time { return time.Now().Add(25 * time.Hour) }
	b.sweepUploads()
	if _, err := b.Upload(token); !errors.Is(err, ErrNoUpload) || len(b.uploads) != 0 {
		t.Fatalf("%v", err)
	}
}

func TestBucketLinksEnd(t *testing.T) {
	b := openBuckets(t, newHome(t), nil)
	id := mustBucket(t, b, "a").ID
	l := Link{Bucket: id, Name: "f", Until: time.Now().Unix() + 60, By: owner1}
	tok, err := b.MakeLink(l)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := b.OpenLink(tok); err != nil || got.Name != "f" || got.Put {
		t.Fatalf("%+v %v", got, err)
	}
	other := openBuckets(t, newHome(t), nil) // another gateway
	for i, f := range []func() (*Buckets, string){
		func() (*Buckets, string) { return other, tok },
		func() (*Buckets, string) { return b, tok[:20] + "A" + tok[21:] + "A" },
		func() (*Buckets, string) { return b, "" },
		func() (*Buckets, string) {
			b.h.now = func() time.Time { return time.Now().Add(time.Hour) }
			return b, tok
		},
	} {
		x, bad := f()
		if _, err := x.OpenLink(bad); !errors.Is(err, ErrLink) {
			t.Errorf("case %d: %v", i, err)
		}
	}
	b.h.now = time.Now
	if _, err := b.EndLinks(id); err != nil {
		t.Fatal(err)
	}
	if _, err := b.OpenLink(tok); !errors.Is(err, ErrLink) {
		t.Fatalf("%v", err)
	}
	l.Until += 8 * daySeconds
	if _, err := b.MakeLink(l); err == nil {
		t.Fatal("a link for more than 7 days was made")
	}
}

func TestBucketsAtProviders(t *testing.T) {
	h := newHome(t)
	b := openBuckets(t, h, nil)
	if err := b.Sync(t.Context()); err != nil { // no provider yet: nothing to do
		t.Fatal(err)
	}
	r1, r2 := startRig(t, nil, h), startRig(t, nil, h)
	setProviders(t, h, 2, r1, r2)
	id, data := mustBucket(t, b, "a").ID, randomBytes(t, 3<<20)
	put(t, b, id, "dir/f", data)
	put(t, b, id, "old", []byte("old"))
	if err := b.Delete(id, "old"); err != nil {
		t.Fatal(err)
	}
	if b.State().Waiting != 1 {
		t.Fatalf("%+v", b.State())
	}
	if err := b.Sync(t.Context()); err != nil {
		t.Fatalf("%v %+v", err, b.State())
	}
	if s := b.State(); s.Waiting != 0 || len(s.Providers) != 2 {
		t.Fatalf("%+v", s)
	}
	if err := b.check(t.Context()); err != nil {
		t.Fatal(err)
	}
	// Another program cannot change the folder meanwhile.
	h2, err := OpenHome(h.dir, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h2.Lock(); err == nil {
		t.Fatal("two programs hold the home folder")
	}
	// A block that is lost here comes back from a provider when somebody reads.
	cs, err := parseCIDs(b.byID[id].files["dir/f"].Blocks)
	if err != nil {
		t.Fatal(err)
	}
	h.store.Remove(cs[1])
	if !bytes.Equal(read(t, b, id, "dir/f"), data) {
		t.Fatal("wrong content after a repair")
	}
	// An empty computer with only the secret and the list of providers.
	n := &Home{dir: filepath.Join(t.TempDir(), "new"), now: time.Now}
	if err := os.MkdirAll(filepath.Join(n.dir, "sites"), 0o700); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(h.dir, secretFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(n.dir, secretFile), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if n, err = OpenHome(n.dir, false); err != nil {
		t.Fatal(err)
	}
	setProviders(t, n, 2, r1, r2)
	_, clients, err := n.connect()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := n.Recover(t.Context(), clients); err != nil {
		t.Fatal(err)
	}
	nb := openBuckets(t, n, nil)
	m, err := nb.Find(owner1, "a")
	if err != nil || m.ID != id || !bytes.Equal(read(t, nb, id, "dir/f"), data) {
		t.Fatalf("%+v %v", m, err)
	}
	if nb.State().Waiting != 0 {
		t.Fatal("a recovered bucket counts as changed")
	}
	// A deleted bucket leaves the providers too.
	if err := b.Remove(id, true); err != nil {
		t.Fatal(err)
	}
	if err := b.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, r := range []*rig{r1, r2} {
		if len(r.p.holds) != 1 { // the main list
			t.Fatalf("%d holds stay", len(r.p.holds))
		}
	}
}
