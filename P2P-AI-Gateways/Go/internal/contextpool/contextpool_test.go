package contextpool

// Tests of the context pool package: tokenizer, chunker, definitions, build, store and search,
// including hostile inputs (huge lines, millions of lines, binary and lying files, damaged or
// foreign entries, path-like ids, cancellation). SECURITY: these tests pin the bounds and the
// "digest first" rule described in the package comment (CWE-20, CWE-22, CWE-345, CWE-400).

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

const pid = "0123456789abcdef0123456789abcdef"

func shaOf(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func TestTokens(t *testing.T) {
	got := Tokens("getUserID2 parse_http_response HTTPServer.start() the of x")
	want := []string{"getuserid2", "get", "user", "id", "parse_http_response", "parse", "http", "response", "httpserver", "http", "server", "start"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("tokens:\n got %v\nwant %v", got, want)
	}
	// Non-ASCII letters are words too.
	if g := Tokens("Größe naïve"); len(g) != 2 || g[0] != "größe" {
		t.Fatalf("unicode: %v", g)
	}
	// SECURITY: a megabyte of one word and a megabyte of separators finish fast and stay
	// within the caps (CWE-400).
	start := time.Now()
	if n := len(Tokens(strings.Repeat("a", 1<<20))); n != 0 {
		t.Fatalf("one huge word gave %d terms (over the term length cap)", n)
	}
	if n := len(Tokens(strings.Repeat("ab ", 1<<20))); n != maxTokens {
		t.Fatalf("token cap: %d", n)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("tokenizer too slow on hostile input")
	}
}

func TestSplitChunks(t *testing.T) {
	var b strings.Builder
	for i := 1; i <= 400; i++ {
		fmt.Fprintf(&b, "line %d func handler%d() { return value%d }\n", i, i, i)
		if i%40 == 0 {
			b.WriteString("\n")
		}
	}
	data := []byte(b.String())
	chunks, lines, err := SplitChunks(data)
	if err != nil || len(chunks) < 3 {
		t.Fatalf("chunks %d: %v", len(chunks), err)
	}
	if lines != strings.Count(string(data), "\n") {
		t.Fatalf("lines %d", lines)
	}
	covered := make([]bool, lines+2)
	for i, c := range chunks {
		if c.N != i || c.Off < 0 || c.Len <= 0 || c.Off+c.Len > len(data) || c.Len > MaxChunkBytes {
			t.Fatalf("chunk %d out of range: %+v", i, c)
		}
		if i > 0 && c.Off <= chunks[i-1].Off {
			t.Fatalf("chunk %d does not advance", i)
		}
		// The recorded line range is the text's line range.
		text := string(data[c.Off : c.Off+c.Len])
		if got := strings.Count(string(data[:c.Off]), "\n") + 1; got != c.Start {
			t.Fatalf("chunk %d starts at line %d, recorded %d", i, got, c.Start)
		}
		if c.End != c.Start+strings.Count(text, "\n") {
			t.Fatalf("chunk %d end line %d for %q", i, c.End, text[len(text)-10:])
		}
		for l := c.Start; l <= c.End; l++ {
			covered[l] = true
		}
		if c.Terms == 0 || len(c.TF) == 0 {
			t.Fatalf("chunk %d has no terms", i)
		}
	}
	for l := 1; l <= lines; l++ {
		if !covered[l] {
			t.Fatalf("line %d is in no chunk", l)
		}
	}
	// Edge cases: nothing, only whitespace, no trailing newline, CRLF.
	for _, d := range []string{"", "   \n\n\t\n"} {
		if cs, _, err := SplitChunks([]byte(d)); err != nil || len(cs) != 0 {
			t.Fatalf("%q: %v %v", d, cs, err)
		}
	}
	cs, lines, _ := SplitChunks([]byte("a b\r\nc d"))
	if len(cs) != 1 || lines != 2 || cs[0].End != 2 {
		t.Fatalf("crlf: %+v %d", cs, lines)
	}
}

func TestSplitChunksHostile(t *testing.T) {
	// A minified one-line file (1 MiB) is cut into pieces on character boundaries.
	long := []byte(strings.Repeat("é=1;", 250000)) // 4 bytes a repeat
	cs, _, err := SplitChunks(long)
	if err != nil || len(cs) < 100 {
		t.Fatalf("long line: %d chunks, %v", len(cs), err)
	}
	for _, c := range cs {
		if c.Len > MaxChunkBytes || !utf8.Valid(long[c.Off:c.Off+c.Len]) {
			t.Fatalf("chunk %d: len %d valid %v", c.N, c.Len, utf8.Valid(long[c.Off:c.Off+c.Len]))
		}
	}
	// SECURITY: a million newlines are refused, not chunked (CWE-400).
	if _, _, err := SplitChunks([]byte(strings.Repeat("\n", 1<<20))); err != ErrTooManyLines {
		t.Fatalf("many lines: %v", err)
	}
}

func TestFindDefs(t *testing.T) {
	cases := map[string]struct {
		src  string
		want []Def
	}{
		"a.go": {"package a\nfunc Run() {}\nfunc (s *S) Stop() {}\ntype Box struct {\n}\ntype ID string\n",
			[]Def{{2, "func", "Run"}, {3, "func", "Stop"}, {4, "struct", "Box"}}},
		"a.py":   {"class A:\n    def f(self):\n        pass\nasync def g():\n", []Def{{1, "class", "A"}, {2, "def", "f"}, {4, "def", "g"}}},
		"a.ts":   {"export default async function main() {}\nexport interface I {}\n", []Def{{1, "function", "main"}, {2, "interface", "I"}}},
		"a.rs":   {"pub(crate) fn go() {}\nimpl Thing {}\n", []Def{{1, "fn", "go"}, {2, "impl", "Thing"}}},
		"a.md":   {"# Title\ntext\n## Part ##\n#### deep\n", []Def{{1, "heading", "Title"}, {3, "heading", "Part"}}},
		"a.json": {"{\"func\": 1}", nil},
	}
	for path, c := range cases {
		if got := FindDefs(path, []byte(c.src)); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %v want %v", path, got, c.want)
		}
	}
	// SECURITY: long lines are skipped and the list is capped.
	if d := FindDefs("a.go", []byte("func "+strings.Repeat("a", 400)+"() {}\n")); len(d) != 0 {
		t.Fatalf("long line: %v", d)
	}
	if d := FindDefs("a.go", []byte(strings.Repeat("func F() {}\n", 1000))); len(d) != MaxDefsPerFile {
		t.Fatalf("defs cap: %d", len(d))
	}
}

// fixture is an in-memory project for Build.
type fixture struct {
	files map[string][]byte
	reads map[string]int
	deny  map[string]bool
}

func (f *fixture) source() []SourceFile {
	var out []SourceFile
	for p, b := range f.files {
		out = append(out, SourceFile{Path: p, SHA256: shaOf(b), Size: int64(len(b))})
	}
	return out
}

func (f *fixture) read(sf SourceFile, max int64) ([]byte, error) {
	f.reads[sf.Path]++
	if f.deny[sf.Path] {
		return nil, ErrSourceUnavailable
	}
	b, ok := f.files[sf.Path]
	if !ok {
		return nil, os.ErrNotExist
	}
	return b[:min(int64(len(b)), max+1)], nil
}

func newFixture() *fixture {
	return &fixture{files: map[string][]byte{
		"cmd/main.go":   []byte("package main\n\nfunc main() {\n\tstartServer()\n}\n"),
		"pkg/auth.go":   []byte("package pkg\n\n// Authenticate checks the bearer token of a request.\nfunc Authenticate(token string) bool {\n\treturn validateBearerToken(token)\n}\n"),
		"pkg/store.go":  []byte("package pkg\n\ntype Store struct{}\n\nfunc (s *Store) SaveRecord() error { return nil }\n"),
		"docs/guide.md": []byte("# Guide\n\nHow to configure the server.\n"),
		"img/logo.png":  {0x89, 'P', 'N', 'G', 0, 1, 2},
		"data/blob.txt": {'a', 0, 'b'},
	}, reads: map[string]int{}, deny: map[string]bool{}}
}

func newStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(filepath.Join(t.TempDir(), "context-pool"))
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func TestBuildSearchAndReuse(t *testing.T) {
	st, fx := newStore(t), newFixture()
	ix1, err := Build(context.Background(), st, pid, 7, fx.source(), fx.read, nil, DefaultLimits, nil)
	if err != nil {
		t.Fatal(err)
	}
	if ix1.Totals.Files != 6 || ix1.Totals.Indexed != 4 || ix1.Totals.Skipped != 2 || ix1.ProjectVersion != 7 {
		t.Fatalf("totals: %+v", ix1.Totals)
	}
	if s := ix1.Files["img/logo.png"]; s.State != StateSkipped || s.Reason != ReasonNotText || fx.reads["img/logo.png"] != 0 {
		t.Fatalf("png was read or indexed: %+v reads %d", s, fx.reads["img/logo.png"])
	}
	if s := ix1.Files["data/blob.txt"]; s.State != StateSkipped || s.Reason != ReasonNotText {
		t.Fatalf("NUL file: %+v", s)
	}
	// The saved index loads back identical and searches.
	loaded, err := st.LoadIndex(pid)
	if err != nil || !reflect.DeepEqual(loaded.Files, ix1.Files) {
		t.Fatalf("load: %v", err)
	}
	ix, missing := LoadSearchIndex(st, pid, loaded)
	if missing != 0 || ix.Chunks() != 4 {
		t.Fatalf("search index: %d chunks, %d missing", ix.Chunks(), missing)
	}
	hits, terms := ix.Search("where is the bearer token validated", 5, "")
	if len(hits) == 0 || hits[0].Path != "pkg/auth.go" || len(terms) == 0 {
		t.Fatalf("hits: %+v", hits)
	}
	// An identifier part finds the identifier; the path prefix limits the answer.
	if h, _ := ix.Search("validate", 5, ""); len(h) != 1 || h[0].Path != "pkg/auth.go" {
		t.Fatalf("identifier part: %+v", h)
	}
	if h, _ := ix.Search("pkg", 5, "docs"); len(h) != 0 {
		t.Fatalf("prefix: %+v", h)
	}
	if h, _ := ix.Search("server", 5, "docs/"); len(h) != 1 || h[0].Path != "docs/guide.md" {
		t.Fatalf("prefix docs: %+v", h)
	}
	// A file named like the query ranks first through the path bonus.
	if h, _ := ix.Search("store", 5, ""); len(h) == 0 || h[0].Path != "pkg/store.go" {
		t.Fatalf("path bonus: %+v", h)
	}
	if h, _ := ix.Search("the of", 5, ""); len(h) != 0 {
		t.Fatalf("stopwords only: %+v", h)
	}

	// A second build with one changed file reads only that file (and a new one).
	fx.reads = map[string]int{}
	fx.files["pkg/store.go"] = []byte("package pkg\n\ntype Store struct{ path string }\n")
	fx.files["pkg/copy.go"] = fx.files["cmd/main.go"] // same content, another path: reused
	ix2, err := Build(context.Background(), st, pid, 8, fx.source(), fx.read, ix1, DefaultLimits, nil)
	if err != nil {
		t.Fatal(err)
	}
	if fx.reads["pkg/store.go"] != 1 || fx.reads["cmd/main.go"] != 0 || fx.reads["pkg/auth.go"] != 0 || fx.reads["pkg/copy.go"] != 0 ||
		fx.reads["data/blob.txt"] != 0 { // unchanged and refused as not text: not read again
		t.Fatalf("reads: %v", fx.reads)
	}
	if b := ix2.Files["data/blob.txt"]; b.State != StateSkipped || b.Reason != ReasonNotText {
		t.Fatalf("blob verdict not kept: %+v", b)
	}
	// Changed content is read again even when the old version was refused.
	fx.reads = map[string]int{}
	fx.files["data/blob.txt"] = []byte("now it is text\n")
	ix3, err := Build(context.Background(), st, pid, 9, fx.source(), fx.read, ix2, DefaultLimits, nil)
	if err != nil || fx.reads["data/blob.txt"] != 1 || ix3.Files["data/blob.txt"].State != StateIndexed {
		t.Fatalf("changed blob: %v reads %v state %+v", err, fx.reads, ix3.Files["data/blob.txt"])
	}
	if ix2.Files["pkg/copy.go"].State != StateIndexed || ix2.ProjectVersion != 8 {
		t.Fatalf("copy: %+v", ix2.Files["pkg/copy.go"])
	}
	// The changed file's old entry is gone, the entries still in use remain.
	if st.HasMeta(pid, ix1.Files["pkg/store.go"].SHA256) {
		t.Fatal("derived data of the old version of a changed file remains")
	}
	if !st.HasMeta(pid, ix2.Files["pkg/store.go"].SHA256) || !st.HasMeta(pid, ix2.Files["cmd/main.go"].SHA256) {
		t.Fatal("entries in use were pruned")
	}
}

func TestBuildRefusesWhatItCannotVouchFor(t *testing.T) {
	st, fx := newStore(t), newFixture()
	fx.files["lie.txt"] = []byte("real content")
	fx.files["quarantined.txt"] = []byte("scan pending")
	fx.deny["quarantined.txt"] = true
	fx.files["big.txt"] = []byte(strings.Repeat("x\n", 600))
	fx.files["bad.txt"] = []byte{0xff, 0xfe, 'h', 'i'} // not UTF-8
	fx.files["x/.p2p-tmp-1"] = []byte("temp")
	src := fx.source()
	for i := range src {
		switch src[i].Path {
		case "lie.txt":
			src[i].SHA256 = shaOf([]byte("something else")) // the manifest disagrees with the bytes
		case "big.txt":
			src[i].Size = 5 << 20 // the manifest says it is huge: never read
		}
	}
	src = append(src, SourceFile{Path: "gone.txt", SHA256: shaOf([]byte("gone")), Size: 4}) // unreadable
	src = append(src, SourceFile{Path: "bad-digest.txt", SHA256: "../../etc/passwd", Size: 1})
	ixf, err := Build(context.Background(), st, pid, 1, src, fx.read, nil, DefaultLimits, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"lie.txt": ReasonDigestMismatch, "quarantined.txt": ReasonNotAvailable, "big.txt": ReasonTooLarge,
		"bad.txt": ReasonNotText, "x/.p2p-tmp-1": ReasonReserved, "gone.txt": ReasonUnreadable, "bad-digest.txt": ReasonUnreadable}
	for p, reason := range want {
		if s := ixf.Files[p]; s.State != StateSkipped || s.Reason != reason {
			t.Errorf("%s: %+v want reason %s", p, s, reason)
		}
	}
	if fx.reads["big.txt"] != 0 || fx.reads["x/.p2p-tmp-1"] != 0 {
		t.Fatalf("a refused file was read: %v", fx.reads)
	}
	if ixf.Totals.Indexed != 4 {
		t.Fatalf("indexed: %+v", ixf.Totals)
	}
}

func TestBuildLimitsAndCancel(t *testing.T) {
	st, fx := newStore(t), newFixture()
	lim := DefaultLimits
	lim.MaxFiles = 2
	ixf, err := Build(context.Background(), st, pid, 1, fx.source(), fx.read, nil, lim, nil)
	if err != nil || ixf.Totals.Indexed > 2 {
		t.Fatalf("max files: %+v %v", ixf.Totals, err)
	}
	pool := 0
	for _, s := range ixf.Files {
		if s.Reason == ReasonPoolFull {
			pool++
		}
	}
	if pool != 4 {
		t.Fatalf("pool_full files: %d", pool)
	}
	lim = DefaultLimits
	lim.MaxTotalBytes = 60
	if ixf, _ = Build(context.Background(), st, pid, 1, fx.source(), fx.read, nil, lim, nil); ixf.Totals.Bytes > 60 || ixf.Totals.Indexed == 0 {
		t.Fatalf("byte budget: %+v", ixf.Totals)
	}
	lim = DefaultLimits
	lim.MaxChunks = 1
	if ixf, _ = Build(context.Background(), st, pid, 1, fx.source(), fx.read, nil, lim, nil); ixf.Totals.Chunks > 1 {
		t.Fatalf("chunk budget: %+v", ixf.Totals)
	}

	// A cancelled build returns the context's error and leaves the last good index alone.
	good, _ := Build(context.Background(), st, pid, 5, fx.source(), fx.read, nil, DefaultLimits, nil)
	ctx, cancel := context.WithCancel(context.Background())
	_, err = Build(ctx, st, pid, 6, fx.source(), fx.read, good, DefaultLimits, func(done, total int) {
		if done == 2 {
			cancel()
		}
	})
	if err != context.Canceled {
		t.Fatalf("cancel: %v", err)
	}
	if cur, err := st.LoadIndex(pid); err != nil || cur.ProjectVersion != 5 {
		t.Fatalf("index after cancel: %+v %v", cur, err)
	}
}

func TestStoreRefusesBadIdsAndDamage(t *testing.T) {
	st := newStore(t)
	sha := shaOf([]byte("x"))
	for _, bad := range []string{"", "..", "../x", strings.Repeat("A", 32), pid + "/", "0123456789abcdef0123456789abcde"} {
		if _, err := st.LoadIndex(bad); err == nil {
			t.Errorf("project id %q accepted", bad)
		}
		if RemoveProject(st.root, bad) == nil {
			t.Errorf("RemoveProject accepted %q", bad)
		}
	}
	for _, bad := range []string{"", "../../x", strings.ToUpper(sha), sha + "0"} {
		if _, err := st.GetMeta(pid, bad); err == nil || st.HasMeta(pid, bad) {
			t.Errorf("digest %q accepted", bad)
		}
		if st.PutMeta(pid, &FileMeta{SHA256: bad}) == nil {
			t.Errorf("PutMeta accepted %q", bad)
		}
	}
	// Damaged entries are refused: ranges outside the file, wrong digest, wrong version, junk.
	put := func(sha, body string) {
		dir := filepath.Join(st.root, pid, "files")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, sha+".json"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ok := `{"v":1,"sha256":"` + sha + `","bytes":10,"lines":1,"chunks":[{"n":0,"s":1,"e":1,"o":0,"l":10,"t":1,"tf":{"a":1}}]}`
	put(sha, ok)
	if _, err := st.GetMeta(pid, sha); err != nil {
		t.Fatalf("good entry: %v", err)
	}
	for name, body := range map[string]string{
		"range":   strings.Replace(ok, `"l":10`, `"l":11`, 1),
		"negoff":  strings.Replace(ok, `"o":0`, `"o":-1`, 1),
		"sha":     strings.Replace(ok, sha, shaOf([]byte("y")), 1),
		"version": strings.Replace(ok, `"v":1`, `"v":2`, 1),
		"number":  strings.Replace(ok, `"n":0`, `"n":3`, 1),
		"junk":    "not json",
	} {
		put(sha, body)
		if _, err := st.GetMeta(pid, sha); err != ErrCorrupt {
			t.Errorf("%s: %v", name, err)
		}
	}
	// SECURITY: an id with path parts never reaches the file system. A decoy index that
	// names itself "../decoy" sits where the traversal would land (CWE-22).
	if err := os.MkdirAll(filepath.Join(st.root, "..", "decoy"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(st.root, "..", "decoy", "index.json"), []byte(`{"version":1,"project_id":"../decoy","files":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := st.LoadIndex("../decoy"); err == nil {
		t.Error("LoadIndex followed a path in the project id")
	}
	// A damaged index file is refused; a foreign project's index is refused.
	if err := os.WriteFile(filepath.Join(st.root, pid, "index.json"), []byte(`{"version":1,"project_id":"ffffffffffffffffffffffffffffffff","files":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := st.LoadIndex(pid); err != ErrCorrupt {
		t.Fatalf("foreign index: %v", err)
	}
	if _, err := st.LoadIndex("fedcba9876543210fedcba9876543210"); err != ErrNotFound {
		t.Fatalf("missing index: %v", err)
	}
}

// A request for the state of a build may read the index at the very moment the build replaces it. Windows refuses to
// replace a file that is open, so the build ended as failed (internal/replacefile).
func TestIndexIsReadWhileItIsReplaced(t *testing.T) {
	st := newStore(t)
	save := func(version int64) {
		t.Helper()
		if err := st.SaveIndex(pid, &IndexFile{ProjectVersion: version, Files: map[string]FileState{}}); err != nil {
			t.Fatalf("save %d: %v", version, err)
		}
	}
	save(1)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			for last := int64(1); ; time.Sleep(time.Millisecond) {
				select {
				case <-stop:
					return
				default:
				}
				ix, err := st.LoadIndex(pid)
				if err != nil || ix.ProjectVersion < last {
					t.Errorf("read after version %d: %+v %v", last, ix, err)
					return
				}
				last = ix.ProjectVersion
			}
		})
	}
	defer wg.Wait()
	defer close(stop)
	for v := int64(2); v <= 200; v++ {
		save(v)
	}
}

func TestStorePermissionsAndRemove(t *testing.T) {
	st, fx := newStore(t), newFixture()
	if _, err := Build(context.Background(), st, pid, 1, fx.source(), fx.read, nil, DefaultLimits, nil); err != nil {
		t.Fatal(err)
	}
	// Unix permission bits do not exist on Windows (the pool relies on an owner-only ACL there,
	// docs/files/context-pool-files.md), so the mode checks run on other systems only.
	if runtime.GOOS != "windows" {
		for _, p := range []string{filepath.Join(st.root, pid), filepath.Join(st.root, pid, "files"), st.root} {
			if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o700 {
				t.Errorf("%s: %v %v", p, fi, err)
			}
		}
		entries, _ := os.ReadDir(filepath.Join(st.root, pid, "files"))
		for _, e := range entries {
			if fi, _ := e.Info(); fi.Mode().Perm() != 0o600 {
				t.Errorf("%s mode %v", e.Name(), fi.Mode().Perm())
			}
		}
		if fi, _ := os.Stat(filepath.Join(st.root, pid, "index.json")); fi.Mode().Perm() != 0o600 {
			t.Errorf("index mode %v", fi.Mode().Perm())
		}
	}
	if err := RemoveProject(st.root, pid); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(st.root, pid)); !os.IsNotExist(err) {
		t.Fatal("folder remains")
	}
	if err := RemoveProject(st.root, pid); err != nil { // a second call is harmless
		t.Fatal(err)
	}
}

func TestFindDefsImports(t *testing.T) {
	var got []string
	for _, d := range FindDefs("a.go", []byte("package a\n\nimport \"fmt\"\nimport (\n\t\"os\"\n\tx \"net/http\"\n)\nvar s = \"nope\"\nfunc F() {}\n")) {
		got = append(got, d.Kind+":"+d.Name)
	}
	if strings.Join(got, ",") != "import:fmt,import:os,import:net/http,func:F" {
		t.Fatalf("go: %v", got)
	}
	got = nil
	for _, d := range FindDefs("a.ts", []byte("import a from 'x'\nimport 'side'\nconst b = require(\"y\")\n")) {
		got = append(got, d.Name)
	}
	if strings.Join(got, ",") != "x,side,y" {
		t.Fatalf("ts: %v", got)
	}
	// Bounded: thousands of imports and definitions never exceed their limits (CWE-770).
	big := strings.Repeat("import \"m\"\nfunc F() {}\n", 3000)
	n := map[string]int{}
	for _, d := range FindDefs("a.go", []byte(big)) {
		n[d.Kind]++
	}
	if n["import"] != MaxImportsPerFile || n["func"] != MaxDefsPerFile {
		t.Fatalf("limits: %v", n)
	}
}
