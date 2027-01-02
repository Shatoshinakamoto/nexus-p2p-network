package hostapi

// files.go -- the folders of the access file: list, read, write.
//
// Purpose: a path on the wire is "folder/sub/file": the first part is the short name from the access file, slashes on every
// system. Every folder is used through os.Root, so the operating system itself keeps each step inside it.
//
// Inputs / trust boundaries: paths and content come from another machine and are untrusted; the folders are the person's, but
// links and names in them may come from a downloaded project. Outputs: lists, content, files.
//
// Security controls: CWE-22 (names judged first, then os.Root), CWE-59 (no link is followed, also none that stays inside),
// CWE-200 (names that by custom hold secrets are neither given nor taken), CWE-94 (nothing is written into a .git folder,
// where files are run by git), CWE-367 / CWE-362 (a new file appears whole or not at all and never over another one; a
// replacement needs the hash of what the person saw), CWE-770 (size, entries), CWE-354 (hash of the whole content).
//
// Dependencies: Go standard library (os.Root); internal/convo, internal/teleport for the names of secret files.

import (
	"cmp"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/convo"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/teleport"
)

var sumForm = regexp.MustCompile(`^[0-9a-f]{64}$`)

var errPath = refuse(RefusedMalformed, "a path is folder/sub/file, with slashes, without . and .. and without special characters")

// splitPath judges a path from the wire and returns the folder's name and the rest, "." for the folder itself.
func splitPath(p string) (name, rest string, err error) {
	p = strings.TrimSuffix(p, "/")
	if p == "" || len(p) > 1024 || strings.ContainsAny(p, "\\:*?\"<>|") || convo.PlainLine(p, 1024) != p {
		return "", "", errPath
	}
	for _, part := range strings.Split(p, "/") {
		// SECURITY: "a." and "a " are "a" on Windows, and would pass by the rules for names below (CWE-41).
		if part == "" || part == "." || part == ".." || strings.TrimRight(part, ". ") != part {
			return "", "", errPath
		}
	}
	name, rest, _ = strings.Cut(p, "/")
	if rest == "" {
		rest = "."
	} else if l, err := filepath.Localize(rest); err != nil || !filepath.IsLocal(l) { // reserved names of the system
		return "", "", errPath
	}
	return name, rest, nil
}

// opened is a folder of the access file in use.
type opened struct {
	root *os.Root
	name string
	rest string
}

func (o *opened) close() { _ = o.root.Close() }

// openFolder finds the folder that p names.
func openFolder(list []Folder, p string, write bool) (*opened, error) {
	name, rest, err := splitPath(p)
	if err != nil {
		return nil, err
	}
	f, ok := find(list, name)
	if !ok || write && !f.Write {
		return nil, refuse(RefusedNotAllowed, "no such folder in the access file, or it is only read")
	}
	r, err := os.OpenRoot(f.Path)
	if err != nil {
		return nil, refuse(RefusedFailed, "the folder cannot be opened")
	}
	return &opened{r, name, rest}, nil
}

// look walks to p one step at a time and refuses a link anywhere on the way.
func (o *opened) look(p string) (st os.FileInfo, err error) {
	at := ""
	for _, part := range strings.Split(p, "/") {
		at = path.Join(at, part)
		if st, err = o.root.Lstat(filepath.FromSlash(at)); err != nil {
			return nil, refuse(RefusedNotFound, "no such file or folder")
		}
		if st.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
			return nil, refuse(RefusedProtected, "links are not followed")
		}
	}
	return st, nil
}

func kindOf(m fs.FileMode, secret bool) string {
	switch {
	case secret:
		return "other"
	case m.IsRegular():
		return "file"
	case m.IsDir():
		return "folder"
	}
	return "other"
}

// list returns the entries of a folder.
func (o *opened) list() (out []Entry, more bool, err error) {
	st, err := o.look(o.rest)
	if err != nil {
		return nil, false, err
	}
	if !st.IsDir() {
		return []Entry{{Name: path.Base(o.rest), Kind: kindOf(st.Mode(), teleport.SecretName(o.rest)), Size: st.Size(), Modified: st.ModTime().Unix()}}, false, nil
	}
	d, err := o.root.Open(filepath.FromSlash(o.rest))
	if err != nil {
		return nil, false, refuse(RefusedFailed, "the folder cannot be read")
	}
	defer d.Close()
	all, err := d.ReadDir(maxEntries + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, false, refuse(RefusedFailed, "the folder cannot be read")
	}
	if more = len(all) > maxEntries; more {
		all = all[:maxEntries]
	}
	for _, e := range all {
		st, err := e.Info() // of the entry itself, not of what a link points at
		if err != nil {
			continue
		}
		name := convo.PlainLine(e.Name(), 255) // SECURITY: CWE-150
		x := Entry{Name: name, Kind: kindOf(st.Mode(), name != e.Name() || teleport.SecretName(path.Join(o.rest, e.Name())))}
		if x.Kind == "file" {
			x.Size, x.Modified = st.Size(), st.ModTime().Unix()
		}
		out = append(out, x)
	}
	slices.SortFunc(out, func(a, b Entry) int { return cmp.Compare(a.Name, b.Name) })
	return out, more, nil
}

// open opens a plain file for reading.
func (o *opened) open(limit int64) (*os.File, int64, error) {
	if o.rest == "." || teleport.SecretName(o.rest) {
		return nil, 0, refuse(RefusedProtected, "this file is not given away")
	}
	seen, err := o.look(o.rest)
	if err != nil {
		return nil, 0, err
	}
	if !seen.Mode().IsRegular() {
		return nil, 0, refuse(RefusedProtected, "only plain files")
	}
	f, err := o.root.Open(filepath.FromSlash(o.rest))
	if err != nil {
		return nil, 0, refuse(RefusedFailed, "the file cannot be read")
	}
	st, err := f.Stat()
	switch {
	case err != nil || !os.SameFile(seen, st) || !st.Mode().IsRegular(): // SECURITY: CWE-367; exchanged for a link meanwhile
		err = refuse(RefusedChanged, "the file changed while it was opened")
	case st.Size() > limit:
		err = refuse(RefusedTooLarge, "the file is larger than max_file_mib")
	}
	if err != nil {
		_ = f.Close()
		return nil, 0, err
	}
	return f, st.Size(), nil
}

// gitName reports a part of a path that git would take for its own folder, also the one of a bare repository (name.git).
func gitName(p string) bool {
	return slices.ContainsFunc(strings.Split(strings.ToLower(p), "/"), func(s string) bool { return strings.HasSuffix(s, ".git") || strings.HasPrefix(s, "git~") })
}

// commits makes the last step of two uploads one after the other, so that both cannot replace the same version.
var commits sync.Mutex

// incoming is a file on its way in.
type incoming struct {
	o      *opened
	f      *os.File
	tmp    string // relative to the root
	expect string // "" for a new file, else the hash of the content that is replaced
	size   int64
	got    int64
	sum    hash.Hash
	limit  int64
}

// create prepares a file of size bytes. Nothing that is there is touched before commit.
func (o *opened) create(size, limit int64, expect string) (*incoming, error) {
	switch {
	case size < 0 || expect != "" && !sumForm.MatchString(expect):
		return nil, refuse(RefusedMalformed, "a file needs a size, and an expected hash of 64 characters")
	case size > limit:
		return nil, refuse(RefusedTooLarge, "the file is larger than max_file_mib")
	case o.rest == "." || teleport.SecretName(o.rest) || gitName(o.rest):
		return nil, refuse(RefusedProtected, "this name is not taken")
	}
	dir := path.Dir(o.rest)
	if st, err := o.look(dir); err != nil {
		return nil, err
	} else if !st.IsDir() {
		return nil, refuse(RefusedNotFound, "no such folder")
	}
	in := &incoming{o: o, expect: expect, size: size, sum: sha256.New(), limit: limit}
	if err := in.there(); err != nil { // said before the content travels; judged again in commit
		return nil, err
	}
	in.tmp = filepath.FromSlash(path.Join(dir, ".nexus-host-"+strings.ToLower(rand.Text())+".tmp"))
	f, err := o.root.OpenFile(in.tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, refuse(RefusedFailed, "the folder cannot be written to")
	}
	in.f = f
	return in, nil
}

// there compares what is at the place now with what the person expects.
func (in *incoming) there() error {
	st, err := in.o.root.Lstat(filepath.FromSlash(in.o.rest))
	if errors.Is(err, os.ErrNotExist) {
		if in.expect == "" {
			return nil
		}
		return refuse(RefusedChanged, "the file is not there any more")
	}
	if err != nil {
		return refuse(RefusedFailed, "the file cannot be looked at")
	}
	if in.expect == "" {
		return refuse(RefusedExists, "there is such a file already")
	}
	if !st.Mode().IsRegular() {
		return refuse(RefusedProtected, "only a plain file can be replaced")
	}
	f, size, err := in.o.open(in.limit)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if size <= maxControl { // SECURITY: CWE-94; a file that decides what runs here is never replaced from another machine
		b, err := io.ReadAll(io.LimitReader(f, maxControl+1))
		if err != nil {
			return refuse(RefusedFailed, "the file cannot be read")
		}
		if decides(b) {
			return refuse(RefusedProtected, "this file decides what this machine runs or who may use it")
		}
		h.Write(b)
	}
	if _, err := io.Copy(h, io.LimitReader(f, in.limit+1)); err != nil {
		return refuse(RefusedFailed, "the file cannot be read")
	}
	if hex.EncodeToString(h.Sum(nil)) != in.expect {
		return refuse(RefusedChanged, "the file changed meanwhile")
	}
	return nil
}

func (in *incoming) add(b []byte) error {
	if in.got += int64(len(b)); in.got > in.size {
		return refuse(RefusedTooLarge, "more content than announced")
	}
	in.sum.Write(b)
	if _, err := in.f.Write(b); err != nil {
		return refuse(RefusedFailed, "the file cannot be written")
	}
	return nil
}

// commit puts the file in its place when it is whole and has the hash sum. may is asked last.
func (in *incoming) commit(sum string, may func() error) (err error) {
	defer func() {
		if err != nil {
			in.discard()
		}
	}()
	if in.got != in.size || hex.EncodeToString(in.sum.Sum(nil)) != sum {
		return refuse(RefusedDamaged, "the content did not arrive whole")
	}
	failed := refuse(RefusedFailed, "the file cannot be written")
	commits.Lock()
	defer commits.Unlock()
	if err := in.there(); err != nil {
		return err
	}
	to := filepath.FromSlash(in.o.rest)
	if in.expect != "" { // the replaced file's rights stay
		if st, err := in.o.root.Lstat(to); err != nil || in.f.Chmod(st.Mode().Perm()) != nil && filepath.Separator == '/' {
			return failed
		}
	}
	if in.f.Sync() != nil || in.f.Close() != nil {
		return failed
	}
	in.f = nil
	// SECURITY: CWE-367; the rights are read again right before the one step that changes something.
	if err := may(); err != nil {
		return err
	}
	if in.expect != "" {
		if in.o.root.Rename(in.tmp, to) != nil {
			return failed
		}
		return nil
	}
	// A link to the finished file fails when somebody made one with this name meanwhile; a rename would replace it.
	if err := in.o.root.Link(in.tmp, to); errors.Is(err, os.ErrExist) {
		return refuse(RefusedExists, "there is such a file already")
	} else if err != nil {
		return failed
	}
	_ = in.o.root.Remove(in.tmp)
	return nil
}

func (in *incoming) discard() {
	if in.f != nil {
		_ = in.f.Close()
		in.f = nil
	}
	_ = in.o.root.Remove(in.tmp)
}

// chatList finds conversation files in the chat folders, the newest first. A path is "name/rest" as everywhere.
func chatList(list []Folder) (out []Entry, more bool) {
	for _, f := range list {
		r, err := os.OpenRoot(f.Path)
		if err != nil {
			continue
		}
		seen := 0
		// WalkDir does not follow links.
		_ = fs.WalkDir(r.FS(), ".", func(p string, e fs.DirEntry, err error) error {
			if seen++; seen > 20_000 {
				more = true
				return fs.SkipAll
			}
			if err != nil {
				return nil //nolint:nilerr // one folder that cannot be read does not hide the others
			}
			if e.IsDir() {
				if strings.Count(p, "/") >= 6 {
					return fs.SkipDir
				}
				return nil
			}
			ext := strings.ToLower(path.Ext(p))
			if !e.Type().IsRegular() || ext != ".json" && ext != ".jsonl" || teleport.SecretName(p) {
				return nil
			}
			full := f.Name + "/" + p
			if _, _, err := splitPath(full); err != nil {
				return nil //nolint:nilerr // a name that cannot be asked for is not offered
			}
			if st, err := e.Info(); err == nil {
				out = append(out, Entry{Name: full, Kind: "file", Size: st.Size(), Modified: st.ModTime().Unix()})
			}
			return nil
		})
		_ = r.Close()
	}
	slices.SortFunc(out, func(a, b Entry) int { return cmp.Or(cmp.Compare(b.Modified, a.Modified), cmp.Compare(a.Name, b.Name)) })
	if len(out) > maxChatList {
		out, more = out[:maxChatList], true
	}
	return out, more
}
