// Package ownfile reads and changes one small JSON file of this account that several programs use at the same time: the
// list of shared conversations (SHP-N13), the open sessions of the host access (SHP-N10) and the list of offered services
// (the automatic way between two machines).
//
// Inputs / trust boundaries: the file belongs to this account, but its content is still read with a size limit and as
// strict JSON. Outputs: the file; errors with fixed sentences and the file's own name, never its content.
//
// Security controls: CWE-362 / CWE-367 (an OS file lock around load, change and save; unique temporary name, fsync,
// rename), CWE-732 / CWE-59 (0600, own plain file, never through a link; internal/fleet), CWE-770 (size limit), CWE-636 (a
// damaged file is refused, not replaced by an empty one), NIST AU-9, SI-10.
//
// Dependencies: Go standard library; internal/fleet for the lock and the file rules.
package ownfile

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"
	"unicode/utf8"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
)

// LockWait is how long a program waits for another one that has the file.
const LockWait = 20 * time.Second

// File is one JSON file. Use New.
type File struct {
	path string
	max  int
}

// New returns the file at path, of at most limit bytes. It makes nothing yet.
func New(path string, limit int) (File, error) {
	if path == "" {
		return File{}, errors.New("the file has no name")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return File{}, errors.New("the file cannot be found")
	}
	return File{path: abs, max: limit}, nil
}

// Path is the absolute name.
func (f File) Path() string { return f.path }

// Locked runs do while no other program uses the file.
func (f File) Locked(do func() error) error {
	unlock, err := fleet.LockFile(f.path+".lock", LockWait)
	if err != nil {
		return errors.New(filepath.Base(f.path) + " is in use by another program, or its folder cannot be written")
	}
	defer unlock()
	return do()
}

// Load reads the file into v under the lock and reports whether it exists. A look at a missing file makes no lock file.
func (f File) Load(v any) (ok bool, err error) {
	if _, serr := os.Lstat(f.path); errors.Is(serr, os.ErrNotExist) {
		return false, nil
	}
	err = f.Locked(func() (err error) { ok, err = f.Read(v); return })
	return ok, err
}

// Read decodes the file into v and reports whether it exists. Call it inside Locked.
func (f File) Read(v any) (bool, error) {
	h, err := fleet.OpenOwnerOnly(f.path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, errors.New(filepath.Base(f.path) + " must be a plain file of this account that nobody else can read (chmod 600)")
	}
	defer h.Close()
	b, err := io.ReadAll(io.LimitReader(h, int64(f.max)+1))
	if err != nil || len(b) > f.max || Strict(NoBOM(b), v) != nil {
		return false, errors.New(filepath.Base(f.path) + " is damaged: move it away to start a new one")
	}
	return true, nil
}

// Write replaces the file with v. Call it inside Locked.
func (f File) Write(v any) error {
	b, err := json.MarshalIndent(v, "", " ")
	if err != nil || len(b) >= f.max {
		return errors.New(filepath.Base(f.path) + " would become too large")
	}
	t, err := os.CreateTemp(filepath.Dir(f.path), ".p2pnode-*") // SECURITY: 0600, O_EXCL, random name (CWE-377)
	if err != nil {
		return errors.New("cannot write next to " + filepath.Base(f.path))
	}
	_, err = t.Write(append(b, '\n'))
	if err == nil {
		err = t.Sync()
	}
	err = errors.Join(err, t.Close())
	if err == nil {
		err = Replace(t.Name(), f.path)
	}
	if err != nil {
		_ = os.Remove(t.Name())
		return errors.New("cannot write " + filepath.Base(f.path))
	}
	return nil
}

// Replace renames src over dst. On Windows a virus scanner that has dst open blocks that for a moment, so it is tried again
// for up to five seconds.
func Replace(src, dst string) error {
	for try := 0; ; try++ {
		err := os.Rename(src, dst)
		if err == nil || runtime.GOOS != "windows" || try == 20 {
			return err
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// NoBOM returns b without a leading UTF-8 byte-order mark, which Notepad and Windows PowerShell put into files that people
// edit by hand. A reader that judges such a file by its content must use it too, or the mark hides the content.
func NoBOM(b []byte) []byte { return bytes.TrimPrefix(b, []byte("\xef\xbb\xbf")) }

// Strict reads exactly one JSON value into v.
//
// Security: CWE-20; unknown fields, text after the value and broken UTF-8 are errors (CWE-176).
func Strict(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if !utf8.Valid(b) || dec.Decode(v) != nil {
		return errors.New("not the expected JSON, or a field that does not belong there")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("something follows the JSON")
	}
	return nil
}
