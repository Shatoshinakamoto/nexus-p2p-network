// Package fleetview holds what the machines of one person show each other: the layout of a machine (which workspaces and
// agent tabs it has, SHP-N12) and an index of agent sessions and token use (SHP-N11), and the small exchange that carries
// both between two members of a fleet.
//
//	store.go    this file: refusals, and one JSON file that several programs change safely
//	layout.go   the layout document, its rules and its file
//	usage.go    the records of sessions and use, their merge rule and their file
//	report.go   filters and totals over the records
//	link.go     the exchange, on teleport's kind of session
//
// Feature page: docs/features/fleet-views.md. Command: docs/commands/p2pnode-view.md.
package fleetview

// store.go -- refusals, and the one way this package reads and writes a file.
//
// Inputs / trust boundaries: the files are this account's own; they are still read with a size limit, as strict JSON,
// and judged by the same rules as data from the network. Outputs: the files (no prompt, answer, file name or path).
//
// Security controls: CWE-362 / CWE-367 (an OS file lock around load, change and save; unique temporary name, fsync,
// rename), CWE-732 / CWE-59 (0600, own plain file, never through a link; internal/fleet), CWE-770 (size limit), CWE-636
// (a damaged file is refused, not replaced), NIST AU-9, SI-10.
//
// Dependencies: Go standard library; internal/fleet for the lock and the file rules of the keeper.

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

// Fixed words for why something was refused. Only these go over the wire and into audit lines (CWE-117, CWE-209).
const (
	RefusedMalformed  = "malformed"              // not the expected JSON, or a field outside its rules
	RefusedTooLarge   = "too_large"              // over a limit of bytes or counts
	RefusedConflict   = "changed_meanwhile"      // the layout is not the one the change was made for
	RefusedNotMember  = "not_member"             // the other device is not a member of this fleet
	RefusedRemoved    = "removed_device"         // the other device was removed from this fleet
	RefusedSelf       = "this_device_not_member" // this device is not, or no longer, a member
	RefusedNotShared  = "not_shared"             // the person at that machine does not share this view
	RefusedNoChanges  = "changes_not_allowed"    // the person at that machine lets nobody else change the layout
	RefusedBusy       = "busy"                   // too many sessions of this device at once
	RefusedNoSession  = "no_session"             // no session with the named device came about
	RefusedNoSuchItem = "no_such_item"           // the named workspace or tab is not in the layout
	RefusedFailed     = "failed"                 // this machine could not do it (disk, a file in use)
)

// Refusal is why something was refused: Word is one of Refused*, Detail is a sentence for the person at this machine and
// is never sent.
type Refusal struct{ Word, Detail string }

func (r *Refusal) Error() string { return r.Detail + " (" + r.Word + ")" }

func refuse(word, detail string) error { return &Refusal{Word: word, Detail: detail} }

// Word returns the refusal word of err: "" for nil, RefusedFailed for an error that is not a Refusal.
func Word(err error) string {
	var r *Refusal
	switch {
	case err == nil:
		return ""
	case errors.As(err, &r):
		return r.Word
	}
	return RefusedFailed
}

const lockWait = 20 * time.Second

// decodeStrict reads exactly one JSON value into v.
//
// Security: CWE-20; unknown fields are refused, so a record that names a device or a document that holds a path is not
// quietly taken without that field. encoding/json would replace broken UTF-8; here it is an error (CWE-176).
func decodeStrict(b []byte, v any) error {
	if !utf8.Valid(b) {
		return refuse(RefusedMalformed, "the text is not valid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if dec.Decode(v) != nil {
		return refuse(RefusedMalformed, "not the expected JSON, or a field that does not belong there")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return refuse(RefusedMalformed, "something follows the JSON")
	}
	return nil
}

// jsonFile is one file that several programs of this account read and change.
type jsonFile struct {
	path string
	max  int
}

func newJSONFile(path string, limit int) (jsonFile, error) {
	if path == "" {
		return jsonFile{}, errors.New("the file has no name")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return jsonFile{}, errors.New("the file cannot be found")
	}
	return jsonFile{path: abs, max: limit}, nil
}

// locked runs f while no other program uses the file. Readers wait for their turn too: on Windows a file cannot be
// replaced while somebody has it open.
func (j jsonFile) locked(f func() error) error {
	unlock, err := fleet.LockFile(j.path+".lock", lockWait)
	if err != nil {
		return refuse(RefusedFailed, filepath.Base(j.path)+" is in use by another program, or its folder cannot be written")
	}
	defer unlock()
	return f()
}

// missing reports whether the file does not exist, so that a look makes no file and no lock file.
func (j jsonFile) missing() bool {
	_, err := os.Lstat(j.path)
	return errors.Is(err, os.ErrNotExist)
}

// read decodes the file into v and reports whether it exists. Only under the lock.
func (j jsonFile) read(v any) (bool, error) {
	f, err := fleet.OpenOwnerOnly(j.path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, refuse(RefusedFailed, filepath.Base(j.path)+" must be a plain file of this account that nobody else can read")
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, int64(j.max)+1))
	if err != nil || len(b) > j.max || decodeStrict(b, v) != nil {
		return false, j.damaged()
	}
	return true, nil
}

// damaged is the refusal for a file whose content breaks the rules.
//
// Security: CWE-636; the file stays as it is, so a person can look at it, and nothing starts again from empty.
func (j jsonFile) damaged() error {
	return refuse(RefusedFailed, filepath.Base(j.path)+" is damaged: move it away to start a new one")
}

// write replaces the file with v. Only under the lock.
func (j jsonFile) write(v any) error {
	b, err := json.MarshalIndent(v, "", " ")
	if err != nil || len(b) >= j.max {
		return refuse(RefusedTooLarge, filepath.Base(j.path)+" would become too large")
	}
	f, err := os.CreateTemp(filepath.Dir(j.path), ".fleet-view-*") // SECURITY: 0600, O_EXCL, random name (CWE-377)
	if err != nil {
		return refuse(RefusedFailed, "cannot write next to "+filepath.Base(j.path))
	}
	_, err = f.Write(append(b, '\n'))
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = replaceFile(f.Name(), j.path)
	}
	if err != nil {
		_ = os.Remove(f.Name())
		return refuse(RefusedFailed, "cannot write "+filepath.Base(j.path))
	}
	return nil
}

// replaceFile renames src over dst. On Windows a virus scanner that has dst open blocks that for a moment, so it is tried
// again for up to five seconds.
func replaceFile(src, dst string) error {
	for try := 0; ; try++ {
		err := os.Rename(src, dst)
		if err == nil || runtime.GOOS != "windows" || try == 20 {
			return err
		}
		time.Sleep(250 * time.Millisecond)
	}
}
