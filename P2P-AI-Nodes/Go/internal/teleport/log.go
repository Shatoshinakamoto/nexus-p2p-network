package teleport

// log.go -- what this machine remembers about workspaces that came and went.
//
// Purpose: one owner-only JSON file per machine. For a pack that was made here it holds what the checkout looked like, so
// that the checkout can be compared again when the receipt arrives (receipt.go). For a pack that arrived it holds the
// pack's id, so that the same pack is never unpacked twice, and the receipt, so that it can be shown again.
//
// Inputs / trust boundaries: the file is this account's own; it is still read with a size limit and strict JSON. Two
// programs may use it at once: a listening "accept" and a command a person types. Outputs: the file (paths, commit ids and
// device keys; no content of any workspace, no secret).
//
// Security controls: CWE-294 (a pack id is entered before its workspace becomes visible, under the lock, and never
// dropped while the pack is valid), CWE-362 / CWE-367 (lock around load, change and save; unique temporary file, fsync,
// rename), CWE-732 / CWE-59 (0600, own regular file, no link), CWE-770 (size and number of entries), NIST AU-9, AU-10.
//
// Dependencies: Go standard library; internal/fleet for the file rules of the keeper.

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
)

const (
	logSchema   = "nexus-teleport-log/1"
	maxLogBytes = 8 << 20
	maxRecords  = 2000
	logWait     = 20 * time.Second
)

// Ways and states of a Record.
const (
	WayOut = "out"
	WayIn  = "in"

	StatePacked    = "packed"    // out: made, not confirmed yet
	StateMoved     = "moved"     // out: confirmed, and the checkout here was still what the pack holds
	StateDiverged  = "changed"   // out: confirmed, but the checkout here changed after it was packed
	StateUnpacking = "unpacking" // in: entered before the workspace became visible
	StateUnpacked  = "unpacked"  // in: there
)

// Record is one workspace that left or arrived.
type Record struct {
	PackID  string   `json:"pack_id"`
	Way     string   `json:"way"`
	State   string   `json:"state"`
	Peer    string   `json:"peer"`   // the other device's key, 64 hex
	Folder  string   `json:"folder"` // the checkout here
	Branch  string   `json:"branch"`
	Head    string   `json:"head"`
	Digest  string   `json:"digest"`             // SHA-256 of the manifest
	Source  string   `json:"source,omitempty"`   // out: SHA-256 of what the checkout looked like (Look.digest)
	LeftOut []string `json:"left_out,omitempty"` // out: changes that did not travel
	Made    string   `json:"made"`
	Expires string   `json:"expires"`
	Note    string   `json:"note,omitempty"` // out: the file that says where the workspace went
	Receipt *Receipt `json:"receipt,omitempty"`
}

// Log is the file.
type Log struct{ path string }

// NewLog returns the log at path. The file is made with the first entry.
func NewLog(path string) (*Log, error) {
	if path == "" {
		return nil, errors.New("the teleport log file has no name")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, errors.New("the teleport log file cannot be found")
	}
	return &Log{path: abs}, nil
}

// Path is the full name of the log file.
func (l *Log) Path() string { return l.path }

type logFile struct {
	Schema  string   `json:"schema"`
	Records []Record `json:"records"`
}

// whole reports whether every id of an entry has its full length: people see their beginnings, and compare them.
func (r *Record) whole() bool {
	return isHex(r.PackID, 32) && isHex(r.Peer, 64) && isHex(r.Head, 40) && isHex(r.Digest, 64) && (r.Way == WayOut || r.Way == WayIn)
}

// Records returns every entry, oldest first. A missing file is an empty log.
//
// It waits for its turn like a program that writes: on Windows a file cannot be replaced while somebody reads it.
func (l *Log) Records() (rs []Record, err error) {
	if _, err := os.Lstat(l.path); errors.Is(err, os.ErrNotExist) {
		return nil, nil // nothing was entered yet, and a look makes no file, also no lock file
	}
	err = l.locked(func() error {
		rs, err = l.read()
		return err
	})
	return rs, err
}

// locked runs f while no other program uses the log.
func (l *Log) locked(f func() error) error {
	unlock, err := fleet.LockFile(l.path+".lock", logWait)
	if err != nil {
		return refuse(RefusedFailed, "the teleport log is in use by another program, or its folder cannot be written")
	}
	defer unlock()
	return f()
}

// read reads the file. Only under the lock.
func (l *Log) read() ([]Record, error) {
	f, err := fleet.OpenOwnerOnly(l.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, refuse(RefusedFailed, "the teleport log cannot be used: it must be a plain file of this account that nobody else can read")
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxLogBytes+1))
	if err != nil || len(b) > maxLogBytes {
		return nil, refuse(RefusedFailed, "the teleport log cannot be read")
	}
	var file logFile
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if dec.Decode(&file) != nil || file.Schema != logSchema || len(file.Records) > maxRecords ||
		slices.ContainsFunc(file.Records, func(r Record) bool { return !r.whole() }) {
		// SECURITY: fail closed. Starting again with an empty log would forget which packs were used (CWE-636, CWE-294).
		return nil, refuse(RefusedFailed, "the teleport log is damaged: move the file away to start a new one, and make new packs instead of using old ones")
	}
	return file.Records, nil
}

// update runs change on the entries under the lock and saves the result.
func (l *Log) update(change func(rs []Record) ([]Record, error)) error {
	return l.locked(func() error {
		rs, err := l.read()
		if err != nil {
			return err
		}
		if rs, err = change(rs); err != nil {
			return err
		}
		return l.save(rs)
	})
}

func (l *Log) save(rs []Record) (err error) {
	b, err := json.MarshalIndent(logFile{Schema: logSchema, Records: rs}, "", " ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(l.path), ".teleport-log-*") // 0600, O_EXCL, random name (CWE-377)
	if err != nil {
		return refuse(RefusedFailed, "cannot write next to the teleport log")
	}
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = os.Remove(f.Name())
			err = refuse(RefusedFailed, "cannot write the teleport log")
		}
	}()
	if _, err = f.Write(append(b, '\n')); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return replace(f.Name(), l.path)
}

// add enters a new record. An arriving pack whose id is there already is refused.
func (l *Log) add(r Record, now time.Time) error {
	return l.update(func(rs []Record) ([]Record, error) {
		if slices.ContainsFunc(rs, func(o Record) bool { return o.PackID == r.PackID && o.Way == r.Way }) {
			return nil, refuse(RefusedReplay, "this pack was used before; a pack is unpacked once. Make a new one")
		}
		if len(rs) >= maxRecords {
			// SECURITY: only entries whose pack has run out may go: such a pack is refused for its date (CWE-294).
			old := slices.IndexFunc(rs, func(o Record) bool {
				t, err := time.Parse(time.RFC3339, o.Expires)
				return err == nil && now.After(t.Add(clockSkew))
			})
			if old < 0 {
				return nil, refuse(RefusedFailed, "the teleport log is full")
			}
			rs = slices.Delete(rs, old, old+1)
		}
		return append(rs, r), nil
	})
}

// edit changes the record of one pack.
func (l *Log) edit(packID, way string, change func(r *Record)) error {
	return l.update(func(rs []Record) ([]Record, error) {
		for i := range rs {
			if rs[i].PackID == packID && rs[i].Way == way {
				change(&rs[i])
				return rs, nil
			}
		}
		return nil, refuse(RefusedFailed, "the teleport log has no such pack")
	})
}

// drop removes the record of a pack whose workspace never became visible.
func (l *Log) drop(packID, way string) error {
	return l.update(func(rs []Record) ([]Record, error) {
		return slices.DeleteFunc(rs, func(o Record) bool { return o.PackID == packID && o.Way == way }), nil
	})
}

// Find returns the record of one pack.
func (l *Log) Find(packID, way string) (Record, error) {
	rs, err := l.Records()
	if err != nil {
		return Record{}, err
	}
	if i := slices.IndexFunc(rs, func(o Record) bool { return o.PackID == packID && o.Way == way }); i >= 0 {
		return rs[i], nil
	}
	return Record{}, refuse(RefusedFailed, "the teleport log has no such pack")
}
