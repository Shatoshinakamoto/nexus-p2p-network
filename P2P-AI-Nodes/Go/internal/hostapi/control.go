package hostapi

// control.go -- the files and folders that decide what this machine runs. No folder that another machine may use holds them.
//
// Purpose: a device that may write files into a folder must not thereby decide what a program of this account runs later.
// The CI runner and the host server are two programs, so the runner writes down which files are its own
// (<fleet log>.control), and the server reads that list together with the access file.
//
// Inputs / trust boundaries: the list belongs to this account and is strict JSON; the content of a file that is replaced may
// come from anywhere. Outputs: an error with a folder's short name, never a path.
//
// Security controls: CWE-552 / CWE-732 (control files are out of reach), CWE-94 / CWE-426 (programs too), CWE-59 (names with
// and without links; the same folder under two names is known by its identity, not only by its text), CWE-636 (a damaged list
// closes everything), NIST AC-3, AC-6, CM-5.
//
// Dependencies: Go standard library; internal/ownfile.

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/ownfile"
)

const (
	maxRunners = 64
	// maxControl is the largest file that is looked at as a possible control file; the runner takes none above it.
	maxControl = 256 << 10
)

// Runner is what one CI runner of this account uses.
type Runner struct {
	Checks   string   `json:"checks"`   // the file that says what it runs
	Dir      string   `json:"dir"`      // its jobs and results
	Programs []string `json:"programs"` // programs, and folders with programs, that its checks start
}

type controlList struct {
	V       int      `json:"v"`
	Runners []Runner `json:"runners"`
}

func controlFile(log string) (ownfile.File, error) { return ownfile.New(log+".control", 4<<20) }

// NoteRunner writes r into the list next to the fleet log. Call it before the runner takes jobs, and do not start when it
// fails: the host server would not know what to protect. Runners whose checks file is gone are forgotten.
func NoteRunner(log string, r Runner) error {
	for _, p := range append([]*string{&r.Checks, &r.Dir}, pointers(r.Programs)...) {
		abs, err := filepath.Abs(*p)
		if err != nil {
			return errors.New("a file of the runner cannot be found")
		}
		*p = abs
	}
	f, err := controlFile(log)
	if err != nil {
		return err
	}
	return f.Locked(func() error {
		l := controlList{}
		if _, err := f.Read(&l); err != nil {
			return err
		}
		l.V = 1
		l.Runners = slices.DeleteFunc(l.Runners, func(x Runner) bool {
			_, err := os.Lstat(x.Checks)
			return x.Checks == r.Checks && x.Dir == r.Dir || errors.Is(err, os.ErrNotExist)
		})
		if len(l.Runners) >= maxRunners {
			return errors.New("too many runners are noted next to the fleet log")
		}
		l.Runners = append(l.Runners, r)
		return f.Write(l)
	})
}

func pointers(list []string) (out []*string) {
	for i := range list {
		out = append(out, &list[i])
	}
	return out
}

// guarded are the places that the folders of an access file are held against.
type guarded struct {
	files    []string // no folder may hold one
	own      []string // no folder may hold one or lie in one
	programs []string // no folder for writing may hold one or lie in one
}

// guard collects the places: what the caller names, the access file itself and what the runners noted.
func (f AccessFile) guard(access string) (guarded, error) {
	g := guarded{files: append(slices.Clone(f.Protected), access), own: slices.Clone(f.Own), programs: slices.Clone(f.Programs)}
	if f.Log == "" {
		return g, nil
	}
	c, err := controlFile(f.Log)
	if err != nil {
		return g, err
	}
	l := controlList{V: 1}
	if _, err := c.Read(&l); err != nil || l.V != 1 { // SECURITY: CWE-636
		return g, errors.New("the list of runners next to the fleet log cannot be used: start the runner (--ci-op offer) again after moving the list away")
	}
	g.files = append(g.files, c.Path())
	for _, r := range l.Runners {
		g.files = append(g.files, r.Checks)
		g.own = append(g.own, r.Dir)
		g.programs = append(g.programs, r.Programs...)
	}
	return g, nil
}

// judge says why the folder f, whose path has no links any more, may not be given away. "" means that it may.
func (g guarded) judge(f Folder) string {
	switch {
	case slices.ContainsFunc(g.files, func(p string) bool { return keeps(f.Path, p) }),
		slices.ContainsFunc(g.own, func(p string) bool { return keeps(f.Path, p) || keeps(p, f.Path) }):
		return "holds this program's own key, fleet log, access file, or a file that decides what this machine runs (such as the runner's checks file): name a folder that does not"
	case f.Write && slices.ContainsFunc(g.programs, func(p string) bool { return keeps(f.Path, p) || keeps(p, f.Path) }):
		return "holds a program that this machine runs and cannot be written to: name a folder that does not"
	case f.Write && gitName(filepath.ToSlash(f.Path)):
		return "belongs to git, which runs files in it, and cannot be written to"
	}
	return ""
}

// keeps reports whether p is dir or lies in it: by its name, by its name without links, and by the identity of each folder
// above it, so that a second name for the same folder (letter case, a mount, a short name of Windows) hides nothing.
func keeps(dir, p string) bool {
	if dir == "" || p == "" {
		return false
	}
	real := realPath(p)
	if holds(realPath(dir), real) || holds(realPath(dir), p) {
		return true
	}
	want, err := os.Stat(dir)
	if err != nil {
		return false
	}
	for _, at := range []string{p, real} {
		for {
			if st, err := os.Stat(at); err == nil && os.SameFile(want, st) {
				return true
			}
			up := filepath.Dir(at)
			if up == at {
				break
			}
			at = up
		}
	}
	return false
}

// decides reports whether b is the content of a file that says what this machine runs or who may use it: a runner's checks
// file, the config of a node, an access file.
//
// Security: the second line behind guard, for a file that no program has noted yet. Names of fields match as the programs
// that read these files match them, in any letter case.
// SECURITY: it looks past a byte-order mark as the readers do, so a mark cannot hide such a file (CWE-178).
func decides(b []byte) bool {
	var x struct {
		Schema  json.RawMessage `json:"schema"`
		Key     json.RawMessage `json:"identity_key_file"`
		V       json.RawMessage `json:"v"`
		Devices json.RawMessage `json:"devices"`
	}
	return json.Unmarshal(ownfile.NoBOM(b), &x) == nil && (string(x.Schema) == `"nexus-ci-checks/1"` || x.Key != nil || x.V != nil && x.Devices != nil)
}
