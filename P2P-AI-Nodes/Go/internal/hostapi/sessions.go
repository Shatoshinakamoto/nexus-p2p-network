package hostapi

// sessions.go -- the list of open sessions, and "end now".
//
// Purpose: the person at the machine that is reached sees in another window who is in, since when and for what, and ends one
// session or all. The server writes the list; "end" puts a mark into it that the server looks for twice a second.
//
// Inputs / trust boundaries: the file is this account's own (internal/ownfile). Outputs: the list; it holds device keys,
// abilities and times, no paths and no content (CWE-532).
//
// Security controls: CWE-362 (every change under the file lock), CWE-613, CWE-778 (who is in can be seen), NIST AC-12, AU-3.
//
// Dependencies: Go standard library; internal/ownfile, internal/fleet for the lock.

import (
	"errors"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/ownfile"
)

// Session is one open session.
type Session struct {
	ID      string `json:"id"`
	Device  string `json:"device"` // key
	Ability string `json:"ability"`
	Folder  string `json:"folder,omitempty"` // short name
	Since   int64  `json:"since"`
	End     bool   `json:"end,omitempty"`
}

type sessionsFile struct {
	V        int       `json:"v"`
	Sessions []Session `json:"sessions"`
}

// Sessions is the list in its file.
type Sessions struct{ f ownfile.File }

// OpenSessions returns the list in the file at path; it need not exist.
func OpenSessions(path string) (*Sessions, error) {
	f, err := ownfile.New(path, 1<<20)
	return &Sessions{f}, err
}

func (s *Sessions) runningLock() string { return s.f.Path() + ".running" }

// hold marks this process as the one server of the list and empties what an earlier one left.
func (s *Sessions) hold() (func(), error) {
	unlock, err := fleet.LockFile(s.runningLock(), 0)
	if err != nil {
		return nil, errors.New("another p2pnode --host-op serve runs already with this list of sessions, or its folder cannot be written to")
	}
	if err := s.change(func(v *sessionsFile) error { v.Sessions = nil; return nil }); err != nil {
		unlock()
		return nil, err
	}
	return unlock, nil
}

func (s *Sessions) change(do func(*sessionsFile) error) error {
	return s.f.Locked(func() error {
		v := sessionsFile{V: 1}
		if _, err := s.f.Read(&v); err != nil {
			return err
		}
		if err := do(&v); err != nil {
			return err
		}
		return s.f.Write(v)
	})
}

func (s *Sessions) add(x Session) error {
	return s.change(func(v *sessionsFile) error { v.Sessions = append(v.Sessions, x); return nil })
}

func (s *Sessions) remove(id string) error {
	return s.change(func(v *sessionsFile) error {
		v.Sessions = slices.DeleteFunc(v.Sessions, func(x Session) bool { return x.ID == id })
		return nil
	})
}

// Open returns the open sessions, and whether a server runs at all.
func (s *Sessions) Open() (list []Session, running bool, err error) {
	unlock, err := fleet.TryLockExisting(s.runningLock())
	if err == nil {
		unlock() // nobody holds it: what the list says is from a server that ended
		return nil, false, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	v := sessionsFile{V: 1}
	if _, err := s.f.Load(&v); err != nil {
		return nil, true, err
	}
	return v.Sessions, true, nil
}

// End marks the sessions whose id or device key starts with which, or all, and returns how many.
func (s *Sessions) End(which string) (n int, err error) {
	if _, running, err := s.Open(); err != nil || !running {
		return 0, errors.Join(err, errors.New("no host server is running, so no session is open"))
	}
	err = s.change(func(v *sessionsFile) error {
		for i := range v.Sessions {
			x := &v.Sessions[i]
			if which == "all" || strings.HasPrefix(x.ID, which) || strings.HasPrefix(x.Device, which) || fleet.DeviceID(x.Device) == which {
				x.End = true
				n++
			}
		}
		if n == 0 {
			return errors.New("no open session has an id or device like that")
		}
		return nil
	})
	return n, err
}

// Gone waits until none of the marked sessions is left, at most d.
func (s *Sessions) Gone(d time.Duration) bool {
	for end := time.Now().Add(d); ; time.Sleep(100 * time.Millisecond) {
		list, running, err := s.Open()
		if err == nil && (!running || !slices.ContainsFunc(list, func(x Session) bool { return x.End })) {
			return true
		}
		if time.Now().After(end) {
			return false
		}
	}
}
