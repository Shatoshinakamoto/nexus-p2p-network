package convshare

// shares.go -- this machine's list of what it shares, and how a share ends.
//
// Purpose: a person sees every open share with its guest, and can end each one at once, also from another window than the
// one that made it. The list holds what is needed to find the parts and to remove them, and NOT the key of the content: a
// person who gets hold of the list can end the shares, not read them.
//
// Inputs / trust boundaries: the file is this account's own (internal/ownfile). Outputs: the list; removals at the carrier.
//
// Security controls: CWE-613 (expiry, reads, revocation), CWE-362 (every change under the file lock; a place is entered in
// the list before its part is sent, so a stopped program leaves nothing that cannot be removed), CWE-312 (no content key on
// disk), CWE-770, CWE-636, NIST AC-12, SI-12.
//
// Dependencies: Go standard library; internal/ownfile.

import (
	"context"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/ownfile"
)

// The states of a share.
const (
	StateOpen    = "open"
	StateStopped = "stopped" // a live share that gets nothing new; what is there can still be read
	StateRevoked = "revoked"
	// StateRevoking: the person ended it, but the carrier could not be asked yet to remove everything.
	StateRevoking = "revoking"
	// StateExpired is shown for a share after its last second. It is not stored.
	StateExpired = "expired"
)

const (
	maxShares = 500
	keepEnded = 30 * 24 * time.Hour
)

// Share is one guest's share in the list.
type Share struct {
	ID       string `json:"id"` // 16 hex characters, on this machine only
	Guest    string `json:"guest"`
	Title    string `json:"title"`
	Carrier  string `json:"carrier"`
	Made     int64  `json:"made"`
	Expires  int64  `json:"expires"`
	Views    int    `json:"views"` // 0: no limit but the expiry
	Live     bool   `json:"live"`
	Bound    bool   `json:"bound"` // needs the guest's own key
	Parts    int    `json:"parts"` // places in use
	Messages int    `json:"messages"`
	State    string `json:"state"`
	IDs      string `json:"ids"`    // hex; finds the parts
	Revoke   string `json:"revoke"` // hex; removes them
}

// Now returns the state at the time now.
func (s *Share) Now(now time.Time) string {
	if s.State == StateOpen || s.State == StateStopped {
		if now.Unix() >= s.Expires {
			return StateExpired
		}
	}
	return s.State
}

func (s *Share) place(n int) (id, token string) {
	ids, _ := hex.DecodeString(s.IDs)
	rev, _ := hex.DecodeString(s.Revoke)
	return idOf(ids, n), idOf(rev, n)
}

type listFile struct {
	V      int     `json:"v"`
	Shares []Share `json:"shares"`
}

// List is the list in its file.
type List struct{ f ownfile.File }

// OpenList returns the list in the file at path; it need not exist.
func OpenList(path string) (*List, error) {
	f, err := ownfile.New(path, 1<<20)
	return &List{f}, err
}

func (l *List) check(v *listFile) error {
	bad := v.V != 1 || len(v.Shares) > maxShares
	for _, s := range v.Shares {
		bad = bad || len(s.ID) != 16 || len(s.IDs) != 64 || len(s.Revoke) != 64 || s.Parts < 0 || s.Parts > MaxParts
	}
	if bad {
		return errors.New("the list of shares is damaged: move it away to start a new one")
	}
	return nil
}

// Shares returns the whole list.
func (l *List) Shares() ([]Share, error) {
	v := listFile{V: 1}
	if _, err := l.f.Load(&v); err != nil {
		return nil, err
	}
	return v.Shares, l.check(&v)
}

func (l *List) change(now time.Time, do func(*listFile) error) error {
	return l.f.Locked(func() error {
		v := listFile{V: 1}
		if _, err := l.f.Read(&v); err != nil {
			return err
		}
		if err := l.check(&v); err != nil {
			return err
		}
		v.Shares = slices.DeleteFunc(v.Shares, func(s Share) bool { return now.Sub(time.Unix(s.Expires, 0)) > keepEnded })
		if err := do(&v); err != nil {
			return err
		}
		return l.f.Write(v)
	})
}

func (l *List) add(now time.Time, s Share) error {
	return l.change(now, func(v *listFile) error {
		if len(v.Shares) >= maxShares {
			return errors.New("the list of shares is full")
		}
		v.Shares = append(v.Shares, s)
		return nil
	})
}

// edit changes the entry with the id and returns it as it is afterwards.
func (l *List) edit(now time.Time, id string, do func(*Share) error) (out Share, err error) {
	err = l.change(now, func(v *listFile) error {
		for i := range v.Shares {
			if s := &v.Shares[i]; s.ID == id {
				if err := do(s); err != nil {
					return err
				}
				out = *s
				return nil
			}
		}
		return errors.New("the share is not in the list any more")
	})
	return out, err
}

var errEnded = errors.New("the share was ended")

// reserve enters the next place of an open share and returns it.
func (l *List) reserve(now time.Time, id string, messages int) (n int, err error) {
	_, err = l.edit(now, id, func(s *Share) error {
		if s.State != StateOpen {
			return errEnded
		}
		if s.Parts >= MaxParts-1 { // one place stays for the word that it ended
			return errors.New("the share is full: stop it and make a new one")
		}
		n = s.Parts
		s.Parts, s.Messages = s.Parts+1, s.Messages+messages
		return nil
	})
	return n, err
}

// Find returns the shares whose id starts with prefix; "all" means every one that is not ended yet.
func (l *List) Find(prefix string, now time.Time) ([]Share, error) {
	all, err := l.Shares()
	if err != nil {
		return nil, err
	}
	out := slices.DeleteFunc(all, func(s Share) bool {
		if prefix == "all" {
			return s.Now(now) == StateRevoked || s.Now(now) == StateExpired
		}
		return !strings.HasPrefix(s.ID, prefix)
	})
	if len(out) == 0 || (prefix != "all" && len(out) > 1) {
		return nil, errors.New("no share, or more than one, has an id like that")
	}
	return out, nil
}

// End ends one share: first in the list, so that a program that still adds to it stops, then at the carrier.
//
// Security: when the carrier cannot be reached the state stays "revoking" and the error says so: nobody is told that a
// share is gone while it can still be read (CWE-636).
func (l *List) End(ctx context.Context, c *Carrier, id string, now func() time.Time) error {
	s, err := l.edit(now(), id, func(s *Share) error {
		if s.State != StateRevoked {
			s.State = StateRevoking
		}
		return nil
	})
	if err != nil {
		return err
	}
	for n := range s.Parts { // part 0 first: without it the others cannot be found by a new reader
		pid, token := s.place(n)
		if err := c.remove(ctx, pid, token); err != nil {
			return errors.New("not everything could be removed at the gateway, so the share may still be readable until it expires. Try again. Reason: " + err.Error())
		}
	}
	_, err = l.edit(now(), id, func(s *Share) error { s.State = StateRevoked; return nil })
	return err
}
