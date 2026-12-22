package main

// fleetallow.go: `p2preach serve --dial-allow-fleet LOG --dial-allow-fleet-id ID` (SHP-N1 + SHP-N2,
// docs/features/relay-dial-allow-list.md): the devices allowed to dial this agent are the live members of its owner's
// signed fleet log, so one signed "remove" ends the removed device's sessions here after the next reload (SIGHUP).
//
// Inputs / trust boundaries: the log file is untrusted (it came from a carrier through `p2pnode --fleet-op sync` or
// `show`): every op is verified again here. The fleet id comes from the operator and says whose log counts.
// Security controls: signatures and hash chain checked (CWE-347, CWE-345); the pinned id refuses another person's
// valid log (CWE-345); ops are only ever added while the agent runs, so swapping in an older file cannot bring a removed
// device back (rollback, CWE-294); at most 64 members (reach.MaxDialAllowKeys), more is an error, never a cut list
// (CWE-770, CWE-636); a fleet with no members left allows nobody.
// Dependencies: Go standard library, internal/fleet, internal/reach.

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"regexp"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
)

var fleetIDRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// fleetAllow is the list source; it is used from one goroutine at a time (start-up, then the reload loop).
type fleetAllow struct {
	path, id string
	log      *fleet.Log // every verified op seen since the start
}

func newFleetAllow(path, id string) (*fleetAllow, error) {
	if !fleetIDRe.MatchString(id) {
		return nil, errors.New("want 64 lowercase hex characters")
	}
	return &fleetAllow{path: path, id: id, log: fleet.New()}, nil
}

// load reads and verifies the file, merges it into what was seen before and returns the live members' keys. An error
// leaves the caller's current list in place.
func (f *fleetAllow) load() ([]ed25519.PublicKey, error) {
	now := time.Now()
	l, err := fleet.LoadFile(f.path, now)
	if err != nil {
		return nil, err
	}
	if l.ID() != f.id {
		return nil, errors.New("the log is not the fleet of --dial-allow-fleet-id")
	}
	if err := f.log.Absorb(l.Ops(), now); err != nil {
		return nil, err
	}
	var out []ed25519.PublicKey
	for _, h := range f.log.State().PublicKeys() {
		b, err := hex.DecodeString(h)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, nil
}
