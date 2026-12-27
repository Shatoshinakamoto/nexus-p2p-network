package fleet

// file.go -- reading and writing one device's own copy of the fleet log (SHP-N1, docs/features/fleet-membership-log.md
// section 4). Node module only: the rules and the wire format are in fleet.go, which is byte-identical in both modules.
//
// Purpose: a device never trusts a log because of where it came from. Parse takes the JSON a carrier answered
// (GET /v1/fleet/log) or a local file, checks every op from the genesis up, and refuses the whole log on the first op
// that does not pass. The carrier's own idea of head, state and fleet id is ignored; callers compute them.
//
// Used by: `p2pnode --fleet-op` (internal/node/fleet_sign.go), the keeper (keeper.go: this device's own copy, which
// reads with Parse and writes with SaveFile under its lock; DecodeOps for a carrier's answer) and `p2preach serve
// --dial-allow-fleet`.
//
// Security controls: strict op JSON, unknown fields refused (CWE-20); size and op-count caps (CWE-400, CWE-770); every
// signature and the hash chain re-verified (CWE-347, CWE-345); regular files only; saved through a temporary file,
// fsync and rename, so a crash or a reader at the wrong moment never sees half a log (CWE-367, NIST SI-7).
//
// Dependencies: Go standard library only.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"time"
)

// MaxLogBytes bounds the JSON of one log: MaxOps ops of about 600 bytes plus the carrier's state view (CWE-400).
const MaxLogBytes = 2 << 20

// Parse reads {"ops":[...]} (a log file, or a carrier's GET /v1/fleet/log answer) and returns the verified log. An
// empty ops list is an empty log.
//
// Errors: anything that is not that JSON, an unknown op field, too many ops, or any op that fails its checks. The
// error names the op's position and a fixed code, never the input text (CWE-117).
func Parse(data []byte, now time.Time) (*Log, error) {
	if len(data) > MaxLogBytes {
		return nil, errors.New("the fleet log is too large")
	}
	// The outer object may carry the carrier's view (object, fleet_id, head, state), which is not read.
	var outer struct {
		Ops json.RawMessage `json:"ops"`
	}
	if json.Unmarshal(data, &outer) != nil || len(outer.Ops) == 0 {
		return nil, errors.New(`not a fleet log (want {"ops":[...]})`)
	}
	ops, err := decodeOps(outer.Ops)
	if err != nil {
		return nil, err
	}
	l := New()
	if err := l.Absorb(ops, now); err != nil {
		return nil, err
	}
	return l, nil
}

// decodeOps reads a JSON array of ops strictly; nothing is verified yet.
func decodeOps(raw []byte) ([]Op, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields() // SECURITY: CWE-20; a field this version does not know may change the meaning
	var ops []Op
	if err := dec.Decode(&ops); err != nil {
		return nil, errors.New("the fleet log has a malformed op")
	}
	return ops, nil
}

// DecodeOps reads {"ops":[...]} (a carrier's answer) into ops WITHOUT verifying them: the caller hands them to
// Keeper.Take, which verifies every one. A second return word says why the bytes were refused: "" (fine),
// RefusedOversized (more than MaxLogBytes or MaxOps) or RefusedMalformed (not that JSON, an unknown op field, cut).
//
// Security: bounded input (CWE-400, CWE-770), strict fields (CWE-20); the words are fixed, the input is never echoed
// (CWE-117).
func DecodeOps(data []byte) ([]Op, string) {
	if len(data) > MaxLogBytes {
		return nil, RefusedOversized
	}
	var outer struct {
		Ops json.RawMessage `json:"ops"`
	}
	if json.Unmarshal(data, &outer) != nil || len(outer.Ops) == 0 {
		return nil, RefusedMalformed
	}
	ops, err := decodeOps(outer.Ops)
	if err != nil {
		return nil, RefusedMalformed
	}
	if len(ops) > MaxOps {
		return nil, RefusedOversized
	}
	return ops, ""
}

// Absorb adds ops, in any order, to l. Every op must be new and valid or already there; the first that is not ends it
// with an error. Ops taken before the error stay: each was verified on its own, and a remove is only ever good news.
//
// Security: callers that keep one Log and absorb each newer copy can never be rolled back by an older or shortened copy
// (CWE-345): ops, and so removals, are only ever added.
func (l *Log) Absorb(ops []Op, now time.Time) error {
	if len(ops) > MaxOps {
		return errors.New("the fleet log has too many ops")
	}
	ops = append([]Op(nil), ops...)
	sort.SliceStable(ops, func(i, j int) bool { return ops[i].Seq < ops[j].Seq }) // parents first
	for _, o := range ops {
		if _, err := l.add(o, now, 0); err != nil {
			return fmt.Errorf("the fleet log does not verify at seq %d: %w", o.Seq, err)
		}
	}
	return nil
}

// LoadFile reads and verifies the log file at path (Parse). A missing file is an error that matches fs.ErrNotExist.
func LoadFile(path string, now time.Time) (*Log, error) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, os.ErrNotExist
		}
		return nil, errors.New("cannot open the fleet log file")
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return nil, errors.New("the fleet log file is not a regular file")
	}
	b, err := io.ReadAll(io.LimitReader(f, MaxLogBytes+1))
	if err != nil {
		return nil, errors.New("cannot read the fleet log file")
	}
	return Parse(b, now)
}

// SaveFile replaces the file at path with l as {"ops":[...]}, parents first. The log holds public values only; the
// file is still made for this account only (0600; on Windows its own access list), because who belongs to a fleet is the
// person's business, and an old copy put back by another account would bring a removed device back (CWE-732, CWE-294).
func (l *Log) SaveFile(path string) (err error) {
	b, err := json.MarshalIndent(map[string]any{"ops": l.Ops()}, "", " ")
	if err != nil {
		return err
	}
	f, err := createOwnerOnly(filepath.Dir(path)) // a new file with a random name (CWE-377)
	if err != nil {
		return errors.New("cannot write next to the fleet log file")
	}
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = os.Remove(f.Name())
			err = errors.New("cannot write the fleet log file")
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
	// Windows readers can momentarily hold the target file open during atomic replacement;
	// retry briefly before failing (CWE-362 / ERROR_ACCESS_DENIED).
	if runtime.GOOS == "windows" {
		for i := 0; i < 10; i++ {
			err = os.Rename(f.Name(), path)
			if err == nil {
				return nil
			}
			time.Sleep(5 * time.Millisecond)
		}
		return err
	}
	return os.Rename(f.Name(), path)
}

// PublicKeys returns the live members' public keys, sorted by device id; none when the fleet is locked.
func (s State) PublicKeys() []string {
	out := make([]string, 0, len(s.Members))
	for _, m := range s.Members {
		out = append(out, m.Device)
	}
	return out
}
