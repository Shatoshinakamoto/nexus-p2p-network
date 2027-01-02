package fleetci

// box.go -- a box: a sandboxed folder that is claimed, used for some commands and released (SHP-N8,
// docs/features/fleet-borrow-box.md). boxnet.go is its network half, for a box on another machine of the fleet.
//
// Purpose: the same four requests (claim, run, release, list) work on a box of this machine and on a box borrowed from
// another machine of the fleet. Both are served by the methods of Boxes, so one machine's own boxes and the ones it lends
// share its places ("slots"). A command runs exactly as a CI step does (exec.go, supervise.go): same sandbox, same limits,
// same empty environment.
//
//	<dir>/boxes/<id>/box.json   who claimed it and until when      <id>/lock   held while a command runs
//	<dir>/boxes/<id>/run/       src (working folder), home, tmp: the only folder a command may write to
//
// Inputs / trust boundaries: the rules file is the machine owner's. Program names, arguments and input of a command come
// from whoever claimed the box, possibly another device: untrusted. The files in run/ are made by untrusted code.
// Outputs: box records, a redacted end of the output, audit lines.
//
// Security controls: CWE-1188 / NIST CM-7 (no borrower and no program unless the owner lists it), CWE-863 / CWE-639 (a box
// answers only to the device that claimed it; another one's and none at all look the same, CWE-203), CWE-78 / CWE-426 (an
// argument list, no shell of our own, program names from the owner's list in the owner's folders), CWE-693 (no box without a
// working sandbox: "none" is refused), CWE-400 / CWE-770 (places, places per device, lease, time, output, disk, processes,
// input size), CWE-362 (a file lock for claiming and one per box), CWE-459 (ended boxes are removed), CWE-117 (audit lines of
// fixed words, names of the owner's list and short ids), NIST AC-3, AC-6, AU-2, SC-4, SC-5.
//
// Dependencies: Go standard library; internal/fleet, internal/ownfile, internal/teleport.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/ownfile"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/teleport"
)

const (
	rulesSchema = "nexus-box-rules/1"
	maxBoxStdin = 1 << 20
	maxBorrow   = 64
	boxRecord   = "box.json"
	boxEnding   = "ending" // release or a removed device: the running command ends, then the folder goes
	releaseWait = 20 * time.Second
)

// Refusal words of a lender.
const (
	RefusedBorrower = "not_a_borrower"
	RefusedFull     = "no_free_box"
	RefusedNoBox    = "no_such_box"
	RefusedBoxBusy  = "box_busy"
	RefusedProgram  = "program_not_allowed"
)

// BoxRules is the file in which the owner of a machine writes down what a box may do and who may borrow one.
type BoxRules struct {
	Schema        string            `json:"schema"`
	Sandbox       string            `json:"sandbox"` // "native" or "writes"; "none" is not a box
	SandboxHelper string            `json:"sandbox_helper"`
	Read          []string          `json:"read"`
	Path          []string          `json:"path"`
	Env           map[string]string `json:"env"`
	Programs      []string          `json:"programs"`  // names a command may start with
	Borrowers     []string          `json:"borrowers"` // other devices (key or device id) that may claim; empty: none
	// BorrowersMayRead must be true to lend with "writes", where a command can read everything this account can read.
	BorrowersMayRead bool `json:"borrowers_may_read_this_account"`
	Slots            int  `json:"slots"`      // boxes at once, own and lent together; default 1
	PerDevice        int  `json:"per_device"` // of one device; default 1
	MaxLeaseS        int  `json:"max_lease_s"`
	TimeoutS         int  `json:"timeout_s"` // one command; default 600
	MaxOutputMB      int  `json:"max_output_mb"`
	MaxDiskMB        int  `json:"max_disk_mb"`
	MaxProcs         int  `json:"max_procs"`
	MemoryMB         int  `json:"memory_mb"`
	MinFreeMB        int  `json:"min_free_mb"`

	config *Config // the same rules as a runner's file, checked by the same code
}

// LoadBoxRules reads and checks the file, with the file rules of a CI runner's checks file.
//
// Errors: a file others can change, an unknown field, a value outside its bounds, a sandbox this system does not have.
func LoadBoxRules(name string) (*BoxRules, error) {
	f, err := fleet.OpenOwnerOnly(name)
	if err != nil {
		return nil, errors.New("the box rules must be a plain file of this account that nobody else can read (chmod 600), not a link")
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxConfig+1))
	if err != nil || len(b) > maxConfig {
		return nil, errors.New("the box rules cannot be read or are too large")
	}
	r := &BoxRules{}
	dec := json.NewDecoder(bytes.NewReader(ownfile.NoBOM(b)))
	dec.DisallowUnknownFields() // SECURITY: a misspelled limit must not be a missing limit (CWE-20)
	if err := dec.Decode(r); err != nil {
		return nil, errors.New("the box rules are not valid JSON with known keys only")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("the box rules hold more than one JSON object")
	}
	return r, r.check()
}

func (r *BoxRules) check() error {
	if r.Schema != rulesSchema {
		return errors.New(`"schema" must be "` + rulesSchema + `"`)
	}
	if r.Sandbox != SandboxNative && r.Sandbox != SandboxWrites { // SECURITY: CWE-693
		return errors.New(`"sandbox" must be "native" or "writes" (Linux); without a sandbox there is no box`)
	}
	if len(r.Programs) == 0 || len(r.Programs) > 64 || slices.ContainsFunc(r.Programs, func(p string) bool {
		return p == "" || len(p) > 64 || strings.ContainsAny(p, "/\\\x00") || p == "." || p == ".."
	}) {
		return errors.New(`"programs" must name 1 to 64 programs, without folders: nothing else can be run`)
	}
	if len(r.Borrowers) > maxBorrow || slices.ContainsFunc(r.Borrowers, func(d string) bool { return !isHex(d, 64) && !isHex(d, 40) }) {
		return errors.New(`"borrowers" must be at most 64 device keys (64 hex) or device ids (40 hex)`)
	}
	if len(r.Borrowers) > 0 && r.Sandbox == SandboxWrites && !r.BorrowersMayRead {
		return errors.New(`with "sandbox": "writes" a borrower can read every file and key of this account and use the network; use "native", or set "borrowers_may_read_this_account": true`)
	}
	r.config = &Config{Schema: configSchema, Sandbox: r.Sandbox, SandboxHelper: r.SandboxHelper, Read: r.Read, Path: r.Path, MinFreeMB: r.MinFreeMB,
		Checks: map[string]Check{"box": {Steps: [][]string{{r.Programs[0]}}, Env: r.Env, TimeoutS: cmpOr(r.TimeoutS, 600), MaxOutputMB: r.MaxOutputMB,
			MaxDiskMB: r.MaxDiskMB, MaxProcs: r.MaxProcs, MemoryMB: r.MemoryMB}}}
	if err := r.config.check(); err != nil {
		return err
	}
	return errors.Join(bound(`"slots"`, &r.Slots, 1, 1, 16), bound(`"per_device"`, &r.PerDevice, 1, 1, 16),
		bound(`"max_lease_s"`, &r.MaxLeaseS, 3600, 1, 24*3600))
}

func cmpOr(v, def int) int {
	if v == 0 {
		return def
	}
	return v
}

// Lends reports whether the device with this key (64 hex) may borrow. Deny by default.
func (r *BoxRules) Lends(device string) bool {
	return slices.Contains(r.Borrowers, device) || slices.Contains(r.Borrowers, fleet.DeviceID(device))
}

// Files lists what a box starts as a program, for the host server's list of what it gives to no other machine.
func (r *BoxRules) Files() []string { return r.config.Programs() }

// Box is one claimed box.
type Box struct {
	ID      string `json:"id"`
	Owner   string `json:"owner"` // device key of who claimed it, 64 hex
	Made    string `json:"made"`
	Expires string `json:"expires"`
}

func (b Box) valid() bool {
	_, e1 := time.Parse(time.RFC3339, b.Made)
	_, e2 := time.Parse(time.RFC3339, b.Expires)
	return isHex(b.ID, 32) && isHex(b.Owner, 64) && e1 == nil && e2 == nil
}

func (b Box) over(now time.Time) bool {
	t, err := time.Parse(time.RFC3339, b.Expires)
	return err != nil || !now.Before(t)
}

// BoxResult is how a command in a box ended.
type BoxResult struct {
	State  string `json:"state"` // as of a CI job: passed, failed, timeout, output_limit, disk_limit, ...
	Exit   int    `json:"exit_code"`
	Bytes  int64  `json:"output_bytes"` // of the whole output; Output is its end, at most 32 KiB, keys blacked out
	Output string `json:"output"`
}

// Boxes is the boxes of one machine. Fill in the fields, then call Prepare.
type Boxes struct {
	Key   ed25519.PrivateKey
	Fleet *fleet.Keeper // used by Serve only
	Rules *BoxRules
	Dir   string // made when needed
	Now   func() time.Time
	Audit func(line string)

	root string
}

// Prepare makes the folders and refuses rules this machine cannot keep.
//
// Errors: a sandbox that does not work here, a program that is missing.
func (x *Boxes) Prepare() error {
	dir, err := filepath.Abs(x.Dir)
	if err == nil {
		err = os.MkdirAll(filepath.Join(dir, "boxes"), 0o700)
	}
	if err == nil {
		dir, err = filepath.EvalSymlinks(dir) // the sandbox takes no link
	}
	if err != nil {
		return refuse(teleport.RefusedFailed, "the folder for the boxes cannot be used")
	}
	x.Dir, x.root = dir, filepath.Join(dir, "boxes")
	for _, p := range x.Rules.Programs {
		if _, err := x.Rules.config.findProgram(p); err != nil {
			return refuse(teleport.RefusedFailed, "the program %s of \"programs\" is in none of the folders of \"path\"", p)
		}
	}
	return probeSandbox(x.Rules.config, x.Dir)
}

func (x *Boxes) audit(who, what string) {
	if x.Audit != nil {
		x.Audit("box audit: from=" + short(who) + " " + what)
	}
}

// locked runs f while no other program of this account claims, lists or removes a box (CWE-362).
func (x *Boxes) locked(f func() error) error {
	unlock, err := fleet.LockFile(filepath.Join(x.Dir, "boxes.lock"), releaseWait)
	if err != nil {
		return refuse(teleport.RefusedBusy, "the boxes of this machine are busy")
	}
	defer unlock()
	return f()
}

func (x *Boxes) record(id string) (b Box, ok bool) {
	data, err := os.ReadFile(filepath.Join(x.root, id, boxRecord))
	return b, err == nil && json.Unmarshal(data, &b) == nil && b.valid() && b.ID == id
}

// ending reports whether the box is to go now.
func (x *Boxes) ending(id string) bool {
	_, err := os.Lstat(filepath.Join(x.root, id, boxEnding))
	_, ok := x.record(id)
	return err == nil || !ok
}

// remove deletes a box unless a command runs in it. The caller holds the lock of locked.
func (x *Boxes) remove(id string) bool {
	dir := filepath.Join(x.root, id)
	unlock, err := fleet.LockFile(filepath.Join(dir, "lock"), 0)
	if err != nil {
		return false
	}
	defer unlock()
	return removeTree(dir) == nil
}

// sweep removes the boxes that are over and returns the others. A box whose command still runs stays, and counts. The caller
// holds the lock of locked.
func (x *Boxes) sweep() []Box {
	entries, _ := os.ReadDir(x.root)
	var out []Box
	for _, e := range entries {
		if !isHex(e.Name(), 32) {
			continue
		}
		b, ok := x.record(e.Name())
		if (!ok || b.over(x.Now()) || x.ending(b.ID)) && x.remove(e.Name()) {
			continue
		}
		if !ok {
			b = Box{ID: e.Name()} // it could not be removed: it still takes a place
		}
		out = append(out, b)
	}
	return out
}

// Claim takes a free place for owner (a device key, 64 hex) for at most leaseS seconds (0: the longest the rules allow).
//
// Errors: RefusedFull when the machine, or this device, has as many boxes as it may.
// Security: who owner is must be proven by the caller: this machine's own key, or the key of the TLS session.
func (x *Boxes) Claim(owner string, leaseS int) (b Box, err error) {
	if leaseS <= 0 || leaseS > x.Rules.MaxLeaseS {
		leaseS = x.Rules.MaxLeaseS
	}
	err = x.locked(func() error {
		all := x.sweep()
		mine := 0
		for _, o := range all {
			if o.Owner == owner {
				mine++
			}
		}
		if len(all) >= x.Rules.Slots || mine >= x.Rules.PerDevice {
			return refuse(RefusedFull, "all boxes of this machine, or of this device, are taken")
		}
		if free, err := freeDisk(x.root); err == nil && free < int64(x.Rules.config.MinFreeMB)<<20 {
			return refuse(teleport.RefusedFailed, "the disk is too full for a box")
		}
		raw := make([]byte, 16)
		if _, err := rand.Read(raw); err != nil {
			return refuse(teleport.RefusedFailed, "no random number")
		}
		now := x.Now().UTC()
		b = Box{ID: hex.EncodeToString(raw), Owner: owner, Made: now.Format(time.RFC3339),
			Expires: now.Add(time.Duration(leaseS) * time.Second).Format(time.RFC3339)}
		dir := filepath.Join(x.root, b.ID)
		data, _ := json.Marshal(b)
		if err := errors.Join(os.MkdirAll(filepath.Join(dir, "run", srcFolder), 0o700), os.WriteFile(filepath.Join(dir, boxRecord), data, 0o600)); err != nil {
			_ = removeTree(dir)
			return refuse(teleport.RefusedFailed, "the folder of the box cannot be made")
		}
		return nil
	})
	if err == nil {
		x.audit(owner, "claim box="+b.ID[:8])
	}
	return b, err
}

// List returns the boxes of owner.
func (x *Boxes) List(owner string) (out []Box, err error) {
	err = x.locked(func() error {
		out = slices.DeleteFunc(x.sweep(), func(b Box) bool { return b.Owner != owner })
		return nil
	})
	return out, err
}

// own returns the box id of owner that is still good.
func (x *Boxes) own(owner, id string) (Box, error) {
	if isHex(id, 32) { // SECURITY: CWE-22; the id is a folder name, so its form is checked first
		if b, ok := x.record(id); ok && b.Owner == owner && !b.over(x.Now()) && !x.ending(id) {
			return b, nil
		}
	}
	return Box{}, refuse(RefusedNoBox, "no such box: it never was, it is over, or another device claimed it")
}

// Run runs one command in a box of owner and returns when nothing it started is alive. stdin may be nil.
//
// The command ends at the time limit, at the end of the lease, on release, and when ctx ends.
// Security: CWE-78 / CWE-426; argv[0] must be one of the owner's program names and is looked for in the owner's folders only.
func (x *Boxes) Run(ctx context.Context, owner, id string, argv []string, stdin []byte) (*BoxResult, error) {
	if len(argv) == 0 || len(argv) > maxArgs || len(stdin) > maxBoxStdin ||
		slices.ContainsFunc(argv, func(a string) bool { return len(a) > maxArg || strings.ContainsRune(a, 0) }) {
		return nil, refuse(teleport.RefusedMalformed, "a command is a program and at most 127 arguments, with at most 1 MiB of input")
	}
	b, err := x.own(owner, id)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(x.Rules.Programs, argv[0]) { // SECURITY: deny by default
		x.audit(owner, "refused word="+RefusedProgram+" box="+id[:8])
		return nil, refuse(RefusedProgram, "the owner of the machine has not allowed that program (\"programs\" of the box rules)")
	}
	dir := filepath.Join(x.root, b.ID)
	unlock, err := fleet.LockFile(filepath.Join(dir, "lock"), 0)
	if err != nil {
		return nil, refuse(RefusedBoxBusy, "a command runs in that box already, or the box is gone")
	}
	defer unlock()
	if _, err := x.own(owner, id); err != nil { // again, now that nobody else can remove it (CWE-367)
		return nil, err
	}
	input := ""
	if len(stdin) > 0 {
		input = filepath.Join(dir, "stdin")
		if err := os.WriteFile(input, stdin, 0o600); err != nil {
			return nil, refuse(teleport.RefusedFailed, "the input cannot be written")
		}
		defer os.Remove(input)
	}
	log, err := os.OpenFile(filepath.Join(dir, "log"), os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, refuse(teleport.RefusedFailed, "the log cannot be written")
	}
	defer log.Close()
	end, _ := time.Parse(time.RFC3339, b.Expires)
	ctx, cancel := context.WithTimeout(ctx, end.Sub(x.Now()))
	defer cancel()
	go func() {
		t := time.NewTicker(500 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if x.ending(id) {
					cancel()
				}
			}
		}
	}()
	check := x.Rules.config.Checks["box"]
	check.Steps = [][]string{argv}
	x.audit(owner, "run box="+id[:8]+" program="+argv[0])
	e := &execution{id: b.ID, folder: filepath.Join(dir, "run"), check: check, config: x.Rules.config, minFree: int64(x.Rules.config.MinFreeMB) << 20,
		log: log, stdin: input}
	out := e.execute(ctx)
	x.audit(owner, "ran box="+id[:8]+" state="+out.state)
	text := out.tail
	if first, rest, ok := strings.Cut(text, "\n"); ok && first == "== step "+argv[0] {
		text = rest
	}
	return &BoxResult{State: out.state, Exit: out.exit, Bytes: out.logBytes, Output: text}, nil
}

// Release ends what runs in a box of owner and removes it.
func (x *Boxes) Release(owner, id string) error {
	if _, err := x.own(owner, id); err != nil {
		return err
	}
	if err := x.end(id); err != nil {
		return err
	}
	x.audit(owner, "release box="+id[:8])
	return nil
}

// end marks a box as over and waits until its folder is gone.
func (x *Boxes) end(id string) error {
	_ = os.WriteFile(filepath.Join(x.root, id, boxEnding), nil, 0o600)
	for until := time.Now().Add(releaseWait); ; time.Sleep(100 * time.Millisecond) {
		gone := false
		if err := x.locked(func() error {
			x.sweep()
			_, err := os.Lstat(filepath.Join(x.root, id))
			gone = os.IsNotExist(err)
			return nil
		}); err != nil {
			return err
		}
		if gone {
			return nil
		}
		if time.Now().After(until) {
			return refuse(teleport.RefusedBusy, "the command in the box has not ended yet; the box goes when it has")
		}
	}
}
