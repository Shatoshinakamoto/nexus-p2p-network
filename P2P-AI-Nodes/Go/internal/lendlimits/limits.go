// Package lendlimits reads the one file in which a person says how much of this computer other people may use (DSV-72,
// docs/configuration/lend-limits.md).
//
// Purpose: a computer can lend in several ways at once: storage (p2phost, p2pshare), models and tools (p2pnode) and
// benchmark work (p2pbench). Each program has settings of its own. This file is the upper bound over all of them: it can
// only make a program give less, never more. A change holds within seconds, without a restart.
//
// Inputs / trust boundaries: the file belongs to the person who lends. Nothing from the network reaches it. Outputs: yes or
// a reason, numbers, and beside the file a small counter of the bytes sent today that the programs share.
//
// Security controls: CWE-770 / CWE-400 (NIST SC-5) caps, hours and one daily upload budget over all programs; CWE-636 a file
// that is wrong, unreadable or writable by others stops the lending and does not lift the limits; CWE-20 closed names;
// CWE-732 file mode; CWE-362 a lock around the shared counter; CWE-59 only a regular file is read.
//
// Dependencies: Go standard library, internal/fleet (the lock on a file between programs, Windows and Unix).
package lendlimits

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sync"
	"time"
)

// Format is the value that "format" must have.
const Format = "nexus-lend-limits-v1"

// Env names the file. Without it the file in the person's own settings folder is used when there is one.
const Env = "P2P_LEND_LIMITS"

// The ways to lend. A name in "off" switches one off in every program.
const (
	Storage = "storage" // keep other people's blocks and files
	Sites   = "sites"   // show other people's sites to browsers
	Compute = "compute" // models, embeddings, media, benchmark work
	Sandbox = "sandbox" // run other people's code, and the files for it
	Web     = "web"     // read web pages for others
)

var services = []string{Storage, Sites, Compute, Sandbox, Web}

// Services returns the names that "off" may hold.
func Services() []string { return slices.Clone(services) }

// Limits is the file. A zero number or an empty list means: this file sets no limit there.
type Limits struct {
	Format          string   `json:"format"`
	Paused          bool     `json:"paused"`
	Off             []string `json:"off"`
	Hours           []string `json:"hours"`
	KeepFreeBytes   int64    `json:"keep_free_bytes"`
	StorageMaxBytes int64    `json:"storage_max_bytes"`
	UploadPerDay    int64    `json:"upload_per_day_bytes"`
	UploadPerSecond int64    `json:"upload_bytes_per_second"`
	MaxJobs         int      `json:"max_jobs"`
	MaxCPUPercent   float64  `json:"max_cpu_percent"`
	MaxRAMPercent   float64  `json:"max_ram_percent"`
	MaxGPUPercent   float64  `json:"max_gpu_percent"`
	OwnGateways     []string `json:"own_gateways"`

	windows []Window
}

const maxFile = 64 << 10

var gatewayRe = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

// Parse reads and checks the text of a limits file. Every problem is an error that says what to change.
func Parse(b []byte) (*Limits, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields() // SECURITY: a misspelled limit must not be silently no limit (CWE-20)
	var l Limits
	if len(b) > maxFile || d.Decode(&l) != nil {
		return nil, errors.New("the limits file is not valid: check the names and the commas")
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, errors.New("the limits file has text after its end")
	}
	if l.Format != Format {
		return nil, fmt.Errorf("the limits file needs \"format\": %q", Format)
	}
	for _, n := range []int64{l.KeepFreeBytes, l.StorageMaxBytes, l.UploadPerDay, l.UploadPerSecond, int64(l.MaxJobs)} {
		if n < 0 {
			return nil, errors.New("a limit must not be negative")
		}
	}
	for _, p := range []float64{l.MaxCPUPercent, l.MaxRAMPercent, l.MaxGPUPercent} {
		if p < 0 || p > 100 {
			return nil, errors.New("a percentage must be 0 (no limit) to 100")
		}
	}
	if l.UploadPerSecond > 0 && l.UploadPerSecond < 16<<10 {
		return nil, errors.New("upload_bytes_per_second must be 0 (no limit) or at least 16384")
	}
	for _, s := range l.Off {
		if !slices.Contains(services, s) {
			return nil, fmt.Errorf("\"off\" may only name %v", services)
		}
	}
	for _, g := range l.OwnGateways {
		if !gatewayRe.MatchString(g) {
			return nil, errors.New("own_gateways must be gateway ids")
		}
	}
	var err error
	if l.windows, err = ParseWindows(l.Hours); err != nil {
		return nil, err
	}
	return &l, nil
}

// read loads the file at path. A missing file gives os.ErrNotExist. The sum is of the bytes read, so that a
// caller can tell whether the content changed.
func read(path string) (*Limits, [sha256.Size]byte, error) {
	var sum [sha256.Size]byte
	st, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, sum, os.ErrNotExist
	}
	if err != nil || !st.Mode().IsRegular() {
		return nil, sum, errors.New("the limits file cannot be read")
	}
	// SECURITY: who can write the file decides what this computer gives away, so only its owner may (CWE-732). Windows
	// has no such bits; there the folder's own rights decide.
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o022 != 0 {
		return nil, sum, errors.New("the limits file can be changed by other users: run chmod go-w on it")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, sum, errors.New("the limits file cannot be read")
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil {
		return nil, sum, errors.New("the limits file cannot be read")
	}
	l, err := Parse(b)
	return l, sha256.Sum256(b), err
}

// recheck is how long an answer may be old: a pause or a new limit holds after this time at the latest.
const recheck = 2 * time.Second

// Guard answers for one running program. A nil Guard allows everything, so callers need no test of their own.
type Guard struct {
	path     string
	required bool // the person named the file, so a missing one is a mistake
	now      func() time.Time
	logf     func(string, ...any)

	mu     sync.Mutex
	next   time.Time
	sum    [sha256.Size]byte // of the file that l was read from
	l      *Limits           // nil: no file, so no limits
	broken bool

	upMu  sync.Mutex // the upload budget; its own lock, because it waits for other programs
	upDay string
	have  int64 // bytes already taken from the shared budget and not sent yet
}

// Open starts to follow the file that Env names, or else the one in the person's settings folder. logf gets one line for
// each change (nil: none). now nil means the real clock.
//
// A file that is there and not valid is an error, so a program does not start with limits it cannot read.
func Open(logf func(string, ...any)) (*Guard, error) {
	path, required := os.Getenv(Env), true
	if path == "" {
		d, err := os.UserConfigDir()
		if err != nil {
			return nil, nil // no settings folder (a service account): only a named file counts
		}
		path, required = filepath.Join(d, "nexus-lend", "limits.json"), false
	}
	return OpenFile(path, required, logf, nil)
}

// OpenFile is Open for a given path. required says that a missing file is an error.
func OpenFile(path string, required bool, logf func(string, ...any), now func() time.Time) (*Guard, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New(Env + " must be a full path")
	}
	if now == nil {
		now = time.Now
	}
	if logf == nil {
		logf = func(string, ...any) {}
	}
	l, sum, err := read(path)
	if err != nil && (required || !errors.Is(err, os.ErrNotExist)) {
		if errors.Is(err, os.ErrNotExist) {
			err = errors.New("the limits file named by " + Env + " is missing")
		}
		return nil, err
	}
	return &Guard{path: path, required: required, now: now, logf: logf, l: l, sum: sum, next: now().Add(recheck)}, nil
}

// limits returns the newest valid limits. ok is false while the file cannot be used.
func (g *Guard) limits() (l *Limits, ok bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	t := g.now()
	// A clock that was set back must not freeze the answer, so a check time too far ahead counts as over.
	if t.Before(g.next) && g.next.Sub(t) <= recheck {
		return g.l, !g.broken
	}
	g.next = t.Add(recheck)
	// The content is compared, not the file's time and size: on Windows two writes close together can share both,
	// and a change such as a pause would then never be seen. The file is small and read at most once per recheck.
	l, sum, err := read(g.path)
	if err == nil && !g.broken && g.l != nil && sum == g.sum {
		return g.l, true
	}
	if errors.Is(err, os.ErrNotExist) && !g.required {
		if g.l != nil {
			g.logf("lend limits: the file was removed; only this program's own settings apply")
		}
		g.l, g.broken = nil, false
		return nil, true
	}
	if err != nil {
		if !g.broken {
			g.logf("lend limits: lending stops until the file is valid again: %v", err)
		}
		g.broken = true // SECURITY: fail closed (CWE-636)
		return g.l, false
	}
	g.logf("lend limits: read again")
	g.l, g.sum, g.broken = l, sum, false
	return l, true
}

// Refuse says why the program must not give service now, or "" when it may. Reasons: limits_unreadable, paused,
// service_off, outside_hours.
func (g *Guard) Refuse(service string) string {
	if g == nil {
		return ""
	}
	l, ok := g.limits()
	switch {
	case !ok:
		return "limits_unreadable"
	case l == nil:
		return ""
	case l.Paused:
		return "paused"
	case slices.Contains(l.Off, service):
		return "service_off"
	case !AnyOpen(l.windows, g.now()):
		return "outside_hours"
	}
	return ""
}

// Now returns a copy of the limits that hold now; all zero when there is no file.
func (g *Guard) Now() Limits {
	if g == nil {
		return Limits{}
	}
	if l, _ := g.limits(); l != nil {
		return *l
	}
	return Limits{}
}

// Found reports whether there is a limits file now.
func (g *Guard) Found() bool {
	if g == nil {
		return false
	}
	l, _ := g.limits()
	return l != nil
}

// Own reports whether the person said that this gateway is their own, so its work is not lending.
func (g *Guard) Own(gateway string) bool {
	return gateway != "" && slices.Contains(g.Now().OwnGateways, gateway)
}

// Tighter returns the stricter of a program's own limit and the file's; 0 means no limit in both.
func Tighter[N int | int64 | float64](own, file N) N {
	if file <= 0 {
		return own
	}
	if own <= 0 {
		return file
	}
	return min(own, file)
}
