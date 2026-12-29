// Package fleetci lets the machines of one fleet run each other's local CI checks (SHP-N14,
// docs/features/fleet-ci-runners.md). A device names a commit and a check; the machine that runs it decides alone what that
// check is, and answers with a result it signed.
package fleetci

// config.go -- the file in which the owner of a runner writes down what it may run.
//
// Purpose: `p2pnode --ci-op offer --ci-checks FILE` reads this file once at the start. It is the only place where a command,
// a folder, an environment variable or a limit of a job can come from: a job names a check and nothing else.
//
//	{"schema": "nexus-ci-checks/1", "sandbox": "native", "sandbox_helper": "/opt/p2p/p2p-nativebox",
//	 "path": ["/usr/local/go/bin", "/usr/bin", "/bin"],
//	 "checks": {"go-test": {"steps": [["go", "vet", "./..."], ["go", "test", "./..."]], "dir": "server", "timeout_s": 1800}}}
//
// Inputs / trust boundaries: the file is the owner's, and it is still held to strict rules, so that a typing mistake is an
// error and not a wider permission. Outputs: a checked Config.
//
// Security controls: CWE-78 / CWE-88 (argument lists, no shell), CWE-426 / CWE-427 (absolute PATH folders only, so nothing in
// a checkout is ever found as a program), CWE-732 / CWE-59 (this account's own file, 0600, no link), CWE-20 (strict JSON,
// allow-lists), CWE-22 (the folder of a check stays in the checkout), CWE-526 (no variable that looks like a secret),
// CWE-770 (bounds on everything), CWE-1188 (the sandbox has to be chosen; there is no silent default), NIST CM-7, AC-6.
//
// Dependencies: Go standard library; internal/fleet (file rules), internal/sandbox, internal/teleport (path rules).

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/ownfile"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/sandbox"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/teleport"
)

const (
	configSchema = "nexus-ci-checks/1"
	maxConfig    = 256 << 10
	maxChecks    = 64
	maxSteps     = 32
	maxArgs      = 128
	maxArg       = 4 << 10
	maxEnv       = 64
)

// What a check runs in.
const (
	SandboxNative = "native" // p2p-nativebox (Linux): reads the listed folders only, writes its own folder only, no network
	SandboxWrites = "writes" // Landlock (Linux): writes its own folder only; reads whatever this account can read
	SandboxNone   = "none"   // nothing but this account's rights
)

// Check is one entry of the allow-list. The limits are for the whole check, all steps together.
type Check struct {
	Steps       [][]string        `json:"steps"`         // commands with their arguments, run one after the other until one fails
	Dir         string            `json:"dir"`           // folder of the checkout they run in; "" is its top
	Env         map[string]string `json:"env"`           // added to the small environment every check gets
	TimeoutS    int               `json:"timeout_s"`     // default 1800
	MaxOutputMB int               `json:"max_output_mb"` // default 16
	MaxDiskMB   int               `json:"max_disk_mb"`   // default 4096; the checkout counts too
	MaxProcs    int               `json:"max_procs"`     // default 512
	MemoryMB    int               `json:"memory_mb"`     // 0: no limit; with the sandbox "native" and on Windows only
}

// Config is the file.
type Config struct {
	Schema        string           `json:"schema"`
	Sandbox       string           `json:"sandbox"`
	SandboxHelper string           `json:"sandbox_helper"` // native: absolute path of p2p-nativebox
	Read          []string         `json:"read"`           // native: folders a check may read; empty: the system's own
	Path          []string         `json:"path"`           // absolute folders the programs of the steps are looked for in
	Clones        []string         `json:"clones"`         // clones on this machine, so that less has to travel
	Parallel      int              `json:"parallel"`       // jobs at once, default 1
	Queue         int              `json:"queue"`          // jobs waiting, default 8
	QueuePerAsker int              `json:"queue_per_device"`
	MinFreeMB     int              `json:"min_free_mb"` // a job is refused, or ended, below this much free disk; default 2048
	MaxPackMB     int              `json:"max_pack_mb"` // default 512
	Checks        map[string]Check `json:"checks"`
}

var (
	checkName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,47}$`)
	envName   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
	secretEnv = regexp.MustCompile(`(?i)token|secret|passw|api_?key|private|credential|auth(?:[^o]|$)`)
)

// reservedEnv are the names the runner sets itself, in upper case, and names that load code into every program.
var reservedEnv = []string{"PATH", "HOME", "TMPDIR", "TMP", "TEMP", "CI", jobMark, "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "USERPROFILE",
	"APPDATA", "LOCALAPPDATA"}

// ValidCheckName reports whether n can be the name of a check.
func ValidCheckName(n string) bool { return checkName.MatchString(n) }

// LoadConfig reads and checks the file.
//
// Errors: a file others can change, an unknown field, a value outside its bounds, a sandbox this system does not have.
func LoadConfig(name string) (*Config, error) {
	f, err := fleet.OpenOwnerOnly(name)
	if err != nil {
		return nil, errors.New("the checks file must be a plain file of this account that nobody else can read (chmod 600), not a link")
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxConfig+1))
	if err != nil || len(b) > maxConfig {
		return nil, errors.New("the checks file cannot be read or is too large")
	}
	c := &Config{}
	dec := json.NewDecoder(bytes.NewReader(ownfile.NoBOM(b)))
	dec.DisallowUnknownFields() // SECURITY: a misspelled limit must not be a missing limit (CWE-20)
	if err := dec.Decode(c); err != nil {
		return nil, fmt.Errorf("the checks file is not valid: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("the checks file holds more than one JSON object")
	}
	return c, c.check()
}

// bound sets a default and holds a number to its range.
func bound(what string, v *int, def, lo, hi int) error {
	if *v == 0 {
		*v = def
	}
	if *v < lo || *v > hi {
		return fmt.Errorf("%s must be between %d and %d", what, lo, hi)
	}
	return nil
}

func (c *Config) check() error {
	if c.Schema != configSchema {
		return errors.New(`"schema" must be "` + configSchema + `"`)
	}
	switch {
	case c.Sandbox == SandboxNative && runtime.GOOS == "linux":
		if !filepath.IsAbs(c.SandboxHelper) || filepath.Base(c.SandboxHelper) != "p2p-nativebox" {
			return errors.New(`with "sandbox": "native", "sandbox_helper" must be the full path of p2p-nativebox`)
		}
		if len(c.Read) == 0 {
			c.Read = slices.Clone(sandbox.DefaultNativeReadRoots)
		}
		if _, err := sandbox.ParseReadRoots(strings.Join(c.Read, ":")); err != nil {
			return errors.New(`"read" must be at most 31 absolute folders, not /`)
		}
	case c.Sandbox == SandboxWrites && runtime.GOOS == "linux", c.Sandbox == SandboxNone:
		if c.SandboxHelper != "" || len(c.Read) > 0 {
			return errors.New(`"sandbox_helper" and "read" go with "sandbox": "native"`)
		}
	default:
		return errors.New(`"sandbox" must be "native" or "writes" (both on Linux only) or "none"; "none" means that a check may do whatever this account may do`)
	}
	if len(c.Path) == 0 || len(c.Path) > 64 || slices.ContainsFunc(c.Path, func(p string) bool {
		return !filepath.IsAbs(p) || strings.ContainsRune(p, filepath.ListSeparator)
	}) {
		return errors.New(`"path" must name the folders with the programs of the steps, each with its full path`)
	}
	if len(c.Clones) > 32 || slices.ContainsFunc(c.Clones, func(p string) bool { return !filepath.IsAbs(p) }) {
		return errors.New(`"clones" must be at most 32 folders, each with its full path`)
	}
	if err := errors.Join(bound(`"parallel"`, &c.Parallel, 1, 1, 16), bound(`"queue"`, &c.Queue, 8, 1, 100),
		bound(`"queue_per_device"`, &c.QueuePerAsker, min(4, c.Queue), 1, 100), bound(`"min_free_mb"`, &c.MinFreeMB, 2048, 1, 1<<24),
		bound(`"max_pack_mb"`, &c.MaxPackMB, teleport.DefaultMaxPack>>20, 1, teleport.MaxMaxPack>>20)); err != nil {
		return err
	}
	if len(c.Checks) == 0 || len(c.Checks) > maxChecks {
		return fmt.Errorf(`"checks" must hold 1 to %d checks`, maxChecks)
	}
	for _, n := range c.Names() {
		k := c.Checks[n]
		if !checkName.MatchString(n) {
			return errors.New("the name of a check is 1 to 48 of a-z, 0-9, dot, dash and underscore, and starts with a letter or digit")
		}
		if err := k.check(c.Sandbox); err != nil {
			return fmt.Errorf("check %s: %w", n, err)
		}
		c.Checks[n] = k
	}
	return nil
}

func (k *Check) check(box string) error {
	if len(k.Steps) == 0 || len(k.Steps) > maxSteps {
		return fmt.Errorf(`"steps" must hold 1 to %d commands`, maxSteps)
	}
	for _, s := range k.Steps {
		if len(s) == 0 || len(s) > maxArgs || slices.ContainsFunc(s, func(a string) bool { return len(a) > maxArg || strings.ContainsRune(a, 0) }) {
			return errors.New("a step is a list: the program, then its arguments")
		}
		// SECURITY: CWE-426 / CWE-427; the program is the owner's, never a file of the checkout. A script of the checkout is
		// run by naming its interpreter, so that this is a decision somebody can read here.
		if s[0] == "" || (strings.ContainsAny(s[0], `/\`) && !filepath.IsAbs(s[0])) {
			return errors.New(`a step starts with the name of a program in "path" or with a full path; for a script of the checkout name its interpreter: ["bash", "scripts/test.sh"]`)
		}
	}
	if k.Dir != "" {
		if err := teleport.CheckPath(k.Dir); err != nil {
			return errors.New(`"dir" must be a folder of the checkout, such as "server/api"`)
		}
	}
	if len(k.Env) > maxEnv {
		return errors.New("too many variables")
	}
	for n, v := range k.Env {
		up := strings.ToUpper(n)
		switch {
		case !envName.MatchString(n) || strings.ContainsRune(v, 0) || len(v) > maxArg:
			return errors.New("a variable has a name or value that is not allowed")
		case slices.Contains(reservedEnv, up) || strings.HasPrefix(up, "LD_") || strings.HasPrefix(up, "DYLD_"):
			return fmt.Errorf("the variable %s is set by the runner, or loads code into every program", n)
		// SECURITY: CWE-526; whatever a check knows, the code of the commit knows, and the log may show it.
		case secretEnv.MatchString(n):
			return fmt.Errorf("the variable %s looks like a secret: the code of every commit could read it", n)
		}
	}
	if k.MemoryMB != 0 && box != SandboxNative && runtime.GOOS != "windows" {
		return errors.New(`"memory_mb" needs "sandbox": "native" on this system`)
	}
	return errors.Join(bound(`"timeout_s"`, &k.TimeoutS, 1800, 1, 6*3600), bound(`"max_output_mb"`, &k.MaxOutputMB, 16, 1, 1024),
		bound(`"max_disk_mb"`, &k.MaxDiskMB, 4096, 1, 1<<20), bound(`"max_procs"`, &k.MaxProcs, 512, 1, 65536), bound(`"memory_mb"`, &k.MemoryMB, 0, 0, 1<<20))
}

// Programs lists what the checks start or read as a program: the folders of "path", the sandbox helper, every full path in a
// step that starts it or names a file there is (the script after an interpreter), and clones without a checkout, whose settings git reads. Whoever can write there
// decides what a job runs.
func (c *Config) Programs() []string {
	out := slices.Clone(c.Path)
	if c.SandboxHelper != "" {
		out = append(out, c.SandboxHelper)
	}
	for _, n := range c.Names() {
		for _, s := range c.Checks[n].Steps {
			for i, a := range s {
				if !filepath.IsAbs(a) {
					continue
				}
				// A folder as an argument, such as "/", is data and not a program.
				if st, err := os.Stat(a); i == 0 || err == nil && !st.IsDir() {
					out = append(out, a)
				}
			}
		}
	}
	for _, p := range c.Clones {
		if _, err := os.Stat(filepath.Join(p, "HEAD")); err == nil {
			out = append(out, p)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Names lists the checks in order.
func (c *Config) Names() []string { return slices.Sorted(maps.Keys(c.Checks)) }

// digest names one version of a check: the asker sees in the result when its meaning changed on the runner.
func (c *Config) digest(name string) string {
	b, _ := json.Marshal(struct {
		Sandbox string
		Check   Check
	}{c.Sandbox, c.Checks[name]})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func (k *Check) timeout() time.Duration { return time.Duration(k.TimeoutS) * time.Second }
