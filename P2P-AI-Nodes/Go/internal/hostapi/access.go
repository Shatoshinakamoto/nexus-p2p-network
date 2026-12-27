package hostapi

// access.go -- the access file: which device may do what, and in which folders.
//
// Purpose: the person writes one small JSON file on the machine that is reached. The server reads it again for every session
// and, while a session is open, every second, so a line that is taken out ends what it allowed.
//
//	{"v": 1,
//	 "devices": [{"device": "<key or id>", "chats": true, "files_read": true, "files_write": false, "terminal": false}],
//	 "folders": [{"name": "work", "path": "/srv/work", "write": true}],
//	 "chats":   [{"name": "agent", "path": "/srv/agent/sessions"}],
//	 "terminal": {"shell": ["/bin/bash", "-l"], "folder": "/srv/work"},
//	 "max_file_mib": 64, "idle_minutes": 15, "max_minutes": 240}
//
// Inputs / trust boundaries: the file is this account's own; it must not be readable or writable by others. Outputs: Access.
//
// Security controls: CWE-1188 (a missing file or line is a no), CWE-732 (owner-only), CWE-22 / CWE-552 (folders by full path;
// none that holds this program's own key, log or access file or decides what this machine runs, control.go; the root and the home folder never for writing, because the
// files that a login runs lie there), CWE-20 (strict JSON; an unknown word is an error, so a mistyped "write" is no silent
// yes), CWE-636, NIST AC-3, AC-6.
//
// Dependencies: Go standard library; internal/ownfile, internal/fleet.

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/ownfile"
)

// Folder is a folder under the short name that other machines use for it. They never see its path.
type Folder struct {
	Name  string `json:"name"`
	Path  string `json:"path"`
	Write bool   `json:"write,omitempty"`
}

// Device is what one device may do.
type Device struct {
	Device     string `json:"device"`
	Chats      bool   `json:"chats,omitempty"`
	FilesRead  bool   `json:"files_read,omitempty"`
	FilesWrite bool   `json:"files_write,omitempty"`
	Terminal   bool   `json:"terminal,omitempty"`
}

// Shell is what a terminal starts.
type Shell struct {
	Shell  []string `json:"shell,omitempty"`
	Folder string   `json:"folder,omitempty"`
}

// Access is the access file.
type Access struct {
	V          int      `json:"v"`
	Devices    []Device `json:"devices"`
	Folders    []Folder `json:"folders,omitempty"`
	Chats      []Folder `json:"chats,omitempty"`
	Terminal   Shell    `json:"terminal,omitzero"`
	MaxFileMiB int      `json:"max_file_mib,omitempty"`
	IdleMin    int      `json:"idle_minutes,omitempty"`
	MaxMin     int      `json:"max_minutes,omitempty"`
}

var (
	nameForm   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,39}$`)
	deviceForm = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)
)

// AccessFile is an access file at its place, with what its folders are held against (control.go).
type AccessFile struct {
	File      string
	Protected []string // files of this program that no folder may hold
	Own       []string // folders of this program: no folder may hold one or lie in one
	Programs  []string // programs that this machine runs: out of reach of folders for writing
	Log       string   // the fleet log, next to which the runners of this account note what they use
}

// Load reads and judges the file.
func (f AccessFile) Load() (*Access, error) {
	file, err := ownfile.New(f.File, 1<<20)
	if err != nil {
		return nil, err
	}
	a := &Access{}
	// No lock: an editor that saves does not know of it. A half-saved file is no JSON and allows nothing.
	ok, err := file.Read(a)
	if err != nil {
		return nil, errors.New("the access file cannot be used: it must be valid JSON without unknown words, and only you may read it (chmod 600)")
	}
	if !ok {
		return nil, errors.New("there is no access file")
	}
	g, err := f.guard(file.Path())
	if err != nil {
		return nil, err
	}
	return a, a.check(g)
}

func within(limit *int, def, most int) bool {
	if *limit == 0 {
		*limit = def
	}
	return *limit >= 1 && *limit <= most
}

func (a *Access) check(g guarded) error {
	if a.V != 1 {
		return errors.New(`the access file needs "v": 1`)
	}
	if len(a.Devices) > 64 || len(a.Folders) > 32 || len(a.Chats) > 32 {
		return errors.New("the access file has too many entries (64 devices, 32 folders, 32 chat folders)")
	}
	if !within(&a.MaxFileMiB, 64, 1024) || !within(&a.IdleMin, 15, 240) || !within(&a.MaxMin, 240, 1440) {
		return errors.New("max_file_mib is 1 to 1024, idle_minutes 1 to 240, max_minutes 1 to 1440")
	}
	seen := map[string]bool{}
	for i, d := range a.Devices {
		a.Devices[i].Device = strings.ToLower(d.Device)
		id := a.Devices[i].Device
		if !deviceForm.MatchString(id) {
			return errors.New("a device in the access file is named by its key (64 characters) or id (40 characters), never by a label")
		}
		if len(id) == 64 {
			id = fleet.DeviceID(id)
		}
		if seen[id] {
			return errors.New("a device is in the access file twice")
		}
		seen[id] = true
	}
	if len(a.Terminal.Shell) > 0 && a.Terminal.Shell[0] != "" {
		g.programs = append(g.programs, a.Terminal.Shell[0])
	}
	home, _ := os.UserHomeDir()
	for _, list := range [][]Folder{a.Folders, a.Chats} {
		names := map[string]bool{}
		for i := range list {
			f := &list[i]
			if !nameForm.MatchString(f.Name) || names[f.Name] {
				return errors.New("a folder in the access file needs a name of its own of a-z, 0-9, - and _")
			}
			names[f.Name] = true
			if !filepath.IsAbs(f.Path) {
				return errors.New("folder " + f.Name + " needs a full path")
			}
			st, err := os.Stat(f.Path)
			if err != nil || !st.IsDir() {
				return errors.New("folder " + f.Name + " does not exist")
			}
			f.Path = realPath(f.Path)
			if f.Path == filepath.Dir(f.Path) {
				return errors.New("folder " + f.Name + " is the whole disk: name a folder in it")
			}
			if why := g.judge(*f); why != "" { // SECURITY: CWE-552, CWE-94
				return errors.New("folder " + f.Name + " " + why)
			}
			// SECURITY: a file such as .bashrc or .ssh/authorized_keys would turn "write files" into "run anything".
			if f.Write && keeps(f.Path, home) {
				return errors.New("folder " + f.Name + " holds your home folder and cannot be written to: name a folder in it")
			}
		}
	}
	for _, f := range a.Chats {
		if f.Write {
			return errors.New("chat folders are only read")
		}
	}
	for _, s := range a.Terminal.Shell {
		if s == "" || strings.ContainsRune(s, 0) {
			return errors.New("the shell of the terminal has an empty word")
		}
	}
	if len(a.Terminal.Shell) > 0 && !filepath.IsAbs(a.Terminal.Shell[0]) { // SECURITY: not looked for in PATH (CWE-426)
		return errors.New("the shell of the terminal needs its full path")
	}
	if a.Terminal.Folder != "" && !filepath.IsAbs(a.Terminal.Folder) {
		return errors.New("the folder of the terminal needs a full path")
	}
	return nil
}

// realPath is p without links and "..", as far as it exists.
func realPath(p string) string {
	if abs, err := filepath.Abs(p); err == nil {
		p = abs
	}
	rest := ""
	for at := p; ; {
		if r, err := resolve(at); err == nil {
			return filepath.Join(r, rest)
		}
		up := filepath.Dir(at)
		if up == at {
			return p
		}
		at, rest = up, filepath.Join(filepath.Base(at), rest)
	}
}

// holds reports whether p is dir or lies in it.
func holds(dir, p string) bool {
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" { // file systems that take "Work" and "work" for one
		dir, p = strings.ToLower(dir), strings.ToLower(p)
	}
	rel, err := filepath.Rel(dir, p)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// Abilities returns what the line allows. terminal is the switch of the command line.
func (d Device) Abilities(terminal bool) (out []string) {
	for _, x := range []struct {
		on   bool
		name string
	}{{d.Chats, Chats}, {d.FilesRead, FilesRead}, {d.FilesWrite, FilesWrite}, {d.Terminal && terminal, Terminal}} {
		if x.on {
			out = append(out, x.name)
		}
	}
	return out
}

// may returns the abilities of the device with the key peer.
func (a *Access) may(peer string, terminal bool) []string {
	id := fleet.DeviceID(peer)
	for _, d := range a.Devices {
		if d.Device == peer || d.Device == id {
			return d.Abilities(terminal)
		}
	}
	return nil
}

func find(list []Folder, name string) (Folder, bool) {
	i := slices.IndexFunc(list, func(f Folder) bool { return f.Name == name })
	if i < 0 {
		return Folder{}, false
	}
	return list[i], true
}

func (a *Access) idle() time.Duration    { return time.Duration(a.IdleMin) * time.Minute }
func (a *Access) longest() time.Duration { return time.Duration(a.MaxMin) * time.Minute }
