package fleetview

// layout.go -- the layout of one machine (SHP-N12): which workspaces it has and which agent tabs are in each, by id, short
// title and state, so that every client of that machine shows the same ones.
//
// Purpose: one small document per machine. A client that changes it says which version it saw (the tag); when somebody
// else was faster, the change is refused and nothing is lost.
//
// Inputs / trust boundaries: a document from a file, from the command line or from another device is untrusted and passes
// Check. Outputs: the document; it has no field for a path or for text of a conversation, and a title that looks like a
// path is refused.
//
// Security controls: CWE-20 (strict schema, fixed words for states), CWE-117 / CWE-150 / CWE-451 (no control, bidirectional
// or invisible characters in titles), CWE-200 (no absolute path), CWE-770 (counts and bytes), CWE-362 (compare and swap
// under a file lock), NIST SI-10, AC-4.
//
// Dependencies: Go standard library.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Limits and version of a layout.
const (
	LayoutVersion = 1
	MaxWorkspaces = 64
	MaxTabs       = 32 // in one workspace
	MaxTitle      = 80 // characters
	MaxLayout     = 256 << 10
	// NoLayout is the tag of a machine that has no layout yet.
	NoLayout = "none"
)

// WorkspaceStates and TabStates are the allowed states; the first of each is what a new one gets.
var (
	WorkspaceStates = []string{"open", "closed", "moved"}
	TabStates       = []string{"idle", "working", "waiting", "done", "failed"}
)

// Tab is one agent tab.
type Tab struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	State string `json:"state"`
}

// Workspace is one workspace with its tabs, in the order they are shown.
type Workspace struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	State string `json:"state"`
	Tabs  []Tab  `json:"tabs"`
}

// Layout is the document. Rev and Updated are set by the machine it belongs to, never taken from who changes it.
type Layout struct {
	V          int         `json:"v"`
	Rev        int64       `json:"rev"`
	Updated    int64       `json:"updated"` // unix seconds
	Workspaces []Workspace `json:"workspaces"`
}

var (
	itemID = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,39}$`)
	tagRe  = regexp.MustCompile(`^(none|[0-9a-f]{32})$`)
)

// ValidTag reports whether s can be a tag.
func ValidTag(s string) bool { return tagRe.MatchString(s) }

// checkTitle holds a title to its rules.
//
// Security: a title is shown in terminals and windows of other machines, so nothing invisible or reordering is allowed
// (CWE-150, CWE-451). A slash is allowed only right after a letter or digit ("feat/login"), and a backslash never, so an
// absolute path of any system, a home folder ("~/") or a file address does not pass (CWE-200).
func checkTitle(s string) error {
	n := utf8.RuneCountInString(s)
	if !utf8.ValidString(s) || n == 0 || n > MaxTitle || strings.TrimSpace(s) != s {
		return refuse(RefusedMalformed, "a title is 1 to 80 characters, with no space at either end")
	}
	prev := ' '
	for _, r := range s {
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			return refuse(RefusedMalformed, "a title holds characters that cannot be shown")
		}
		if r == '\\' || r == '/' && !unicode.IsLetter(prev) && !unicode.IsDigit(prev) {
			return refuse(RefusedMalformed, "a title looks like a path on this machine; paths do not belong in a layout")
		}
		prev = r
	}
	return nil
}

// Check holds a whole document to the rules.
func (l *Layout) Check() error {
	if l.V != LayoutVersion || l.Rev < 0 || l.Updated < 0 {
		return refuse(RefusedMalformed, "a layout of a version this program does not know")
	}
	if len(l.Workspaces) > MaxWorkspaces {
		return refuse(RefusedTooLarge, "a layout has at most 64 workspaces")
	}
	seen := map[string]bool{}
	item := func(id, title, state string, states []string) error {
		switch {
		case !itemID.MatchString(id):
			return refuse(RefusedMalformed, "an id is 1 to 40 of a-z, 0-9, - and _, and starts with a letter or digit")
		case !slices.Contains(states, state):
			return refuse(RefusedMalformed, "a state is one of: "+strings.Join(states, ", "))
		}
		return checkTitle(title)
	}
	for _, w := range l.Workspaces {
		if err := item(w.ID, w.Title, w.State, WorkspaceStates); err != nil {
			return err
		}
		if len(w.Tabs) > MaxTabs {
			return refuse(RefusedTooLarge, "a workspace has at most 32 tabs")
		}
		if seen[w.ID] {
			return refuse(RefusedMalformed, "two workspaces have the same id")
		}
		seen[w.ID] = true
		for _, t := range w.Tabs {
			if err := item(t.ID, t.Title, t.State, TabStates); err != nil {
				return err
			}
			if seen[w.ID+"/"+t.ID] {
				return refuse(RefusedMalformed, "two tabs of a workspace have the same id")
			}
			seen[w.ID+"/"+t.ID] = true
		}
	}
	if b, err := json.Marshal(l); err != nil || len(b) > MaxLayout {
		return refuse(RefusedTooLarge, "the layout is too large")
	}
	return nil
}

// Tag names this version of the document.
func (l *Layout) Tag() string {
	if l.Rev == 0 {
		return NoLayout
	}
	b, _ := json.Marshal(l)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:16])
}

// clean gives every list a value, so that the same content always has the same bytes and shows as [] and not null.
func (l *Layout) clean() {
	if l.Workspaces == nil {
		l.Workspaces = []Workspace{}
	}
	for i := range l.Workspaces {
		if l.Workspaces[i].Tabs == nil {
			l.Workspaces[i].Tabs = []Tab{}
		}
	}
}

// ParseLayout reads a document that a person or another program wrote.
func ParseLayout(b []byte) (*Layout, error) {
	if len(b) > MaxLayout {
		return nil, refuse(RefusedTooLarge, "the layout is too large")
	}
	l := &Layout{}
	if err := decodeStrict(b, l); err != nil {
		return nil, err
	}
	l.clean()
	return l, l.Check()
}

// Edit is one change to one workspace, or to one tab when Tab is set.
type Edit struct {
	Workspace, Tab string
	Title, State   string // empty: as it is, or the first state for a new one
	Remove         bool
}

// Apply returns a changed copy of l; l stays as it is.
func (e Edit) Apply(l *Layout) (*Layout, error) {
	n := *l
	n.Workspaces = slices.Clone(l.Workspaces)
	wi := slices.IndexFunc(n.Workspaces, func(w Workspace) bool { return w.ID == e.Workspace })
	if wi < 0 {
		if e.Remove || e.Tab != "" {
			return nil, refuse(RefusedNoSuchItem, "there is no workspace with that id")
		}
		wi = len(n.Workspaces)
		n.Workspaces = append(n.Workspaces, Workspace{ID: e.Workspace, State: WorkspaceStates[0]})
	}
	w := &n.Workspaces[wi]
	w.Tabs = slices.Clone(w.Tabs)
	set := func(title, state *string) {
		if e.Title != "" {
			*title = e.Title
		}
		if e.State != "" {
			*state = e.State
		}
	}
	if e.Tab == "" {
		if e.Remove {
			n.Workspaces = slices.Delete(n.Workspaces, wi, wi+1)
		} else {
			set(&w.Title, &w.State)
		}
	} else {
		ti := slices.IndexFunc(w.Tabs, func(t Tab) bool { return t.ID == e.Tab })
		switch {
		case ti < 0 && e.Remove:
			return nil, refuse(RefusedNoSuchItem, "there is no tab with that id")
		case e.Remove:
			w.Tabs = slices.Delete(w.Tabs, ti, ti+1)
		case ti < 0:
			w.Tabs = append(w.Tabs, Tab{ID: e.Tab, State: TabStates[0]})
			ti = len(w.Tabs) - 1
			fallthrough
		default:
			set(&w.Tabs[ti].Title, &w.Tabs[ti].State)
		}
	}
	n.clean()
	return &n, n.Check()
}

// LayoutStore is the file with this machine's layout.
type LayoutStore struct{ file jsonFile }

// NewLayoutStore returns the store at path. The file is made with the first change.
func NewLayoutStore(path string) (*LayoutStore, error) {
	f, err := newJSONFile(path, 4*MaxLayout) // written with line breaks and spaces, so larger than on the wire
	return &LayoutStore{file: f}, err
}

func (s *LayoutStore) read() (*Layout, error) {
	l := &Layout{V: LayoutVersion}
	if there, err := s.file.read(l); err != nil {
		return nil, err
	} else if there && (l.Check() != nil || l.Rev < 1) {
		return nil, s.file.damaged()
	}
	l.clean()
	return l, nil
}

// Load returns the layout; without a file an empty one with the tag NoLayout.
func (s *LayoutStore) Load() (l *Layout, err error) {
	if s.file.missing() {
		return &Layout{V: LayoutVersion, Workspaces: []Workspace{}}, nil
	}
	err = s.file.locked(func() error {
		l, err = s.read()
		return err
	})
	return l, err
}

// Put replaces the layout with next when the one on disk still has the tag expect. may, when set, is asked under the lock
// right before the change.
//
// Security: compare and swap under the file lock (CWE-362, CWE-367): of two clients that saw the same version the second is
// refused with RefusedConflict and gets the version that is there now, so no change disappears without a word.
func (s *LayoutStore) Put(expect string, next *Layout, now time.Time, may func() error) (l *Layout, err error) {
	err = s.file.locked(func() error {
		if l, err = s.read(); err != nil {
			return err
		}
		if may != nil {
			if err := may(); err != nil {
				return err
			}
		}
		if l.Tag() != expect {
			return refuse(RefusedConflict, "the layout was changed by somebody else in the meantime")
		}
		n := *next
		n.clean()
		n.V, n.Rev, n.Updated = LayoutVersion, l.Rev+1, now.Unix()
		if err := n.Check(); err != nil {
			return err
		}
		if err := s.file.write(&n); err != nil {
			return err
		}
		l = &n
		return nil
	})
	return l, err
}
