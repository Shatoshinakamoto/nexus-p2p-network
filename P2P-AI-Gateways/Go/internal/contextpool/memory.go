package contextpool

// memory.go -- the project memory knowledge-graph store (docs/features/project-memory.md):
// bounded per-project notes and typed links kept in memory.json inside the project's pool
// folder, so they follow the project's lifecycle (deleted on RemoveProject / key purge).
//
// Inputs: notes written by models (after an approval) or by editors through project-memory tools.
// Everything read back is project-supplied text: treat it as untrusted (OWASP LLM01).
// SECURITY controls: bounded counts and lengths (CWE-770), key allow-list and fixed kinds (CWE-20),
// atomic 0600 writes (writeAtomic), size-capped reads (readCapped).
// Dependencies: standard library only.

import (
	"encoding/json"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// MaxMemoryEntries bounds the notes stored per project.
	MaxMemoryEntries = 128
	// MaxMemoryLinks bounds outgoing links per note.
	MaxMemoryLinks = 16
	// MaxMemoryNote bounds note text length in bytes.
	MaxMemoryNote  = 512
	maxMemoryBytes = 256 << 10
)

// MemoryKeyRe allow-lists entity/note keys and link targets (CWE-20).
var MemoryKeyRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$`)

// MemoryKinds are the allowed note classifications.
var MemoryKinds = []string{"fact", "decision", "convention", "entity", "warning"}

// ValidMemoryKind reports whether s is an allowed memory kind.
func ValidMemoryKind(s string) bool {
	for _, k := range MemoryKinds {
		if s == k {
			return true
		}
	}
	return false
}

// MemoryEntry is one knowledge-graph note.
type MemoryEntry struct {
	Key       string   `json:"key"`
	Kind      string   `json:"kind"`
	Note      string   `json:"note"`
	Links     []string `json:"links,omitempty"`
	UpdatedAt int64    `json:"updated_at"`
}

// MemoryFile is the stored project memory graph.
type MemoryFile struct {
	Version int           `json:"version"`
	Entries []MemoryEntry `json:"entries"`
}

// ValidMemoryNote reports whether s is valid UTF-8 within MaxMemoryNote bytes.
func ValidMemoryNote(s string) bool { return len(s) <= MaxMemoryNote && utf8.ValidString(s) }

// LoadMemory reads project memory; a project with none yields an empty graph.
func (s *Store) LoadMemory(pid string) (*MemoryFile, error) {
	d, err := s.dir(pid)
	if err != nil {
		return nil, err
	}
	b, err := readCapped(d+"/memory.json", maxMemoryBytes)
	if err == ErrNotFound {
		return &MemoryFile{Version: formatVersion}, nil
	}
	if err != nil {
		return nil, err
	}
	var mf MemoryFile
	if json.Unmarshal(b, &mf) != nil || len(mf.Entries) > MaxMemoryEntries {
		return nil, ErrCorrupt
	}
	seen := make(map[string]bool, len(mf.Entries))
	for _, e := range mf.Entries {
		if !MemoryKeyRe.MatchString(e.Key) || seen[e.Key] || !ValidMemoryKind(e.Kind) ||
			!ValidMemoryNote(e.Note) || len(e.Links) > MaxMemoryLinks {
			return nil, ErrCorrupt
		}
		seen[e.Key] = true
		for _, l := range e.Links {
			if !MemoryKeyRe.MatchString(l) {
				return nil, ErrCorrupt
			}
		}
	}
	return &mf, nil
}

// SaveMemory atomically writes project memory (0600).
func (s *Store) SaveMemory(pid string, mf *MemoryFile) error {
	d, err := s.dir(pid)
	if err != nil {
		return err
	}
	mf.Version = formatVersion
	b, err := json.Marshal(mf)
	if err != nil {
		return err
	}
	return writeAtomic(d, "memory.json", b)
}

// Put inserts or replaces an entry keyed by key. Returns ok=false if the graph is at MaxMemoryEntries.
func (mf *MemoryFile) Put(key, kind, note string, links []string) (MemoryEntry, bool, bool) {
	cleanLinks := dedupeSortedLinks(links, key)
	entry := MemoryEntry{
		Key:       key,
		Kind:      kind,
		Note:      strings.TrimSpace(note),
		Links:     cleanLinks,
		UpdatedAt: time.Now().Unix(),
	}
	for i, e := range mf.Entries {
		if e.Key == key {
			mf.Entries[i] = entry
			return entry, true, true
		}
	}
	if len(mf.Entries) >= MaxMemoryEntries {
		return MemoryEntry{}, false, false
	}
	mf.Entries = append(mf.Entries, entry)
	sort.Slice(mf.Entries, func(i, j int) bool { return mf.Entries[i].Key < mf.Entries[j].Key })
	return entry, false, true
}

// Delete removes the entry with key (if present) and drops dangling references from other entries.
func (mf *MemoryFile) Delete(key string) bool {
	idx := -1
	for i, e := range mf.Entries {
		if e.Key == key {
			idx = i
			break
		}
	}
	if idx < 0 {
		return false
	}
	mf.Entries = append(mf.Entries[:idx], mf.Entries[idx+1:]...)
	for i := range mf.Entries {
		if len(mf.Entries[i].Links) == 0 {
			continue
		}
		kept := mf.Entries[i].Links[:0]
		for _, l := range mf.Entries[i].Links {
			if l != key {
				kept = append(kept, l)
			}
		}
		if len(kept) == 0 {
			mf.Entries[i].Links = nil
		} else {
			mf.Entries[i].Links = kept
		}
	}
	return true
}

func dedupeSortedLinks(links []string, self string) []string {
	if len(links) == 0 {
		return nil
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(links))
	for _, l := range links {
		if l == self || seen[l] {
			continue
		}
		seen[l] = true
		out = append(out, l)
	}
	if len(out) == 0 {
		return nil
	}
	sort.Strings(out)
	return out
}
