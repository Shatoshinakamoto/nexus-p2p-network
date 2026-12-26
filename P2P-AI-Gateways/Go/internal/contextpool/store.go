package contextpool

// store.go -- the pool's files on disk.
//
// Layout (docs/files/context-pool-files.md), under <GATEWAY_WORKSPACE_DIR>/context-pool/:
//
//	<project id>/index.json        the state of the last build: project version, time, and for
//	                               each path its digest, size and state (indexed or skipped)
//	<project id>/files/<sha256>.json  per file digest: chunk ranges, term counts, definitions
//
// There is no copy of any file's text here: a chunk is read back from the project's own stored
// file by its byte range, after the digest is checked again (context_pool_api.go).
//
// SECURITY: ids are validated before a path is built (CWE-22); folders are 0700 and files 0600
// (CWE-732, NIST AC-6); a file is written to a temporary name and renamed, so a crash or a
// concurrent reader never sees half a file (CWE-362); reads are size-capped and every number
// read back is range-checked (CWE-20, CWE-400).

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/replacefile"
)

const (
	formatVersion = 1
	maxMetaBytes  = 16 << 20
	maxIndexBytes = 32 << 20
)

var (
	projectIDRe = regexp.MustCompile(`^[0-9a-f]{32}$`)
	shaRe       = regexp.MustCompile(`^[0-9a-f]{64}$`)

	// ErrNotFound is returned for a missing index or file entry.
	ErrNotFound = errors.New("contextpool: not found")
	// ErrCorrupt is returned for an entry that does not pass its checks; callers treat the
	// file as not indexed and rebuild.
	ErrCorrupt = errors.New("contextpool: damaged entry")
)

// ChunkMeta is the stored form of a chunk.
type ChunkMeta struct {
	N     int            `json:"n"`
	Start int            `json:"s"`
	End   int            `json:"e"`
	Off   int            `json:"o"`
	Len   int            `json:"l"`
	Terms int            `json:"t"`
	TF    map[string]int `json:"tf"`
}

// FileMeta is what the pool keeps per file digest.
type FileMeta struct {
	Version int         `json:"v"`
	SHA256  string      `json:"sha256"`
	Bytes   int         `json:"bytes"`
	Lines   int         `json:"lines"`
	Chunks  []ChunkMeta `json:"chunks"`
	Defs    []Def       `json:"defs,omitempty"`
}

// FileState is one path in the index file.
type FileState struct {
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
	Lines  int    `json:"lines,omitempty"`
	Chunks int    `json:"chunks,omitempty"`
	Defs   int    `json:"defs,omitempty"`
	State  string `json:"state"` // StateIndexed or StateSkipped
	Reason string `json:"reason,omitempty"`
}

// States of a file in the index.
const (
	StateIndexed = "indexed"
	StateSkipped = "skipped"
)

// Totals summarizes an index file.
type Totals struct {
	Files   int   `json:"files"`
	Indexed int   `json:"indexed"`
	Skipped int   `json:"skipped"`
	Chunks  int   `json:"chunks"`
	Bytes   int64 `json:"bytes"` // bytes of indexed files
}

// IndexFile is the state of the last build of one project.
type IndexFile struct {
	Version        int                  `json:"version"`
	ProjectID      string               `json:"project_id"`
	ProjectVersion int64                `json:"project_version"`
	BuiltAt        int64                `json:"built_at"`
	Files          map[string]FileState `json:"files"`
	Totals         Totals               `json:"totals"`
}

// Store is the pool's folder.
type Store struct {
	root  string
	sizes Sizes // read caps for index.json and vectors.json (sizes.go)
}

// Open creates the pool folder (0700) if needed, with the standard size preset.
func Open(root string) (*Store, error) { return OpenSized(root, Standard) }

// OpenSized is Open with a size preset (sizes.go); z must come from SizesByName.
func OpenSized(root string, z Sizes) (*Store, error) {
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, err
	}
	return &Store{root: root, sizes: z}, nil
}

// Sizes returns the store's size preset.
func (s *Store) Sizes() Sizes { return s.sizes }

// ValidProjectID reports whether id has the form of a project id.
func ValidProjectID(id string) bool { return projectIDRe.MatchString(id) }

// ValidSHA reports whether s is a lower-case hex SHA-256.
func ValidSHA(s string) bool { return shaRe.MatchString(s) }

func (s *Store) dir(pid string) (string, error) {
	if !projectIDRe.MatchString(pid) {
		return "", fmt.Errorf("contextpool: bad project id")
	}
	return filepath.Join(s.root, pid), nil
}

// RemoveProject deletes the pool folder of a project under root. It is safe when the folder does
// not exist and is used for project deletion and key purge even when the pool is switched off
// (a folder may remain from earlier), so it needs no open Store.
func RemoveProject(root, pid string) error {
	if !projectIDRe.MatchString(pid) {
		return fmt.Errorf("contextpool: bad project id")
	}
	return os.RemoveAll(filepath.Join(root, pid))
}

// writeAtomic writes data to dir/name through a temporary file in the same folder.
func writeAtomic(dir, name string, data []byte) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*") // created 0600
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		if !ok {
			tmp.Close()
			os.Remove(tmp.Name())
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := replacefile.Rename(tmp.Name(), filepath.Join(dir, name)); err != nil {
		return err
	}
	ok = true
	return nil
}

func readCapped(path string, max int64) ([]byte, error) {
	f, err := replacefile.Open(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, ErrCorrupt
	}
	return b, nil
}

// HasMeta reports whether an entry for digest sha exists for the project.
func (s *Store) HasMeta(pid, sha string) bool {
	d, err := s.dir(pid)
	if err != nil || !shaRe.MatchString(sha) {
		return false
	}
	_, err = os.Stat(filepath.Join(d, "files", sha+".json"))
	return err == nil
}

// PutMeta stores the entry of a file digest.
func (s *Store) PutMeta(pid string, m *FileMeta) error {
	d, err := s.dir(pid)
	if err != nil || !shaRe.MatchString(m.SHA256) {
		return fmt.Errorf("contextpool: bad id")
	}
	m.Version = formatVersion
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(d, "files"), m.SHA256+".json", b)
}

// GetMeta reads and checks the entry of a file digest. Every range is checked against the
// file's size, so a damaged entry can never make a caller slice outside the file.
func (s *Store) GetMeta(pid, sha string) (*FileMeta, error) {
	d, err := s.dir(pid)
	if err != nil || !shaRe.MatchString(sha) {
		return nil, fmt.Errorf("contextpool: bad id")
	}
	b, err := readCapped(filepath.Join(d, "files", sha+".json"), maxMetaBytes)
	if err != nil {
		return nil, err
	}
	var m FileMeta
	if json.Unmarshal(b, &m) != nil || m.Version != formatVersion || m.SHA256 != sha || m.Bytes < 0 ||
		len(m.Chunks) > MaxChunksPerFile || len(m.Defs) > MaxDefsPerFile+MaxImportsPerFile+MaxTodosPerFile+MaxDepsPerFile {
		return nil, ErrCorrupt
	}
	for i, c := range m.Chunks {
		if c.N != i || c.Off < 0 || c.Len <= 0 || c.Off+c.Len > m.Bytes || c.Start < 1 || c.End < c.Start || c.Terms < 0 || len(c.TF) > MaxTermsPerChunk {
			return nil, ErrCorrupt
		}
	}
	return &m, nil
}

// SaveIndex writes the project's index file.
func (s *Store) SaveIndex(pid string, ix *IndexFile) error {
	d, err := s.dir(pid)
	if err != nil {
		return err
	}
	ix.Version, ix.ProjectID = formatVersion, pid
	b, err := json.Marshal(ix)
	if err != nil {
		return err
	}
	return writeAtomic(d, "index.json", b)
}

// LoadIndex reads the project's index file, or ErrNotFound when no build finished.
func (s *Store) LoadIndex(pid string) (*IndexFile, error) {
	d, err := s.dir(pid)
	if err != nil {
		return nil, err
	}
	b, err := readCapped(filepath.Join(d, "index.json"), s.sizes.MaxIndexBytes) // SECURITY: size-capped read (CWE-400)
	if err != nil {
		return nil, err
	}
	var ix IndexFile
	if json.Unmarshal(b, &ix) != nil || ix.Version != formatVersion || ix.ProjectID != pid {
		return nil, ErrCorrupt
	}
	if ix.Files == nil {
		ix.Files = map[string]FileState{}
	}
	for _, f := range ix.Files {
		if (f.State != StateIndexed && f.State != StateSkipped) || !shaRe.MatchString(f.SHA256) {
			return nil, ErrCorrupt
		}
	}
	return &ix, nil
}

// Prune deletes the entries whose digest is not in keep, and returns how many it removed.
// After a build this drops the derived data of files that were deleted or changed.
func (s *Store) Prune(pid string, keep map[string]bool) int {
	d, err := s.dir(pid)
	if err != nil {
		return 0
	}
	entries, err := os.ReadDir(filepath.Join(d, "files"))
	if err != nil {
		return 0
	}
	n := 0
	for _, e := range entries {
		name := e.Name()
		sha := name[:max(0, len(name)-len(".json"))]
		if !shaRe.MatchString(sha) || name != sha+".json" || keep[sha] {
			if !shaRe.MatchString(sha) {
				os.Remove(filepath.Join(d, "files", name)) // a leftover temporary file
			}
			continue
		}
		if os.Remove(filepath.Join(d, "files", name)) == nil {
			n++
		}
	}
	return n
}
