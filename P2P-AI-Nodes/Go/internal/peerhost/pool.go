package peerhost

// pool.go -- the folders a provider lends, seen as one block store (DSV-71).
//
// Purpose: a person can lend parts of several drives, each with its own cap, and keep some space free on each. Blocks go
// into a folder named nexus-blocks inside each lent folder; nothing else in the lent folder is read, counted or removed.
//
// Inputs / trust boundaries: folder paths and caps from the provider's own settings; blocks were checked by hash.
// Security controls: CWE-770 / CWE-400 caps and a floor of free space before every write; CWE-59 a store folder that is a
// link is refused (sharestore.Open); CWE-73 only files named by a CID are ever ours to remove.
//
// Dependencies: sharestore, internal/diskfree, internal/lendlimits.

import (
	"errors"
	"path/filepath"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/diskfree"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/lendlimits"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharestore"
)

const blockDir = "nexus-blocks"

// Folder is one lent folder and the most bytes of it that may be used.
type Folder struct {
	Path     string `json:"path"`
	MaxBytes int64  `json:"max_bytes"`
}

type poolFolder struct {
	dir   string
	store *sharestore.Store
}

// Pool is every lent folder together.
type Pool struct {
	folders  []poolFolder
	keepFree int64
	free     func(string) int64
	Lend     *lendlimits.Guard // the limits of the whole computer; nil = none
}

// OpenPool opens every folder. keepFree is the space that must stay free on each drive.
func OpenPool(folders []Folder, keepFree int64) (*Pool, error) {
	if len(folders) == 0 || len(folders) > 32 || keepFree < 0 {
		return nil, errors.New("set 1 to 32 folders and a keep_free_bytes that is not negative")
	}
	p := &Pool{keepFree: keepFree, free: diskfree.Bytes}
	seen := map[string]bool{}
	for _, f := range folders {
		dir := filepath.Join(filepath.Clean(f.Path), blockDir)
		if !filepath.IsAbs(dir) || f.MaxBytes < sharestore.MaxBlock || seen[dir] {
			return nil, errors.New("every folder needs a full path of its own and max_bytes of at least 1 MiB")
		}
		seen[dir] = true
		s, err := sharestore.Open(dir, f.MaxBytes)
		if err != nil {
			return nil, err
		}
		p.folders = append(p.folders, poolFolder{dir, s})
	}
	return p, nil
}

// Has reports whether any folder holds c.
func (p *Pool) Has(c sharestore.CID) bool {
	for _, f := range p.folders {
		if f.store.Has(c) {
			return true
		}
	}
	return false
}

// Size returns the stored size of c.
func (p *Pool) Size(c sharestore.CID) (int64, bool) {
	for _, f := range p.folders {
		if n, ok := f.store.Size(c); ok {
			return n, true
		}
	}
	return 0, false
}

// Read returns the block of c, checked against its hash.
func (p *Pool) Read(c sharestore.CID) ([]byte, bool) {
	for _, f := range p.folders {
		if b, ok := f.store.Read(c); ok {
			return b, true
		}
	}
	return nil, false
}

// Write stores b in the first folder with room.
//
// Errors: closed (the computer does not lend storage now), bad_block, block_too_big, write_failed, store_full
// (no folder has room under its cap and the free-space floor).
func (p *Pool) Write(c sharestore.CID, b []byte) error {
	if p.Has(c) {
		return nil
	}
	// SECURITY: the computer's own limits come before the settings of this program and only make them stricter (CWE-770).
	if p.Lend.Refuse(lendlimits.Storage) != "" {
		return errors.New("closed")
	}
	l := p.Lend.Now()
	last := errors.New("store_full")
	if l.StorageMaxBytes > 0 && p.Used() > l.StorageMaxBytes-int64(len(b)) {
		return last
	}
	keep := max(p.keepFree, l.KeepFreeBytes)
	for _, f := range p.folders {
		// SECURITY: an unknown amount of free space (-1) counts as none, so a drive is never filled by mistake (CWE-636).
		if free := p.free(f.dir); free < 0 || free-int64(len(b)) < keep {
			continue
		}
		err := f.store.Write(c, b)
		if err == nil || err.Error() == "bad_block" || err.Error() == "block_too_big" {
			return err
		}
		last = err
	}
	return last
}

// Remove deletes c from every folder.
func (p *Pool) Remove(c sharestore.CID) {
	for _, f := range p.folders {
		f.store.Remove(c)
	}
}

// Used is the number of bytes held in all folders.
func (p *Pool) Used() (n int64) {
	for _, f := range p.folders {
		n += f.store.Used()
	}
	return n
}

// List returns every held block.
func (p *Pool) List() ([]sharestore.Held, error) {
	var out []sharestore.Held
	for _, f := range p.folders {
		l, err := f.store.List()
		if err != nil {
			return nil, err
		}
		out = append(out, l...)
	}
	return out, nil
}
