// Package sharedindex lets several gateway replicas keep one JSON index file on shared storage
// (an NFS, CephFS, EFS or Kubernetes ReadWriteMany volume) consistent, with a lock and a version
// counter that live somewhere every replica can reach (the gateway uses Redis, shared_files.go).
//
// Purpose (P2P-AI PRC-A-02 / PRC-B-09, 2026-12-12): the upload-session manager (internal/uploads)
// and the attachment store (gateway/attachments.go) each keep an in-memory index that they write
// to one file. With one replica that is enough. With several replicas on the same volume, two
// replicas would overwrite each other's index (lost updates) and each would serve a stale copy.
// This package gives the stores the two things they need:
//
//   - a deployment-wide exclusive lock around every read-modify-write of the index, and
//   - a version counter, raised by every committed write, so a replica reloads the file only
//     when another replica changed it (one small read per request instead of a file read).
//
// Trust boundaries: the Coordinator is trusted infrastructure (the deployment's Redis). The
// index file is re-validated by each store on every reload, as it already was at start.
//
// Security controls:
//   - CWE-362 / CWE-367: writes happen only while the lock is held, and Check confirms the lock
//     is still held right before the new index replaces the old one; a replica whose lock expired
//     (a long pause) gets an error and leaves the index untouched.
//   - CWE-636: Lock and Check errors fail the write closed; the store reports busy.
//
// Dependencies: Go standard library only (the Redis implementation lives in the gateway package,
// which already depends on go-redis).
package sharedindex

import "errors"

// ErrLockLost means the lock expired or was taken by another replica before Commit.
var ErrLockLost = errors.New("shared index lock lost")

// ErrUnavailable means the coordinator could not be reached or the lock was not obtained in time.
var ErrUnavailable = errors.New("shared index unavailable")

// Coordinator is the deployment-wide lock and version counter of one index.
type Coordinator interface {
	// Lock waits (bounded) for the exclusive lock. The caller must Release the returned Held.
	Lock() (Held, error)
	// Version returns the current version (0 before the first commit).
	Version() (int64, error)
}

// Held is one acquired lock. A write goes: write the new index to a temporary file, Check,
// rename it into place, Bump. Bumping after the rename means a replica that sees the new version
// always reads the new file.
type Held interface {
	// Check returns ErrLockLost when the lock expired or another replica holds it now.
	Check() error
	// Bump raises the version after the new index is in place and returns the new version.
	Bump() (int64, error)
	// Release gives the lock back (safe to call more than once).
	Release()
}

// Tracker remembers which version a store last loaded. It is not safe for concurrent use: the
// store's own mutex guards it.
type Tracker struct {
	C    Coordinator
	seen int64
}

// Stale reports whether another replica committed since the last Seen.
func (t *Tracker) Stale() (bool, int64, error) {
	v, err := t.C.Version()
	if err != nil {
		return false, 0, err
	}
	return v != t.seen, v, nil
}

// Seen records that the store now holds version v.
func (t *Tracker) Seen(v int64) { t.seen = v }
