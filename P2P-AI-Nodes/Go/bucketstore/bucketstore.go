// Package bucketstore is the public face of the buckets in internal/peerhost for the Go gateway, which is another module
// (DSV-04, DSV-06; docs/features/file-buckets.md). It only re-exports; every check lives in internal/peerhost.
//
// Inputs / trust boundaries: the caller has authenticated who asks and passes the owner's id. Names, types and content are
// UNTRUSTED and checked inside. Home folder and limits come from the operator.
//
// Security controls: see internal/peerhost/bucket.go, bucket_upload.go and bucket_link.go (CWE-639, CWE-311, CWE-22, CWE-770).
//
// Dependencies: internal/peerhost, internal/diskfree.
package bucketstore

import (
	"errors"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/diskfree"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/peerhost"
)

// The types of the store.
type (
	Store   = peerhost.Buckets
	Options = peerhost.BucketOptions
	Bucket  = peerhost.Bucket
	Info    = peerhost.BucketInfo
	File    = peerhost.VaultFile
	Put     = peerhost.PutOptions
	Link    = peerhost.Link
	Upload  = peerhost.UploadState
	Reader  = peerhost.BucketReader
	Error   = peerhost.BucketError
	Record  = peerhost.Record
)

// Limits and refusals a gateway needs by name.
const (
	MaxLinkSeconds = peerhost.MaxLinkSeconds
	UploadStep     = peerhost.UploadStep
)

// See internal/peerhost.
var (
	ErrLink       = peerhost.ErrLink
	ErrNoFile     = peerhost.ErrNoFile
	ErrRefused    = peerhost.ErrRefused
	ErrNotChecked = peerhost.ErrNotChecked
)

// Open opens the bucket store in the home folder dir and makes the folder and its secret at the first use. ownerKey is the
// key that providers must accept.
func Open(dir string, o Options) (s *Store, ownerKey string, err error) {
	if dir == "" {
		return nil, "", errors.New("a home folder is needed")
	}
	h, err := peerhost.OpenHome(dir, true)
	if err != nil {
		return nil, "", err
	}
	s, err = h.OpenBuckets(o)
	return s, h.DeviceKey(), err
}

// DiskFree returns the bytes that this user may still write under dir, or -1 when that is not known.
func DiskFree(dir string) int64 { return diskfree.Bytes(dir) }
