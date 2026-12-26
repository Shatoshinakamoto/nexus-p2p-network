package peerhost

// bucket_upload.go -- uploads that can go on after a break (DSV-06).
//
// Purpose: a large file arrives in pieces. After a lost connection the sender asks how far the upload got and goes on there.
// The gateway speaks the tus 1.0.0 protocol (https://tus.io/protocols/resumable-upload) over these functions.
//
// Only full blocks (just under 1 MiB) are kept, sealed, so no plain part of a file is ever on the disk. What came after the
// last full block of a broken connection is sent again.
//
// Inputs / trust boundaries: names, sizes and content are UNTRUSTED. The token of an upload is all that is needed to go on with
// it, like the address of a tus upload; it is random, works for one upload only and ends after a day.
//
// Security controls: CWE-330 (256-bit random token), CWE-522 (the disk has only the hash of a token), CWE-323 (an upload whose
// program ended in the middle of a piece is thrown away, so no block number is ever sealed twice), CWE-613 (end time; an upload
// ends with the API key and with the signed link that started it), CWE-770 (limits of bucket.go plus a number of open uploads per
// owner and one per link), CWE-772 (whoever is last at an ended upload removes its blocks).
//
// Dependencies: Go standard library.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharestore"
)

const (
	uploadSeconds = 86_400
	ownerUploads  = 100
	linkUploads   = 1000 // of all links of one owner together; they do not use the owner's own 100

	// UploadStep is the smallest useful piece of an upload, unless the piece ends the file.
	UploadStep = sealPlain
)

// The refusals of resumable uploads.
var (
	ErrNoUpload    = &BucketError{404, "upload_not_found", "there is no such upload, or it has ended"}
	ErrOffset      = &BucketError{409, "wrong_offset", "the upload is at another place; ask for it and go on there"}
	ErrUploadBusy  = &BucketError{423, "upload_busy", "another request is sending this upload now"}
	ErrPieceSmall  = &BucketError{400, "piece_too_small", "send at least 1 MiB in one request, or the rest of the file"}
	ErrPieceBig    = &BucketError{413, "piece_too_big", "the request has more bytes than the file has left"}
	ErrManyUploads = &BucketError{429, "too_many_uploads", "this key has too many unfinished uploads"}
)

// upload is the record of an unfinished upload. File holds its key and the blocks that are there.
type upload struct {
	Bucket  string    `json:"bucket"`
	File    VaultFile `json:"file"`
	Length  int64     `json:"length"`
	NewOnly bool      `json:"new_only,omitempty"`
	Until   int64     `json:"until"`
	Hash    []byte    `json:"hash"`            // state of the SHA-256 over the bytes so far
	Open    bool      `json:"open"`            // a request is writing
	Link    string    `json:"link,omitempty"`  // Link.ID when a signed link started it
	Count   int64     `json:"count,omitempty"` // Bucket.Links at that time

	id    string // hash of the token
	owner string
	busy  sync.Mutex
	freed bool // its blocks are removed, or belong to a file now; guarded by Buckets.mu
}

// UploadState says how far an upload is.
type UploadState struct {
	Bucket, Name, Owner   string
	Offset, Length, Until int64
	Done                  bool
}

func (u *upload) state() UploadState {
	return UploadState{Bucket: u.Bucket, Name: u.File.Name, Owner: u.owner, Offset: u.File.Size, Length: u.Length, Until: u.Until}
}

func uploadFile(id string) string { return filepath.Join("uploads", id+".json") }

// savedUploads reads the records of all unfinished uploads.
func (h *Home) savedUploads() ([]*upload, error) {
	ents, err := os.ReadDir(filepath.Join(h.dir, "uploads"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, errors.New("the home folder cannot be read")
	}
	var out []*upload
	for _, e := range ents {
		if !recordRe.MatchString(e.Name()) {
			continue
		}
		u := &upload{id: strings.TrimSuffix(e.Name(), ".json")}
		if err := h.load(uploadFile(u.id), u); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, nil
}

func (b *Buckets) readUploads() error {
	us, err := b.h.savedUploads()
	if err != nil {
		return err
	}
	for _, u := range us {
		x := b.byID[u.Bucket]
		// Tidy removes the blocks of one that has ended.
		if x == nil || u.Open || u.Until <= b.h.now().Unix() || (u.Link != "" && u.Count != x.Links) {
			if err := os.Remove(filepath.Join(b.h.dir, uploadFile(u.id))); err != nil {
				return errors.New("write_failed")
			}
			continue
		}
		u.owner = x.Owner
		b.uploads[u.id] = u
		b.used[u.owner] += u.File.stored()
		b.total += u.File.stored()
	}
	return nil
}

// dropUpload ends an upload. The caller holds mu. While a request uses it, that request removes the blocks (letGo).
func (b *Buckets) dropUpload(u *upload) {
	if b.uploads[u.id] == nil {
		return
	}
	delete(b.uploads, u.id)
	_ = os.Remove(filepath.Join(b.h.dir, uploadFile(u.id))) // read removes what stays
	if u.busy.TryLock() {
		b.free1(u)
		u.busy.Unlock()
	}
}

// free1 removes the blocks of an ended upload once. The caller holds mu, and nobody writes to u.
func (b *Buckets) free1(u *upload) {
	if !u.freed {
		u.freed = true
		b.remove(u.owner, u.File)
	}
}

// letGo ends the use of an upload that take returned. SECURITY: when the upload was ended meanwhile, its blocks go now; else
// they would count against the owner until the next start (CWE-772).
func (b *Buckets) letGo(u *upload) {
	b.mu.Lock()
	defer b.mu.Unlock()
	u.busy.Unlock()
	if b.uploads[u.id] == nil {
		b.free1(u)
	}
}

// ownerOK says whether the API key that owns a bucket still exists.
func (b *Buckets) ownerOK(owner string) bool { return b.opt.OwnerOK == nil || b.opt.OwnerOK(owner) }

// dropLinked ends the uploads that signed links of bucket id started. The caller holds mu.
func (b *Buckets) dropLinked(id string) {
	for _, u := range b.uploads {
		if u.Bucket == id && u.Link != "" {
			b.dropUpload(u)
		}
	}
}

func (b *Buckets) sweepUploads() {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.h.now().Unix()
	for _, u := range b.uploads {
		if u.Until <= now || !b.ownerOK(u.owner) {
			b.dropUpload(u)
		}
	}
}

// StartUpload begins a file of o.Length bytes and returns the token to go on with.
func (b *Buckets) StartUpload(ctx context.Context, id, name string, o PutOptions) (token string, st UploadState, err error) {
	owner, err := b.target(id, name, o.NewOnly)
	if err != nil {
		return "", st, err
	}
	if o.Length < 0 || o.Length > o.limit(b) {
		return "", st, ErrFileTooBig
	}
	s, err := newSealing()
	if err != nil {
		return "", st, err
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", st, errors.New("random_failed")
	}
	token = base64.RawURLEncoding.EncodeToString(raw[:])
	state, err := sha256.New().(encoding.BinaryMarshaler).MarshalBinary()
	if err != nil {
		return "", st, err
	}
	u := &upload{Bucket: id, File: s.file(name), Length: o.Length, NewOnly: o.NewOnly, Until: b.h.now().Unix() + uploadSeconds, Hash: state,
		id: tokenID(token), owner: owner}
	u.File.Type = cleanType(o.Type, name)
	most := ownerUploads
	if l := o.Link; l != nil {
		// SECURITY: an upload by a link lives no longer than the link (CWE-613).
		u.Link, u.Count, u.Until, most = l.ID, l.Count, min(u.Until, l.Until), linkUploads
	}
	if !b.ownerOK(owner) {
		return "", st, ErrEnded
	}
	b.mu.Lock()
	n := 0
	var before *upload // by the same link
	for _, v := range b.uploads {
		if v.owner == owner && (v.Link != "") == (u.Link != "") {
			n++
		}
		if u.Link != "" && v.Link == u.Link {
			before = v
		}
	}
	// SECURITY: a link has one unfinished upload. A new start, such as after a reload of the page, takes the place of one that
	// nobody sends now, so who has a link cannot use up the space or the places of its owner (CWE-770).
	if before != nil && before.busy.TryLock() {
		before.busy.Unlock() // nobody can take it again: that needs mu
		b.dropUpload(before)
		before = nil
		n--
	}
	switch x := b.byID[id]; {
	case before != nil:
		err = ErrUploadBusy
	case n >= most:
		err = ErrManyUploads
	case x == nil:
		err = ErrNoBucket
	case u.Link != "" && x.Links != u.Count: // ended since the link was opened
		err = ErrLink
	default:
		if err = b.h.save(uploadFile(u.id), u); err == nil {
			b.uploads[u.id] = u
		}
	}
	b.mu.Unlock()
	if err != nil {
		return "", st, err
	}
	if o.Length == 0 { // nothing more will be sent
		st, err = b.Append(ctx, token, 0, 0, strings.NewReader(""))
		return token, st, err
	}
	return token, u.state(), nil
}

func tokenID(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// take finds an upload and keeps other requests away from it, until letGo.
func (b *Buckets) take(token string) (*upload, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	u := b.uploads[tokenID(token)] // SECURITY: compared as a hash, so timing says nothing about the token (CWE-208)
	if u == nil || u.Until <= b.h.now().Unix() {
		return nil, ErrNoUpload
	}
	if !b.ownerOK(u.owner) { // SECURITY: the key that gave this permission is gone (CWE-613)
		b.dropUpload(u)
		return nil, ErrNoUpload
	}
	if !u.busy.TryLock() {
		return nil, ErrUploadBusy
	}
	return u, nil
}

// Upload says how far an upload is.
func (b *Buckets) Upload(token string) (UploadState, error) {
	u, err := b.take(token)
	if err != nil {
		return UploadState{}, err
	}
	defer b.letGo(u)
	return u.state(), nil
}

// CancelUpload ends an upload and removes what is there of it.
func (b *Buckets) CancelUpload(token string) error {
	u, err := b.take(token)
	if err != nil {
		return err
	}
	b.mu.Lock()
	b.dropUpload(u)
	b.mu.Unlock()
	b.letGo(u)
	return nil
}

// Append adds the bytes of r at offset. length is the number of bytes in r, or -1 when unknown. When the file is complete it
// takes its place in the bucket and Done is set. A connection that breaks is no error: the state says what was kept.
func (b *Buckets) Append(ctx context.Context, token string, offset, length int64, r io.Reader) (UploadState, error) {
	u, err := b.take(token)
	if err != nil {
		return UploadState{}, err
	}
	defer b.letGo(u)
	left := u.Length - u.File.Size
	switch {
	case offset != u.File.Size:
		return u.state(), ErrOffset
	case length > left:
		return u.state(), ErrPieceBig
	case length >= 0 && length < min(left, UploadStep):
		return u.state(), ErrPieceSmall
	}
	cs, err := parseCIDs(u.File.Blocks)
	if err != nil {
		return u.state(), err
	}
	sum := sha256.New()
	if err := sum.(encoding.BinaryUnmarshaler).UnmarshalBinary(u.Hash); err != nil {
		return u.state(), err
	}
	u.Open = true
	if err := b.saveUpload(u); err != nil {
		return u.state(), err
	}
	s := &sealing{Key: u.File.Key, Blocks: cs, Size: u.File.Size}
	keep := b.sink(u.owner, s, u.Length, sum)
	err = s.feed(r, u.Length, func(c sharestore.CID, sealed, plain []byte) error {
		b.mu.Lock()
		gone := b.uploads[u.id] == nil
		b.mu.Unlock()
		if gone { // no more space for an upload that was ended
			return ErrNoUpload
		}
		return keep(c, sealed, plain)
	})
	u.File.Size, u.File.Blocks, u.Open = s.Size, cidTexts(s.Blocks), false
	if err == nil {
		b.mu.Lock()
		gone := b.uploads[u.id] == nil
		delete(b.uploads, u.id)
		_ = os.Remove(filepath.Join(b.h.dir, uploadFile(u.id)))
		u.freed = !gone // from here on commit has the blocks
		b.mu.Unlock()
		// SECURITY: cancelled, or its bucket, link or key ended, while the last bytes came in (CWE-613). letGo removes the blocks.
		if gone {
			return UploadState{}, ErrNoUpload
		}
		f := u.File
		f.SHA256 = hex.EncodeToString(sum.Sum(nil))
		var link *Link
		if u.Link != "" {
			link = &Link{Count: u.Count}
		}
		if _, err := b.commit(ctx, u.Bucket, u.owner, f, u.NewOnly, link); err != nil {
			return UploadState{}, err
		}
		st := u.state()
		st.Done = true
		return st, nil
	}
	if errors.Is(err, errCutOff) {
		if u.Hash, err = sum.(encoding.BinaryMarshaler).MarshalBinary(); err == nil {
			err = b.saveUpload(u)
		}
		if err == nil {
			return u.state(), nil
		}
	}
	// SECURITY: after any other error a block number may have been used without being counted, so the upload ends (CWE-323).
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.uploads, u.id)
	_ = os.Remove(filepath.Join(b.h.dir, uploadFile(u.id))) // letGo removes the blocks
	return UploadState{}, err
}

// saveUpload writes the record, unless the upload was ended meanwhile.
func (b *Buckets) saveUpload(u *upload) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.uploads[u.id] == nil {
		return ErrNoUpload
	}
	return b.h.save(uploadFile(u.id), u)
}
