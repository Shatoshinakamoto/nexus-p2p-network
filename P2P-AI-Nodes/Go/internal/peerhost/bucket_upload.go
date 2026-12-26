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
// program ended in the middle of a piece is thrown away, so no block number is ever sealed twice), CWE-613 (end time), CWE-770
// (limits of bucket.go plus a number of open uploads per owner).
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
)

const (
	uploadSeconds = 86_400
	ownerUploads  = 100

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
	Hash    []byte    `json:"hash"` // state of the SHA-256 over the bytes so far
	Open    bool      `json:"open"` // a request is writing

	id    string // hash of the token
	owner string
	busy  sync.Mutex
}

// UploadState says how far an upload is.
type UploadState struct {
	Bucket, Name          string
	Offset, Length, Until int64
	Done                  bool
}

func (u *upload) state() UploadState {
	return UploadState{Bucket: u.Bucket, Name: u.File.Name, Offset: u.File.Size, Length: u.Length, Until: u.Until}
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
		if x == nil || u.Open || u.Until <= b.h.now().Unix() { // Tidy removes its blocks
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

// dropUpload ends an upload. The caller holds mu. While a request writes to it, that request removes the blocks.
func (b *Buckets) dropUpload(u *upload) {
	if b.uploads[u.id] == nil {
		return
	}
	delete(b.uploads, u.id)
	_ = os.Remove(filepath.Join(b.h.dir, uploadFile(u.id))) // read removes what stays
	if u.busy.TryLock() {
		b.remove(u.owner, u.File)
		u.busy.Unlock()
	}
}

func (b *Buckets) sweepUploads() {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.h.now().Unix()
	for _, u := range b.uploads {
		if u.Until <= now {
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
	b.mu.Lock()
	n := 0
	for _, v := range b.uploads {
		if v.owner == owner {
			n++
		}
	}
	switch {
	case n >= ownerUploads:
		err = ErrManyUploads
	case b.byID[id] == nil:
		err = ErrNoBucket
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

// take finds an upload and keeps other requests away from it.
func (b *Buckets) take(token string) (*upload, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	u := b.uploads[tokenID(token)] // SECURITY: compared as a hash, so timing says nothing about the token (CWE-208)
	if u == nil || u.Until <= b.h.now().Unix() {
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
	defer u.busy.Unlock()
	return u.state(), nil
}

// CancelUpload ends an upload and removes what is there of it.
func (b *Buckets) CancelUpload(token string) error {
	u, err := b.take(token)
	if err != nil {
		return err
	}
	u.busy.Unlock()
	b.mu.Lock()
	defer b.mu.Unlock()
	b.dropUpload(u)
	return nil
}

// Append adds the bytes of r at offset. length is the number of bytes in r, or -1 when unknown. When the file is complete it
// takes its place in the bucket and Done is set. A connection that breaks is no error: the state says what was kept.
func (b *Buckets) Append(ctx context.Context, token string, offset, length int64, r io.Reader) (UploadState, error) {
	u, err := b.take(token)
	if err != nil {
		return UploadState{}, err
	}
	defer u.busy.Unlock()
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
	err = s.feed(r, u.Length, b.sink(u.owner, s, u.Length, sum))
	u.File.Size, u.File.Blocks, u.Open = s.Size, cidTexts(s.Blocks), false
	if err == nil {
		b.mu.Lock()
		gone := b.uploads[u.id] == nil
		delete(b.uploads, u.id)
		_ = os.Remove(filepath.Join(b.h.dir, uploadFile(u.id)))
		b.mu.Unlock()
		if gone { // cancelled, or its bucket was deleted, while the last bytes came in
			b.discard(u.owner, u.File)
			return UploadState{}, ErrNoUpload
		}
		f := u.File
		f.SHA256 = hex.EncodeToString(sum.Sum(nil))
		if _, err := b.commit(ctx, u.Bucket, u.owner, f, u.NewOnly); err != nil {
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
	_ = os.Remove(filepath.Join(b.h.dir, uploadFile(u.id)))
	b.remove(u.owner, u.File)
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
