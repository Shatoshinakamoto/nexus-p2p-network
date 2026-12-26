package peerhost

// bucket.go -- buckets: named collections of files for apps, encrypted here and kept on several providers (DSV-04).
//
// Purpose: the engine behind the gateway's bucket routes (P2P-AI-Gateways/Go/internal/gateway/buckets_http.go). Every bucket
// belongs to one caller of the gateway. A file is sealed like a private file (seal.go) the moment it arrives; Sync sends the
// blocks and each bucket's encrypted list of files to the providers in the home folder. bucket_upload.go adds resumable uploads
// and bucket_link.go signed links.
//
// In the home folder: vault.json names the buckets; buckets/ID/files/ has one small record per file (its name is a hash, so no
// file name becomes a path); buckets/ID/list.json is the last list that was sent; uploads/ has unfinished uploads.
//
// Inputs / trust boundaries: owners, names, types and content come from callers of the gateway (UNTRUSTED); the gateway has
// already checked who asks and passes the owner. Blocks from providers count only when their hash is right (client.go).
//
// Security controls: CWE-639 (buckets are looked up by owner and name together), CWE-311 / NIST SC-28 (only sealed blocks on
// disk, also during an upload), CWE-22 (no caller text in a path), CWE-770 (limits per file, owner and in total, and a floor of
// free space), CWE-362 (one lock, and Home.Lock against other programs), CWE-459 (blocks of failed uploads are removed).
//
// Dependencies: Go standard library, internal/diskfree, sharestore.

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash"
	"io"
	"mime"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/diskfree"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharestore"
)

// maxBucketList is the most bytes the list of one bucket may have as JSON; a head can point at 16 MiB of sealed list.
const maxBucketList = 15 << 20

// BucketError is a refusal the caller may see: an HTTP status, a fixed code and a fixed text.
type BucketError struct {
	Status     int
	Code, Text string
}

func (e *BucketError) Error() string { return e.Text }

// The refusals of buckets.
var (
	ErrNoBucket     = &BucketError{404, "bucket_not_found", "there is no such bucket"}
	ErrNoFile       = &BucketError{404, "file_not_found", "there is no such file"}
	ErrBucketExists = &BucketError{409, "bucket_exists", "there is a bucket with this name"}
	ErrFileExists   = &BucketError{409, "file_exists", "there is a file with this name"}
	ErrNotEmpty     = &BucketError{409, "bucket_not_empty", "the bucket still has files"}
	ErrBucketName   = &BucketError{400, "bad_bucket_name", "a bucket name has 1-63 small letters, digits or hyphens"}
	ErrFileName     = &BucketError{400, "bad_file_name", "this file name is not allowed"}
	ErrOwner        = &BucketError{403, "owner_not_allowed", "this kind of key cannot have buckets"}
	ErrTooMany      = &BucketError{409, "too_many_buckets", "this key has as many buckets as it may have"}
	ErrBucketFull   = &BucketError{507, "bucket_full", "the bucket has as many files as one bucket can have"}
	ErrFileTooBig   = &BucketError{413, "file_too_big", "the file is larger than allowed"}
	ErrOwnerFull    = &BucketError{507, "storage_quota", "this key has used all its storage"}
	ErrStoreFull    = &BucketError{507, "storage_full", "this gateway has no storage left"}
	ErrCutOff       = &BucketError{400, "upload_incomplete", "the upload ended too early"}
	ErrRefused      = &BucketError{422, "file_refused", "the file check refused this file"}
	ErrNotChecked   = &BucketError{503, "file_not_checked", "the file could not be checked now; try again later"}
)

// Bucket is one collection. Its id is random and says nothing about its owner.
type Bucket struct {
	ID      string `json:"id"`
	Owner   string `json:"owner"`
	Name    string `json:"name"`
	Public  bool   `json:"public,omitempty"`
	Created int64  `json:"created"`
	Links   int64  `json:"links,omitempty"` // raised by one to end every signed link given out so far
}

// goneBucket is a deleted bucket that some providers still keep a hold for.
type goneBucket struct {
	ID    string   `json:"id"`
	Until int64    `json:"until"`
	Peers []string `json:"peers"`
}

// BucketOptions are the operator's limits.
type BucketOptions struct {
	FileBytes    int64 // largest file
	OwnerBytes   int64 // all files and unfinished uploads of one owner
	TotalBytes   int64 // everything together
	OwnerBuckets int   // buckets of one owner
	KeepFree     int64 // free space that stays on the disk
	// Check, when set, reads every new file before it can be opened; ErrRefused or ErrNotChecked stops it.
	Check func(ctx context.Context, r io.Reader) error
	Logf  func(string, ...any)
	// OwnerOK, when set, says whether an owner may still store. It must answer from memory and not call the store.
	OwnerOK func(owner string) bool
}

type object struct {
	VaultFile
	readers int
	gone    bool // deleted or replaced while somebody was reading
}

type bucket struct {
	Bucket
	files   map[string]*object
	names   []string // sorted
	size    int64    // plain bytes
	blocks  int      // blocks of all files
	json    int      // length of the list as JSON, about
	list    vault    // number and head of the last list
	changed bool     // the last list is out of date
}

// Buckets is the open bucket store of a home folder.
type Buckets struct {
	h      *Home
	opt    BucketOptions
	unlock func()
	free   func(string) int64

	mu      sync.Mutex
	byID    map[string]*bucket
	uploads map[string]*upload
	used    map[string]int64 // sealed bytes by owner
	total   int64

	syncing sync.Mutex
	last    SyncState
}

var (
	ownerRe    = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	bucketIDRe = regexp.MustCompile(`^[0-9a-f]{32}$`)
	recordRe   = regexp.MustCompile(`^[0-9a-f]{64}\.json$`)
)

// stored is the size of the sealed blocks of f.
func (f VaultFile) stored() int64 { return f.Size + int64(len(f.Blocks))*tagSize }

func (h *Home) bucketDir(id string) string { return filepath.Join("buckets", id) }

func recordName(name string) string {
	sum := sha256.Sum256([]byte(name))
	return hex.EncodeToString(sum[:]) + ".json"
}

// records reads every file record of a bucket.
func (h *Home) records(id string) ([]VaultFile, error) {
	dir := filepath.Join(h.bucketDir(id), "files")
	ents, err := os.ReadDir(filepath.Join(h.dir, dir))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, errors.New("a bucket in the home folder cannot be read")
	}
	var out []VaultFile
	for _, e := range ents {
		if !recordRe.MatchString(e.Name()) {
			continue // a temporary file of a write that was cut off
		}
		var f VaultFile
		if err := h.load(filepath.Join(dir, e.Name()), &f); err != nil {
			return nil, err
		}
		if recordName(f.Name) != e.Name() {
			return nil, errors.New("a file record in the home folder has the wrong name")
		}
		out = append(out, f)
	}
	return out, nil
}

// bucketHead reads the number and head of the last list of a bucket.
func (h *Home) bucketHead(id string) (v vault, err error) {
	return v, h.load(filepath.Join(h.bucketDir(id), "list.json"), &v)
}

// bucketList reads the last list of a bucket in full. A bucket that was never sent has no head.
func (h *Home) bucketList(id string) (vault, error) {
	v, err := h.bucketHead(id)
	if err != nil || v.Head == nil {
		return v, err
	}
	head, err := OpenHead(v.Head, 0)
	if err != nil {
		return v, err
	}
	full, err := h.readVault(head)
	full.Head = v.Head
	return full, err
}

// markBuckets names every block that buckets and unfinished uploads need (Tidy).
func (h *Home) markBuckets(bs []Bucket, mark func([]string)) error {
	for _, b := range bs {
		v, err := h.bucketHead(b.ID)
		if err != nil {
			return err
		}
		if v.Head != nil {
			head, err := OpenHead(v.Head, 0)
			if err != nil {
				return err
			}
			mark(head.List)
		}
		fs, err := h.records(b.ID)
		if err != nil {
			return err
		}
		for _, f := range fs {
			mark(f.Blocks)
		}
	}
	us, err := h.savedUploads()
	for _, u := range us {
		mark(u.File.Blocks)
	}
	return err
}

// recoverBucket brings the list of one bucket back from the providers.
func (h *Home) recoverBucket(ctx context.Context, id string, sources []*Client) error {
	if !bucketIDRe.MatchString(id) {
		return errors.New("bad_list")
	}
	old, err := h.bucketHead(id)
	if err != nil {
		return err
	}
	v, err := h.recoverList(ctx, h.secret.Bucket(id), old, sources)
	if errors.Is(err, errNobody) {
		return nil // it was made after the last push
	}
	if err != nil || v.Seq == old.Seq {
		return err
	}
	dir := filepath.Join(h.dir, h.bucketDir(id), "files")
	if err := os.RemoveAll(dir); err != nil { // records of an older list
		return errors.New("write_failed")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return errors.New("write_failed")
	}
	for _, f := range v.Files {
		if CheckPath(f.Name) != nil {
			return errors.New("bad_list")
		}
		if err := h.save(filepath.Join(h.bucketDir(id), "files", recordName(f.Name)), f); err != nil {
			return err
		}
	}
	return h.save(filepath.Join(h.bucketDir(id), "list.json"), vault{Seq: v.Seq, Head: v.Head})
}

// dropGone asks provider p to let go of deleted buckets. One that cannot be reached is asked again at the next push.
func (h *Home) dropGone(ctx context.Context, p Peer, c *Client) {
	h.mu.Lock()
	var gone []goneBucket
	err := h.load("gone.json", &gone)
	h.mu.Unlock()
	if err != nil {
		return
	}
	done := map[string]bool{}
	for _, g := range gone {
		if !slices.Contains(g.Peers, p.KeyHex()) {
			continue
		}
		err := c.Drop(ctx, g.ID)
		var no *RefusedError
		if err != nil && (!errors.As(err, &no) || no.Status != 404) {
			break
		}
		done[g.ID] = true
	}
	if len(done) == 0 {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.load("gone.json", &gone) != nil { // read again: a bucket may have been deleted meanwhile
		return
	}
	for i, g := range gone {
		if done[g.ID] {
			gone[i].Peers = slices.DeleteFunc(g.Peers, func(k string) bool { return k == p.KeyHex() })
		}
	}
	now := h.now().Unix()
	gone = slices.DeleteFunc(gone, func(g goneBucket) bool { return len(g.Peers) == 0 || g.Until <= now })
	_ = h.save("gone.json", gone) // on a failure the same question is asked again
}

// OpenBuckets opens the bucket store in the home folder and locks the folder until Close.
func (h *Home) OpenBuckets(o BucketOptions) (*Buckets, error) {
	if o.FileBytes < 1 || o.OwnerBytes < 1 || o.TotalBytes < 1 || o.OwnerBuckets < 1 || o.KeepFree < 0 {
		return nil, errors.New("every bucket limit must be positive")
	}
	if o.Logf == nil {
		o.Logf = func(string, ...any) {}
	}
	unlock, err := h.Lock()
	if err != nil {
		return nil, err
	}
	b := &Buckets{h: h, opt: o, unlock: unlock, free: diskfree.Bytes, byID: map[string]*bucket{}, uploads: map[string]*upload{}, used: map[string]int64{}}
	if err := b.read(); err != nil {
		unlock()
		return nil, err
	}
	return b, nil
}

// Close frees the home folder. The caller has stopped all requests.
func (b *Buckets) Close() { b.unlock() }

func (b *Buckets) read() error {
	for _, d := range []string{"buckets", "uploads"} {
		if err := os.MkdirAll(filepath.Join(b.h.dir, d), 0o700); err != nil {
			return errors.New("the home folder cannot be written")
		}
	}
	v, err := b.h.vault()
	if err != nil {
		return err
	}
	for _, m := range v.Buckets {
		if !bucketIDRe.MatchString(m.ID) {
			return errors.New("a bucket in the home folder has a wrong id")
		}
		x := &bucket{Bucket: m, files: map[string]*object{}}
		fs, err := b.h.records(m.ID)
		if err != nil {
			return err
		}
		for _, f := range fs {
			x.add(&object{VaultFile: f})
			b.used[m.Owner] += f.stored()
			b.total += f.stored()
		}
		sent, err := b.h.bucketList(m.ID)
		if err != nil {
			return err
		}
		x.list = vault{Seq: sent.Seq, Head: sent.Head}
		was, err1 := json.Marshal(sent.Files)
		is, err2 := json.Marshal(x.sorted())
		x.changed = err1 != nil || err2 != nil || (!bytes.Equal(was, is) && len(sent.Files)+len(fs) > 0)
		b.byID[m.ID] = x
	}
	ents, err := os.ReadDir(filepath.Join(b.h.dir, "buckets"))
	if err != nil {
		return errors.New("the home folder cannot be read")
	}
	for _, e := range ents { // what a crash during a delete left
		if bucketIDRe.MatchString(e.Name()) && b.byID[e.Name()] == nil {
			_ = os.RemoveAll(filepath.Join(b.h.dir, "buckets", e.Name()))
		}
	}
	if err := b.readUploads(); err != nil {
		return err
	}
	_, err = b.h.Tidy() // blocks of uploads that a crash cut off
	return err
}

func (x *bucket) sorted() []VaultFile {
	out := make([]VaultFile, len(x.names))
	for i, n := range x.names {
		out[i] = x.files[n].VaultFile
	}
	return out
}

func jsonLen(v any) int { b, _ := json.Marshal(v); return len(b) + 1 }

func (x *bucket) add(o *object) {
	i, _ := slices.BinarySearch(x.names, o.Name)
	x.names = slices.Insert(x.names, i, o.Name)
	x.files[o.Name] = o
	x.size += o.Size
	x.json += jsonLen(o.VaultFile)
	x.blocks += len(o.Blocks)
}

func (x *bucket) drop(o *object) {
	if i, ok := slices.BinarySearch(x.names, o.Name); ok {
		x.names = slices.Delete(x.names, i, i+1)
	}
	delete(x.files, o.Name)
	x.size -= o.Size
	x.json -= jsonLen(o.VaultFile)
	x.blocks -= len(o.Blocks)
}

// remove deletes the blocks of a file nobody can reach any more. A file has blocks of its own (every file has its own key), so no
// other file needs them. The caller holds mu.
func (b *Buckets) remove(owner string, f VaultFile) {
	cs, _ := parseCIDs(f.Blocks)
	for _, c := range cs {
		b.h.store.Remove(c)
	}
	b.used[owner] -= f.stored()
	b.total -= f.stored()
	if b.used[owner] <= 0 {
		delete(b.used, owner)
	}
}

func (b *Buckets) retire(owner string, o *object) {
	if o.gone = true; o.readers == 0 {
		b.remove(owner, o.VaultFile)
	}
}

// Create makes a bucket for owner.
func (b *Buckets) Create(owner, name string, public bool) (Bucket, error) {
	if !ownerRe.MatchString(owner) {
		return Bucket{}, ErrOwner
	}
	if !siteNameRe.MatchString(name) {
		return Bucket{}, ErrBucketName
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return Bucket{}, errors.New("random_failed")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	n := 0
	for _, x := range b.byID {
		if x.Owner == owner {
			if x.Name == name {
				return Bucket{}, ErrBucketExists
			}
			n++
		}
	}
	if n >= b.opt.OwnerBuckets {
		return Bucket{}, ErrTooMany
	}
	m := Bucket{ID: hex.EncodeToString(id[:]), Owner: owner, Name: name, Public: public, Created: b.h.now().Unix()}
	if err := os.MkdirAll(filepath.Join(b.h.dir, b.h.bucketDir(m.ID), "files"), 0o700); err != nil {
		return Bucket{}, errors.New("write_failed")
	}
	if err := b.h.changeVault(func(v *vault) error { v.Buckets = append(v.Buckets, m); return nil }); err != nil {
		return Bucket{}, err
	}
	b.byID[m.ID] = &bucket{Bucket: m, files: map[string]*object{}}
	return m, nil
}

// Find returns the bucket of owner with this name. SECURITY: a bucket of somebody else is "not there" (CWE-204, CWE-639).
func (b *Buckets) Find(owner, name string) (Bucket, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, x := range b.byID {
		if x.Owner == owner && x.Name == name {
			return x.Bucket, nil
		}
	}
	return Bucket{}, ErrNoBucket
}

// ByID returns a bucket by its id, for links and public files.
func (b *Buckets) ByID(id string) (Bucket, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if x := b.byID[id]; x != nil {
		return x.Bucket, nil
	}
	return Bucket{}, ErrNoBucket
}

// BucketInfo is a bucket and what it holds.
type BucketInfo struct {
	Bucket
	Files int   `json:"files"`
	Bytes int64 `json:"bytes"`
}

// List returns the buckets of owner by name; owner "" returns all, for the operator.
func (b *Buckets) List(owner string) []BucketInfo {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := []BucketInfo{}
	for _, x := range b.byID {
		if owner == "" || x.Owner == owner {
			out = append(out, BucketInfo{x.Bucket, len(x.names), x.size})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Owner < out[j].Owner || out[i].Owner == out[j].Owner && out[i].Name < out[j].Name
	})
	return out
}

// Used returns the sealed bytes of owner, unfinished uploads included.
func (b *Buckets) Used(owner string) int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.used[owner]
}

// change edits what the main list says about a bucket.
func (b *Buckets) change(id string, f func(*Bucket)) (Bucket, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	x := b.byID[id]
	if x == nil {
		return Bucket{}, ErrNoBucket
	}
	m := x.Bucket
	f(&m)
	err := b.h.changeVault(func(v *vault) error {
		for i := range v.Buckets {
			if v.Buckets[i].ID == id {
				v.Buckets[i] = m
			}
		}
		return nil
	})
	if err != nil {
		return Bucket{}, err
	}
	x.Bucket = m
	return m, nil
}

// SetPublic opens a bucket's files to everybody who has their address, or closes them again.
func (b *Buckets) SetPublic(id string, public bool) (Bucket, error) {
	return b.change(id, func(m *Bucket) { m.Public = public })
}

// EndLinks makes every signed link of the bucket that was given out so far stop working.
func (b *Buckets) EndLinks(id string) (Bucket, error) {
	m, err := b.change(id, func(m *Bucket) { m.Links++ })
	if err == nil {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.dropLinked(id) // and what they started (CWE-613)
	}
	return m, err
}

// Remove deletes a bucket; with its files only when force is set. Providers let go of it at the next Sync.
func (b *Buckets) Remove(id string, force bool) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	x := b.byID[id]
	if x == nil {
		return ErrNoBucket
	}
	if len(x.names) > 0 && !force {
		return ErrNotEmpty
	}
	if err := b.h.changeVault(func(v *vault) error {
		v.Buckets = slices.DeleteFunc(v.Buckets, func(m Bucket) bool { return m.ID == id })
		return nil
	}); err != nil {
		return err
	}
	delete(b.byID, id)
	for _, u := range b.uploads {
		if u.Bucket == id {
			b.dropUpload(u)
		}
	}
	for _, o := range x.files {
		b.retire(x.Owner, o)
	}
	_ = os.RemoveAll(filepath.Join(b.h.dir, b.h.bucketDir(id))) // read cleans up what stays
	if x.list.Head == nil {
		return nil
	}
	return b.h.addGone(SiteID(b.h.secret.Bucket(id).Public().(ed25519.PublicKey)))
}

// Records tells how often the checks of each provider passed in the last days (money.go).
func (b *Buckets) Records(days int) ([]Record, error) { return b.h.Records(days) }

// addGone notes that the providers of now have a hold to drop. A hold that nobody drops ends with its head.
func (h *Home) addGone(id string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	pr, err := h.Providers()
	if err != nil {
		return err
	}
	peers, err := parsePeers(pr.Peers)
	if err != nil || len(peers) == 0 {
		return err
	}
	var gone []goneBucket
	if err := h.load("gone.json", &gone); err != nil {
		return err
	}
	g := goneBucket{ID: id, Until: h.now().Unix() + maxHeadDays*daySeconds}
	for _, p := range peers {
		g.Peers = append(g.Peers, p.KeyHex())
	}
	return h.save("gone.json", append(gone, g))
}

// Page is one part of a bucket's list. Next, when set, is the after of the next part.
type Page struct {
	Files   []VaultFile
	Folders []string
	Next    string
}

// Files lists a bucket by name: only names that start with prefix and come after after, at most limit entries. With folders
// set, names with a further "/" after the prefix are joined into one folder entry.
func (b *Buckets) Files(id, prefix, after string, folders bool, limit int) (Page, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	x := b.byID[id]
	if x == nil {
		return Page{}, ErrNoBucket
	}
	p := Page{Files: []VaultFile{}, Folders: []string{}}
	// past is the first position from i on whose name does not begin with folder.
	past := func(i int, folder string) int {
		return i + sort.Search(len(x.names)-i, func(k int) bool { n := x.names[i+k]; return n > folder && !strings.HasPrefix(n, folder) })
	}
	i, _ := slices.BinarySearch(x.names, prefix)
	if after >= prefix && after != "" {
		var same bool
		if i, same = slices.BinarySearch(x.names, after); same {
			i++
		}
		if folders && strings.HasSuffix(after, "/") {
			i = past(i, after)
		}
	}
	last := ""
	for i < len(x.names) && strings.HasPrefix(x.names[i], prefix) {
		if len(p.Files)+len(p.Folders) == limit {
			p.Next = last
			break
		}
		n := x.names[i]
		if cut := strings.IndexByte(n[len(prefix):], '/'); folders && cut >= 0 {
			last = n[:len(prefix)+cut+1]
			p.Folders = append(p.Folders, last)
			i = past(i, last)
			continue
		}
		f := x.files[n].VaultFile
		f.Key, f.Blocks = nil, nil // SECURITY: keys never leave this package (CWE-522)
		p.Files = append(p.Files, f)
		last = n
		i++
	}
	return p, nil
}

// PutOptions are the choices of one new file.
type PutOptions struct {
	Type    string // content type; "" or one that cannot be read is chosen by the name
	Length  int64  // bytes to come, or -1 when unknown
	Max     int64  // a limit below the operator's; 0 for none
	NewOnly bool   // never replace a file
	Link    *Link  // the signed link that allows it; nil for the owner's key
}

func (o PutOptions) limit(b *Buckets) int64 {
	if o.Max > 0 && o.Max < b.opt.FileBytes {
		return o.Max
	}
	return b.opt.FileBytes
}

// cleanType accepts a content type that parses and is short, and else chooses one by the name (CWE-113).
func cleanType(t, name string) string {
	if m, params, err := mime.ParseMediaType(t); err == nil && strings.Contains(m, "/") {
		if t = mime.FormatMediaType(m, params); t != "" && len(t) <= 128 {
			return t
		}
	}
	return typeOf(name)
}

// target checks that a file with this name may be written to the bucket.
func (b *Buckets) target(id, name string, newOnly bool) (owner string, err error) {
	if CheckPath(name) != nil {
		return "", ErrFileName
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	x := b.byID[id]
	if x == nil {
		return "", ErrNoBucket
	}
	if newOnly && x.files[name] != nil {
		return "", ErrFileExists
	}
	return x.Owner, nil
}

// sink stores the sealed blocks of one file: it counts them against every limit first and hashes the plain bytes.
func (b *Buckets) sink(owner string, s *sealing, limit int64, sum hash.Hash) func(sharestore.CID, []byte, []byte) error {
	return func(c sharestore.CID, sealed, plain []byte) error {
		if s.Size+int64(len(plain)) > limit {
			return ErrFileTooBig
		}
		n := int64(len(sealed))
		b.mu.Lock()
		switch {
		case b.used[owner]+n > b.opt.OwnerBytes:
			b.mu.Unlock()
			return ErrOwnerFull
		case b.total+n > b.opt.TotalBytes, b.free(b.h.dir)-n < b.opt.KeepFree: // -1, unknown, counts as none
			b.mu.Unlock()
			return ErrStoreFull
		}
		b.used[owner] += n // SECURITY: counted before the write, so uploads at once cannot pass a limit together (CWE-367)
		b.total += n
		b.mu.Unlock()
		if err := b.h.store.Write(c, sealed); err != nil {
			b.mu.Lock()
			b.used[owner] -= n
			b.total -= n
			b.mu.Unlock()
			return err
		}
		sum.Write(plain)
		return nil
	}
}

func (s *sealing) file(name string) VaultFile {
	return VaultFile{Name: name, Size: s.Size, Key: s.Key, Blocks: cidTexts(s.Blocks)}
}

func (b *Buckets) discard(owner string, f VaultFile) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.remove(owner, f)
}

// Put stores r as the file name of a bucket. A file with this name is replaced, unless NewOnly is set. The file is there for
// readers of this gateway when Put returns; providers get it at the next Sync.
func (b *Buckets) Put(ctx context.Context, id, name string, r io.Reader, o PutOptions) (VaultFile, error) {
	owner, err := b.target(id, name, o.NewOnly)
	if err != nil {
		return VaultFile{}, err
	}
	if o.Length > o.limit(b) {
		return VaultFile{}, ErrFileTooBig
	}
	s, err := newSealing()
	if err != nil {
		return VaultFile{}, err
	}
	sum := sha256.New()
	err = s.feed(r, o.Length, b.sink(owner, s, o.limit(b), sum))
	f := s.file(name)
	if err != nil {
		b.discard(owner, f)
		if errors.Is(err, errCutOff) || errors.Is(err, errRead) {
			err = ErrCutOff
		}
		return VaultFile{}, err
	}
	f.Type, f.SHA256 = cleanType(o.Type, name), hex.EncodeToString(sum.Sum(nil))
	return b.commit(ctx, id, owner, f, o.NewOnly, o.Link)
}

// commit makes a stored file visible, after the operator's file check. On an error its blocks are removed.
func (b *Buckets) commit(ctx context.Context, id, owner string, f VaultFile, newOnly bool, link *Link) (VaultFile, error) {
	fail := func(err error) (VaultFile, error) { b.discard(owner, f); return VaultFile{}, err }
	f.Added = b.h.now().Unix()
	if b.opt.Check != nil {
		r, err := b.newReader(ctx, f)
		if err != nil {
			return fail(err)
		}
		if err := b.opt.Check(ctx, r); err != nil {
			return fail(err)
		}
	}
	// SECURITY: sending and checking can take long, so the permission is looked at again: the key and, in the same lock that
	// makes the file visible, the count that ends links (CWE-613, CWE-367).
	if !b.ownerOK(owner) {
		return fail(ErrEnded)
	}
	b.mu.Lock()
	x := b.byID[id]
	err := error(nil)
	var old *object
	if x == nil {
		err = ErrNoBucket // deleted meanwhile
	} else if link != nil && link.Count != x.Links {
		err = ErrEnded
	} else {
		more, blocks := jsonLen(f), x.blocks+len(f.Blocks)
		if old = x.files[f.Name]; old != nil {
			more -= jsonLen(old.VaultFile)
			blocks -= len(old.Blocks)
		}
		switch {
		case old != nil && newOnly:
			err = ErrFileExists
		case x.json+more > maxBucketList || blocks > maxVaultBlocks: // what one hold may name
			err = ErrBucketFull
		default:
			err = b.h.save(filepath.Join(b.h.bucketDir(id), "files", recordName(f.Name)), f)
		}
	}
	if err != nil {
		b.mu.Unlock()
		return fail(err)
	}
	defer b.mu.Unlock()
	if old != nil {
		x.drop(old)
		b.retire(owner, old)
	}
	x.add(&object{VaultFile: f})
	x.changed = true
	f.Key, f.Blocks = nil, nil
	return f, nil
}

// Delete removes a file.
func (b *Buckets) Delete(id, name string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	x := b.byID[id]
	if x == nil {
		return ErrNoBucket
	}
	o := x.files[name]
	if o == nil {
		return ErrNoFile
	}
	if err := os.Remove(filepath.Join(b.h.dir, b.h.bucketDir(id), "files", recordName(name))); err != nil {
		return errors.New("write_failed")
	}
	x.drop(o)
	b.retire(x.Owner, o)
	x.changed = true
	return nil
}

// BucketReader reads one file from any place. It decrypts one block at a time and gives out only bytes whose tag was right.
type BucketReader struct {
	b      *Buckets
	ctx    context.Context
	f      VaultFile
	blocks []sharestore.CID
	aead   cipher.AEAD
	pos    int64
	at     int // block in plain, or -1
	plain  []byte
	close  func()
}

func (b *Buckets) newReader(ctx context.Context, f VaultFile) (*BucketReader, error) {
	cs, err := parseCIDs(f.Blocks)
	if err != nil {
		return nil, err
	}
	g, err := newGCM(f.Key)
	if err != nil {
		return nil, err
	}
	return &BucketReader{b: b, ctx: ctx, f: f, blocks: cs, aead: g, at: -1, close: func() {}}, nil
}

// Open opens a file. The caller closes the reader; until then the content stays, also when the file is deleted or replaced.
func (b *Buckets) Open(ctx context.Context, id, name string) (*BucketReader, VaultFile, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	x := b.byID[id]
	if x == nil {
		return nil, VaultFile{}, ErrNoBucket
	}
	o := x.files[name]
	if o == nil {
		return nil, VaultFile{}, ErrNoFile
	}
	r, err := b.newReader(ctx, o.VaultFile)
	if err != nil {
		return nil, VaultFile{}, err
	}
	o.readers++
	owner := x.Owner
	r.close = sync.OnceFunc(func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		if o.readers--; o.readers == 0 && o.gone {
			b.remove(owner, o.VaultFile)
		}
	})
	f := o.VaultFile
	f.Key, f.Blocks = nil, nil
	return r, f, nil
}

// Close ends reading.
func (r *BucketReader) Close() error { r.close(); return nil }

// Seek sets the place of the next Read.
func (r *BucketReader) Seek(off int64, whence int) (int64, error) {
	switch whence {
	case io.SeekCurrent:
		off += r.pos
	case io.SeekEnd:
		off += r.f.Size
	}
	if off < 0 {
		return 0, errors.New("bad_seek")
	}
	r.pos = off
	return off, nil
}

func (r *BucketReader) Read(p []byte) (int, error) {
	if r.pos >= r.f.Size {
		return 0, io.EOF
	}
	i := int(r.pos / sealPlain)
	if i != r.at {
		sealed, err := r.b.block(r.ctx, r.blocks, i)
		if err != nil {
			return 0, err
		}
		plain, err := openBlock(r.aead, i, len(r.blocks), sealed)
		if err != nil {
			return 0, err
		}
		r.at, r.plain = i, plain
	}
	off := r.pos - int64(i)*sealPlain
	if off >= int64(len(r.plain)) {
		return 0, errors.New("sealed_block_changed") // the record says more bytes than the blocks have
	}
	n := copy(p, r.plain[off:])
	r.pos += int64(n)
	return n, nil
}

// block reads block i, and brings it and the next few back from the providers when this computer has lost it.
func (b *Buckets) block(ctx context.Context, blocks []sharestore.CID, i int) ([]byte, error) {
	if s, ok := b.h.store.Read(blocks[i]); ok {
		return s, nil
	}
	_, cs, err := b.h.connect()
	if err != nil {
		return nil, err
	}
	defer func() {
		for _, c := range cs {
			c.Close()
		}
	}()
	err = fetchAll(ctx, b.h.store, blocks[i:min(i+8, len(blocks))], cs)
	b.h.noteGot(cs)
	if err != nil {
		return nil, err
	}
	if s, ok := b.h.store.Read(blocks[i]); ok {
		return s, nil
	}
	return nil, errors.New("a block went missing")
}

// connect makes a client for every provider of the home folder.
func (h *Home) connect() (Connector, []*Client, error) {
	p, err := h.Providers()
	if err != nil {
		return Connector{}, nil, err
	}
	d, err := RelayDialer(p.Relays, "", true)
	if err != nil {
		return Connector{}, nil, err
	}
	peers, err := parsePeers(p.Peers)
	if err != nil {
		return Connector{}, nil, err
	}
	c := h.Connector(d)
	cs := make([]*Client, len(peers))
	for i, q := range peers {
		cs[i] = c.NewClient(q)
	}
	return c, cs, nil
}

// SyncState is what the operator sees about the copies.
type SyncState struct {
	At        int64    `json:"at,omitempty"` // end of the last Sync
	Providers []Report `json:"providers"`
	Error     string   `json:"error,omitempty"`
	Waiting   int      `json:"waiting"` // buckets with changes no provider has yet
}

// State returns the result of the last Sync.
func (b *Buckets) State() SyncState {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := b.last
	s.Waiting = 0
	for _, x := range b.byID {
		if x.changed {
			s.Waiting++
		}
	}
	return s
}

// Sync writes a new list for every bucket that changed and brings all providers up to date. Without providers it does nothing.
func (b *Buckets) Sync(ctx context.Context) error {
	b.syncing.Lock()
	defer b.syncing.Unlock()
	c, cs, err := b.h.connect()
	for _, x := range cs { // Push makes its own
		x.Close()
	}
	if err != nil || len(cs) == 0 {
		return err
	}
	sent, err := b.writeLists()
	var rs []Report
	if err == nil {
		rs, err = b.h.Push(ctx, c)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.last = SyncState{At: b.h.now().Unix(), Providers: rs}
	if err == nil && slices.ContainsFunc(rs, func(r Report) bool { return !r.OK }) {
		err = errors.New("not every provider is up to date")
	}
	if err != nil {
		b.last.Error = err.Error()
		for _, id := range sent { // so State keeps saying that they wait
			if x := b.byID[id]; x != nil {
				x.changed = true
			}
		}
	}
	return err
}

func (b *Buckets) writeLists() (written []string, err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for id, x := range b.byID {
		if !x.changed {
			if x.list.Head == nil {
				continue
			}
			if old, err := b.h.ending(x.list.Head); err != nil {
				return written, err
			} else if !old {
				continue
			}
		}
		v := vault{Seq: x.list.Seq, Files: x.sorted()}
		if err := b.h.sealHead(&v, b.h.secret.Bucket(id)); err != nil {
			return written, err
		}
		if err := b.h.save(filepath.Join(b.h.bucketDir(id), "list.json"), vault{Seq: v.Seq, Head: v.Head}); err != nil {
			return written, err
		}
		if x.list.Head != nil { // the old list is of no use now
			if head, err := OpenHead(x.list.Head, 0); err == nil {
				cs, _ := parseCIDs(head.List)
				for _, c := range cs {
					b.h.store.Remove(c)
				}
			}
		}
		x.list, x.changed = vault{Seq: v.Seq, Head: v.Head}, false
		written = append(written, id)
	}
	return written, nil
}

// Run syncs until ctx ends: about a minute after a change, and once an hour to renew and to check random blocks.
func (b *Buckets) Run(ctx context.Context) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	next, checked := time.Time{}, time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			b.sweepUploads()
			if now.Before(next) || (b.State().Waiting == 0 && now.Sub(checked) < time.Hour) {
				continue
			}
			err := b.Sync(ctx)
			if err == nil && now.Sub(checked) >= time.Hour {
				checked = now
				err = b.check(ctx)
			}
			if next = now; err != nil && ctx.Err() == nil {
				b.opt.Logf("buckets sync outcome=failed reason=%q", err.Error())
				next = now.Add(10 * time.Minute) // SECURITY: a provider that is away is not called again at once (CWE-400)
			}
		}
	}
}

// check asks every provider for random blocks.
func (b *Buckets) check(ctx context.Context) error {
	c, cs, err := b.h.connect()
	for _, x := range cs {
		x.Close()
	}
	if err != nil || len(cs) == 0 {
		return err
	}
	b.syncing.Lock()
	defer b.syncing.Unlock()
	rs, err := b.h.Check(ctx, c, 16)
	if err == nil && slices.ContainsFunc(rs, func(r Report) bool { return !r.OK }) {
		err = errors.New("a provider did not have what it should keep")
	}
	return err
}
