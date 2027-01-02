package peerhost

// owner.go -- the owner's side: publish a folder as a site, keep private files with others, check that they are still there.
//
// Purpose: everything a person does with cmd/p2phost and, later, with the buttons of the desktop app. One folder (the "home")
// holds the secret, the list of providers, the releases of each site, the list of private files, and a local copy of
// every block.
//
// Inputs / trust boundaries: folders and files the person picked; providers are UNTRUSTED (client.go checks what they send).
// Outputs: signed heads and blocks to the chosen providers; files the person asks back.
//
// Security controls: CWE-732 / CWE-276 (home 0700, files 0600), CWE-59 (links inside a published folder stop the release), CWE-200 /
// CWE-538 (hidden files are left out, and a scan stops a release that seems to hold a key or a password), CWE-311 (private
// files are encrypted before anything leaves), CWE-345 (random blocks are asked back and checked), CWE-494, CWE-73 (an existing file is never
// overwritten).
//
// Dependencies: Go standard library, internal/fleet (file lock), internal/reach (key file format), internal/teleport (the secret scan), sharestore.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/reach"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/teleport"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharestore"
)

const (
	secretFile    = "owner.secret"
	keepReleases  = 50
	maxVaultFiles = 10_000
	scanLimit     = 8 << 20 // larger files are media or archives; the scan knows text shapes only
)

var siteNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// Providers is the owner's choice of where things are kept.
type Providers struct {
	Copies int      `json:"copies"` // how many providers keep each block of a private file
	Peers  []string `json:"peers"`
	Relays []string `json:"relays,omitempty"` // relay URLs for peers written as KEY@relay

	Limit Prices `json:"price_limit"` // the most a provider may ask; zero: only free ones (money.go)
}

// SiteRelease is one entry of a site's history.
type SiteRelease struct {
	Seq   int64    `json:"seq"`
	At    int64    `json:"at"`
	List  []string `json:"list"`
	Size  int64    `json:"size"`
	Files int      `json:"files"`
	Note  string   `json:"note,omitempty"`
}

// Site is the local record of a site.
type Site struct {
	Name     string          `json:"name"`
	ID       string          `json:"id"`
	Head     json.RawMessage `json:"head"`
	Releases []SiteRelease   `json:"releases"` // oldest first
}

// VaultFile is one private file. Key opens this file only.
type VaultFile struct {
	Name   string   `json:"name"`
	Size   int64    `json:"size"`
	Added  int64    `json:"added"`
	Key    []byte   `json:"key"`
	Blocks []string `json:"blocks"`
	Type   string   `json:"type,omitempty"`   // files in buckets only
	SHA256 string   `json:"sha256,omitempty"` // files in buckets only: hash of the plain bytes
}

// vault is an owner's list of private files. The files of each bucket have a list of their own (bucket.go); the main list
// names the buckets, so one secret brings all of them back.
type vault struct {
	Seq     int64           `json:"seq"`
	Head    json.RawMessage `json:"head,omitempty"`
	Files   []VaultFile     `json:"files"`
	Buckets []Bucket        `json:"buckets,omitempty"`
}

// Home is the owner's folder.
type Home struct {
	dir    string
	secret Secret
	store  *sharestore.Store
	now    func() time.Time
	mu     sync.Mutex // one change of vault.json at a time in this program; Lock is for other programs
}

// OpenHome opens the owner's folder; create makes it, with a new secret, when it is not there.
func OpenHome(dir string, create bool) (*Home, error) {
	keyPath := filepath.Join(dir, secretFile)
	if create {
		if err := os.MkdirAll(filepath.Join(dir, "sites"), 0o700); err != nil {
			return nil, errors.New("the home folder cannot be made")
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			return nil, errors.New("the home folder cannot be made private")
		}
		if _, _, err := reach.LoadOrCreateSeedKey(keyPath); err != nil {
			return nil, err
		}
	}
	k, err := reach.LoadSeedKey(keyPath) // refuses a file that others can read (CWE-732)
	if err != nil {
		return nil, fmt.Errorf("owner secret: %w", err)
	}
	h := &Home{dir: dir, now: time.Now}
	copy(h.secret[:], k.Seed())
	if h.store, err = sharestore.Open(filepath.Join(dir, "blocks"), 1<<62); err != nil {
		return nil, err
	}
	return h, nil
}

// Lock keeps every other program from changing this folder until the returned function is called. A gateway that offers
// buckets holds it as long as it runs; the commands of cmd/p2phost that change files hold it for a moment (CWE-362).
func (h *Home) Lock() (func(), error) {
	unlock, err := fleet.LockFile(filepath.Join(h.dir, "home.lock"), 2*time.Second)
	if err != nil {
		return nil, errors.New("another program uses this home folder, perhaps a gateway with buckets")
	}
	return unlock, nil
}

// DeviceKey is the key a provider puts on its owner list.
func (h *Home) DeviceKey() string {
	return fmt.Sprintf("%x", []byte(h.secret.Device().Public().(ed25519.PublicKey)))
}

func (h *Home) load(name string, dst any) error {
	b, err := os.ReadFile(filepath.Join(h.dir, name))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || strictJSON(b, dst) != nil {
		return fmt.Errorf("%s in the home folder cannot be read", name)
	}
	return nil
}

func (h *Home) save(name string, v any) error {
	// Not indented: that would also re-space the signed heads inside, and Check compares them byte for byte.
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return writeFile(filepath.Join(h.dir, name), b)
}

// Providers returns the owner's list.
func (h *Home) Providers() (Providers, error) {
	p := Providers{Copies: 2}
	return p, h.load("providers.json", &p)
}

// SetProviders checks and saves the list.
func (h *Home) SetProviders(p Providers) error {
	if p.Copies < 1 || p.Copies > 16 || len(p.Peers) > 64 || len(p.Relays) > 4 {
		return errors.New("copies must be 1-16, with at most 64 providers and 4 relays")
	}
	if !p.Limit.valid() {
		return errors.New("a price limit must be 0-1000000000 millionths of a dollar")
	}
	keys := map[string]bool{}
	for _, s := range p.Peers {
		peer, err := ParsePeer(s)
		if err != nil {
			return err
		}
		if keys[peer.KeyHex()] {
			return errors.New("a provider is listed twice")
		}
		keys[peer.KeyHex()] = true
	}
	for _, r := range p.Relays {
		if _, err := reach.ParseRelayURL(r, true); err != nil {
			return err
		}
	}
	return h.save("providers.json", p)
}

// FoundSecrets is the error of a publish that the scan stopped.
type FoundSecrets struct{ Findings []teleport.Finding }

func (e *FoundSecrets) Error() string {
	var b strings.Builder
	b.WriteString("nothing was published: the folder seems to hold keys or passwords")
	for i, f := range e.Findings {
		if i == 20 {
			fmt.Fprintf(&b, "\n  and %d more", len(e.Findings)-20)
			break
		}
		fmt.Fprintf(&b, "\n  %s:%d %s", f.Path, f.Line, f.Kind)
	}
	return b.String()
}

// PublishOptions are the choices of one release.
type PublishOptions struct {
	NotFound string   // file for unknown addresses; "" uses 404.html when there is one
	Fallback string   // file for every unknown address, for a one-page app
	Reviewed []string // files whose scan findings the person looked at and wants to publish
	Days     int      // until the release ends (1-400)
	Note     string
}

// Publish makes a new release of the site name from the folder dir. Nothing is sent yet; Push does that.
func (h *Home) Publish(name, dir string, o PublishOptions) (Site, error) {
	if !siteNameRe.MatchString(name) {
		return Site{}, errors.New("a site name has 1-63 small letters, digits or hyphens")
	}
	if o.Days < 1 || o.Days > maxHeadDays || len(o.Note) > 200 {
		return Site{}, errors.New("days must be 1-400 and a note at most 200 characters")
	}
	rel, size, err := h.readFolder(dir, o)
	if err != nil {
		return Site{}, err
	}
	raw, err := json.Marshal(rel)
	if err != nil {
		return Site{}, err
	}
	if _, err := ParseRelease(raw); err != nil { // the reader every provider uses must accept it
		return Site{}, errors.New("this folder cannot be published: too many files, or a name that is not allowed")
	}
	list, err := h.storeList(raw)
	if err != nil {
		return Site{}, err
	}
	return h.release(name, SiteRelease{List: list, Size: size, Files: len(rel.Files), Note: o.Note}, o.Days)
}

// Rollback publishes the content of an earlier release again, under a new number, so every provider and reader accepts it.
func (h *Home) Rollback(name string, seq int64, days int) (Site, error) {
	s, err := h.Site(name)
	if err != nil {
		return Site{}, err
	}
	for _, r := range s.Releases {
		if r.Seq == seq {
			r.Note = fmt.Sprintf("content of release %d", seq)
			return h.release(name, r, days)
		}
	}
	return Site{}, errors.New("there is no such release")
}

func (h *Home) release(name string, r SiteRelease, days int) (Site, error) {
	if days < 1 || days > maxHeadDays {
		return Site{}, errors.New("days must be 1-400")
	}
	s, err := h.Site(name)
	if err != nil && !errors.Is(err, errNoSite) {
		return Site{}, err
	}
	key, now := h.secret.Site(name), h.now().Unix()
	r.At, r.Seq = now, 1
	if n := len(s.Releases); n > 0 {
		r.Seq = s.Releases[n-1].Seq + 1
	}
	s.Name, s.ID = name, SiteID(key.Public().(ed25519.PublicKey))
	if s.Head, err = SignHead(key, Head{Kind: KindSite, Seq: r.Seq, At: now, Until: now + int64(days)*daySeconds, List: r.List, Size: r.Size}); err != nil {
		return Site{}, err
	}
	s.Releases = append(s.Releases, r)
	if n := len(s.Releases); n > keepReleases {
		s.Releases = s.Releases[n-keepReleases:]
	}
	return s, h.save(filepath.Join("sites", name+".json"), s)
}

var errNoSite = errors.New("there is no site with this name")

// Site returns the record of one site.
func (h *Home) Site(name string) (Site, error) {
	var s Site
	if !siteNameRe.MatchString(name) {
		return s, errNoSite
	}
	if err := h.load(filepath.Join("sites", name+".json"), &s); err != nil {
		return s, err
	}
	if s.ID == "" {
		return s, errNoSite
	}
	return s, nil
}

// Sites lists all sites by name.
func (h *Home) Sites() ([]Site, error) {
	ents, err := os.ReadDir(filepath.Join(h.dir, "sites"))
	if err != nil {
		return nil, errors.New("the home folder cannot be read")
	}
	var out []Site
	for _, e := range ents {
		if n, ok := strings.CutSuffix(e.Name(), ".json"); ok && siteNameRe.MatchString(n) {
			s, err := h.Site(n)
			if err != nil {
				return nil, err
			}
			out = append(out, s)
		}
	}
	return out, nil
}

// readFolder stores the blocks of every file of dir and returns the release list.
func (h *Home) readFolder(dir string, o PublishOptions) (*Release, int64, error) {
	// SECURITY: os.Root keeps every open inside the folder, also when somebody swaps a folder for a link meanwhile (CWE-59, CWE-367).
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, 0, errors.New("the folder cannot be opened")
	}
	defer root.Close()
	rel := &Release{Format: siteFormat, NotFound: o.NotFound, Fallback: o.Fallback}
	var total int64
	var found []teleport.Finding
	names := map[string]bool{}
	err = fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return fmt.Errorf("%s cannot be read", p)
		}
		if p == "." {
			return nil
		}
		// Hidden files hold settings, histories and keys, not pages. .well-known is the one public exception (RFC 8615).
		if strings.HasPrefix(d.Name(), ".") && p != ".well-known" {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("%s is a link or a special file; only ordinary files can be published", p)
		}
		if err := CheckPath(p); err != nil {
			return fmt.Errorf("%q is not a name a site can have", p)
		}
		if len(rel.Files) >= maxFiles {
			return errors.New("a site has at most 20,000 files")
		}
		f, err := root.Open(p)
		if err != nil {
			return fmt.Errorf("%s cannot be read", p)
		}
		defer f.Close()
		file := File{Path: p, Type: typeOf(p), Blocks: []string{}}
		var head []byte
		buf := make([]byte, SiteChunk)
		for {
			n, err := io.ReadFull(f, buf)
			if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
				return fmt.Errorf("%s cannot be read", p)
			}
			if n > 0 {
				c := sharestore.CIDOf(sharestore.CodecRaw, buf[:n])
				if err := h.store.Write(c, buf[:n]); err != nil {
					return err
				}
				file.Blocks = append(file.Blocks, c.String())
				file.Size += int64(n)
				if len(head) < scanLimit {
					head = append(head, buf[:n]...)
				}
			}
			if total+file.Size > maxSiteBytes {
				return errors.New("a site has at most 20 GiB")
			}
			if n < SiteChunk {
				break
			}
		}
		if !slices.Contains(o.Reviewed, p) {
			found = append(found, teleport.ScanFile(p, head)...)
		}
		total += file.Size
		rel.Files, names[p] = append(rel.Files, file), true
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	if len(found) > 0 {
		return nil, 0, &FoundSecrets{found}
	}
	if len(rel.Files) == 0 {
		return nil, 0, errors.New("the folder has no files to publish")
	}
	if rel.NotFound == "" && rel.Fallback == "" && names["404.html"] {
		rel.NotFound = "404.html"
	}
	for _, n := range []string{rel.NotFound, rel.Fallback} {
		if n != "" && !names[n] {
			return nil, 0, fmt.Errorf("%s is not in the folder", n)
		}
	}
	sort.Slice(rel.Files, func(i, j int) bool { return rel.Files[i].Path < rel.Files[j].Path })
	return rel, total, nil
}

// storeList cuts a list into blocks and stores them.
func (h *Home) storeList(raw []byte) ([]string, error) {
	if len(raw) > maxListBlocks*ListChunk {
		return nil, errors.New("the list of files is too long")
	}
	var out []string
	for part := range slices.Chunk(raw, ListChunk) {
		c := sharestore.CIDOf(sharestore.CodecRaw, part)
		if err := h.store.Write(c, part); err != nil {
			return nil, err
		}
		out = append(out, c.String())
	}
	return out, nil
}

func (h *Home) vault() (vault, error) {
	v := vault{Files: []VaultFile{}}
	return v, h.load("vault.json", &v)
}

// sealHead encrypts the list v, stores its blocks and signs a new head for them with key.
func (h *Home) sealHead(v *vault, key ed25519.PrivateKey) error {
	v.Seq++
	v.Head = nil
	plain, err := json.Marshal(v)
	if err != nil {
		return err
	}
	sealed, err := h.secret.sealList(plain)
	if err != nil {
		return err
	}
	list, err := h.storeList(sealed)
	if err != nil {
		return err
	}
	now := h.now().Unix()
	v.Head, err = SignHead(key, Head{Kind: KindVault, Seq: v.Seq, At: now, Until: now + maxHeadDays*daySeconds, List: list})
	return err
}

// saveVault writes the list and signs a new head for its encrypted form.
func (h *Home) saveVault(v vault) error {
	if err := h.sealHead(&v, h.secret.Vault()); err != nil {
		return err
	}
	return h.save("vault.json", v)
}

// changeVault reads the list, lets f change it and saves it. An error of f changes nothing.
func (h *Home) changeVault(f func(*vault) error) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	v, err := h.vault()
	if err != nil {
		return err
	}
	if err := f(&v); err != nil {
		return err
	}
	return h.saveVault(v)
}

// readVault opens the encrypted list a head points at.
func (h *Home) readVault(head Head) (v vault, err error) {
	sealed, err := readList(h.store, head)
	if err != nil {
		return v, err
	}
	plain, err := h.secret.openList(sealed)
	if err != nil {
		return v, err
	}
	if strictJSON(plain, &v) != nil || v.Seq != head.Seq {
		return v, errors.New("bad_list")
	}
	return v, nil
}

// Put encrypts r into the vault under name. Nothing is sent yet; Push does that.
func (h *Home) Put(name string, r io.Reader) (VaultFile, error) {
	if err := CheckPath(name); err != nil {
		return VaultFile{}, errors.New("this name is not allowed")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	v, err := h.vault()
	if err != nil {
		return VaultFile{}, err
	}
	if slices.ContainsFunc(v.Files, func(f VaultFile) bool { return f.Name == name }) {
		return VaultFile{}, errors.New("there is a file with this name; remove it first")
	}
	if len(v.Files) >= maxVaultFiles {
		return VaultFile{}, errors.New("a vault has at most 10,000 files")
	}
	key, blocks, size, err := sealTo(r, h.store.Write)
	if err != nil {
		return VaultFile{}, err
	}
	total := len(blocks) + maxListBlocks
	for _, f := range v.Files {
		total += len(f.Blocks)
	}
	if total > maxVaultBlocks {
		return VaultFile{}, errors.New("the vault is full (about 240 GiB)")
	}
	f := VaultFile{Name: name, Size: size, Added: h.now().Unix(), Key: key, Blocks: cidTexts(blocks)}
	v.Files = append(v.Files, f)
	return f, h.saveVault(v)
}

// Files lists the vault.
func (h *Home) Files() ([]VaultFile, error) {
	v, err := h.vault()
	return v.Files, err
}

// Forget removes a file from the vault. Providers drop its blocks after the next Push.
func (h *Home) Forget(name string) error {
	return h.changeVault(func(v *vault) error {
		n := len(v.Files)
		v.Files = slices.DeleteFunc(v.Files, func(f VaultFile) bool { return f.Name == name })
		if len(v.Files) == n {
			return errors.New("there is no file with this name")
		}
		return nil
	})
}

// Fetch decrypts a file into the new file out, taking blocks from the home folder or, when they are not there, from the
// providers.
func (h *Home) Fetch(ctx context.Context, name, out string, sources []*Client) error {
	v, err := h.vault()
	if err != nil {
		return err
	}
	i := slices.IndexFunc(v.Files, func(f VaultFile) bool { return f.Name == name })
	if i < 0 {
		return errors.New("there is no file with this name")
	}
	blocks, err := parseCIDs(v.Files[i].Blocks)
	if err != nil {
		return err
	}
	err = fetchAll(ctx, h.store, blocks, sources)
	h.noteGot(sources)
	if err != nil {
		return err
	}
	// SECURITY: a new file only (O_EXCL), readable by its owner; a failure removes it, so no half file stays (CWE-73, CWE-459).
	f, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return errors.New("the output file cannot be made; it may exist already")
	}
	err = openTo(f, v.Files[i].Key, blocks, func(c sharestore.CID) ([]byte, error) {
		b, ok := h.store.Read(c)
		if !ok {
			return nil, errors.New("a block went missing")
		}
		return b, nil
	})
	if cerr := f.Close(); err == nil && cerr != nil {
		err = errors.New("write_failed")
	}
	if err != nil {
		_ = os.Remove(out)
	}
	return err
}

// Recover rebuilds the lists of private files and buckets on a new computer from the secret and the providers alone. It
// returns how many private files there are; the content of a bucket's files comes back when somebody reads them.
func (h *Home) Recover(ctx context.Context, sources []*Client) (int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	old, err := h.vault()
	if err != nil {
		return 0, err
	}
	v, err := h.recoverList(ctx, h.secret.Vault(), old, sources)
	if err != nil {
		return 0, err
	}
	for _, b := range v.Buckets {
		if err := h.recoverBucket(ctx, b.ID, sources); err != nil {
			return 0, err
		}
	}
	return len(v.Files), h.save("vault.json", v) // last, so a broken attempt is made again in full
}

// recoverList returns the newest list signed with key, or old when no provider has a newer one.
func (h *Home) recoverList(ctx context.Context, key ed25519.PrivateKey, old vault, sources []*Client) (vault, error) {
	id := SiteID(key.Public().(ed25519.PublicKey))
	raw, head, err := newestHead(ctx, id, sources, h.now().Unix())
	if err != nil {
		return old, err
	}
	if old.Seq >= head.Seq {
		return old, nil // this computer is not behind
	}
	list, err := parseCIDs(head.List)
	if err != nil || head.Kind != KindVault {
		return old, errors.New("bad_head")
	}
	if err := fetchAll(ctx, h.store, list, sources); err != nil {
		return old, err
	}
	v, err := h.readVault(head)
	v.Head = raw
	return v, err
}

// Connector returns the owner's side of sessions to providers.
func (h *Home) Connector(d *reach.Dialer) Connector { return Connector{h.secret.Device(), d} }

// item is one release to keep with a provider: a site, or the vault's list with this provider's share of the blocks.
type item struct {
	id    string
	head  []byte
	all   []sharestore.CID
	extra []sharestore.CID // named in the request (vault only)
	key   ed25519.PrivateKey
}

// pick chooses the providers that keep a block: the copies highest hashes of provider key and block. Every computer comes to
// the same answer without a table, and a new or lost provider moves only its own share.
func pick(c sharestore.CID, peers []Peer, copies int) []Peer {
	if copies >= len(peers) {
		return peers
	}
	type scored struct {
		p Peer
		s [32]byte
	}
	all := make([]scored, len(peers))
	for i, p := range peers {
		all[i] = scored{p, sha256.Sum256(append(slices.Clone(p.Key), c.Digest[:]...))}
	}
	slices.SortFunc(all, func(a, b scored) int { return bytes.Compare(b.s[:], a.s[:]) })
	out := make([]Peer, copies)
	for i := range out {
		out[i] = all[i].p
	}
	return out
}

// share lists what provider p should keep: every site in full, because it has to show them, and its part of the vault.
func (h *Home) share(p Peer, peers []Peer, copies int) ([]item, error) {
	sites, err := h.Sites()
	if err != nil {
		return nil, err
	}
	var out []item
	for _, s := range sites {
		head, err := OpenHead(s.Head, 0)
		if err != nil {
			return nil, err
		}
		list, _ := parseCIDs(head.List)
		raw, err := readList(h.store, head)
		if err != nil {
			return nil, err
		}
		rel, err := ParseRelease(raw)
		if err != nil {
			return nil, err
		}
		out = append(out, item{id: s.ID, head: s.Head, all: unique(append(list, rel.blocks()...)), key: h.secret.Site(s.Name)})
	}
	v, err := h.vault()
	if err != nil {
		return nil, err
	}
	lists, keys := []vault{v}, []ed25519.PrivateKey{h.secret.Vault()}
	for _, b := range v.Buckets {
		// A bucket's files can change while this runs, so the list its head points at decides, not the newest records.
		x, err := h.bucketList(b.ID)
		if err != nil {
			return nil, err
		}
		lists, keys = append(lists, x), append(keys, h.secret.Bucket(b.ID))
	}
	for i, v := range lists {
		if v.Head == nil {
			continue
		}
		it, err := v.item(p, peers, copies)
		if err != nil {
			return nil, err
		}
		it.key = keys[i]
		out = append(out, it)
	}
	return out, nil
}

// item is the list itself and provider p's share of the blocks of its files.
func (v vault) item(p Peer, peers []Peer, copies int) (item, error) {
	head, err := OpenHead(v.Head, 0)
	if err != nil {
		return item{}, err
	}
	it := item{id: head.ID, head: v.Head, extra: []sharestore.CID{}}
	for _, f := range v.Files {
		cs, err := parseCIDs(f.Blocks)
		if err != nil {
			return item{}, err
		}
		for _, c := range cs {
			if slices.ContainsFunc(pick(c, peers, copies), func(q Peer) bool { return q.Key.Equal(p.Key) }) {
				it.extra = append(it.extra, c)
			}
		}
	}
	list, _ := parseCIDs(head.List)
	it.all = unique(append(list, it.extra...))
	return it, nil
}

// Report is the result of Push or Check for one provider.
type Report struct {
	Provider string `json:"provider"`
	OK       bool   `json:"ok"`
	Items    int    `json:"items"`          // sites and vaults it keeps for us
	Sent     int    `json:"sent,omitempty"` // blocks sent now
	Asked    int    `json:"asked,omitempty"`
	Good     int    `json:"good,omitempty"` // asked blocks that came back right
	Error    string `json:"error,omitempty"`
}

func parsePeers(texts []string) ([]Peer, error) {
	out := make([]Peer, len(texts))
	for i, s := range texts {
		p, err := ParsePeer(s)
		if err != nil {
			return nil, err
		}
		out[i] = p
	}
	return out, nil
}

// Push brings every provider up to date: it sends the blocks a provider lacks and then asks it to keep the release. It can be
// repeated at any time. Blocks this computer has lost are fetched from the other providers first.
func (h *Home) Push(ctx context.Context, d Connector) ([]Report, error) {
	// The list of private files must not reach its end date while its owner still uses it.
	v, err := h.vault()
	if err != nil {
		return nil, err
	}
	if v.Head != nil {
		if old, err := h.ending(v.Head); err != nil {
			return nil, err
		} else if old {
			if err := h.changeVault(func(*vault) error { return nil }); err != nil {
				return nil, err
			}
		}
	}
	return h.forEach(d, func(p Peer, c *Client, items []item, others []*Client, limit Prices) (r Report) {
		h.dropGone(ctx, p, c)
		// SECURITY: the price is known and within the owner's limit before anything new is sent.
		st, err := c.Status(ctx)
		if err == nil {
			_, err = h.offer(st.Price, p, limit)
		}
		if err != nil {
			r.Error = err.Error()
			return r
		}
		for _, it := range items {
			have, err := c.Have(ctx, it.all)
			if err != nil {
				r.Error = err.Error()
				return r
			}
			var send []sharestore.CID
			for i, ok := range have {
				if !ok {
					send = append(send, it.all[i])
				}
			}
			if err = fetchAll(ctx, h.store, send, others); err == nil {
				err = each(ctx, send, func(ctx context.Context, b sharestore.CID) error {
					data, ok := h.store.Read(b)
					if !ok {
						return errors.New("a block went missing")
					}
					return c.Put(ctx, b, data)
				})
			}
			if err == nil {
				err = c.Hold(ctx, it.id, it.head, it.extra, it.key)
			}
			if err != nil {
				r.Error = err.Error()
				return r
			}
			r.Sent += len(send)
			r.Items++
		}
		r.OK = true
		return r
	})
}

// ending says whether a head is in the second half of its time.
func (h *Home) ending(raw []byte) (bool, error) {
	head, err := OpenHead(raw, 0)
	return head.Until-h.now().Unix() < maxHeadDays*daySeconds/2, err
}

// Check asks every provider for samples random blocks of what it should keep, and checks each against its hash.
//
// It shows that the provider can deliver the blocks now. It cannot show where they are stored: a provider that fetches a block
// from another one at that moment passes too.
func (h *Home) Check(ctx context.Context, d Connector, samples int) ([]Report, error) {
	if samples < 1 || samples > 1000 {
		return nil, errors.New("samples must be 1-1000")
	}
	return h.forEach(d, func(p Peer, c *Client, items []item, _ []*Client, limit Prices) (r Report) {
		st, err := c.Status(ctx)
		if err != nil {
			r.Error = err.Error()
			return r // nobody answered: the day is not owed, because no check of it passed
		}
		price, err := h.offer(st.Price, p, limit)
		if err != nil && price == nil {
			r.Error = err.Error()
			return r
		}
		over := err != nil
		var all []sharestore.CID
		var kept int64
		defer func() {
			if err := h.noteCheck(p, r.OK, kept, c.got.Swap(0), price, over); err != nil && r.Error == "" {
				r.OK, r.Error = false, err.Error()
			}
		}()
		for _, it := range items {
			raw, err := c.Head(ctx, it.id)
			if err != nil {
				r.Error = err.Error()
				return r
			}
			if !bytes.Equal(raw, it.head) {
				r.Error = "the provider has another release; push again"
				return r
			}
			for _, b := range it.all {
				n, _ := h.store.Size(b) // SECURITY: the owner's own count, not the provider's (CWE-345)
				kept += n
			}
			all = append(all, it.all...)
			r.Items++
		}
		for range min(samples, len(all)) {
			// SECURITY: an unguessable choice, so a provider cannot keep only the blocks that will be asked (CWE-330).
			n, err := rand.Int(rand.Reader, big.NewInt(int64(len(all))))
			if err != nil {
				r.Error = "random_failed"
				return r
			}
			i := n.Int64()
			pickd := all[i]
			all[i] = all[len(all)-1]
			all = all[:len(all)-1]
			r.Asked++
			if _, err := c.Get(ctx, pickd); err != nil {
				r.Error = err.Error()
			} else {
				r.Good++
			}
		}
		r.OK = r.Asked == r.Good
		return r
	})
}

func (h *Home) forEach(d Connector, f func(Peer, *Client, []item, []*Client, Prices) Report) ([]Report, error) {
	pr, err := h.Providers()
	if err != nil {
		return nil, err
	}
	peers, err := parsePeers(pr.Peers)
	if err != nil {
		return nil, err
	}
	if len(peers) == 0 {
		return nil, errors.New("no provider is set")
	}
	clients := make([]*Client, len(peers))
	for i, p := range peers {
		clients[i] = d.NewClient(p)
		defer clients[i].Close()
	}
	out := make([]Report, len(peers))
	for i, p := range peers {
		items, err := h.share(p, peers, pr.Copies)
		if err != nil {
			return nil, err
		}
		out[i] = f(p, clients[i], items, slices.Delete(slices.Clone(clients), i, i+1), pr.Limit)
		out[i].Provider = p.String()
	}
	h.noteGot(clients) // blocks fetched for another provider
	return out, nil
}

// Preview shows one site to the owner's own browser, the way a provider would. It listens nowhere by itself.
func (h *Home) Preview(name, domain string) (Site, http.Handler, error) {
	s, err := h.Site(name)
	if err != nil {
		return s, nil, err
	}
	head, err := OpenHead(s.Head, h.now().Unix())
	if err != nil {
		return s, nil, err
	}
	raw, err := readList(h.store, head)
	if err != nil {
		return s, nil, err
	}
	rel, err := ParseRelease(raw)
	if err != nil {
		return s, nil, err
	}
	x := newSiteIndex(head, rel)
	return s, serveSites(domain, 32, func(id string) *siteIndex {
		if id == s.ID {
			return x
		}
		return nil
	}, h.store, NewMeter("", 0, 0, nil, h.now), h.now), nil
}

// Tidy removes blocks that no release in the history, no private file and no bucket needs, and returns how many. The caller
// holds Lock.
func (h *Home) Tidy() (int, error) {
	need := map[string]bool{}
	mark := func(texts []string) {
		for _, t := range texts {
			need[t] = true
		}
	}
	sites, err := h.Sites()
	if err != nil {
		return 0, err
	}
	for _, s := range sites {
		for _, r := range s.Releases {
			mark(r.List)
			raw, err := readList(h.store, Head{List: r.List})
			if err != nil {
				return 0, err // SECURITY: an unreadable list says nothing about its files, so nothing is removed
			}
			rel, err := ParseRelease(raw)
			if err != nil {
				return 0, err
			}
			mark(cidTexts(rel.blocks()))
		}
	}
	v, err := h.vault()
	if err != nil {
		return 0, err
	}
	if v.Head != nil {
		head, err := OpenHead(v.Head, 0)
		if err != nil {
			return 0, err
		}
		mark(head.List)
	}
	for _, f := range v.Files {
		mark(f.Blocks)
	}
	if err := h.markBuckets(v.Buckets, mark); err != nil {
		return 0, err
	}
	held, err := h.store.List()
	if err != nil {
		return 0, err
	}
	n := 0
	for _, b := range held {
		if !need[b.CID.String()] && h.store.Remove(b.CID) {
			n++
		}
	}
	return n, nil
}

func unique(cs []sharestore.CID) []sharestore.CID {
	seen := make(map[sharestore.CID]bool, len(cs))
	return slices.DeleteFunc(cs, func(c sharestore.CID) bool {
		if seen[c] {
			return true
		}
		seen[c] = true
		return false
	})
}
