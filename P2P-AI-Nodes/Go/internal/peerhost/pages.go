package peerhost

// pages.go -- shared pages: a document (shareddoc) that its members change on their own computers, also offline, and that
// providers carry between them as sealed blocks (row DSV-30; feature page docs/features/shared-pages.md).
//
// Purpose: no server holds the page or decides who is right. Every member who may write publishes a full sealed copy under a
// signing key of their own; everybody fetches the copies of the others and joins them. One owner decides who is a member.
//
// The keys of a page:
//   - The PAGE key signs the member list. Only the owner has it. The page id is its public half.
//   - The DOOR secret opens the member list and is the key that all members show to providers. A provider therefore sees one
//     key per page, not who the members are. It does not open the text.
//   - Each member has a MEMBER secret: it signs their copies, and the reading key is wrapped with it in the member list.
//   - The READING key opens the copies. When somebody is removed there is a new one, which that person does not get.
//
// Inputs / trust boundaries: everything from a provider is UNTRUSTED until its signature and seal are checked; the text inside a
// copy comes from another member and is UNTRUSTED too (shareddoc.Parse). An invite code comes from another person. Outputs:
// files in pages/<id> of the home folder, for its owner only, and requests to the providers of the page.
//
// Security controls:
//   - CWE-311 / NIST SC-8, SC-28: list and copies are sealed with AES-256-GCM before they leave the computer; every sealed
//     message has a key of its own from a random salt (CWE-323).
//   - CWE-862 / NIST AC-3: only the page key changes the member list; a copy counts only from a member who may write.
//   - CWE-294: a member list or a copy with a lower number than a known one is ignored.
//   - CWE-345: the page and the writer are named inside the seal, so a copy cannot be shown as part of another page.
//   - CWE-532: codes and keys are never logged; an invite code is printed once, on request.
//   - Known limits, told to people on the feature page: every member has the door secret, so also a reader can delete the stored
//     copies; the others then store them again. The secret never changes: a removed member keeps what they could read before,
//     can still do that, and can open new member lists (names, roles, providers), but no new text.
//
// Dependencies: Go standard library, shareddoc, sharestore, fleet (file locks).

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/reach"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/shareddoc"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharestore"
)

const (
	membersFormat = "nexus-page-members-v1"
	copyFormat    = "nexus-page-copy-v1"
	invitePrefix  = "nexus-page1."
	maxMembers    = 64
	maxReadKeys   = 8           // old reading keys that members keep, for copies of people who were offline
	pageSpace     = 256 << 20   // bytes of the owner's space one page may use at a provider
	maxInvite     = 16 << 10    // characters of an invite code
	syncTries     = 3           // when another computer of the same member published at the same moment
	lockWait      = time.Minute // a sync can take this long until the next one may start

	// RoleOwner may change the member list, RoleEditor the text, RoleReader nothing.
	RoleOwner  = "owner"
	RoleEditor = "editor"
	RoleReader = "reader"
)

func newSecret() (s Secret, err error) {
	if _, err := rand.Read(s[:]); err != nil {
		return s, errors.New("random_failed") // SECURITY: fail closed (CWE-338)
	}
	return s, nil
}

func (s Secret) signer(purpose string) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(s.derive(nil, purpose))
}

func keyID(k ed25519.PrivateKey) string { return SiteID(k.Public().(ed25519.PublicKey)) }

// Member is one person of a page. ID is the public half of the key that signs their copies.
type Member struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Role string `json:"role"`
	Keys []byte `json:"keys"` // the reading keys, newest first, sealed with the member secret
}

func (m Member) writes() bool { return m.Role != RoleReader }

// members is the list the page key signs.
type members struct {
	Format  string   `json:"format"`
	Page    string   `json:"page"`
	Kind    string   `json:"kind"` // page, table or canvas; signed by the owner, so all members read the document alike
	Seq     int64    `json:"seq"`
	Members []Member `json:"members"`
	Peers   []string `json:"peers"`
	Relays  []string `json:"relays,omitempty"`
}

func (l members) find(id string) (Member, bool) {
	i := slices.IndexFunc(l.Members, func(m Member) bool { return m.ID == id })
	if i < 0 {
		return Member{}, false
	}
	return l.Members[i], true
}

func checkPlaces(peers, relays []string) error {
	if len(peers) > 64 || len(relays) > 4 {
		return errors.New("bad_page")
	}
	if _, err := parsePeers(peers); err != nil {
		return err
	}
	for _, r := range relays {
		if _, err := reach.ParseRelayURL(r, true); err != nil {
			return err
		}
	}
	return nil
}

// memberName returns the one spelling of a name that a person typed.
func memberName(s string) (string, error) {
	n := strings.Join(strings.Fields(s), " ")
	if n == "" || n != plainText(n, 256) || utf8.RuneCountInString(n) > 64 {
		return "", errors.New("a name has 1 to 64 plain characters")
	}
	return n, nil
}

func (l members) check(page string, seq int64) error {
	bad := errors.New("bad_member_list")
	if l.Format != membersFormat || !slices.Contains(shareddoc.DocKinds, l.Kind) || l.Page != page || l.Seq != seq || len(l.Members) < 1 || len(l.Members) > maxMembers || checkPlaces(l.Peers, l.Relays) != nil {
		return bad
	}
	seen := map[string]bool{}
	for i, m := range l.Members {
		_, err := ParseSiteID(m.ID)
		name, nerr := memberName(m.Name)
		if err != nil || nerr != nil || name != m.Name || seen[m.ID] || (m.Role == RoleOwner) != (i == 0) || !slices.Contains([]string{RoleOwner, RoleEditor, RoleReader}, m.Role) ||
			len(m.Keys) > saltSize+tagSize+32*maxReadKeys {
			return bad
		}
		seen[m.ID] = true
	}
	return nil
}

// pageCopy is what a member publishes, before it is sealed.
type pageCopy struct {
	Format string          `json:"format"`
	Page   string          `json:"page"`
	By     string          `json:"by"`
	Doc    json.RawMessage `json:"doc"`
}

// known is the newest copy of one member that this computer has read and joined.
type known struct {
	Head json.RawMessage `json:"head"`
	Text string          `json:"text"` // hash of the document in it
	Key  string          `json:"key"`  // hash of the reading key it is sealed with
}

// pageFile is what this computer keeps about a page, beside the document. It holds secrets.
type pageFile struct {
	ID      string            `json:"id"`
	Door    Secret            `json:"door"`
	Me      Secret            `json:"me"`
	Device  string            `json:"device"` // names this copy inside the document
	Owner   *Secret           `json:"owner,omitempty"`
	Others  map[string]Secret `json:"others,omitempty"` // owner only: member id -> secret, to wrap a new reading key
	Head    json.RawMessage   `json:"head,omitempty"`   // of the member list
	List    members           `json:"list"`
	Copies  map[string]known  `json:"copies"`
	Synced  int64             `json:"synced"` // Unix time of the last sync with at least one provider
	Removed bool              `json:"removed,omitempty"`
	Gone    []string          `json:"gone,omitempty"` // owner only: removed members whose copies the providers still have
	// Forms are the forms that have an inbox at a provider, with the number of answers so far. Owner only (forms.go).
	Forms map[string]int64 `json:"forms,omitempty"`
}

func (s Secret) MarshalText() ([]byte, error) { return []byte(hex.EncodeToString(s[:])), nil }

// UnmarshalText reads the 64 hex characters that MarshalText writes.
func (s *Secret) UnmarshalText(b []byte) error {
	k, err := hex.DecodeString(string(b))
	if err != nil || len(k) != len(s) {
		return errors.New("bad_secret")
	}
	copy(s[:], k)
	return nil
}

func (f *pageFile) myKey() ed25519.PrivateKey { return f.Me.signer("page-member") }

// keyFor is the key that signs the list or the copy named id, or nil when it belongs to another member.
func (f *pageFile) keyFor(id string) ed25519.PrivateKey {
	if id == f.ID && f.Owner != nil {
		return f.Owner.signer("page")
	}
	if k := f.myKey(); id == keyID(k) {
		return k
	}
	return nil
}

// readKeys opens the reading keys that the list has for this member.
func (f *pageFile) readKeys() ([]Secret, error) {
	m, ok := f.List.find(keyID(f.myKey()))
	if !ok {
		return nil, errRemoved
	}
	b, err := f.Me.openList(m.Keys)
	if err != nil || len(b) == 0 || len(b)%32 != 0 {
		return nil, errors.New("bad_member_list")
	}
	out := make([]Secret, len(b)/32)
	for i := range out {
		copy(out[i][:], b[32*i:])
	}
	return out, nil
}

// wrap gives every member the reading keys. Only the owner can.
func (f *pageFile) wrap(keys []Secret) error {
	var plain []byte
	for _, k := range keys[:min(len(keys), maxReadKeys)] {
		plain = append(plain, k[:]...)
	}
	for i, m := range f.List.Members {
		s := f.Me
		if i > 0 {
			var ok bool
			if s, ok = f.Others[m.ID]; !ok {
				return errors.New("the secret of a member is missing on this computer")
			}
		}
		b, err := s.sealList(plain)
		if err != nil {
			return err
		}
		f.List.Members[i].Keys = b
	}
	return nil
}

var (
	errRemoved = errors.New("you are no longer a member of this page; your copy stays on this computer")
	errNoPage  = errors.New("there is no such page on this computer")
	errOwner   = errors.New("only the owner of the page can do this")
	errReader  = errors.New("you may read this page, but not change it")
)

func textHash(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// SharedPage is one page on this computer. Its functions may be used by several programs at once.
type SharedPage struct {
	h     *Home
	id    string
	dir   string
	store *sharestore.Store
}

func (h *Home) pageDir(id string) string { return filepath.Join(h.dir, "pages", id) }

// Page opens a page by its id.
func (h *Home) Page(id string) (*SharedPage, error) {
	if _, err := ParseSiteID(id); err != nil { // SECURITY: the id becomes a folder name (CWE-22)
		return nil, errNoPage
	}
	p := &SharedPage{h: h, id: id, dir: h.pageDir(id)}
	if _, err := os.Stat(filepath.Join(p.dir, "page.json")); err != nil {
		return nil, errNoPage
	}
	var err error
	p.store, err = sharestore.Open(filepath.Join(p.dir, "blocks"), 1<<62)
	return p, err
}

// Pages lists the pages of this home folder, by title.
func (h *Home) Pages() ([]PageView, error) {
	out := []PageView{}
	ents, err := os.ReadDir(filepath.Join(h.dir, "pages"))
	if errors.Is(err, os.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, errors.New("the pages cannot be read")
	}
	for _, e := range ents {
		p, err := h.Page(e.Name())
		if err != nil {
			continue
		}
		v, err := p.View()
		if err != nil {
			return nil, err
		}
		v.Blocks, v.Parts, v.Shown, v.Forms = nil, nil, nil, nil
		out = append(out, v)
	}
	slices.SortFunc(out, func(a, b PageView) int {
		return strings.Compare(strings.ToLower(a.Title)+a.ID, strings.ToLower(b.Title)+b.ID)
	})
	return out, nil
}

func (p *SharedPage) name(file string) string { return filepath.Join("pages", p.id, file) }

func (p *SharedPage) load() (*pageFile, error) {
	f := &pageFile{Copies: map[string]known{}, Others: map[string]Secret{}}
	if err := p.h.load(p.name("page.json"), f); err != nil {
		return nil, err
	}
	if f.ID != p.id || f.Copies == nil {
		return nil, errors.New("page.json in the page folder is damaged")
	}
	return f, nil
}

func (p *SharedPage) doc() (*shareddoc.Doc, error) {
	b, err := os.ReadFile(filepath.Join(p.dir, "doc.json"))
	if err != nil {
		return nil, errors.New("the text of the page cannot be read")
	}
	// The own file was checked when it was written; a clock that was set back since then must not lock the person out.
	d, err := shareddoc.Parse(b, time.Unix(1<<33, 0))
	if err != nil {
		return nil, errors.New("doc.json in the page folder is damaged")
	}
	return d, nil
}

// change lets f change the document, one program at a time (CWE-362).
func (p *SharedPage) change(f func(*shareddoc.Doc) error) (text []byte, err error) {
	unlock, err := fleet.LockFile(filepath.Join(p.dir, "doc.lock"), 10*time.Second)
	if err != nil {
		return nil, errors.New("another program is changing this page now; try again")
	}
	defer unlock()
	d, err := p.doc()
	if err != nil {
		return nil, err
	}
	if err := f(d); err != nil {
		return nil, err
	}
	if text, err = d.Encode(); err != nil {
		return nil, err
	}
	return text, writeFile(filepath.Join(p.dir, "doc.json"), text)
}

// lock keeps other programs from changing page.json. Editing goes on meanwhile.
func (p *SharedPage) lock() (func(), error) {
	unlock, err := fleet.LockFile(filepath.Join(p.dir, "page.lock"), lockWait)
	if err != nil {
		return nil, errors.New("this page is being synced by another program; try again")
	}
	return unlock, nil
}

// create writes the folder of a page that is new on this computer.
func (h *Home) create(f *pageFile, d *shareddoc.Doc) (*SharedPage, error) {
	text, err := d.Encode()
	if err != nil {
		return nil, err
	}
	dir := h.pageDir(f.ID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, errors.New("the page folder cannot be made")
	}
	if err := writeFile(filepath.Join(dir, "doc.json"), text); err != nil {
		return nil, err
	}
	if err := h.save(filepath.Join("pages", f.ID, "page.json"), f); err != nil { // last: it makes the page visible
		return nil, err
	}
	return h.Page(f.ID)
}

// NewPage starts a page of blocks. name is what the other members will see. Nothing is sent; Sync does that.
func (h *Home) NewPage(title, name string, blocks []shareddoc.Block) (*SharedPage, error) {
	data := make([][]byte, len(blocks))
	for i, b := range blocks {
		var err error
		if data[i], err = b.Data(); err != nil {
			return nil, err
		}
	}
	return h.newDoc(shareddoc.KindPage, title, name, func(d *shareddoc.Doc, dev string, now time.Time) error {
		_, err := d.AddAll(dev, now, "", data)
		return err
	})
}

// NewTable starts a table with these columns and rows (ParseCSV), or an empty one without columns.
func (h *Home) NewTable(title, name string, cols []shareddoc.Record, rows [][]string) (*SharedPage, error) {
	return h.newDoc(shareddoc.KindTable, title, name, func(d *shareddoc.Doc, dev string, now time.Time) error {
		c, rest := shareddoc.NewTable()
		if len(cols) > 0 {
			c, rest = cols, rest[:1]
		}
		ids, err := addRecords(d, shareddoc.KindTable, dev, now, "", c)
		if err != nil {
			return err
		}
		for _, r := range rows {
			f := map[string]string{}
			for i, x := range r {
				f[ids[i]] = x
			}
			rest = append(rest, shareddoc.Record{Is: "row", Fields: f})
		}
		_, err = addRecords(d, shareddoc.KindTable, dev, now, ids[len(ids)-1], rest)
		return err
	})
}

// NewCanvas starts an empty canvas.
func (h *Home) NewCanvas(title, name string) (*SharedPage, error) {
	return h.newDoc(shareddoc.KindCanvas, title, name, func(*shareddoc.Doc, string, time.Time) error { return nil })
}

func addRecords(d *shareddoc.Doc, kind, dev string, now time.Time, after string, rs []shareddoc.Record) ([]string, error) {
	data := make([][]byte, len(rs))
	for i, r := range rs {
		var err error
		if data[i], err = r.Data(kind); err != nil {
			return nil, err
		}
	}
	return d.AddAll(dev, now, after, data)
}

// newDoc makes the keys, the document and the first member list. fill writes what the document starts with.
func (h *Home) newDoc(kind, title, name string, fill func(*shareddoc.Doc, string, time.Time) error) (*SharedPage, error) {
	name, err := memberName(name)
	if err != nil {
		return nil, err
	}
	var secrets [4]Secret // page, door, me, reading key
	for i := range secrets {
		if secrets[i], err = newSecret(); err != nil {
			return nil, err
		}
	}
	d, now, dev := shareddoc.New(), h.now(), shareddoc.NewID()
	if err := d.SetTitle(dev, now, title); err != nil {
		return nil, err
	}
	if err := fill(d, dev, now); err != nil {
		return nil, err
	}
	pr, err := h.Providers()
	if err != nil {
		return nil, err
	}
	f := &pageFile{Door: secrets[1], Me: secrets[2], Device: dev, Owner: &secrets[0], Others: map[string]Secret{}, Copies: map[string]known{}}
	f.ID = keyID(f.Owner.signer("page"))
	f.List = members{Format: membersFormat, Page: f.ID, Kind: kind, Peers: pr.Peers, Relays: pr.Relays,
		Members: []Member{{ID: keyID(f.myKey()), Name: name, Role: RoleOwner}}}
	if err := f.wrap([]Secret{secrets[3]}); err != nil {
		return nil, err
	}
	p, err := h.create(f, d)
	if err != nil {
		return nil, err
	}
	return p, p.members(func(*pageFile) error { return nil }) // signs the first list
}

// members lets f change the member list, signs the new list and saves it. Only on the owner's computer.
func (p *SharedPage) members(change func(*pageFile) error) error {
	unlock, err := p.lock()
	if err != nil {
		return err
	}
	defer unlock()
	f, err := p.load()
	if err != nil {
		return err
	}
	if f.Owner == nil {
		return errOwner
	}
	if err := change(f); err != nil {
		return err
	}
	if err := p.signList(f); err != nil {
		return err
	}
	return p.h.save(p.name("page.json"), f)
}

// signList gives the member list its next number, seals it and signs its head.
func (p *SharedPage) signList(f *pageFile) error {
	f.List.Seq++
	if err := f.List.check(f.ID, f.List.Seq); err != nil {
		return err
	}
	plain, err := json.Marshal(f.List)
	if err != nil {
		return err
	}
	f.Head, err = p.seal(f.Door, f.Owner.signer("page"), f.List.Seq, plain)
	return err
}

// seal encrypts plain with key, keeps its blocks and returns the head that signer signs.
func (p *SharedPage) seal(key Secret, signer ed25519.PrivateKey, seq int64, plain []byte) ([]byte, error) {
	sealed, err := key.sealList(plain)
	if err != nil {
		return nil, err
	}
	var list []string
	for part := range slices.Chunk(sealed, ListChunk) {
		c := sharestore.CIDOf(sharestore.CodecRaw, part)
		if err := p.store.Write(c, part); err != nil {
			return nil, err
		}
		list = append(list, c.String())
	}
	now := p.h.now().Unix()
	return SignHead(signer, Head{Kind: KindVault, Seq: seq, At: now, Until: now + maxHeadDays*daySeconds, List: list})
}

// invite is what the code holds. Everybody who has the code is this member.
type invite struct {
	Page   string   `json:"p"`
	Door   Secret   `json:"d"`
	Me     Secret   `json:"m"`
	Peers  []string `json:"n"`
	Relays []string `json:"r,omitempty"`
}

// Invite adds a member and returns the code to hand over. The code is a secret: it opens the page. The next Sync makes it work.
func (p *SharedPage) Invite(name, role string) (code string, err error) {
	name, err = memberName(name)
	if err != nil {
		return "", err
	}
	if role != RoleEditor && role != RoleReader {
		return "", errors.New("a new member is an editor or a reader")
	}
	s, err := newSecret()
	if err != nil {
		return "", err
	}
	err = p.members(func(f *pageFile) error {
		if len(f.List.Members) >= maxMembers {
			return errors.New("a page has at most 64 members")
		}
		if slices.ContainsFunc(f.List.Members, func(m Member) bool { return strings.EqualFold(m.Name, name) }) {
			return errors.New("there is already a member with this name")
		}
		if len(f.List.Peers) == 0 {
			return errors.New("a page needs a provider before others can join; add one and sync the page")
		}
		keys, err := f.readKeys()
		if err != nil {
			return err
		}
		id := keyID(s.signer("page-member"))
		f.Others[id] = s
		f.List.Members = append(f.List.Members, Member{ID: id, Name: name, Role: role})
		if err := f.wrap(keys); err != nil {
			return err
		}
		b, err := json.Marshal(invite{f.ID, f.Door, s, f.List.Peers, f.List.Relays})
		code = invitePrefix + base64.RawURLEncoding.EncodeToString(b)
		return err
	})
	if err != nil {
		return "", err
	}
	return code, nil
}

// RemoveMember takes a member out and makes a new reading key that this person does not get. The next Sync publishes it.
func (p *SharedPage) RemoveMember(id string) error {
	return p.members(func(f *pageFile) error {
		m, ok := f.List.find(id)
		if !ok || m.Role == RoleOwner {
			return errors.New("there is no such member, or it is the owner")
		}
		keys, err := f.readKeys()
		if err != nil {
			return err
		}
		k, err := newSecret()
		if err != nil {
			return err
		}
		f.List.Members = slices.DeleteFunc(f.List.Members, func(m Member) bool { return m.ID == id })
		delete(f.Others, id)
		delete(f.Copies, id)
		f.Gone = append(f.Gone, id)
		return f.wrap(append([]Secret{k}, keys...))
	})
}

// Join makes this computer a member with an invite code. It fetches the page, so a provider must answer.
//
// SECURITY: the code names providers and relays; this computer connects to them. They must prove their key, and get only sealed
// data, but a code from a stranger can make this computer knock at an address of their choice. The person decides whose code to use.
func (h *Home) Join(ctx context.Context, code string, reachBy func(relays []string) (*reach.Dialer, error)) (*SharedPage, error) {
	bad := errors.New("this is not a valid invite code; check that all of it was copied")
	rest, ok := strings.CutPrefix(strings.TrimSpace(code), invitePrefix)
	if !ok || len(rest) > maxInvite {
		return nil, bad
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(rest)
	var in invite
	if err != nil || strictJSON(raw, &in) != nil || checkPlaces(in.Peers, in.Relays) != nil || len(in.Peers) == 0 {
		return nil, bad
	}
	if _, err := ParseSiteID(in.Page); err != nil {
		return nil, bad
	}
	if _, err := h.Page(in.Page); err == nil {
		return nil, errors.New("this page is already on this computer")
	}
	f := &pageFile{ID: in.Page, Door: in.Door, Me: in.Me, Device: shareddoc.NewID(), Copies: map[string]known{},
		List: members{Peers: in.Peers, Relays: in.Relays}}
	p, err := h.create(f, shareddoc.New())
	if err != nil {
		return nil, err
	}
	r, err := p.Sync(ctx, reachBy)
	if err == nil && r.Members == 0 {
		err = errors.New("no provider has the page yet; the owner must sync it once after inviting you")
	}
	if err != nil {
		_ = os.RemoveAll(p.dir) // nothing was written here by a person yet
		return nil, err
	}
	return p, nil
}

// Leave removes the page from this computer. For the owner it also ends the page at the providers; force goes on when one of
// them does not answer.
func (p *SharedPage) Leave(ctx context.Context, reachBy func([]string) (*reach.Dialer, error), force bool) error {
	unlock, err := p.lock()
	if err != nil {
		return err
	}
	defer unlock()
	f, err := p.load()
	if err != nil {
		return err
	}
	if f.Owner != nil {
		s, err := p.connect(f, reachBy)
		if err != nil && !force {
			return err
		}
		defer s.close()
		for i, c := range s.owner {
			for id := range f.Forms {
				if _, token, err := f.formKeys(id); err == nil {
					_ = c.DropInbox(ctx, token) // a provider that does not answer is told by the next call
				}
			}
			err := c.RemoveGuest(ctx, f.doorKey())
			if err != nil && !code404(err) && !force {
				return fmt.Errorf("provider %s still has the page: %w", f.List.Peers[i], err)
			}
		}
	}
	if err := os.Remove(filepath.Join(p.dir, "page.json")); err != nil { // the secrets go first
		return errors.New("the page cannot be removed")
	}
	unlock() // Windows does not remove an open file
	_ = os.RemoveAll(p.dir)
	return nil
}

func (f *pageFile) doorKey() string {
	return hex.EncodeToString(f.Door.Device().Public().(ed25519.PublicKey))
}

// PageBlock is one block as a person sees it. Others are the versions of people who changed it at the same time.
type PageBlock struct {
	ID  string `json:"id"`
	Rev string `json:"rev"` // for the next change of this block
	shareddoc.Block
	Others []shareddoc.Block `json:"others,omitempty"`
}

// PageView is a page as a person sees it.
type PageView struct {
	ID      string      `json:"id"`
	Kind    string      `json:"kind"`
	Title   string      `json:"title"`
	Role    string      `json:"role"`
	Members []Member    `json:"members"`
	Me      string      `json:"me"`
	Peers   int         `json:"providers"`
	Synced  int64       `json:"synced"`
	Waiting bool        `json:"waiting"` // this computer has changes that no provider has yet
	Removed bool        `json:"removed,omitempty"`
	Blocks  []PageBlock `json:"blocks,omitempty"` // of a page
	// Parts are the columns, rows, views and forms of a table, or the shapes and comments of a canvas.
	Parts []shareddoc.Part    `json:"parts,omitempty"`
	Shown map[string][]string `json:"shown,omitempty"` // of a table: view -> its rows, filtered and in order
	Forms map[string]int64    `json:"forms,omitempty"` // owner only: open forms that can be filled in -> answers so far
}

// View returns the page as it is on this computer.
func (p *SharedPage) View() (PageView, error) {
	f, err := p.load()
	if err != nil {
		return PageView{}, err
	}
	d, err := p.doc()
	if err != nil {
		return PageView{}, err
	}
	text, err := d.Encode()
	if err != nil {
		return PageView{}, err
	}
	v := PageView{ID: f.ID, Kind: f.List.Kind, Title: d.Title(), Me: keyID(f.myKey()), Peers: len(f.List.Peers), Synced: f.Synced, Removed: f.Removed,
		Members: slices.Clone(f.List.Members)}
	for i := range v.Members {
		v.Members[i].Keys = nil
	}
	if m, ok := f.List.find(v.Me); ok {
		v.Role, v.Waiting = m.Role, m.writes()
	}
	for _, k := range f.Copies {
		v.Waiting = v.Waiting && k.Text != textHash(text)
	}
	if v.Kind != shareddoc.KindPage {
		v.Parts = d.Parts(v.Kind)
		if v.Kind == shareddoc.KindTable {
			v.Shown = map[string][]string{}
			for _, x := range v.Parts {
				if x.Is == "view" {
					v.Shown[x.ID] = shareddoc.ViewRows(v.Parts, x.ID)
				}
			}
			if f.Owner != nil {
				v.Forms = f.Forms
			}
		}
		return v, nil
	}
	for _, id := range d.Blocks() {
		it := d.Get(id)
		b := PageBlock{ID: id, Rev: it.Rev(), Block: shareddoc.BlockOf(it.Versions[0])}
		for _, o := range it.Versions[1:] {
			b.Others = append(b.Others, shareddoc.BlockOf(o))
		}
		v.Blocks = append(v.Blocks, b)
	}
	return v, nil
}

// Edit is one change of a person.
type Edit struct {
	Do    string           `json:"do"` // title, add, set, move, remove
	ID    string           `json:"id,omitempty"`
	After string           `json:"after,omitempty"` // add, move: the block before it; "" = the top. "#N" is the block that edit N of this call added
	Rev   string           `json:"rev,omitempty"`   // set, remove: what the person saw
	Block *shareddoc.Block `json:"block,omitempty"`
	Title string           `json:"title,omitempty"`
	// For a table or a canvas: what to add, or the fields to change; the others stay. "#N" as the name of a field is the
	// column that edit N of this call added.
	Is     string            `json:"is,omitempty"`
	Fields map[string]string `json:"fields,omitempty"`
}

// Edit applies the changes, all or none, and returns the id of the block of each (or "").
func (p *SharedPage) Edit(edits []Edit) ([]string, error) {
	if len(edits) > shareddoc.MaxItems {
		return nil, errors.New("too many changes at once")
	}
	f, err := p.load()
	if err != nil {
		return nil, err
	}
	if m, ok := f.List.find(keyID(f.myKey())); !ok || f.Removed {
		return nil, errRemoved
	} else if !m.writes() {
		return nil, errReader
	}
	ids := make([]string, len(edits))
	_, err = p.change(func(d *shareddoc.Doc) error {
		now := p.h.now()
		for i, e := range edits {
			after, err := reference(e.After, ids[:i])
			if err != nil {
				return err
			}
			kind := f.List.Kind
			if (e.Block != nil) != (kind == shareddoc.KindPage && (e.Do == "add" || e.Do == "set")) ||
				(kind == shareddoc.KindPage && (e.Is != "" || e.Fields != nil)) {
				return errors.New("bad_edit")
			}
			fields := make(map[string]string, len(e.Fields))
			for k, v := range e.Fields {
				if k, err = reference(k, ids[:i]); err != nil {
					return err
				}
				fields[k] = v
			}
			var data []byte
			if e.Block != nil {
				data, err = e.Block.Data()
			} else if e.Do == "add" {
				data, err = shareddoc.Record{Is: e.Is, Fields: fields}.Data(kind)
			}
			if err != nil {
				return err
			}
			if e.ID == shareddoc.TitleID || (e.Do != "add" && e.Do != "title" && e.ID == "") {
				return errors.New("bad_edit")
			}
			ids[i] = e.ID
			switch e.Do {
			case "title":
				err = d.SetTitle(f.Device, now, e.Title)
			case "add":
				ids[i], err = d.Add(f.Device, now, after, data)
			case "set":
				if d.Items[e.ID] == nil {
					return errors.New("there is no such part")
				}
				if e.Block == nil {
					err = d.SetFields(kind, f.Device, now, e.ID, fields)
				} else {
					err = d.Set(f.Device, now, e.ID, e.Rev, data)
				}
			case "move":
				err = d.Move(f.Device, now, e.ID, after)
			case "remove":
				rev := e.Rev
				if it := d.Get(e.ID); it != nil && kind != shareddoc.KindPage {
					rev = it.Rev() // records have no rev on the screen: what this computer has now goes
				}
				err = d.Remove(e.ID, rev)
			default:
				err = errors.New("bad_edit")
			}
			if err != nil {
				return err
			}
		}
		return nil
	})
	return ids, err
}

// reference resolves "#N" to what edit N added.
func reference(s string, ids []string) (string, error) {
	rest, ok := strings.CutPrefix(s, "#")
	if !ok {
		return s, nil
	}
	n, err := strconv.Atoi(rest)
	if err != nil || n < 0 || n >= len(ids) || ids[n] == "" {
		return "", errors.New("bad_edit")
	}
	return ids[n], nil
}

// Export is the document as a file: md, html, csv (a table) or svg (a canvas). part is one view or frame, "" is everything.
func (p *SharedPage) Export(format, part string) ([]byte, error) {
	f, err := p.load()
	if err != nil {
		return nil, err
	}
	d, err := p.doc()
	if err != nil {
		return nil, err
	}
	return d.Export(f.List.Kind, format, part)
}

// sessions are the connections of one sync: with the key of the page, and for the owner also with their own.
type sessions struct{ door, owner []*Client }

func (s sessions) close() {
	for _, c := range append(slices.Clone(s.door), s.owner...) {
		c.Close()
	}
}

func (p *SharedPage) connect(f *pageFile, reachBy func([]string) (*reach.Dialer, error)) (s sessions, err error) {
	peers, err := parsePeers(f.List.Peers)
	if err != nil {
		return s, err
	}
	var d *reach.Dialer
	if len(f.List.Relays) > 0 {
		if d, err = reachBy(f.List.Relays); err != nil {
			return s, err
		}
	}
	for _, q := range peers {
		s.door = append(s.door, Connector{f.Door.Device(), d}.NewClient(q))
		if f.Owner != nil {
			s.owner = append(s.owner, p.h.Connector(d).NewClient(q))
		}
	}
	return s, nil
}

// PageSync is the result of a sync.
type PageSync struct {
	Members   int      `json:"members"`
	Joined    int      `json:"joined"`    // copies of others that were new here
	Published bool     `json:"published"` // changes of this computer were stored
	Providers []Report `json:"providers"`
	Problems  []string `json:"problems,omitempty"` // copies that could not be used, by the name of the member
}

// Sync fetches what the others wrote, joins it, and stores what this computer has that the providers lack. It may be repeated at
// any time; without a provider that answers nothing is lost, and the next Sync goes on.
func (p *SharedPage) Sync(ctx context.Context, reachBy func([]string) (*reach.Dialer, error)) (r PageSync, err error) {
	unlock, err := p.lock()
	if err != nil {
		return r, err
	}
	defer unlock()
	f, err := p.load()
	if err != nil {
		return r, err
	}
	if err := p.ownerCare(f); err != nil {
		return r, err
	}
	for try := 1; ; try++ {
		again, err := p.syncOnce(ctx, f, reachBy, &r)
		if err != nil || !again || try == syncTries {
			return r, err
		}
	}
}

// ownerCare follows the owner's own list of providers, and renews a member list that comes near its end date.
func (p *SharedPage) ownerCare(f *pageFile) error {
	if f.Owner == nil {
		return nil
	}
	pr, err := p.h.Providers()
	if err != nil {
		return err
	}
	old := true
	if f.Head != nil {
		if old, err = p.h.ending(f.Head); err != nil {
			return err
		}
	}
	if !old && slices.Equal(pr.Peers, f.List.Peers) && slices.Equal(pr.Relays, f.List.Relays) {
		return nil
	}
	f.List.Peers, f.List.Relays = pr.Peers, pr.Relays
	if err := p.signList(f); err != nil {
		return err
	}
	return p.h.save(p.name("page.json"), f)
}

// syncOnce is one round. again asks for another one: the providers changed, or somebody published at the same moment.
func (p *SharedPage) syncOnce(ctx context.Context, f *pageFile, reachBy func([]string) (*reach.Dialer, error), r *PageSync) (again bool, err error) {
	if len(f.List.Peers) == 0 {
		return false, errors.New("no provider is set, so this page is only on this computer")
	}
	s, err := p.connect(f, reachBy)
	if err != nil {
		return false, err
	}
	defer s.close()
	r.Problems = nil
	r.Providers = make([]Report, len(s.door))
	up := 0
	for i, c := range s.door {
		rep := &r.Providers[i]
		rep.Provider = c.Peer.String()
		st, err := c.Status(ctx)
		if err == nil && st.Limit == 0 && f.Owner != nil {
			err = s.owner[i].AllowGuest(ctx, f.doorKey(), pageSpace)
		} else if err == nil && st.Limit == 0 {
			err = errors.New("the provider does not keep this page; its owner must sync it")
		}
		if err != nil {
			rep.Error = err.Error()
		} else {
			rep.OK = true
			up++
		}
	}
	if up == 0 {
		return false, errors.New("no provider of this page can be used now: " + r.Providers[0].Error)
	}

	// 1. Who is a member.
	peers := f.List.Peers
	if err := p.fetchList(ctx, f, s.door); err != nil {
		return false, err
	}
	r.Members = len(f.List.Members)
	if r.Members == 0 {
		return false, nil // joined with a code, but the list is not there yet
	}
	keys, err := f.readKeys()
	if err != nil {
		f.Removed = errors.Is(err, errRemoved)
		_ = p.h.save(p.name("page.json"), f)
		return false, err
	}
	f.Removed = false
	if !slices.Equal(peers, f.List.Peers) {
		return true, p.h.save(p.name("page.json"), f)
	}

	// 2. What the others wrote. A copy that cannot be used is told and skipped; it must not stop the rest.
	var docs []*shareddoc.Doc
	fresh := map[string]known{}
	twice := false // another computer of this member used the same number for another copy
	me, _ := f.List.find(keyID(f.myKey()))
	for _, m := range f.List.Members {
		if !m.writes() { // SECURITY: a reader's copy never counts (CWE-862)
			continue
		}
		before := f.Copies[m.ID].Head
		copies, err := p.newer(ctx, m.ID, before, s.door)
		for _, c := range copies {
			d, k, err := p.openCopy(f, m.ID, keys, c)
			if err != nil {
				r.Problems = append(r.Problems, m.Name+": "+err.Error())
				continue
			}
			docs, fresh[m.ID] = append(docs, d), k // the last one has the highest number
			if h, err := OpenHead(before, 0); m.ID == me.ID && err == nil && h.Seq == c.head.Seq {
				twice = true
			}
		}
		if err != nil {
			r.Problems = append(r.Problems, m.Name+": "+err.Error())
		}
	}
	text, err := p.change(func(d *shareddoc.Doc) error {
		for _, o := range docs {
			d.Merge(o)
		}
		return nil
	})
	if err != nil {
		return false, err
	}
	for id, k := range fresh { // only now: the text is safely joined and written
		f.Copies[id] = k
		if id != me.ID {
			r.Joined++
		}
	}

	// The answers of forms become rows before the table is stored.
	done, problems, err := p.collect(ctx, f, s, r.Providers)
	if err != nil {
		return false, err
	}
	r.Problems = append(r.Problems, problems...)
	if text, err = p.change(func(*shareddoc.Doc) error { return nil }); err != nil {
		return false, err
	}

	// 3. One stored copy must be the whole text, sealed with the newest key.
	now := textHash(text)
	best := p.current(f, me.ID, now, textHash(keys[0][:]))
	if (best == "" || twice) && me.writes() {
		if err := p.publish(f, keys[0], text, now); err != nil {
			return false, err
		}
		best, r.Published = me.ID, true
	}
	if err := p.h.save(p.name("page.json"), f); err != nil { // before sending: a number is never used twice
		return false, err
	}

	// 4. Every provider gets the member list and that copy.
	send := []json.RawMessage{f.Head}
	if best != "" {
		send = append(send, f.Copies[best].Head)
	}
	for i, c := range s.door {
		if rep := &r.Providers[i]; rep.OK {
			for _, head := range send {
				n, late, err := p.store1(ctx, f, c, head)
				again = again || late
				rep.Sent += n
				if err != nil {
					rep.OK, rep.Error = false, err.Error()
					break
				}
				rep.Items++
			}
			if rep.OK {
				f.Synced = p.h.now().Unix()
			}
		}
	}
	// SECURITY: a provider forgets an answer only after at least one provider stored the table that has it.
	if slices.ContainsFunc(r.Providers, func(x Report) bool { return x.OK }) {
		for _, t := range done {
			if len(t.cids) > 0 {
				_ = t.c.Taken(ctx, t.token, t.cids) // else they are met again next time, and known by name
			}
		}
	}
	// 5. The copies of removed members are not needed any more.
	f.Gone = slices.DeleteFunc(f.Gone, func(id string) bool {
		done := true
		for i, c := range s.door {
			err := c.Drop(ctx, id)
			done = done && r.Providers[i].OK && (err == nil || code404(err))
		}
		return done
	})
	p.tidy(f)
	return again, p.h.save(p.name("page.json"), f)
}

func code404(err error) bool {
	var no *RefusedError
	return errors.As(err, &no) && no.Status == http.StatusNotFound
}

// current names the member whose known copy is the whole text now, or "". The own one is preferred.
func (p *SharedPage) current(f *pageFile, me, text, key string) string {
	best := ""
	for id, k := range f.Copies {
		m, ok := f.List.find(id)
		if old, err := p.h.ending(k.Head); err != nil || old || !ok || !m.writes() || k.Text != text || k.Key != key {
			continue
		}
		if best == "" || id == me || (best != me && id < best) {
			best = id
		}
	}
	return best
}

func (p *SharedPage) publish(f *pageFile, key Secret, text []byte, hash string) error {
	signer := f.myKey()
	id := keyID(signer)
	seq := int64(1)
	if k, ok := f.Copies[id]; ok {
		h, err := OpenHead(k.Head, 0)
		if err != nil {
			return err
		}
		seq = h.Seq + 1
	}
	plain, err := json.Marshal(pageCopy{copyFormat, f.ID, id, text})
	if err != nil {
		return err
	}
	head, err := p.seal(key, signer, seq, plain)
	if err != nil {
		return err
	}
	f.Copies[id] = known{head, hash, textHash(key[:])}
	return nil
}

// store1 makes provider c keep what head points at. late says that the provider has something newer.
func (p *SharedPage) store1(ctx context.Context, f *pageFile, c *Client, raw []byte) (sent int, late bool, err error) {
	head, err := OpenHead(raw, 0)
	if err != nil {
		return 0, false, err
	}
	if has, err := c.Head(ctx, head.ID); err == nil && bytes.Equal(has, raw) {
		return 0, false, nil
	}
	list, err := parseCIDs(head.List)
	if err != nil {
		return 0, false, err
	}
	have, err := c.Have(ctx, list)
	if err != nil {
		return 0, false, err
	}
	for i, b := range list {
		if have[i] {
			continue
		}
		data, ok := p.store.Read(b)
		if !ok {
			return sent, false, errors.New("a block went missing")
		}
		if err := c.Put(ctx, b, data); err != nil {
			return sent, false, err
		}
		sent++
	}
	err = c.Hold(ctx, head.ID, raw, nil, f.keyFor(head.ID))
	var no *RefusedError
	if errors.As(err, &no) && (no.Code == "older_release" || no.Code == "same_number_other_release") {
		return sent, true, nil
	}
	return sent, false, err
}

// found is a valid head with the sealed text it points at.
type found struct {
	raw    []byte
	head   Head
	sealed []byte
}

// newer returns every head for id that is not older than the known one and differs from it, by number, with its content. More
// than one is there when two computers of one member published at the same time to different providers. What was found before an
// error is returned with it.
func (p *SharedPage) newer(ctx context.Context, id string, old []byte, from []*Client) (out []found, err error) {
	least := int64(0)
	if old != nil {
		o, err := OpenHead(old, 0)
		if err != nil {
			return nil, err
		}
		least = o.Seq
	}
	var heads []found
	for _, c := range from {
		raw, e := c.Head(ctx, id)
		if e != nil || bytes.Equal(raw, old) || slices.ContainsFunc(heads, func(x found) bool { return bytes.Equal(x.raw, raw) }) {
			continue // nothing there, or nothing new
		}
		h, e := OpenHead(raw, p.h.now().Unix())
		if e == nil && (h.ID != id || h.Kind != KindVault) {
			e = errors.New("bad_head")
		}
		if e != nil {
			err = e
			continue
		}
		if h.Seq >= least { // SECURITY: never back to an older one (CWE-294)
			heads = append(heads, found{raw: raw, head: h})
		}
	}
	slices.SortStableFunc(heads, func(a, b found) int { return cmp.Compare(a.head.Seq, b.head.Seq) })
	for _, x := range heads {
		list, e := parseCIDs(x.head.List)
		if e == nil {
			e = fetchAll(ctx, p.store, list, from)
		}
		if e == nil {
			x.sealed, e = readList(p.store, x.head)
		}
		if e != nil {
			err = e
			continue
		}
		out = append(out, x)
	}
	return out, err
}

func (p *SharedPage) fetchList(ctx context.Context, f *pageFile, from []*Client) error {
	lists, err := p.newer(ctx, f.ID, f.Head, from)
	for _, x := range lists {
		plain, e := f.Door.openList(x.sealed)
		var l members
		if e != nil || strictJSON(plain, &l) != nil || l.check(f.ID, x.head.Seq) != nil {
			return errors.New("bad_member_list")
		}
		f.Head, f.List = x.raw, l
	}
	if len(lists) > 0 || f.Head != nil {
		return nil // one bad provider does not stop the others
	}
	return err
}

// openCopy opens and checks the copy of member id.
func (p *SharedPage) openCopy(f *pageFile, id string, keys []Secret, x found) (*shareddoc.Doc, known, error) {
	for _, k := range keys {
		plain, err := k.openList(x.sealed)
		if err != nil {
			continue
		}
		var c pageCopy
		// SECURITY: a copy of another page or of another member is refused, although its seal is right (CWE-345).
		if strictJSON(plain, &c) != nil || c.Format != copyFormat || c.Page != f.ID || c.By != id {
			return nil, known{}, errors.New("bad_copy")
		}
		d, err := shareddoc.Parse(c.Doc, p.h.now())
		return d, known{x.raw, textHash(c.Doc), textHash(k[:])}, err
	}
	return nil, known{}, errors.New("this copy is sealed with a key that this computer does not have")
}

// tidy removes blocks that no known head needs.
func (p *SharedPage) tidy(f *pageFile) {
	need := map[string]bool{}
	heads := []json.RawMessage{f.Head}
	for _, k := range f.Copies {
		heads = append(heads, k.Head)
	}
	for _, raw := range heads {
		h, err := OpenHead(raw, 0)
		if err != nil {
			return // SECURITY: an unreadable record says nothing about its blocks, so nothing is removed
		}
		for _, c := range h.List {
			need[c] = true
		}
	}
	held, err := p.store.List()
	if err != nil {
		return
	}
	for _, b := range held {
		if !need[b.CID.String()] {
			p.store.Remove(b.CID)
		}
	}
}
