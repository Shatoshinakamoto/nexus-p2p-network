package peerhost

// pages_test.go -- shared pages with real sessions on this computer: people write offline and meet, a reader cannot write, a
// removed member cannot read on, a provider sees nothing, and a guest never gets more space than its owner has.
//
// Security: hostile lists, copies and codes; keys are made per run and nothing leaves the loopback interface.

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/reach"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/shareddoc"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharestore"
)

func noRelay([]string) (*reach.Dialer, error) { return nil, errors.New("no relay in this test") }

func para(s string) *shareddoc.Block { return &shareddoc.Block{Kind: "p", Text: s} }

func (p *SharedPage) sync(t *testing.T) PageSync {
	t.Helper()
	r, err := p.Sync(t.Context(), noRelay)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Problems) > 0 {
		t.Fatal(r.Problems)
	}
	return r
}

func (p *SharedPage) edit(t *testing.T, e ...Edit) []string {
	t.Helper()
	ids, err := p.Edit(e)
	if err != nil {
		t.Fatal(err)
	}
	return ids
}

func (p *SharedPage) lines(t *testing.T) (out []string) {
	t.Helper()
	v, err := p.View()
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range v.Blocks {
		s := b.Text
		for _, o := range b.Others {
			s += "|" + o.Text
		}
		out = append(out, s)
	}
	return out
}

func (p *SharedPage) has(t *testing.T, want ...string) {
	t.Helper()
	if got := p.lines(t); !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func (p *SharedPage) invited(t *testing.T, name, role string) *SharedPage {
	t.Helper()
	code, err := p.Invite(name, role)
	if err != nil {
		t.Fatal(err)
	}
	p.sync(t)
	q, err := newHome(t).Join(t.Context(), code, noRelay)
	if err != nil {
		t.Fatal(err)
	}
	return q
}

func newPage(t *testing.T, rigs int) (*SharedPage, []*rig) {
	t.Helper()
	h := newHome(t)
	var rs []*rig
	for range rigs {
		rs = append(rs, startRig(t, nil, h))
	}
	setProviders(t, h, 1, rs...)
	p, err := h.NewPage("Plan", "Ann", []shareddoc.Block{*para("one"), *para("two")})
	if err != nil {
		t.Fatal(err)
	}
	return p, rs
}

func TestPageOfSeveralPeople(t *testing.T) {
	ann, rigs := newPage(t, 2)
	if v, _ := ann.View(); !v.Waiting || v.Role != RoleOwner {
		t.Errorf("%+v", v)
	}
	if r := ann.sync(t); !r.Published || !r.Providers[0].OK || !r.Providers[1].OK {
		t.Fatalf("%+v", r)
	}
	bob, cat := ann.invited(t, "Bob", RoleEditor), ann.invited(t, "Cat", RoleReader)
	bob.has(t, "one", "two")
	cat.has(t, "one", "two")
	bob.sync(t) // Cat came after him
	v, _ := bob.View()
	if v.Title != "Plan" || v.Waiting || v.Role != RoleEditor || len(v.Members) != 3 || v.Synced == 0 {
		t.Errorf("%+v", v)
	}
	// Both write offline: at different places, and in the same block.
	one := v.Blocks[0]
	ann.edit(t, Edit{Do: "set", ID: one.ID, Rev: one.Rev, Block: para("one by Ann")}, Edit{Do: "add", Block: para("top")},
		Edit{Do: "add", After: "#1", Block: para("below top")})
	time.Sleep(3 * time.Millisecond) // Bob is the later one
	bob.edit(t, Edit{Do: "set", ID: one.ID, Rev: one.Rev, Block: para("one by Bob")}, Edit{Do: "add", After: v.Blocks[1].ID, Block: para("end")},
		Edit{Do: "title", Title: "New plan"})
	ann.sync(t)
	bob.sync(t)
	ann.sync(t)
	cat.sync(t)
	for _, p := range []*SharedPage{ann, bob, cat} {
		p.has(t, "top", "below top", "one by Bob|one by Ann", "two", "end")
	}
	// One of them decides; nobody publishes again what is stored already.
	v, _ = ann.View()
	ann.edit(t, Edit{Do: "set", ID: one.ID, Rev: v.Blocks[2].Rev, Block: para("agreed")}, Edit{Do: "remove", ID: v.Blocks[0].ID, Rev: v.Blocks[0].Rev},
		Edit{Do: "move", ID: v.Blocks[4].ID})
	ann.sync(t)
	if r := bob.sync(t); r.Published || r.Joined != 1 {
		t.Errorf("%+v", r)
	}
	if r := ann.sync(t); r.Published || r.Joined != 0 || r.Providers[0].Sent != 0 {
		t.Errorf("%+v", r)
	}
	bob.has(t, "end", "below top", "agreed", "two")

	// A provider is lost and an empty one takes its place: the page goes on, and the new one gets all of it.
	_ = rigs[0].srv.Close()
	fresh := startRig(t, nil, ann.h)
	setProviders(t, ann.h, 1, fresh, rigs[1])
	ann.edit(t, Edit{Do: "add", Block: para("moved house")})
	ann.sync(t)
	bob.sync(t)
	bob.has(t, "moved house", "end", "below top", "agreed", "two")
	_ = rigs[1].srv.Close()
	bob.edit(t, Edit{Do: "add", Block: para("still here")})
	if r := bob.sync(t); r.Providers[1].OK || !r.Providers[0].OK || !r.Published {
		t.Errorf("%+v", r)
	}
	ann.sync(t)
	if got := ann.lines(t); got[0] != "still here" {
		t.Error(got)
	}

	// SECURITY: nothing readable on the providers' disks (CWE-311): no text, no title, no name.
	for _, r := range append(rigs, fresh) {
		_ = filepath.WalkDir(r.dir, func(path string, e os.DirEntry, err error) error {
			if err == nil && e.Type().IsRegular() {
				b, _ := os.ReadFile(path)
				for _, s := range []string{"agreed", "plan", "Ann", "Bob", "two"} {
					// A three-letter word turns up by chance in base64 (signatures, keys), so only the word standing on its
					// own counts, as it would in readable text.
					if regexp.MustCompile(`(^|[^A-Za-z0-9+/_=-])` + s + `($|[^A-Za-z0-9+/_=-])`).Match(b) {
						t.Errorf("%s holds %q", path, s)
					}
				}
			}
			return nil
		})
	}
}

func TestPageRoles(t *testing.T) {
	ann, rigs := newPage(t, 1)
	bob, cat := ann.invited(t, "Bob", RoleEditor), ann.invited(t, "Cat", RoleReader)
	if _, err := cat.Edit([]Edit{{Do: "add", Block: para("x")}}); !errors.Is(err, errReader) {
		t.Error(err)
	}
	for _, p := range []*SharedPage{bob, cat} {
		if _, err := p.Invite("Eve", RoleEditor); !errors.Is(err, errOwner) {
			t.Error(err)
		}
	}
	// SECURITY: a reader whose program does not keep to that is ignored by the others (CWE-862).
	f, _ := cat.load()
	f.List.Members[2].Role = RoleEditor
	if err := cat.h.save(cat.name("page.json"), f); err != nil {
		t.Fatal(err)
	}
	cat.edit(t, Edit{Do: "add", Block: para("by a reader")})
	keys, _ := f.readKeys()
	text, _ := os.ReadFile(filepath.Join(cat.dir, "doc.json"))
	if err := cat.publish(f, keys[0], text, textHash(text)); err != nil {
		t.Fatal(err)
	}
	s, _ := cat.connect(f, noRelay)
	defer s.close()
	if _, _, err := cat.store1(t.Context(), f, s.door[0], f.Copies[keyID(f.myKey())].Head); err != nil {
		t.Fatal(err)
	}
	ann.sync(t)
	ann.has(t, "one", "two")

	// Bob writes offline, is removed, and what he had synced before stays; what comes later does not reach anybody.
	bob.edit(t, Edit{Do: "add", Block: para("before")})
	bob.sync(t)
	ann.sync(t)
	bf, _ := bob.load()
	old, _ := bf.readKeys()
	if err := ann.RemoveMember(keyID(bf.myKey())); err != nil {
		t.Fatal(err)
	}
	if r := ann.sync(t); !r.Published {
		t.Error("after a removal the text must be sealed with the new key")
	}
	ann.edit(t, Edit{Do: "add", Block: para("secret from Bob")})
	ann.sync(t)
	bob.edit(t, Edit{Do: "add", Block: para("after")})
	if _, err := bob.Sync(t.Context(), noRelay); !errors.Is(err, errRemoved) {
		t.Fatal(err)
	}
	if v, _ := bob.View(); !v.Removed || v.Waiting {
		t.Errorf("%+v", v)
	}
	if _, err := bob.Edit([]Edit{{Do: "add", Block: para("x")}}); !errors.Is(err, errRemoved) {
		t.Error(err)
	}
	bob.has(t, "after", "before", "one", "two") // his own copy stays
	// SECURITY: he can still fetch the sealed copy, but no key he has opens it.
	af, _ := ann.load()
	x, err := bob.newer(t.Context(), keyID(af.myKey()), nil, clients(t, bob, bf))
	if err != nil || len(x) != 1 {
		t.Fatal(err, len(x))
	}
	if _, _, err := bob.openCopy(bf, keyID(af.myKey()), old, x[0]); err == nil {
		t.Fatal("a removed member can read on")
	}
	cat.sync(t)
	if got := strings.Join(cat.lines(t), ","); !strings.Contains(got, "secret from Bob") || strings.Contains(got, "after") {
		t.Error(got)
	}
	if n := len(rigs[0].p.holds); n != 3 {
		t.Errorf("the provider holds %d records, want the list and the copies of Ann and Cat", n)
	}
	if err := ann.RemoveMember(keyID(af.myKey())); err == nil {
		t.Error("the owner was removed")
	}

	// The owner ends the page: the provider keeps nothing of it.
	if err := ann.Leave(t.Context(), noRelay, false); err != nil {
		t.Fatal(err)
	}
	if n, g := len(rigs[0].p.holds), len(rigs[0].p.guests); n != 0 || g != 0 {
		t.Errorf("%d holds and %d guests are left", n, g)
	}
	if ps, err := ann.h.Pages(); err != nil || len(ps) != 0 {
		t.Error(ps, err)
	}
	if ps, err := cat.h.Pages(); err != nil || len(ps) != 1 || ps[0].Title != "Plan" || ps[0].Blocks != nil {
		t.Error(ps, err)
	}
}

func clients(t *testing.T, p *SharedPage, f *pageFile) []*Client {
	t.Helper()
	s, err := p.connect(f, noRelay)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.close)
	return s.door
}

// TestOneMemberOnTwoComputers: the same invite code on two computers, both publish the same number, each to another provider.
func TestOneMemberOnTwoComputers(t *testing.T) {
	ann, _ := newPage(t, 2)
	ann.sync(t)
	code, err := ann.Invite("Bob", RoleEditor)
	if err != nil {
		t.Fatal(err)
	}
	ann.sync(t)
	var bobs []*SharedPage
	for i := range 2 {
		b, err := newHome(t).Join(t.Context(), code, noRelay)
		if err != nil {
			t.Fatal(err)
		}
		b.edit(t, Edit{Do: "add", Block: para([]string{"desk", "laptop"}[i])})
		bobs = append(bobs, b)
	}
	for i, b := range bobs { // each reaches only one of the providers
		f, _ := b.load()
		keep := slices.Clone(f.List.Peers)
		f.List.Peers = keep[i : i+1]
		text, _ := os.ReadFile(filepath.Join(b.dir, "doc.json"))
		keys, _ := f.readKeys()
		if err := b.publish(f, keys[0], text, textHash(text)); err != nil {
			t.Fatal(err)
		}
		if _, _, err := b.store1(t.Context(), f, clients(t, b, f)[0], f.Copies[keyID(f.myKey())].Head); err != nil {
			t.Fatal(err)
		}
		f.List.Peers = keep
		if err := b.h.save(b.name("page.json"), f); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		for _, p := range []*SharedPage{bobs[0], bobs[1], ann} {
			p.sync(t)
		}
	}
	want := ann.lines(t)
	if len(want) != 4 {
		t.Fatal(want)
	}
	bobs[0].has(t, want...)
	bobs[1].has(t, want...)
	for _, p := range append(bobs, ann) {
		if r := p.sync(t); r.Published || r.Joined > 0 || r.Providers[0].Sent+r.Providers[1].Sent > 0 {
			t.Errorf("it does not come to rest: %+v", r)
		}
	}
}

func TestPageHostile(t *testing.T) {
	ann, _ := newPage(t, 1)
	bob := ann.invited(t, "Bob", RoleEditor)
	f, _ := bob.load()
	keys, _ := f.readKeys()
	door := clients(t, bob, f)[0]
	me := keyID(f.myKey())
	text, _ := os.ReadFile(filepath.Join(bob.dir, "doc.json"))
	ahead := strings.Replace(string(text), `"seen":{`, `"seen":{"zz":9000000000000000000,`, 1)
	seq := int64(10)
	put := func(key Secret, plain []byte) {
		t.Helper()
		seq++
		head, err := bob.seal(key, f.myKey(), seq, plain)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := bob.store1(t.Context(), f, door, head); err != nil {
			t.Fatal(err)
		}
	}
	other, _ := newSecret()
	cp := func(c pageCopy) []byte { b, _ := json.Marshal(c); return b }
	for name, x := range map[string]struct {
		key   Secret
		plain []byte
	}{
		"not JSON":       {keys[0], []byte("hello")},
		"another page":   {keys[0], cp(pageCopy{copyFormat, SiteID(make([]byte, 32)), me, text})},
		"another member": {keys[0], cp(pageCopy{copyFormat, f.ID, f.List.Members[0].ID, text})},
		"a wrong key":    {other, cp(pageCopy{copyFormat, f.ID, me, text})},
		"a wrong clock":  {keys[0], cp(pageCopy{copyFormat, f.ID, me, []byte(ahead)})},
		"a bad document": {keys[0], cp(pageCopy{copyFormat, f.ID, me, []byte(`{"format":"x"}`)})},
	} {
		put(x.key, x.plain)
		r, err := ann.Sync(t.Context(), noRelay)
		if err != nil || len(r.Problems) != 1 || !strings.HasPrefix(r.Problems[0], "Bob: ") {
			t.Errorf("%s: %+v %v", name, r, err)
		}
		ann.has(t, "one", "two")
	}
	// The member list: only the page key counts, and never an older one.
	forged := f.List
	forged.Members = slices.Clone(forged.Members)
	forged.Members[1].Role = RoleOwner
	if forged.check(f.ID, forged.Seq) == nil {
		t.Error("a list with two owners was accepted")
	}
	plain, _ := json.Marshal(f.List)
	seq++
	head, _ := bob.seal(f.Door, f.myKey(), seq, plain)
	if _, h, _ := newestHead(t.Context(), f.ID, []*Client{door}, 0); h.ID != f.ID {
		t.Fatal(h)
	}
	if err := door.Hold(t.Context(), f.ID, head, nil, nil); code(err) != "wrong_id" {
		t.Errorf("Bob's signature on the member list: %v", err)
	}
	// Codes.
	good, err := ann.Invite("Eve", RoleReader)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(good, invitePrefix))
	enc := func(s string) string { return invitePrefix + base64.RawURLEncoding.EncodeToString([]byte(s)) }
	h := newHome(t)
	for name, c := range map[string]string{
		"empty": "", "cut off": good[:len(good)-3], "other": "nexus-page2." + good[12:], "long": invitePrefix + strings.Repeat("A", maxInvite+1),
		"page id":   enc(strings.Replace(string(raw), `"p":"s`, `"p":"../s`, 1)),
		"provider":  enc(strings.Replace(string(raw), `@127`, `@/etc`, 1)),
		"more text": enc(string(raw) + "{}"),
	} {
		if _, err := h.Join(t.Context(), c, noRelay); err == nil {
			t.Errorf("a code was accepted: %s", name)
		}
	}
	if _, err := h.Join(t.Context(), good, noRelay); err == nil {
		t.Error("the owner did not sync the new member yet")
	}
	if ps, _ := h.Pages(); len(ps) != 0 {
		t.Error("a failed join left a page")
	}
	ann.Sync(t.Context(), noRelay)
	if _, err := h.Join(t.Context(), "  "+good+"\n", noRelay); err != nil {
		t.Error(err)
	}
	for _, bad := range []string{"", " ", "a\x1b[2Jb", "\u202eevil", strings.Repeat("x", 65), "bob"} {
		if _, err := ann.Invite(bad, RoleEditor); err == nil {
			t.Errorf("name %q was accepted", bad)
		}
	}
	for _, e := range [][]Edit{{{Do: "add"}}, {{Do: "format"}}, {{Do: "set", ID: "new", Block: para("x")}}, {{Do: "remove", ID: shareddoc.TitleID}},
		{{Do: "add", After: "#0", Block: para("x")}}, {{Do: "add", Block: para("half")}, {Do: "move", ID: "none"}}, {{Do: "title"}}} {
		if _, err := ann.Edit(e); err == nil {
			t.Errorf("%+v was accepted", e)
		}
	}
	ann.has(t, "one", "two") // all or none
	if _, err := ann.h.Page("../" + ann.id); err == nil {
		t.Error("a path was accepted as a page")
	}
}

func TestGuests(t *testing.T) {
	owner, second := newHome(t), newHome(t)
	r := startRig(t, func(o *ProviderOptions) { o.Owners[0].MaxBytes = 3000 }, owner, second)
	ctx := t.Context()
	client := func(c Connector) *Client {
		cl := c.NewClient(r.peer)
		t.Cleanup(cl.Close)
		return cl
	}
	a, b := client(owner.Connector(nil)), client(second.Connector(nil))
	g1, _ := newSecret()
	g2, _ := newSecret()
	x, y := client(Connector{Key: g1.Device()}), client(Connector{Key: g2.Device()})
	kx, ky := (&pageFile{Door: g1}).doorKey(), (&pageFile{Door: g2}).doorKey()
	put := func(c *Client, n int, fill string) error {
		d := []byte(strings.Repeat(fill, n))
		return c.Put(ctx, sharestore.CIDOf(sharestore.CodecRaw, d), d)
	}
	want := func(err error, c string) {
		t.Helper()
		if code(err) != c {
			t.Errorf("got %v, want %q", err, c)
		}
	}
	want(put(x, 10, "x"), "not_an_owner")
	want(x.AllowGuest(ctx, ky, 1000), "not_an_owner")
	want(a.AllowGuest(ctx, kx, 2000), "")
	want(x.AllowGuest(ctx, ky, 1000), "not_an_owner") // a guest invites nobody
	want(b.AllowGuest(ctx, kx, 2000), "key_in_use")
	want(b.RemoveGuest(ctx, kx), "no_guest")
	want(a.AllowGuest(ctx, second.DeviceKey(), 5), "key_in_use")
	want(a.AllowGuest(ctx, "../x", 5), "refused")
	want(a.AllowGuest(ctx, strings.ToUpper(ky), 5), "bad_request")
	want(a.AllowGuest(ctx, ky, 0), "bad_request")
	want(a.AllowGuest(ctx, ky, 1<<40), "")

	// The guest's own part, then the owner's space, whoever fills it.
	want(put(x, 1500, "a"), "")
	want(put(x, 600, "b"), "owner_full")
	if st, err := x.Status(ctx); err != nil || st.Limit != 2000 || st.Used != 1500 {
		t.Errorf("%+v %v", st, err)
	}
	if st, err := a.Status(ctx); err != nil || st.Limit != 3000 || st.Used != 1500 {
		t.Errorf("%+v %v", st, err)
	}
	want(put(y, 1600, "c"), "owner_full")
	want(put(y, 1400, "d"), "")
	want(put(a, 200, "e"), "owner_full")
	// SECURITY: a guest does not see the blocks of its owner or of another guest (CWE-639).
	if ok, err := y.Have(ctx, []sharestore.CID{sharestore.CIDOf(sharestore.CodecRaw, []byte(strings.Repeat("a", 1500)))}); err != nil || ok[0] {
		t.Error("a guest sees the block of another guest", err)
	}

	// A restart keeps them; an owner who left the list, or a price, ends their right to store.
	opt := r.opt
	again := func(mod func(*ProviderOptions)) *Provider {
		o := opt
		o.Owners = slices.Clone(o.Owners)
		mod(&o)
		p, err := NewProvider(o)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	if p := again(func(*ProviderOptions) {}); p.limit(kx) != 2000 || p.limit(ky) != 3000 {
		t.Error("guests are lost after a restart")
	}
	if p := again(func(o *ProviderOptions) { o.Owners = o.Owners[1:] }); p.limit(kx) != 0 {
		t.Error("the guest of nobody may store")
	}
	if p := again(func(o *ProviderOptions) { o.Prices.GiBDay = 5 }); p.limit(kx) != 0 {
		t.Error("a guest stores for free where the owner pays")
	}
	want(a.RemoveGuest(ctx, ky), "")
	want(put(y, 1, "f"), "not_an_owner")
	want(put(a, 200, "e"), "")
	if err := os.WriteFile(filepath.Join(opt.Dir, "guests.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewProvider(opt); err == nil {
		t.Error("a damaged guests.json was accepted")
	}
}
