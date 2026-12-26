package peerhost

// tables_test.go -- shared tables, forms and canvases with real sessions on this computer: two people change one row offline, a
// stranger fills in a form that only the owner can read, answers arrive once, and an inbox keeps its caps.
//
// Security: hostile answers, codes and requests; keys are made per run and nothing leaves the loopback interface.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/shareddoc"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharestore"
)

func (p *SharedPage) see(t *testing.T) PageView {
	t.Helper()
	v, err := p.View()
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// rows returns the cells of the rows, sorted, each as "name=value" of its columns.
func (p *SharedPage) rows(t *testing.T) (out []string) {
	t.Helper()
	v, names := p.see(t), map[string]string{}
	for _, x := range v.Parts {
		if x.Is == "col" {
			names[x.ID] = x.Fields["name"]
		}
	}
	for _, x := range v.Parts {
		if x.Is == "row" {
			var cells []string
			for k, c := range x.Fields {
				cells = append(cells, names[k]+"="+c)
			}
			slices.Sort(cells)
			out = append(out, strings.Join(cells, " "))
		}
	}
	slices.Sort(out)
	return out
}

func newTable(t *testing.T, n int, csv string) (*SharedPage, map[string]string, []*rig) {
	t.Helper()
	h := newHome(t)
	var rs []*rig
	for range n {
		rs = append(rs, startRig(t, nil, h))
	}
	setProviders(t, h, 1, rs...)
	cols, rows, err := shareddoc.ParseCSV([]byte(csv))
	if err != nil {
		t.Fatal(err)
	}
	p, err := h.NewTable("Guests", "Ann", cols, rows)
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]string{}
	for _, x := range p.see(t).Parts {
		if x.Is == "col" {
			ids[x.Fields["name"]] = x.ID
		}
	}
	return p, ids, rs
}

func TestSharedTable(t *testing.T) {
	ann, col, _ := newTable(t, 1, "Name,Seats\nJo,2\nKim,1\n")
	ann.sync(t)
	bob, cat := ann.invited(t, "Bob", RoleEditor), ann.invited(t, "Cat", RoleReader)
	if v := bob.see(t); v.Kind != shareddoc.KindTable || v.Blocks != nil || len(v.Shown) != 1 {
		t.Fatalf("%+v", v)
	}
	jo := ann.see(t).Parts[slices.IndexFunc(ann.see(t).Parts, func(x shareddoc.Part) bool { return x.Fields[col["Name"]] == "Jo" })].ID
	// Two people change two cells of one row while offline, and one adds a column and a row that uses it.
	ann.edit(t, Edit{Do: "set", ID: jo, Fields: map[string]string{col["Seats"]: "3"}})
	bob.edit(t, Edit{Do: "set", ID: jo, Fields: map[string]string{col["Name"]: "Joan"}},
		Edit{Do: "add", Is: "col", Fields: map[string]string{"name": "Diet", "type": "text"}},
		Edit{Do: "add", Is: "row", Fields: map[string]string{col["Name"]: "Lu", "#1": "vegan"}})
	bob.sync(t)
	ann.sync(t)
	bob.sync(t)
	want := []string{"Diet=vegan Name=Lu", "Name=Joan Seats=3", "Name=Kim Seats=1"}
	for _, p := range []*SharedPage{ann, bob} {
		if got := p.rows(t); !slices.Equal(got, want) {
			t.Errorf("%q", got)
		}
	}
	for _, e := range []Edit{
		{Do: "add", Block: para("x")}, {Do: "add", Is: "shape", Fields: map[string]string{"kind": "rect"}}, {Do: "add"},
		{Do: "set", ID: jo, Fields: map[string]string{"#0": "x"}}, {Do: "set", ID: jo, Fields: map[string]string{"NOT AN ID": "x"}},
		{Do: "set", ID: "nobody", Fields: map[string]string{col["Name"]: "x"}},
	} {
		if _, err := ann.Edit([]Edit{e}); err == nil {
			t.Errorf("%+v was accepted", e)
		}
	}
	if _, err := cat.Edit([]Edit{{Do: "add", Is: "row"}}); err != errReader {
		t.Error(err)
	}
	if b, err := ann.Export("csv", ""); err != nil || !strings.HasPrefix(string(b), "Diet,Name,Seats\r\n") {
		t.Errorf("%s %v", b, err)
	}
	if _, err := ann.Export("svg", ""); err == nil {
		t.Error("a table as a drawing")
	}
}

func TestSharedCanvas(t *testing.T) {
	h := newHome(t)
	setProviders(t, h, 1, startRig(t, nil, h))
	ann, err := h.NewCanvas("Sketch", "Ann")
	if err != nil {
		t.Fatal(err)
	}
	id := ann.edit(t, Edit{Do: "add", Is: "shape", Fields: map[string]string{"kind": "rect", "x": "0", "y": "0", "w": "80", "h": "40"}})[0]
	bob := ann.invited(t, "Bob", RoleEditor)
	ann.edit(t, Edit{Do: "set", ID: id, Fields: map[string]string{"x": "10"}})
	bob.edit(t, Edit{Do: "set", ID: id, Fields: map[string]string{"text": "<b>hi</b>", "fill": "sky"}})
	bob.sync(t)
	ann.sync(t)
	f := ann.see(t).Parts[0].Fields
	if f["x"] != "10" || f["fill"] != "sky" {
		t.Error(f)
	}
	svg, err := ann.Export("svg", "")
	if err != nil || !strings.Contains(string(svg), "&lt;b&gt;hi") || strings.Contains(string(svg), "<b>") {
		t.Errorf("%s %v", svg, err)
	}
	if _, err := ann.Edit([]Edit{{Do: "set", ID: id, Fields: map[string]string{"fill": "url(x)"}}}); err == nil {
		t.Error("a colour that is not on the list")
	}
}

func openForm(t *testing.T, p *SharedPage, f map[string]string) (id, code string) {
	t.Helper()
	f["open"] = "yes"
	id = p.edit(t, Edit{Do: "add", Is: "form", Fields: f})[0]
	p.sync(t)
	code, err := p.FormCode(id)
	if err != nil {
		t.Fatal(err)
	}
	return id, code
}

func TestForms(t *testing.T) {
	ann, col, rigs := newTable(t, 2, "Name,Seats,Secret\nJo,2,x\n")
	form := map[string]string{"title": "Party", "cols": col["Name"] + "," + col["Seats"], "need": col["Name"]}
	bob := ann.invited(t, "Bob", RoleEditor)
	id, code := openForm(t, ann, form)
	fill := func(code string, cells map[string]string) error {
		_, err := FillForm(t.Context(), code, cells, noRelay)
		return err
	}
	f, err := ReadForm(code)
	if err != nil || f.Title != "Party" || len(f.Columns) != 2 || !f.Columns[0].Need || f.Columns[1].Type != "number" {
		t.Fatalf("%+v %v", f, err)
	}
	// SECURITY: the code holds no secret of the table, and only the owner can make it.
	raw, _ := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(code, formPrefix))
	pf, _ := ann.load()
	for _, s := range []Secret{*pf.Owner, pf.Door, pf.Me} {
		if x, _ := s.MarshalText(); bytes.Contains(raw, x) || bytes.Contains(raw, s[:]) {
			t.Error("the code holds a secret")
		}
	}
	bob.sync(t)
	if _, err := bob.FormCode(id); err != errOwner {
		t.Error(err)
	}

	for _, bad := range []map[string]string{{}, {col["Seats"]: "1"}, {col["Name"]: "A", col["Seats"]: "many"}, {col["Name"]: "A", col["Secret"]: "y"},
		{col["Name"]: strings.Repeat("a", 10_001)}} {
		if err := fill(code, bad); err == nil {
			t.Errorf("%v was sent", bad)
		}
	}
	if err := fill(code, map[string]string{col["Name"]: "=Eve <b>", col["Seats"]: "4"}); err != nil {
		t.Fatal(err)
	}
	// One provider is away now: the owner still gets the answer, once, although both have it.
	key := ann.h.DeviceKey()
	space := func(n int64) {
		rigs[0].p.mu.Lock()
		defer rigs[0].p.mu.Unlock()
		rigs[0].p.owners[key] = n
	}
	all := rigs[0].opt.Owners[0].MaxBytes
	space(0)
	if s, err := ann.Sync(t.Context(), noRelay); err != nil {
		t.Fatal(err, s)
	}
	space(all)
	want := []string{"Name==Eve <b> Seats=4", "Name=Jo Seats=2 Secret=x"}
	if got := ann.rows(t); !slices.Equal(got, want) {
		t.Fatalf("%q", got)
	}
	ann.sync(t)
	ann.sync(t)
	if got := ann.rows(t); !slices.Equal(got, want) {
		t.Fatalf("%q", got)
	}
	if v := ann.see(t); v.Forms[id] != 1 {
		t.Error(v.Forms)
	}
	for _, r := range rigs {
		for _, b := range r.p.inboxes {
			if len(b.Letters) != 0 {
				t.Error("an answer still waits")
			}
		}
	}
	bob.sync(t)
	if got := bob.rows(t); !slices.Equal(got, want) || bob.see(t).Forms != nil {
		t.Errorf("%q", got)
	}

	// Closing ends it at the providers, and opening it again gives the same code a new life.
	ann.edit(t, Edit{Do: "set", ID: id, Fields: map[string]string{"open": ""}})
	ann.sync(t)
	if err := fill(code, map[string]string{col["Name"]: "Late"}); err == nil || !strings.Contains(err.Error(), "any more") {
		t.Error(err)
	}
	if _, err := ann.FormCode(id); err == nil {
		t.Error("a closed form has a code")
	}
	ann.edit(t, Edit{Do: "set", ID: id, Fields: map[string]string{"open": "yes"}})
	ann.sync(t)
	if err := fill(code, map[string]string{col["Name"]: "Late"}); err != nil {
		t.Error(err)
	}
	if err := ann.Leave(t.Context(), noRelay, false); err != nil {
		t.Fatal(err)
	}
	if n := len(rigs[0].p.inboxes) + len(rigs[1].p.inboxes); n != 0 {
		t.Error(n, "inboxes are left")
	}
}

// SECURITY: what a stranger can put into an inbox never breaks a sync, and never becomes more than a row of the asked columns.
func TestHostileAnswers(t *testing.T) {
	ann, col, rigs := newTable(t, 1, "Name,Seats,Secret\nJo,2,x\n")
	form := map[string]string{"title": "A", "cols": col["Name"] + "," + col["Seats"]}
	_, code := openForm(t, ann, maps.Clone(form))
	_, other := openForm(t, ann, maps.Clone(form))
	a, err := readFormCode(code)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := readFormCode(other)
	if bytes.Equal(a.Key, b.Key) || a.Token == b.Token {
		t.Fatal("two forms share a key")
	}
	k, _ := newSecret()
	c := Connector{Key: k.Device()}.NewClient(rigs[0].peer)
	defer c.Close()
	send := func(code formCode, cells map[string]string) []byte {
		t.Helper()
		s, err := code.seal(cells)
		if err != nil {
			t.Fatal(err)
		}
		if len(s) < padTo {
			t.Error("the length of an answer shows")
		}
		if err := c.Answer(t.Context(), a.Token, s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	send(a, map[string]string{col["Secret"]: "y"})                                                        // a column that is not asked for
	send(a, map[string]string{col["Name"]: "Ok", col["Secret"]: "y", "title": "z", col["Seats"]: "many"}) // one good cell
	send(b, map[string]string{col["Name"]: "Moved"})                                                      // sealed for the other form
	s := send(a, map[string]string{col["Name"]: "Twice"})
	if err := c.Answer(t.Context(), a.Token, s); err != nil {
		t.Error(err)
	}
	if err := c.Answer(t.Context(), a.Token, []byte("noise")); err != nil {
		t.Error(err)
	}
	r, err := ann.Sync(t.Context(), noRelay)
	if err != nil || len(r.Problems) != 1 || !strings.Contains(r.Problems[0], ": 3 answers") {
		t.Errorf("%+v %v", r, err)
	}
	want := []string{"Name=Jo Seats=2 Secret=x", "Name=Ok", "Name=Twice"}
	if got := ann.rows(t); !slices.Equal(got, want) {
		t.Fatalf("%q", got)
	}
	ann.sync(t) // they are gone from the provider, so there is no problem now
	// The same answer after its row was removed does not come back.
	v := ann.see(t)
	for _, x := range v.Parts {
		if x.Is == "row" && x.Fields[col["Name"]] == "Twice" {
			ann.edit(t, Edit{Do: "remove", ID: x.ID})
		}
	}
	if err := c.Answer(t.Context(), a.Token, s); err != nil {
		t.Error(err)
	}
	ann.sync(t)
	if got := ann.rows(t); !slices.Equal(got, want[:2]) {
		t.Errorf("%q", got)
	}

	for _, bad := range []string{"", formPrefix, formPrefix + "e30", invitePrefix + "e30", code[:len(code)-8]} {
		if _, err := ReadForm(bad); err == nil {
			t.Errorf("%.20q was accepted", bad)
		}
	}
	for _, change := range []func(*formCode){
		func(c *formCode) { c.Token = "../../x" }, func(c *formCode) { c.Peers = nil }, func(c *formCode) { c.Page = "x" },
		func(c *formCode) { c.Form.Columns = nil }, func(c *formCode) { c.Form.Title = "a\nb" },
	} {
		x := a
		change(&x)
		raw, _ := json.Marshal(x)
		if _, err := ReadForm(formPrefix + base64.RawURLEncoding.EncodeToString(raw)); err == nil {
			t.Errorf("%+v was accepted", x.Form)
		}
	}
	a.Key = a.Key[1:]
	if _, err := a.seal(nil); err == nil {
		t.Error("a cut key was accepted")
	}
}

func TestInboxRules(t *testing.T) {
	owner, second := newHome(t), newHome(t)
	now := time.Now()
	r := startRig(t, func(o *ProviderOptions) {
		o.Owners[0].MaxBytes = 5 * maxAnswer
		o.Now = func() time.Time { return now }
	}, owner, second)
	ctx := t.Context()
	client := func(c Connector) *Client {
		cl := c.NewClient(r.peer)
		t.Cleanup(cl.Close)
		return cl
	}
	k, _ := newSecret()
	a, b, x := client(owner.Connector(nil)), client(second.Connector(nil)), client(Connector{Key: k.Device()})
	token, wrong := strings.Repeat("ab", 32), strings.Repeat("cd", 32)
	want := func(err error, c string) {
		t.Helper()
		if code(err) != c {
			t.Errorf("got %v, want %q", err, c)
		}
	}
	open := func(c *Client, token string) error { _, err := c.Inbox(ctx, token); return err }
	want(open(x, token), "not_an_owner")
	want(a.AllowGuest(ctx, (&pageFile{Door: k}).doorKey(), 1000), "")
	want(open(x, token), "not_an_owner") // a guest makes no inbox
	want(a.RemoveGuest(ctx, (&pageFile{Door: k}).doorKey()), "")
	want(x.Answer(ctx, token, []byte("x")), "no_inbox")
	want(open(a, token), "")
	want(open(a, "XY"), "bad_request")
	want(open(a, strings.ToUpper(token)), "bad_request")
	want(open(b, token), "key_in_use")
	want(b.Taken(ctx, token, nil), "no_inbox")
	want(b.DropInbox(ctx, token), "no_inbox")
	want(x.Answer(ctx, wrong, []byte("x")), "no_inbox")
	want(x.Answer(ctx, token, nil), "too_big")
	want(x.Answer(ctx, token, make([]byte, maxAnswer+1)), "too_big")

	// SECURITY: nobody but the owner sees that an answer is there (CWE-639).
	first := bytes.Repeat([]byte("a"), maxAnswer)
	want(x.Answer(ctx, token, first), "")
	cid := sharestore.CIDOf(sharestore.CodecRaw, first)
	for _, c := range []*Client{b, x} {
		if ok, err := c.Have(ctx, []sharestore.CID{cid}); err != nil || ok[0] {
			t.Error("a stranger sees an answer", err)
		}
	}
	if got, err := a.Get(ctx, cid); err != nil || !bytes.Equal(got, first) {
		t.Error(err)
	}
	// The answers count against the owner's space.
	for i := range 4 {
		want(x.Answer(ctx, token, bytes.Repeat([]byte{byte('b' + i)}, maxAnswer)), "")
	}
	want(x.Answer(ctx, token, []byte("more")), "inbox_full")
	want(a.Put(ctx, sharestore.CIDOf(sharestore.CodecRaw, []byte("mine")), []byte("mine")), "owner_full")
	if st, err := a.Status(ctx); err != nil || st.Used != 5*maxAnswer {
		t.Errorf("%+v %v", st, err)
	}
	want(a.Taken(ctx, token, []sharestore.CID{cid}), "")
	if ok, err := a.Have(ctx, []sharestore.CID{cid}); err != nil || ok[0] {
		t.Error("a taken answer is still there", err)
	}

	// A restart keeps them; a price or an owner who left the list ends the inbox.
	again := func(mod func(*ProviderOptions)) *Provider {
		o := r.opt
		o.Owners = slices.Clone(o.Owners)
		mod(&o)
		p, err := NewProvider(o)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	if p := again(func(*ProviderOptions) {}); len(p.inboxes[token].Letters) != 4 || p.used(owner.DeviceKey()) != 4*maxAnswer {
		t.Error("answers are lost after a restart")
	}
	if p := again(func(o *ProviderOptions) { o.Owners = o.Owners[1:] }); func() string { _, c := p.bookAnswer(token); return c }() != "no_inbox" {
		t.Error("the inbox of nobody takes answers")
	}
	if p := again(func(o *ProviderOptions) { o.Prices.GiBDay = 5 }); func() string { _, c := p.bookAnswer(token); return c }() != "no_inbox" {
		t.Error("answers are free where the owner pays")
	}

	want(a.Taken(ctx, token, []sharestore.CID{sharestore.CIDOf(sharestore.CodecRaw, bytes.Repeat([]byte("b"), maxAnswer))}), "")
	// Caps: answers in a minute, inboxes for each owner, answers in one inbox.
	for r.p.inboxes[token].recent < answerRate {
		_ = x.Answer(ctx, token, []byte("again"))
	}
	want(x.Answer(ctx, token, []byte("again")), "too_many_answers")
	now = now.Add(time.Minute)
	want(x.Answer(ctx, token, []byte("again")), "")
	r.p.inboxes[token].Letters = append(r.p.inboxes[token].Letters, make([]letter, maxAnswers)...)
	want(x.Answer(ctx, token, []byte("one more")), "inbox_full")
	for i := range maxInboxes - 1 {
		want(open(a, strings.Repeat("0", 62)+string("0123456789abcdef"[i/16])+string("0123456789abcdef"[i%16])), "")
	}
	want(open(a, wrong), "too_many_inboxes")
	want(a.DropInbox(ctx, token), "")
	want(a.DropInbox(ctx, token), "no_inbox")
	want(open(b, wrong), "")
	if err := os.WriteFile(r.p.inboxFile(wrong), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if p := again(func(*ProviderOptions) {}); p.inboxes[wrong] != nil {
		t.Error("a damaged inbox was loaded")
	}
}
