package peerhost

// forms.go -- the forms of a shared table (row DSV-31): people who are not members send a row, and only the owner can read it
// before it is in the table. Feature page docs/features/shared-tables.md.
//
// Purpose: an open form has an inbox (inbox.go) at every provider of the table. Its code can be given to anybody. Who fills it in
// needs no account and no key of their own that lasts; the answer is sealed for the owner and waits at the providers until the
// owner's computer syncs, puts it into the table as a row and empties the inbox.
//
// Inputs / trust boundaries: a form code comes from another person. An answer comes from ANYBODY who has the code: UNTRUSTED until
// its seal is open, and as text always. Outputs: requests to the providers that the code or the table names.
//
// Security controls:
//   - CWE-311 / NIST SC-8, SC-12, SC-13: answers are sealed with HPKE (RFC 9180) of the Go standard library: ML-KEM-768 with
//     X25519, HKDF-SHA256, AES-256-GCM. The private key is derived from the page secret, which only the owner has, so neither a
//     provider, nor another member, nor another person with the code can read an answer.
//   - CWE-345: table and form are bound into the seal, so an answer cannot be moved to another form.
//   - CWE-294: an answer becomes a row named after its hash, once, also when it arrives again after the row was removed.
//   - CWE-359: the sender uses a new key for each answer, so the providers cannot link two answers by a key; they still see the
//     network address. The length is rounded up to 1 KiB.
//   - CWE-770: caps in inbox.go; the owner's computer stops taking answers when the table is nearly full.
//   - Known limit, on the feature page: the code does not prove who sends, so an answer is only what somebody claims.
//
// Dependencies: Go standard library (crypto/hpke), shareddoc, sharestore.

import (
	"bytes"
	"context"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/reach"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/shareddoc"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharestore"
)

const (
	formPrefix = "nexus-form1."
	maxCode    = 64 << 10 // characters of a form code
	padTo      = 1 << 10
	roomyRows  = shareddoc.MaxItems * 9 / 10 // no answers are taken into a table with more parts, so its members can go on
	roomyBytes = shareddoc.MaxDoc / 2
)

// formCode is what a person needs to fill in a form. It holds nothing that opens the table or an answer.
type formCode struct {
	Page   string         `json:"p"`
	ID     string         `json:"i"`
	Key    []byte         `json:"k"` // the public key that answers are sealed for
	Token  string         `json:"t"` // the name of the inbox
	Peers  []string       `json:"n"`
	Relays []string       `json:"r,omitempty"`
	Form   shareddoc.Form `json:"f"`
}

func formInfo(page, id string) []byte { return []byte("NEXUS-FORM-v1\x00" + page + "\x00" + id) }

// formKeys derives the private key and the name of the inbox of a form from the owner's secret of the page.
func (f *pageFile) formKeys(id string) (hpke.PrivateKey, string, error) {
	k, err := hpke.MLKEM768X25519().DeriveKeyPair(f.Owner.derive(nil, "form-key/"+id))
	return k, hex.EncodeToString(f.Owner.derive(nil, "form-inbox/"+id)), err
}

// FormCode returns the code of an open form. The form works when a provider has its inbox, so it comes after a Sync.
func (p *SharedPage) FormCode(id string) (string, error) {
	f, err := p.load()
	if err != nil {
		return "", err
	}
	if f.Owner == nil {
		return "", errOwner
	}
	d, err := p.doc()
	if err != nil {
		return "", err
	}
	form, open, ok := shareddoc.FormOf(d.Parts(f.List.Kind), id)
	if _, ready := f.Forms[id]; !ok || !open || !ready {
		return "", errors.New("there is no such open form; open it and sync the table first")
	}
	if !form.Valid() {
		return "", errors.New("a form needs at least one column")
	}
	k, token, err := f.formKeys(id)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(formCode{f.ID, id, k.PublicKey().Bytes(), token, f.List.Peers, f.List.Relays, form})
	if err != nil {
		return "", err
	}
	code := formPrefix + base64.RawURLEncoding.EncodeToString(b)
	if len(code) > maxCode {
		return "", errors.New("the form is too long for a code; ask for fewer columns or shorten the lists of choices")
	}
	return code, nil
}

func readFormCode(code string) (c formCode, err error) {
	bad := errors.New("this is not a valid form code; check that all of it was copied")
	rest, ok := strings.CutPrefix(strings.TrimSpace(code), formPrefix)
	if !ok || len(rest) > maxCode {
		return c, bad
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(rest)
	if err != nil || strictJSON(raw, &c) != nil || checkPlaces(c.Peers, c.Relays) != nil || len(c.Peers) == 0 || !tokenOK(c.Token) || !c.Form.Valid() {
		return c, bad
	}
	if _, err := ParseSiteID(c.Page); err != nil {
		return c, bad
	}
	return c, nil
}

// ReadForm shows what a form code asks for. Nothing is sent.
func ReadForm(code string) (shareddoc.Form, error) {
	c, err := readFormCode(code)
	return c.Form, err
}

// FillForm sends one answer and returns how many providers have it; the owner needs one of them.
//
// SECURITY: as with an invite code, this computer connects to the providers and relays that the code names (CWE-918 accepted: the
// person decides whose code to use; the other side must prove its key and gets sealed data only).
func FillForm(ctx context.Context, code string, cells map[string]string, reachBy func([]string) (*reach.Dialer, error)) (int, error) {
	c, err := readFormCode(code)
	if err != nil {
		return 0, err
	}
	if err := c.Form.Check(cells); err != nil {
		return 0, err
	}
	sealed, err := c.seal(cells)
	if err != nil {
		return 0, err
	}
	once, err := newSecret() // SECURITY: a key for this answer only
	if err != nil {
		return 0, err
	}
	peers, err := parsePeers(c.Peers)
	if err != nil {
		return 0, err
	}
	var d *reach.Dialer
	if len(c.Relays) > 0 {
		if d, err = reachBy(c.Relays); err != nil {
			return 0, err
		}
	}
	n := 0
	for _, q := range peers {
		cl := Connector{once.Device(), d}.NewClient(q)
		if e := cl.Answer(ctx, c.Token, sealed); e == nil {
			n++
		} else {
			err = e
		}
		cl.Close()
	}
	var no *RefusedError
	switch {
	case n > 0:
		return n, nil
	case errors.As(err, &no) && no.Code == "no_inbox":
		return 0, errors.New("this form does not take answers any more")
	case errors.As(err, &no) && no.Code == "inbox_full":
		return 0, errors.New("too many answers wait for the owner of this form; try again later")
	}
	return 0, errors.New("the answer was not sent, try again: " + err.Error())
}

func (c formCode) seal(cells map[string]string) ([]byte, error) {
	k, err := hpke.MLKEM768X25519().NewPublicKey(c.Key)
	if err != nil {
		return nil, errors.New("this is not a valid form code; check that all of it was copied")
	}
	plain, err := json.Marshal(cells)
	if err != nil {
		return nil, err
	}
	plain = append(plain, bytes.Repeat([]byte(" "), padTo-1-(len(plain)+padTo-1)%padTo)...)
	b, err := hpke.Seal(k, hpke.HKDFSHA256(), hpke.AES256GCM(), formInfo(c.Page, c.ID), plain)
	if err == nil && len(b) > maxAnswer {
		err = errors.New("the answer is too long; a form takes about 60,000 characters")
	}
	return b, err
}

// taken are the answers that one provider may forget once the table is stored.
type taken struct {
	c     *Client
	token string
	cids  []sharestore.CID
}

// collect makes the inboxes of the open forms, removes those of the others and puts new answers into the table. Only for the
// owner; s.owner and up belong together. What it returns must be forgotten by the providers only after the table is stored.
func (p *SharedPage) collect(ctx context.Context, f *pageFile, s sessions, up []Report) (done []taken, problems []string, err error) {
	if f.Owner == nil || f.List.Kind != shareddoc.KindTable {
		return nil, nil, nil
	}
	d, err := p.doc()
	if err != nil {
		return nil, nil, err
	}
	parts, forms := d.Parts(shareddoc.KindTable), map[string]shareddoc.Form{}
	for _, x := range parts {
		if form, open, ok := shareddoc.FormOf(parts, x.ID); ok && open && len(forms) < maxInboxes {
			forms[x.ID] = form
		}
	}
	for id := range f.Forms {
		if _, open := forms[id]; open {
			continue
		}
		_, token, err := f.formKeys(id)
		if err != nil {
			return nil, nil, err
		}
		gone := true
		for i, c := range s.owner {
			err := c.DropInbox(ctx, token)
			gone = gone && up[i].OK && (err == nil || code404(err))
		}
		if gone {
			delete(f.Forms, id)
		}
	}
	type answer struct {
		form string
		row  shareddoc.Record
	}
	fresh, lost := map[string]answer{}, map[string]int{}
	var names []string // of fresh, in the order in which a provider got them
	for id, form := range forms {
		key, token, err := f.formKeys(id)
		if err != nil {
			return nil, nil, err
		}
		for i, c := range s.owner {
			if !up[i].OK {
				continue
			}
			cids, err := c.Inbox(ctx, token)
			if err != nil {
				problems = append(problems, "form \""+form.Title+"\": "+err.Error())
				continue
			}
			if f.Forms == nil {
				f.Forms = map[string]int64{}
			}
			f.Forms[id] += 0 // now somebody can send to it
			t := taken{c, token, nil}
			for _, cid := range cids {
				h := sha256.Sum256([]byte(id + cid.String()))
				name := hex.EncodeToString(h[:16])
				if _, twice := fresh[name]; d.Items[name] == nil && !twice {
					b, err := c.Get(ctx, cid)
					if err != nil {
						break // it stays there for the next time
					}
					row, ok := openAnswer(key, f.ID, id, form, b)
					if !ok {
						lost[id]++
					} else {
						fresh[name], names = answer{id, row}, append(names, name)
					}
				}
				t.cids = append(t.cids, cid)
			}
			done = append(done, t)
		}
	}
	for id, n := range lost {
		problems = append(problems, "form \""+forms[id].Title+"\": "+strconv.Itoa(n)+" answers could not be read and were left out")
	}
	if len(fresh) == 0 {
		return done, problems, nil
	}
	added := map[string]int64{}
	_, err = p.change(func(d *shareddoc.Doc) error {
		text, err := d.Encode()
		if err != nil {
			return err
		}
		if len(d.Blocks())+len(fresh) > roomyRows || len(text) > roomyBytes {
			return errors.New("the table is nearly full, so answers wait at the providers; close the form or remove rows")
		}
		for _, n := range names {
			ok, err := d.AddNamed(shareddoc.KindTable, f.Device, p.h.now(), n, fresh[n].row)
			if err != nil {
				return err
			}
			if ok {
				added[fresh[n].form]++
			}
		}
		return nil
	})
	if err != nil { // the sync goes on; nothing is forgotten by a provider
		return nil, append(problems, err.Error()), nil
	}
	for id, n := range added {
		f.Forms[id] += n
	}
	return done, problems, nil
}

func openAnswer(key hpke.PrivateKey, page, id string, form shareddoc.Form, sealed []byte) (r shareddoc.Record, ok bool) {
	plain, err := hpke.Open(key, hpke.HKDFSHA256(), hpke.AES256GCM(), formInfo(page, id), sealed)
	var cells map[string]string
	if err != nil || strictJSON(plain, &cells) != nil {
		return r, false
	}
	return form.Row(cells)
}
