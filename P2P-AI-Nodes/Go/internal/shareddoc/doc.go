// Package shareddoc is a document that several people change at the same time, also offline (row DSV-30 of
// docs/roadmap/DECENTRALIZED-SERVICES-PLAN.md; feature page docs/features/shared-pages.md).
//
// Purpose: a document is a set of ITEMS in an order. For a page an item is a paragraph, a heading or a task (page.go); tables
// and canvases can use the same core. Two copies are joined by Merge. Whatever the order and however often copies are joined,
// everybody ends with the same document, and no server decides.
//
// Rules a person notices:
//   - Two people change the same item without having seen each other's change: both versions stay, until somebody picks one.
//   - One person removes an item while another changes it: the changed item stays.
//   - Two people move the same item: the later move counts.
//
// How: every change has a number from a clock that only grows, and the name of the device. A copy remembers the highest number it
// has seen from each device (Seen). An item version that a copy lacks although it has seen its number was replaced or
// removed there (an observed-remove set), so no list of removed versions is needed. A removed item leaves only its name and its
// place, never its text: without the place, copies could disagree about where an item belongs that somebody else kept.
//
// Inputs / trust boundaries: Parse reads the copy of another member: UNTRUSTED. It is encrypted and signed on its way
// (peerhost/pages.go). Outputs: the joined document. Nothing is logged.
//
// Security controls: CWE-20 / CWE-1284 one accepted spelling, closed fields, checked ids; CWE-400 / CWE-770 caps on items,
// versions, devices and sizes; CWE-345 a number too far in the future is refused, so a wrong clock cannot win for ever.
//
// Dependencies: Go standard library.
package shareddoc

import (
	"bytes"
	"cmp"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	format      = "nexus-shared-doc-v1"
	MaxItems    = 10_000
	MaxData     = 64 << 10 // bytes of one version of one item
	MaxDoc      = 12 << 20 // bytes of a whole encoded document
	maxVersions = 16
	maxDevices  = 1024
	maxNames    = 4 * MaxItems // items and removed items
	merged      = 4            // copies that were joined may pass these limits by this factor
	maxPos      = 512
	maxAhead    = 10 * time.Minute
	clockBits   = 10 // changes within one millisecond
)

var (
	idRe  = regexp.MustCompile(`^[a-z0-9]{1,32}$`)
	posRe = regexp.MustCompile(`^[0-9A-Za-z]*[1-9A-Za-z]$`)
)

// Version is one text of an item, written by device By as its change number At.
type Version struct {
	At   int64           `json:"t"`
	By   string          `json:"b"`
	Data json.RawMessage `json:"d"` // a JSON object, keys sorted
}

func (v Version) after(o Version) bool { return later(v.At, v.By, o.At, o.By) }

func later(at int64, by string, at2 int64, by2 string) bool {
	return at > at2 || (at == at2 && by > by2)
}

// Item is one part of the document. More than one version means that people disagree; the newest is first. An item without a
// version was removed; Get and Order leave it out.
type Item struct {
	Pos      string    `json:"p"`
	PosAt    int64     `json:"pt"`
	PosBy    string    `json:"pb"`
	Versions []Version `json:"v,omitempty"`
}

// Doc is one copy of a document. It is not safe for use by several goroutines at once.
type Doc struct {
	Format string           `json:"format"`
	Seen   map[string]int64 `json:"seen"`
	Items  map[string]*Item `json:"items"`
}

// New returns an empty document.
func New() *Doc { return &Doc{format, map[string]int64{}, map[string]*Item{}} }

// Get returns an item, or nil when there is none or it was removed.
func (d *Doc) Get(id string) *Item {
	if it := d.Items[id]; it != nil && len(it.Versions) > 0 {
		return it
	}
	return nil
}

// room says whether n more items fit.
func (d *Doc) room(n int) error {
	if len(d.Items)+n > maxNames || len(d.Order())+n > MaxItems {
		return errors.New("the document is full (10,000 parts); make a copy of it")
	}
	return nil
}

// NewID returns a random name for an item or a device.
func NewID() string { return strings.ToLower(rand.Text()[:20]) }

// tick returns the next change number of device by.
func (d *Doc) tick(by string, now time.Time) int64 {
	n := now.UnixMilli() << clockBits
	for _, t := range d.Seen { // later than all that this copy has seen, so a change always follows what it answers
		n = max(n, t+1)
	}
	d.Seen[by] = n
	return n
}

// normal gives data its one spelling: a JSON object with sorted keys and no spaces.
func normal(data []byte) (json.RawMessage, error) {
	if len(data) > MaxData {
		return nil, errors.New("this part of the page is too long")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var m map[string]any
	if dec.Decode(&m) != nil || m == nil {
		return nil, errors.New("bad_item")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("bad_item")
	}
	out, err := json.Marshal(m)
	if err != nil || len(out) > MaxData {
		return nil, errors.New("this part of the page is too long")
	}
	return out, nil
}

func (d *Doc) device(by string) error {
	if !idRe.MatchString(by) {
		return errors.New("bad_device")
	}
	if _, ok := d.Seen[by]; !ok && len(d.Seen) >= maxDevices {
		return errors.New("too many devices have changed this document; make a copy of it")
	}
	return nil
}

// Add puts a new item with a new name right behind the item after ("" = at the top) and returns its name.
func (d *Doc) Add(by string, now time.Time, after string, data []byte) (string, error) {
	ids, err := d.AddAll(by, now, after, [][]byte{data})
	if err != nil {
		return "", err
	}
	return ids[0], nil
}

// AddAll puts new items one after the other behind the item after, all or none.
func (d *Doc) AddAll(by string, now time.Time, after string, data [][]byte) ([]string, error) {
	a, b, err := d.gap(after, "")
	if err == nil {
		err = d.device(by)
	}
	if err == nil {
		err = d.room(len(data))
	}
	if err != nil {
		return nil, err
	}
	items := make([]*Item, len(data))
	for i, x := range data {
		if x, err = normal(x); err != nil {
			return nil, err
		}
		if a, err = place(a, b); err != nil {
			return nil, err
		}
		items[i] = &Item{Pos: a, PosBy: by, Versions: []Version{{By: by, Data: x}}}
	}
	ids := make([]string, len(data))
	for i, it := range items {
		ids[i] = NewID()
		it.PosAt = d.tick(by, now)
		it.Versions[0].At = it.PosAt
		d.Items[ids[i]] = it
	}
	return ids, nil
}

// Set writes a new version of an item. over is what the writer had on the screen (Rev). Versions that arrived since then stay
// beside the new one, so nobody's text is lost without a person having seen it.
func (d *Doc) Set(by string, now time.Time, id, over string, data []byte) error {
	b, err := normal(data)
	if err == nil {
		err = d.device(by)
	}
	if err != nil {
		return err
	}
	// An item that somebody else removed while it was being changed here comes back at its place: the change wins.
	it := d.Items[id]
	seen := strings.Split(over, ",")
	if d.Get(id) == nil {
		if err := d.room(1); err != nil {
			return err
		}
	}
	t := d.tick(by, now)
	if it == nil { // an item with a fixed name, such as the title of a page
		if !idRe.MatchString(id) {
			return errors.New("there is no such part")
		}
		it = &Item{Pos: between("", ""), PosAt: t, PosBy: by}
		d.Items[id] = it
	}
	kept := slices.DeleteFunc(slices.Clone(it.Versions), func(v Version) bool { return slices.Contains(seen, v.mark()) })
	if len(kept) >= maxVersions {
		kept = kept[:maxVersions-1]
	}
	it.Versions = append([]Version{{t, by, b}}, kept...)
	return nil
}

func (v Version) mark() string {
	h := sha256.Sum256(append([]byte(v.By+"\x00"), v.Data...))
	return NumText(v.At) + "." + string(digits[h[0]%62]) + string(digits[h[1]%62])
}

// Rev names the versions of an item that a reader sees now, for the next Set.
func (i *Item) Rev() string {
	out := make([]string, len(i.Versions))
	for j, v := range i.Versions {
		out[j] = v.mark()
	}
	return strings.Join(out, ",")
}

// Move puts an item right behind after ("" = at the top).
func (d *Doc) Move(by string, now time.Time, id, after string) error {
	it := d.Get(id)
	if it == nil || id == after {
		return errors.New("there is no such part")
	}
	a, b, err := d.gap(after, id)
	if err == nil {
		err = d.device(by)
	}
	if err != nil {
		return err
	}
	pos, err := place(a, b)
	if err != nil {
		return err
	}
	it.Pos, it.PosAt, it.PosBy = pos, d.tick(by, now), by
	return nil
}

// Remove takes an item out, when it still is what the person saw (over). A change that arrived since then keeps it.
func (d *Doc) Remove(id, over string) error {
	it := d.Items[id]
	if it == nil {
		return nil
	}
	seen := strings.Split(over, ",")
	it.Versions = slices.DeleteFunc(it.Versions, func(v Version) bool { return slices.Contains(seen, v.mark()) })
	return nil
}

// Merge joins the copy o into d. o is not changed.
func (d *Doc) Merge(o *Doc) {
	// keep says whether version v of one copy survives beside the other copy: it is there too, or the other never saw it.
	keep := func(v Version, other *Doc, id string) bool {
		if it := other.Items[id]; it != nil {
			if slices.ContainsFunc(it.Versions, func(w Version) bool { return w.At == v.At && w.By == v.By }) {
				return true
			}
		}
		return v.At > other.Seen[v.By]
	}
	ids := maps.Clone(d.Items)
	maps.Copy(ids, o.Items)
	for id := range ids {
		var vs []Version
		a, b := d.Items[id], o.Items[id]
		if a != nil {
			for _, v := range a.Versions {
				if keep(v, o, id) {
					vs = append(vs, v)
				}
			}
		}
		if b != nil {
			for _, v := range b.Versions {
				if i := slices.IndexFunc(vs, func(w Version) bool { return w.At == v.At && w.By == v.By }); i >= 0 {
					// The same number twice with other text happens only when a device was copied. Every computer takes the same one.
					if bytes.Compare(v.Data, vs[i].Data) > 0 {
						vs[i] = v
					}
				} else if keep(v, d, id) {
					vs = append(vs, v)
				}
			}
		}
		slices.SortFunc(vs, func(x, y Version) int { return cmp.Or(cmp.Compare(y.At, x.At), cmp.Compare(y.By, x.By)) })
		vs = vs[:min(len(vs), maxVersions)] // the oldest go; every copy drops the same ones
		n := a
		if a == nil || (b != nil && cmp.Or(cmp.Compare(b.PosAt, a.PosAt), cmp.Compare(b.PosBy, a.PosBy), cmp.Compare(b.Pos, a.Pos)) > 0) {
			n = b // the later move counts
		}
		n = &Item{n.Pos, n.PosAt, n.PosBy, vs}
		d.Items[id] = n
	}
	for by, t := range o.Seen {
		d.Seen[by] = max(d.Seen[by], t)
	}
}

// Order returns the names of all items from the first to the last.
func (d *Doc) Order() []string {
	ids := make([]string, 0, len(d.Items))
	for id := range d.Items {
		if d.Get(id) != nil {
			ids = append(ids, id)
		}
	}
	slices.SortFunc(ids, func(a, b string) int {
		return cmp.Or(strings.Compare(d.Items[a].Pos, d.Items[b].Pos), strings.Compare(a, b))
	})
	return ids
}

// gap returns the places of the item after and of the one that follows it; "" is the start or the end. skip is the item that is
// being moved. The title of a page is not one of the parts between which a person puts something.
func (d *Doc) gap(after, skip string) (a, b string, err error) {
	order := slices.DeleteFunc(d.Order(), func(id string) bool { return id == skip || id == TitleID })
	i := 0
	if after != "" {
		if i = slices.Index(order, after) + 1; i == 0 {
			return "", "", errors.New("there is no such part")
		}
	}
	if i > 0 {
		a = d.Items[order[i-1]].Pos
	}
	if i < len(order) {
		b = d.Items[order[i]].Pos
	}
	return a, b, nil
}

func place(a, b string) (string, error) {
	p := between(a, b)
	if len(p) > maxPos {
		return "", errors.New("too many parts were put at one place; put this one somewhere else")
	}
	return p, nil
}

// Encode returns the one spelling of the document. Two copies with the same content have the same bytes.
func (d *Doc) Encode() ([]byte, error) {
	b, err := json.Marshal(d)
	if err != nil || len(b) > MaxDoc {
		return nil, errors.New("the document is too big (12 MiB)")
	}
	return b, nil
}

// Parse reads the copy of another device. now is this computer's time.
//
// SECURITY: everything is checked, because one wrong record would spread to every member (CWE-20, CWE-400).
func Parse(b []byte, now time.Time) (*Doc, error) {
	bad := errors.New("bad_document")
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	d := New()
	if len(b) > MaxDoc || dec.Decode(d) != nil || d.Format != format || len(d.Items) > merged*maxNames || len(d.Seen) > merged*maxDevices {
		return nil, bad
	}
	limit := now.Add(maxAhead).UnixMilli() << clockBits
	for by, t := range d.Seen {
		if !idRe.MatchString(by) || t < 1 {
			return nil, bad
		}
		if t > limit {
			return nil, errors.New("the clock of another member's computer is wrong")
		}
	}
	// A number above Seen would be a change that its own copy does not know.
	known := func(t int64, by string) bool {
		return idRe.MatchString(by) && t >= 1 && t <= limit && t <= d.Seen[by]
	}
	for id, it := range d.Items {
		if it == nil || !idRe.MatchString(id) || len(it.Pos) > maxPos || !posRe.MatchString(it.Pos) || !known(it.PosAt, it.PosBy) ||
			len(it.Versions) > maxVersions {
			return nil, bad
		}
		for i, v := range it.Versions {
			n, err := normal(v.Data)
			if err != nil || !bytes.Equal(n, v.Data) || !known(v.At, v.By) || (i > 0 && !it.Versions[i-1].after(v)) {
				return nil, bad
			}
		}
	}
	// SECURITY: only the spelling that Encode makes, so doubled keys cannot mean two things (CWE-436).
	if again, err := d.Encode(); err != nil || !bytes.Equal(again, b) {
		return nil, bad
	}
	return d, nil
}
