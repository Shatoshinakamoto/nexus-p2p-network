package shareddoc

// record.go -- items that have named fields: the rows, columns, views and forms of a table (table.go), the shapes and comments
// of a canvas (canvas.go). Rows DSV-31 and DSV-32.
//
// Purpose: two people may change different fields of one item at the same time, and both changes stay. Each field remembers which
// change wrote it. When two people change the SAME field at the same time, the later change counts; unlike the text of a page,
// a cell or a position is not shown twice.
//
// Inputs / trust boundaries: Fields come from the person. A stored record comes from any member and is UNTRUSTED: RecordOf
// leaves out every field that the kind of document does not know or whose value does not check.
//
// Security controls: CWE-20 / CWE-1284 closed kinds and fields with a check for each value; CWE-345 a field cannot claim a later
// change number than the version that carries it, so nobody can pin a value for ever.
//
// Dependencies: Go standard library.

import (
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// Kinds of a document.
const (
	KindPage   = "page"
	KindTable  = "table"
	KindCanvas = "canvas"
)

// DocKinds lists them.
var DocKinds = []string{KindPage, KindTable, KindCanvas}

// Record is an item with fields. All values are texts; the check of a field says which.
type Record struct {
	Is     string            `json:"is"`
	Fields map[string]string `json:"fields"`
}

// cell is one field as it is stored. Without T it was written by the change that wrote the version it is in.
type cell struct {
	V string `json:"v"`
	T int64  `json:"t,omitempty"`
	B string `json:"b,omitempty"`
}

type stored struct {
	Is string          `json:"is"`
	F  map[string]cell `json:"f"`
}

type check func(string) bool

// known says which records and fields a kind of document has. The field "*" stands for the name of any item (cells of a row).
var known = map[string]map[string]map[string]check{KindTable: tableFields, KindCanvas: canvasFields}

func fieldCheck(kind, is, field string) check {
	fs := known[kind][is]
	if c := fs[field]; c != nil {
		return c
	}
	if idRe.MatchString(field) {
		return fs["*"]
	}
	return nil
}

func oneOf(words ...string) check { return func(s string) bool { return slices.Contains(words, s) } }

func textOK(max int) check {
	return func(s string) bool { return len(s) <= 4*max && utf8.ValidString(s) && utf8.RuneCountInString(s) <= max }
}

func line(max int) check {
	t := textOK(max)
	return func(s string) bool { return t(s) && !strings.ContainsAny(s, "\r\n\t") }
}

func matches(re string) check { return regexp.MustCompile(re).MatchString }

func ids(max int) check {
	return func(s string) bool {
		if s == "" {
			return true
		}
		l := strings.Split(s, ",")
		return len(l) <= max && !slices.ContainsFunc(l, func(x string) bool { return !idRe.MatchString(x) })
	}
}

// join makes one record of all versions of an item: for every field the value of the latest change.
func join(it *Item) stored {
	out := stored{F: map[string]cell{}}
	for i, v := range it.Versions {
		var s stored
		_ = json.Unmarshal(v.Data, &s) // what cannot be read has no fields
		if i == 0 {
			out.Is = s.Is
		}
		if s.Is != out.Is {
			continue
		}
		for k, c := range s.F {
			if c.T < 1 || c.T > v.At || !idRe.MatchString(c.B) { // SECURITY: never later than the change that carries it
				c.T, c.B = v.At, v.By
			}
			if o, ok := out.F[k]; !ok || later(c.T, c.B, o.T, o.B) || (c.T == o.T && c.B == o.B && c.V > o.V) {
				out.F[k] = c
			}
		}
	}
	return out
}

// RecordOf reads an item of a document of this kind. ok is false for an item that this kind does not have.
func RecordOf(kind string, it *Item) (r Record, ok bool) {
	s := join(it)
	if known[kind][s.Is] == nil {
		return r, false
	}
	r = Record{s.Is, map[string]string{}}
	for k, c := range s.F {
		if f := fieldCheck(kind, s.Is, k); f != nil && f(c.V) && c.V != "" {
			r.Fields[k] = c.V
		}
	}
	return r, true
}

func (r Record) check(kind string) error {
	if known[kind][r.Is] == nil {
		return errors.New("a " + kind + " has no part of this kind")
	}
	for k, v := range r.Fields {
		if f := fieldCheck(kind, r.Is, k); f == nil || (v != "" && !f(v)) {
			return errors.New("the value of " + clip(k, 32) + " is not allowed")
		}
	}
	return nil
}

func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

// Data checks a new record that a person wrote and returns it as item data.
func (r Record) Data(kind string) ([]byte, error) {
	if err := r.check(kind); err != nil {
		return nil, err
	}
	s := stored{r.Is, map[string]cell{}}
	for k, v := range r.Fields {
		if v != "" {
			s.F[k] = cell{V: v}
		}
	}
	return json.Marshal(s)
}

// SetFields changes some fields of a record and leaves the others as they are; "" empties a field.
func (d *Doc) SetFields(kind, by string, now time.Time, id string, fields map[string]string) error {
	it := d.Get(id)
	if it == nil {
		return errors.New("there is no such part")
	}
	s := join(it)
	if err := (Record{s.Is, fields}).check(kind); err != nil {
		return err
	}
	changed := false
	for k, v := range fields {
		if s.F[k].V == v {
			continue // unchanged: the older change keeps the credit, so it does not win over somebody else's
		}
		s.F[k], changed = cell{V: v}, true
	}
	if !changed {
		return nil
	}
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return d.Set(by, now, id, it.Rev(), b)
}

// AddNamed puts a record with a name of the caller's choice at the end, once: when the name is known, also from a removed item,
// nothing happens. It is for things that may arrive twice (the answers of a form).
func (d *Doc) AddNamed(kind, by string, now time.Time, id string, r Record) (added bool, err error) {
	if !idRe.MatchString(id) {
		return false, errors.New("bad_item")
	}
	if d.Items[id] != nil {
		return false, nil
	}
	data, err := r.Data(kind)
	if err != nil {
		return false, err
	}
	after := ""
	if o := d.Blocks(); len(o) > 0 {
		after = o[len(o)-1]
	}
	tmp, err := d.Add(by, now, after, data)
	if err != nil {
		return false, err
	}
	d.Items[id] = d.Items[tmp]
	delete(d.Items, tmp)
	return true, nil
}

// Part is a record with its name.
type Part struct {
	ID string `json:"id"`
	Record
}

// Parts returns the records of the document in order. For a page there are none.
func (d *Doc) Parts(kind string) []Part {
	var out []Part
	for _, id := range d.Blocks() {
		if r, ok := RecordOf(kind, d.Items[id]); ok {
			out = append(out, Part{id, r})
		}
	}
	return out
}

func only(ps []Part, is string) []Part {
	return slices.DeleteFunc(slices.Clone(ps), func(p Part) bool { return p.Is != is })
}

func find(ps []Part, id string) (Part, bool) {
	i := slices.IndexFunc(ps, func(p Part) bool { return p.ID == id })
	if i < 0 {
		return Part{Record: Record{Fields: map[string]string{}}}, false
	}
	return ps[i], true
}
