package shareddoc

// form.go -- a form of a table (row DSV-31): which columns it asks for, and the check of an answer. How an answer travels sealed
// to the owner of the table is in internal/peerhost/forms.go.
//
// Inputs / trust boundaries: the form comes from a member; the cells come from the person who fills it in, or, on the owner's
// computer, from ANYBODY who has the form. Both are UNTRUSTED text.
//
// Security controls: CWE-20 only cells of columns that the form asks for, of the type and size of the column, become a row.
//
// Dependencies: Go standard library.

import (
	"cmp"
	"errors"
	"slices"
	"strings"
)

// FormColumn is one question.
type FormColumn struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Type    string   `json:"type"`
	Options []string `json:"options,omitempty"` // of a choice
	Need    bool     `json:"need,omitempty"`    // it must be answered
}

// Form is what the person who fills it in sees.
type Form struct {
	Title   string       `json:"title"`
	Note    string       `json:"note,omitempty"`
	Columns []FormColumn `json:"columns"`
}

// FormOf returns a form of a table. open says whether it takes answers. Without a list of columns it asks for all of them.
func FormOf(ps []Part, id string) (f Form, open, ok bool) {
	p, ok := find(only(ps, "form"), id)
	if !ok {
		return f, false, false
	}
	f = Form{Title: cmp.Or(p.Fields["title"], "Form"), Note: p.Fields["note"]}
	cols, need := only(ps, "col"), strings.Split(p.Fields["need"], ",")
	if want := p.Fields["cols"]; want != "" {
		l := strings.Split(want, ",")
		cols = slices.DeleteFunc(cols, func(c Part) bool { return !slices.Contains(l, c.ID) })
	}
	for _, c := range cols {
		x := FormColumn{ID: c.ID, Name: c.Fields["name"], Type: cmp.Or(c.Fields["type"], "text"), Need: slices.Contains(need, c.ID)}
		if x.Type == "choice" {
			x.Options = Options(c.Fields["options"])
		}
		f.Columns = append(f.Columns, x)
	}
	return f, p.Fields["open"] == "yes", true
}

// Options reads the choices of a column, one on each line.
func Options(s string) (out []string) {
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" && !slices.Contains(out, l) {
			out = append(out, l)
		}
	}
	return out
}

func (c FormColumn) fits(v string) bool {
	return textOK(maxCell)(v) && CellOK(c.Type, v) && (c.Type != "choice" || slices.Contains(c.Options, v))
}

// Valid checks a form that came as a code from another person.
func (f Form) Valid() bool {
	return line(200)(f.Title) && textOK(2000)(f.Note) && len(f.Columns) > 0 && len(f.Columns) <= maxColumns &&
		!slices.ContainsFunc(f.Columns, func(c FormColumn) bool {
			return !idRe.MatchString(c.ID) || !line(100)(c.Name) || !slices.Contains(colTypes, c.Type) ||
				!textOK(5000)(strings.Join(c.Options, "\n"))
		})
}

// Check says what is wrong with the answers of the person who fills in the form.
func (f Form) Check(cells map[string]string) error {
	some := false
	for id, v := range cells {
		i := slices.IndexFunc(f.Columns, func(c FormColumn) bool { return c.ID == id })
		if i < 0 {
			return errors.New("the form does not ask for " + clip(id, 32))
		}
		if v != "" && !f.Columns[i].fits(v) {
			return errors.New("the answer to \"" + f.Columns[i].Name + "\" does not fit; it asks for a " + f.Columns[i].Type)
		}
		some = some || v != ""
	}
	for _, c := range f.Columns {
		if c.Need && cells[c.ID] == "" {
			return errors.New("\"" + c.Name + "\" must be answered")
		}
	}
	if !some {
		return errors.New("the form is empty")
	}
	return nil
}

// Row makes a row of the cells that fit the form as it is now and leaves out the others: the form may have changed after it was
// given out, and what somebody took the time to write should not be lost for that. ok is false when nothing is left.
func (f Form) Row(cells map[string]string) (r Record, ok bool) {
	r = Record{Is: "row", Fields: map[string]string{}}
	for _, c := range f.Columns {
		if v := cells[c.ID]; v != "" && c.fits(v) {
			r.Fields[c.ID] = v
		}
	}
	return r, len(r.Fields) > 0
}
