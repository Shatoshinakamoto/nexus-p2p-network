package shareddoc

// table.go -- a table as a shared document (row DSV-31): columns, rows, views (table, board, calendar, gallery) and forms, and
// CSV in and out (row DSV-38).
//
// Purpose: a cell is always kept as the text that was written. The type of its column says how it is shown, sorted and checked, so
// changing a type loses nothing.
//
// Inputs / trust boundaries: cells and names come from members and are UNTRUSTED text; a CSV file comes from the person and
// often from somewhere else. Outputs: CSV, Markdown and HTML for people and other programs.
//
// Security controls: CWE-1236 a text cell that a spreadsheet program would run as a formula gets a ' in front in CSV; CWE-79 all
// text is escaped in HTML; CWE-770 caps on columns, options, filters and the size of a file.
//
// Dependencies: Go standard library (encoding/csv).

import (
	"bytes"
	"cmp"
	"encoding/csv"
	"errors"
	"html"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	maxColumns = 100
	maxCell    = 10_000 // characters
)

// Types of a column. A choice shows its options as a list to pick from; other texts stay possible.
var colTypes = []string{"text", "number", "date", "check", "choice", "link"}

var (
	numberRe = regexp.MustCompile(`^-?[0-9]{1,15}(\.[0-9]{1,10})?$`)
	linkRe   = regexp.MustCompile(`^(https?://|mailto:)[^\s<>"]+$`)
	filterRe = regexp.MustCompile(`^([a-z0-9]{1,32}) (is|not|has|less|more|empty|filled)( .{0,200})?$`)
)

var tableFields = map[string]map[string]check{
	"col":  {"name": line(100), "type": oneOf(colTypes...), "options": textOK(5000)},
	"row":  {"*": textOK(maxCell)},
	"view": {"name": line(100), "kind": oneOf("table", "board", "calendar", "gallery"), "group": ids(1), "date": ids(1), "hide": ids(maxColumns), "sort": matches(`^-?[a-z0-9]{1,32}$`), "filter": filterOK},
	"form": {"title": line(200), "note": textOK(2000), "cols": ids(maxColumns), "need": ids(maxColumns), "open": oneOf("yes")},
}

// filterOK checks the conditions of a view, one on each line: COLUMN is|not|has|less|more TEXT, or COLUMN empty|filled.
func filterOK(s string) bool {
	l := strings.Split(s, "\n")
	return len(l) <= 20 && !slices.ContainsFunc(l, func(x string) bool { return !filterRe.MatchString(x) })
}

// CellOK says whether a value fits the type of a column. A cell that does not fit is still kept and shown as text.
func CellOK(typ, v string) bool {
	switch typ {
	case "number":
		return numberRe.MatchString(v)
	case "date":
		_, err := time.Parse(time.DateOnly, v)
		return err == nil
	case "check":
		return v == "yes"
	case "link":
		return len(v) <= 2000 && linkRe.MatchString(v)
	}
	return true
}

// NewTable is what an empty table starts with.
func NewTable() (cols, rest []Record) {
	return []Record{{"col", map[string]string{"name": "Name", "type": "text"}}},
		[]Record{{"view", map[string]string{"name": "All", "kind": "table"}}, {"row", map[string]string{}}}
}

func columnType(cols []Part, id string) string {
	c, _ := find(cols, id)
	return cmp.Or(c.Fields["type"], "text")
}

func compareCells(typ, a, b string) int {
	if typ == "number" && numberRe.MatchString(a) && numberRe.MatchString(b) {
		x, _ := strconv.ParseFloat(a, 64)
		y, _ := strconv.ParseFloat(b, 64)
		return cmp.Compare(x, y)
	}
	return cmp.Or(strings.Compare(strings.ToLower(a), strings.ToLower(b)), strings.Compare(a, b))
}

// ViewRows returns the names of the rows that a view shows, in its order. An empty or unknown view shows all rows.
func ViewRows(ps []Part, view string) []string {
	cols, rows := only(ps, "col"), only(ps, "row")
	v, _ := find(only(ps, "view"), view)
	if f := v.Fields["filter"]; f != "" {
		for _, l := range strings.Split(f, "\n") {
			m := filterRe.FindStringSubmatch(l)
			if _, ok := find(cols, m[1]); !ok {
				continue // its column is gone
			}
			typ, want := columnType(cols, m[1]), strings.TrimPrefix(m[3], " ")
			rows = slices.DeleteFunc(rows, func(r Part) bool {
				x := r.Fields[m[1]]
				switch m[2] {
				case "is":
					return !strings.EqualFold(x, want)
				case "not":
					return strings.EqualFold(x, want)
				case "has":
					return !strings.Contains(strings.ToLower(x), strings.ToLower(want))
				case "less":
					return x == "" || compareCells(typ, x, want) >= 0
				case "more":
					return x == "" || compareCells(typ, x, want) <= 0
				case "empty":
					return x != ""
				}
				return x == "" // filled
			})
		}
	}
	if s := v.Fields["sort"]; s != "" {
		id, down := strings.CutPrefix(s, "-")
		typ := columnType(cols, id)
		slices.SortStableFunc(rows, func(a, b Part) int {
			x, y := a.Fields[id], b.Fields[id]
			if x == "" || y == "" { // empty cells are last, both ways
				return cmp.Compare(min(len(y), 1), min(len(x), 1))
			}
			if down {
				x, y = y, x
			}
			return compareCells(typ, x, y)
		})
	}
	out := make([]string, len(rows))
	for i, r := range rows {
		out[i] = r.ID
	}
	return out
}

// shown returns the visible columns and the rows of a view with their cells.
func (d *Doc) shown(view string) (cols []Part, rows [][]string, err error) {
	ps := d.Parts(KindTable)
	v, ok := find(only(ps, "view"), view)
	if view != "" && !ok {
		return nil, nil, errors.New("there is no such view")
	}
	hide := strings.Split(v.Fields["hide"], ",")
	cols = slices.DeleteFunc(only(ps, "col"), func(c Part) bool { return slices.Contains(hide, c.ID) })
	byID := map[string]Part{}
	for _, p := range ps {
		byID[p.ID] = p
	}
	for _, id := range ViewRows(ps, view) {
		r := make([]string, len(cols))
		for i, c := range cols {
			r[i] = byID[id].Fields[c.ID]
		}
		rows = append(rows, r)
	}
	return cols, rows, nil
}

// CSV writes a view ("" = everything) as comma separated values with a header.
func (d *Doc) CSV(view string) ([]byte, error) {
	cols, rows, err := d.shown(view)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	w.UseCRLF = true // RFC 4180
	head := make([]string, len(cols))
	for i, c := range cols {
		head[i] = noFormula(c.Fields["name"])
	}
	_ = w.Write(head)
	for _, r := range rows {
		for i := range r {
			if !numberRe.MatchString(r[i]) {
				r[i] = noFormula(r[i])
			}
		}
		_ = w.Write(r)
	}
	w.Flush()
	return b.Bytes(), w.Error()
}

// noFormula keeps a spreadsheet program from running the text of somebody else as a formula. SECURITY: CWE-1236.
func noFormula(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

// ParseCSV reads a table with a header. It finds the separator (comma, semicolon or tab) and guesses the type of each column.
// The cells of a row are in the order of the columns.
func ParseCSV(b []byte) (cols []Record, rows [][]string, err error) {
	b = bytes.TrimPrefix(b, []byte("\ufeff"))
	if len(b) > MaxDoc/2 || !utf8.Valid(b) {
		return nil, nil, errors.New("the file is too big or is not text in UTF-8")
	}
	first, _, _ := bytes.Cut(b, []byte("\n"))
	r := csv.NewReader(bytes.NewReader(b))
	for _, sep := range ";\t" {
		if bytes.ContainsRune(first, sep) && bytes.Count(first, []byte(string(sep))) > bytes.Count(first, []byte(string(r.Comma))) {
			r.Comma = sep
		}
	}
	r.FieldsPerRecord = -1
	all, err := r.ReadAll()
	if err != nil {
		return nil, nil, errors.New("this is not a valid CSV file: " + err.Error())
	}
	if len(all) == 0 || len(all) > MaxItems-maxColumns {
		return nil, nil, errors.New("a table needs a line with the names of the columns, and has at most 9,900 rows")
	}
	n := 0
	for _, x := range all {
		n = max(n, len(x))
	}
	if n > maxColumns {
		return nil, nil, errors.New("a table has at most 100 columns")
	}
	rows = all[1:]
	for i := range n {
		name := ""
		if i < len(all[0]) {
			name = clip(strings.Join(strings.Fields(strings.TrimPrefix(all[0][i], "'")), " "), 100)
		}
		typ := ""
		for _, t := range []string{"number", "date", "check"} {
			fits, some := true, false
			for _, x := range rows {
				if i < len(x) && x[i] != "" {
					some = true
					fits = fits && (CellOK(t, x[i]) || (t == "check" && yesNo(x[i]) != nil))
				}
			}
			if fits && some {
				typ = t
				break
			}
		}
		for _, x := range rows {
			if i >= len(x) {
				continue
			}
			if typ == "check" {
				x[i] = *yesNo(x[i])
			}
			if len(x[i]) > 1 && x[i][0] == '\'' && noFormula(x[i][1:]) != x[i][1:] {
				x[i] = x[i][1:] // what CSV put in front
			}
			if !textOK(maxCell)(x[i]) {
				return nil, nil, errors.New("a cell has more than 10,000 characters")
			}
		}
		cols = append(cols, Record{"col", map[string]string{"name": cmp.Or(name, "Column "+strconv.Itoa(i+1)), "type": cmp.Or(typ, "text")}})
	}
	return cols, rows, nil
}

func yesNo(s string) *string {
	yes, no := "yes", ""
	switch strings.ToLower(s) {
	case "yes", "true":
		return &yes
	case "no", "false", "":
		return &no
	}
	return nil
}

func (d *Doc) tableMarkdown(view string) (string, error) {
	cols, rows, err := d.shown(view)
	if err != nil {
		return "", err
	}
	esc := func(s string) string { return strings.NewReplacer("\\", "\\\\", "|", "\\|", "\n", " ").Replace(s) }
	var w strings.Builder
	w.WriteString("# " + d.Title() + "\n\n|")
	for _, c := range cols {
		w.WriteString(" " + esc(c.Fields["name"]) + " |")
	}
	w.WriteString("\n|" + strings.Repeat(" --- |", len(cols)) + "\n")
	for _, r := range rows {
		w.WriteString("|")
		for _, x := range r {
			w.WriteString(" " + esc(x) + " |")
		}
		w.WriteString("\n")
	}
	return w.String(), nil
}

func (d *Doc) tableHTML(view string) (string, error) {
	cols, rows, err := d.shown(view)
	if err != nil {
		return "", err
	}
	var w strings.Builder
	w.WriteString("<div style=\"overflow-x:auto\"><table>\n<thead><tr>")
	for _, c := range cols {
		w.WriteString("<th scope=\"col\">" + html.EscapeString(c.Fields["name"]) + "</th>")
	}
	w.WriteString("</tr></thead>\n<tbody>\n")
	for _, r := range rows {
		w.WriteString("<tr>")
		for i, x := range r {
			t := strings.ReplaceAll(html.EscapeString(x), "\n", "<br>")
			switch typ := cols[i].Fields["type"]; {
			case typ == "check" && x == "yes":
				t = "\u2611"
			case typ == "link" && CellOK(typ, x): // SECURITY: one of three schemes and no quote, escaped as well (CWE-79)
				t = `<a href="` + t + `" rel="noopener noreferrer nofollow">` + t + "</a>"
			}
			w.WriteString("<td>" + t + "</td>")
		}
		w.WriteString("</tr>\n")
	}
	w.WriteString("</tbody></table></div>\n")
	return w.String(), nil
}
