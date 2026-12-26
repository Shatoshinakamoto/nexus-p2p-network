package shareddoc

// record_test.go -- tables and canvases: different fields of one item join, the order of joining does not matter, hostile
// records are left out, views sort and filter, CSV goes round, and pictures and pages hold no active content.

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func good[T any](v T, err error) func(*testing.T) T {
	return func(t *testing.T) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

func rec(t *testing.T, d *Doc, kind, by string, now time.Time, is string, f map[string]string) string {
	t.Helper()
	o := d.Blocks()
	after := ""
	if len(o) > 0 {
		after = o[len(o)-1]
	}
	return good(d.Add(by, now, after, good(Record{is, f}.Data(kind))(t)))(t)
}

func copyOf(t *testing.T, d *Doc, now time.Time) *Doc {
	t.Helper()
	return good(Parse(good(d.Encode())(t), now))(t)
}

func TestFieldsJoin(t *testing.T) {
	now := time.Now()
	a := New()
	c := rec(t, a, KindTable, "ann", now, "col", map[string]string{"name": "Name", "type": "text"})
	r := rec(t, a, KindTable, "ann", now, "row", map[string]string{c: "x"})
	b := copyOf(t, a, now)
	set := func(d *Doc, by, id string, f map[string]string) {
		t.Helper()
		if err := d.SetFields(KindTable, by, now, id, f); err != nil {
			t.Fatal(err)
		}
	}
	set(a, "ann", c, map[string]string{"name": "Person"})
	set(b, "bob", c, map[string]string{"type": "choice", "options": "a\nb"})
	set(a, "ann", r, map[string]string{c: "from ann"})
	now = now.Add(time.Second)
	set(b, "bob", r, map[string]string{c: "from bob", "other1": "kept"})
	x, y := copyOf(t, a, now), copyOf(t, b, now)
	x.Merge(b)
	y.Merge(a)
	if !bytes.Equal(good(x.Encode())(t), good(y.Encode())(t)) {
		t.Fatal("the order of joining matters")
	}
	ps := x.Parts(KindTable)
	if p, _ := find(ps, c); !maps.Equal(p.Fields, map[string]string{"name": "Person", "type": "choice", "options": "a\nb"}) {
		t.Errorf("%v", p)
	}
	if p, _ := find(ps, r); p.Fields[c] != "from bob" || p.Fields["other1"] != "kept" {
		t.Errorf("%v", p)
	}
	// The next change writes one version again and keeps who wrote which field.
	set(x, "ann", c, map[string]string{"name": "Who"})
	if n := len(x.Items[c].Versions); n != 1 {
		t.Errorf("%d versions", n)
	}
	old := x.Items[c].Rev()
	set(x, "ann", c, map[string]string{"name": "Who"})
	if x.Items[c].Rev() != old {
		t.Error("a change that changes nothing was written")
	}
	for _, f := range []map[string]string{{"type": "script"}, {"width": "3"}, {"name": strings.Repeat("a", 101)}, {"name": "a\nb"}} {
		if x.SetFields(KindTable, "ann", now, c, f) == nil {
			t.Errorf("%v was accepted", f)
		}
	}
	if x.SetFields(KindTable, "ann", now, "nobody", nil) == nil {
		t.Error("a part that is not there was changed")
	}
}

// Many people change fields, move and remove things; whoever meets whom first, all end with the same document.
func TestRecordsConverge(t *testing.T) {
	for seed := range uint64(60) {
		rnd := rand.New(rand.NewPCG(seed, 7))
		now := time.Now()
		base := New()
		var ids []string
		for range 4 {
			ids = append(ids, rec(t, base, KindCanvas, "zero", now, "shape", map[string]string{"kind": "rect", "x": "0", "y": "0", "w": "10", "h": "10"}))
		}
		docs := []*Doc{copyOf(t, base, now), copyOf(t, base, now), copyOf(t, base, now)}
		for range 40 {
			i := rnd.IntN(3)
			d, by, id := docs[i], fmt.Sprintf("dev%d", i), ids[rnd.IntN(len(ids))]
			now = now.Add(time.Duration(rnd.IntN(3)) * time.Millisecond)
			switch rnd.IntN(8) {
			case 0:
				_ = d.Remove(id, revOf(d, id))
			case 1:
				_ = d.Move(by, now, id, "")
			case 2:
				d.Merge(docs[rnd.IntN(3)])
			default:
				_ = d.SetFields(KindCanvas, by, now, id, map[string]string{[]string{"x", "y", "w", "h"}[rnd.IntN(4)]: fmt.Sprint(rnd.IntN(99))})
			}
		}
		var want []byte
		for _, order := range [][]int{{0, 1, 2}, {2, 1, 0}, {1, 0, 2, 1}} {
			m := copyOf(t, base, now)
			for _, i := range order {
				m.Merge(docs[i])
			}
			got := good(json.Marshal(m.Parts(KindCanvas)))(t)
			if want == nil {
				want = got
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("seed %d:\n%s\n%s", seed, got, want)
			}
		}
	}
}

func revOf(d *Doc, id string) string {
	if it := d.Get(id); it != nil {
		return it.Rev()
	}
	return ""
}

func TestHostileRecords(t *testing.T) {
	now := time.Now()
	d := New()
	add := func(s string) string { t.Helper(); return good(d.Add("eve", now, "", []byte(s)))(t) }
	r := add(`{"is":"shape","f":{"kind":{"v":"rect"},"x":{"v":"1e9"},"y":{"v":"5"},"fill":{"v":"url(#x)"},"onload":{"v":"x"},"text":{"v":7}}}`)
	if x, ok := RecordOf(KindCanvas, d.Items[r]); !ok || !maps.Equal(x.Fields, map[string]string{"kind": "rect", "y": "5"}) { // a wrong type spoils one field, not the program
		t.Errorf("%v", x)
	}
	r = add(`{"is":"shape","f":{"kind":{"v":"rect"},"x":{"v":"1e9"},"y":{"v":"5"},"fill":{"v":"url(#x)"},"onload":{"v":"x"}}}`)
	if x, ok := RecordOf(KindCanvas, d.Items[r]); !ok || !maps.Equal(x.Fields, map[string]string{"kind": "rect", "y": "5"}) {
		t.Errorf("%v", x)
	}
	for _, s := range []string{`{}`, `{"is":"row"}`, `{"is":["shape"]}`, `{"kind":"p","text":"x"}`} {
		if x, ok := RecordOf(KindCanvas, d.Items[add(s)]); ok {
			t.Errorf("%s: %v", s, x)
		}
	}
	// SECURITY: a field that says it was written in the far future does not win over a later change.
	r = add(`{"is":"shape","f":{"kind":{"v":"rect"},"x":{"v":"1","t":9000000000000000000,"b":"eve"}}}`)
	e := copyOf(t, d, now)
	if err := e.SetFields(KindCanvas, "ann", now.Add(time.Second), r, map[string]string{"x": "2"}); err != nil {
		t.Fatal(err)
	}
	if err := d.SetFields(KindCanvas, "eve", now, r, map[string]string{"y": "9"}); err != nil {
		t.Fatal(err)
	}
	d.Merge(e)
	if x, _ := RecordOf(KindCanvas, d.Items[r]); x.Fields["x"] != "2" || x.Fields["y"] != "9" {
		t.Errorf("%v", x)
	}
	for _, bad := range []Record{{"script", nil}, {"shape", map[string]string{"href": "x"}}, {"shape", map[string]string{"points": "1,2 3"}},
		{"shape", map[string]string{"x": "NaN"}}, {"comment", map[string]string{"at": "-1"}}} {
		if _, err := bad.Data(KindCanvas); err == nil {
			t.Errorf("%v was accepted", bad)
		}
	}
	if _, err := (Record{"row", nil}).Data(KindPage); err == nil {
		t.Error("a page has no rows")
	}
	many := strings.Repeat("1,1 ", maxPoints) + "1,1"
	if pointsOK(many) {
		t.Error("too many points")
	}
}

func table(t *testing.T, file string) *Doc {
	t.Helper()
	cols, rows, err := ParseCSV([]byte(file))
	if err != nil {
		t.Fatal(err)
	}
	d, now := New(), time.Now()
	if err := d.SetTitle("ann", now, "Table <1>"); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, c := range cols {
		ids = append(ids, rec(t, d, KindTable, "ann", now, "col", c.Fields))
	}
	for _, r := range rows {
		f := map[string]string{}
		for i, x := range r {
			f[ids[i]] = x
		}
		rec(t, d, KindTable, "ann", now, "row", f)
	}
	return d
}

func TestViewsAndCSV(t *testing.T) {
	const file = "Name;Cost;Due;Paid\r\nTent;120.5;2027-01-02;true\r\nboat;9;2026-12-31;false\r\n\"=1+1;x\";;;\r\nApple|pie;-3;2027-05-01;yes\r\n"
	d := table(t, "\ufeff"+file)
	ps := d.Parts(KindTable)
	cols := only(ps, "col")
	var types []string
	for _, c := range cols {
		types = append(types, c.Fields["type"])
	}
	if !slices.Equal(types, []string{"text", "number", "date", "check"}) {
		t.Fatal(types)
	}
	name, cost, due := cols[0].ID, cols[1].ID, cols[2].ID
	see := func(v map[string]string) string {
		t.Helper()
		e := copyOf(t, d, time.Now())
		id := rec(t, e, KindTable, "ann", time.Now(), "view", v)
		q := e.Parts(KindTable)
		var out []string
		for _, r := range ViewRows(q, id) {
			p, _ := find(q, r)
			out = append(out, p.Fields[name][:1])
		}
		return strings.Join(out, "")
	}
	for _, c := range []struct {
		sort, filter, want string
	}{
		{"", "", "Tb=A"}, {cost, "", "AbT="}, {"-" + cost, "", "TbA="}, {name, "", "=AbT"}, {"-" + due, "", "ATb="},
		{"", cost + " more 0", "Tb"}, {"", cost + " less 100\n" + name + " has PIE", "A"}, {"", due + " empty", "="},
		{"", name + " is TENT", "T"}, {"", name + " not tent\n" + cost + " filled", "bA"}, {"", "gone1 is x", "Tb=A"},
	} {
		if got := see(map[string]string{"sort": c.sort, "filter": c.filter}); got != c.want {
			t.Errorf("sort %q filter %q: %s, want %s", c.sort, c.filter, got, c.want)
		}
	}
	for _, f := range []string{"x like y", name + " is\t", strings.Repeat(name+" empty\n", 20) + name + " empty", "is x"} {
		if filterOK(f) {
			t.Errorf("%q was accepted", f)
		}
	}
	// SECURITY: a formula from a member is text in the file (CWE-1236), and comes back as it was.
	out := string(good(d.CSV(""))(t))
	if !strings.Contains(out, "\r\n'=1+1;x,,,\r\n") || !strings.Contains(out, "Apple|pie,-3,2027-05-01,yes") {
		t.Errorf("%q", out)
	}
	if again := string(good(table(t, out).CSV(""))(t)); again != out {
		t.Errorf("%q\n%q", again, out)
	}
	hide := rec(t, d, KindTable, "ann", time.Now(), "view", map[string]string{"hide": cost + "," + due, "filter": name + " has pie"})
	if got := string(good(d.Export(KindTable, "csv", hide))(t)); got != "Name,Paid\r\nApple|pie,yes\r\n" {
		t.Errorf("%q", got)
	}
	if got := string(good(d.Export(KindTable, "md", hide))(t)); got != "# Table <1>\n\n| Name | Paid |\n| --- | --- |\n| Apple\\|pie | yes |\n" {
		t.Errorf("%q", got)
	}
	for _, f := range []string{"", "a\n\"x", strings.Repeat("a,", 101) + "\n", "\xff\n"} {
		if _, _, err := ParseCSV([]byte(f)); err == nil {
			t.Errorf("%.20q was accepted", f)
		}
	}
	for _, x := range [][2]string{{"table", "svg"}, {"canvas", "csv"}, {"page", "csv"}} {
		if _, err := d.Export(x[0], x[1], ""); err == nil {
			t.Error(x)
		}
	}
	if _, err := d.Export(KindTable, "csv", "nope"); err == nil {
		t.Error("an unknown view was written")
	}
}

func TestTableHTMLIsText(t *testing.T) {
	d := table(t, "a<b>,Link\n<script>alert(1)</script>,x\n")
	c := only(d.Parts(KindTable), "col")[1].ID
	r := only(d.Parts(KindTable), "row")[0].ID
	if err := d.SetFields(KindTable, "ann", time.Now(), c, map[string]string{"type": "link"}); err != nil {
		t.Fatal(err)
	}
	for v, want := range map[string]string{"javascript:alert(1)": "<td>javascript:alert(1)</td>", `https://x.org/?a=1&b='2'`: `<a href="https://x.org/?a=1&amp;b=&#39;2&#39;" rel=`} {
		if err := d.SetFields(KindTable, "ann", time.Now(), r, map[string]string{c: v}); err != nil {
			t.Fatal(err)
		}
		h := string(good(d.Export(KindTable, "html", ""))(t))
		if strings.Contains(h, "<script") || strings.Contains(h, "a<b>") || !strings.Contains(h, want) {
			t.Errorf("%s", h)
		}
	}
}

func TestCanvasPicture(t *testing.T) {
	d, now := New(), time.Now()
	if err := d.SetTitle("ann", now, "Plan & <b>"); err != nil {
		t.Fatal(err)
	}
	fr := rec(t, d, KindCanvas, "ann", now, "shape", map[string]string{"kind": "frame", "x": "0", "y": "0", "w": "300", "h": "200", "text": "Start"})
	for _, k := range []string{"rect", "ellipse", "text", "note", "line", "arrow"} {
		rec(t, d, KindCanvas, "ann", now, "shape", map[string]string{"kind": k, "x": "10.5", "y": "20", "w": "120", "h": "-60", "text": "</text><script>\x01 " + k, "fill": "red", "stroke": "blue"})
	}
	rec(t, d, KindCanvas, "ann", now, "shape", map[string]string{"kind": "draw", "x": "400", "y": "0", "points": "0,0 10,10 -20,500"})
	rec(t, d, KindCanvas, "ann", now, "shape", map[string]string{"kind": "draw"})
	rec(t, d, KindCanvas, "ann", now, "shape", nil)
	rec(t, d, KindCanvas, "ann", now, "comment", map[string]string{"text": "secret remark", "x": "1", "y": "1"})
	svg := string(good(d.Export(KindCanvas, "svg", ""))(t))
	// SECURITY: well formed, only drawing elements, nothing that acts or loads (CWE-79, CWE-91).
	dec := xml.NewDecoder(strings.NewReader(svg))
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err, svg)
		}
		if e, ok := tok.(xml.StartElement); ok {
			if !slices.Contains([]string{"svg", "title", "rect", "ellipse", "path", "text", "tspan"}, e.Name.Local) {
				t.Errorf("element %s", e.Name.Local)
			}
			for _, a := range e.Attr {
				if strings.HasPrefix(a.Name.Local, "on") || strings.Contains(a.Name.Local, "href") || strings.Contains(a.Value, "url(") {
					t.Errorf("attribute %v", a)
				}
			}
		}
	}
	if strings.Contains(svg, "secret remark") || !strings.Contains(svg, `viewBox="-24 -72 `) || !strings.Contains(svg, " 596\"") {
		t.Error(svg)
	}
	if s := string(good(d.Export(KindCanvas, "svg", fr))(t)); !strings.Contains(s, `viewBox="0 0 300 200"`) {
		t.Error(s[:200])
	}
	if _, err := d.SVG("nope"); err == nil {
		t.Error("an unknown frame was drawn")
	}
	if h := string(good(d.Export(KindCanvas, "html", ""))(t)); !strings.Contains(h, "<svg") || strings.Contains(h, "<script") {
		t.Error(h)
	}
	if _, err := New().SVG(""); err != nil {
		t.Error(err)
	}
	if got := wrap("aa bb "+strings.Repeat("c", 12)+"\n\u6f22\u5b57", 56, 10); !slices.Equal(got, []string{"aa bb", "cccccccccc", "cc", "\u6f22\u5b57"}) {
		t.Errorf("%q", got)
	}
}

func FuzzParseCSV(f *testing.F) {
	f.Add([]byte("a;b\n1;2\n"))
	f.Add([]byte("a,\"b\nc\"\n'=x,yes"))
	f.Fuzz(func(t *testing.T, b []byte) {
		cols, rows, err := ParseCSV(b)
		if err != nil {
			return
		}
		for _, c := range cols {
			if _, err := c.Data(KindTable); err != nil {
				t.Fatal(err, c)
			}
		}
		for _, r := range rows {
			if len(r) > len(cols) {
				t.Fatal("a cell without a column")
			}
		}
	})
}

// slowWrap is the plain rule that wrap must follow: every line is measured again from its beginning.
func slowWrap(s string, width, size float64) (out []string) {
	wide := func(w string) (n float64) {
		for _, c := range w {
			if c >= 0x1100 {
				n += size
			} else {
				n += 0.56 * size
			}
		}
		return n
	}
	width += 0.01
	for _, para := range strings.Split(s, "\n") {
		cur := ""
		for _, w := range strings.Split(para, " ") {
			if cur != "" && wide(cur+" "+w) > width {
				out = append(out, cur)
				cur = ""
			} else if cur != "" {
				w = cur + " " + w
			}
			for cur = w; wide(cur) > width && len([]rune(cur)) > 1; {
				r, i := []rune(cur), 1
				for i < len(r)-1 && wide(string(r[:i+1])) <= width {
					i++
				}
				out = append(out, string(r[:i]))
				cur = string(r[i:])
			}
		}
		out = append(out, cur)
	}
	if len(out) > maxLines {
		out = append(out[:maxLines-1], "…")
	}
	return out
}

func TestWrapIsFastAndRight(t *testing.T) {
	rnd := rand.New(rand.NewPCG(1, 2)) // #nosec G404 -- test texts
	for range 3000 {
		var b strings.Builder
		for range rnd.IntN(60) {
			b.WriteString([]string{"a", "b", " ", " ", "\n", "漢", "🙂", "wwww"}[rnd.IntN(8)])
		}
		s, w, z := b.String(), float64(rnd.IntN(200)), float64([]int{14, 18, 28, 44}[rnd.IntN(4)])
		if got, want := wrap(s, w, z), slowWrap(s, w, z); !slices.Equal(got, want) {
			t.Fatalf("%q %v %v: %q, want %q", s, w, z, got, want)
		}
	}
	// SECURITY: one member's text must not hold up the others (CWE-407). A million letters, 200 times the most of a shape.
	for _, s := range []string{strings.Repeat("x", 1<<20), strings.Repeat("x ", 1<<19), strings.Repeat(" ", 1<<20), strings.Repeat("\n", 1<<20)} {
		at := time.Now()
		if n := len(wrap(s, 1e6, 14)); n > maxLines {
			t.Errorf("%d lines", n)
		}
		_ = wrap(s, 14, 14)
		if d := time.Since(at); d > 3*time.Second {
			t.Errorf("%v for %q…", d, s[:2])
		}
	}
}

// TestCanvasTextVectors keeps the picture and the screen the same: P2P-AI-Desktop/app/tests/shared-canvas.test.ts reads the same
// file. After a change of wrap, Colors or textSizes, run with UPDATE_VECTORS=1 and change canvas.ts until its test passes.
func TestCanvasTextVectors(t *testing.T) {
	type row struct {
		Text  string   `json:"text"`
		Width float64  `json:"width"`
		Size  float64  `json:"size"`
		Lines []string `json:"lines"`
	}
	type file struct {
		Colors map[string]string  `json:"colors"`
		Sizes  map[string]float64 `json:"sizes"`
		Wrap   []row              `json:"wrap"`
	}
	now := file{Colors: Colors, Sizes: textSizes}
	for _, r := range []row{
		{Text: "", Width: 100, Size: 18}, {Text: "one two three", Width: 80, Size: 18}, {Text: "a\n\nb", Width: 80, Size: 14},
		{Text: "Donaudampfschifffahrtsgesellschaft", Width: 100, Size: 18}, {Text: "  two  spaces ", Width: 60, Size: 14}, {Text: "漢字かな交じり文 text", Width: 90, Size: 18},
		{Text: "narrow", Width: 5, Size: 44}, {Text: "exact fit", Width: 0.56 * 14 * 9, Size: 14}, {Text: "🙂🙂🙂 é", Width: 40, Size: 18},
		{Text: strings.Repeat("ab ", 5) + "\n" + strings.Repeat("x", maxLines), Width: 5, Size: 44},
	} {
		r.Lines = wrap(r.Text, r.Width, r.Size)
		now.Wrap = append(now.Wrap, r)
	}
	got, err := json.MarshalIndent(now, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
	name := filepath.Join("testdata", "canvas-text.json")
	if os.Getenv("UPDATE_VECTORS") != "" {
		if err := errors.Join(os.MkdirAll("testdata", 0o755), os.WriteFile(name, got, 0o644)); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(name)
	if err != nil || !bytes.Equal(bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n")), got) {
		t.Errorf("the text vectors changed: %v", err)
	}
}
