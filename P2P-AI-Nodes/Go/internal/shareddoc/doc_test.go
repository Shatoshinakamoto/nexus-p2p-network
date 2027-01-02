package shareddoc

// doc_test.go -- copies always meet (many random changes, every order of joining), nobody's text is lost unseen, hostile copies
// are refused, Markdown survives the way there and back, and HTML never carries what a member typed as code (CWE-79).

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

func text(s string) []byte { b, _ := Block{Kind: "p", Text: s}.Data(); return b }

func clone(t testing.TB, d *Doc) *Doc {
	t.Helper()
	b, err := d.Encode()
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse(b, t0.Add(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func enc(t testing.TB, d *Doc) string { b, err := d.Encode(); must(t, err); return string(b) }

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func texts(d *Doc) (out []string) {
	for _, id := range d.Blocks() {
		for _, v := range d.Items[id].Versions {
			out = append(out, BlockOf(v).Text)
		}
	}
	return out
}

func TestTwoPeopleOffline(t *testing.T) {
	a := New()
	one, err := a.Add("ann", t0, "", text("one"))
	must(t, err)
	two, err := a.Add("ann", t0, one, text("two"))
	must(t, err)
	b := clone(t, a)

	// Both change "one"; Ann removes "two" while Bob changes it; Bob adds a line on top.
	must(t, a.Set("ann", t0.Add(time.Minute), one, a.Items[one].Rev(), text("one by ann")))
	must(t, a.Remove(two, a.Items[two].Rev()))
	must(t, b.Set("bob", t0.Add(2*time.Minute), one, b.Items[one].Rev(), text("one by bob")))
	must(t, b.Set("bob", t0.Add(2*time.Minute), two, b.Items[two].Rev(), text("two by bob")))
	_, err = b.Add("bob", t0.Add(3*time.Minute), "", text("top"))
	must(t, err)

	x, y := clone(t, a), clone(t, b)
	x.Merge(b)
	y.Merge(a)
	if enc(t, x) != enc(t, y) {
		t.Fatal("the order of joining changed the result")
	}
	if got := texts(x); !slices.Equal(got, []string{"top", "one by bob", "one by ann", "two by bob"}) {
		t.Fatalf("%q", got)
	}
	// What the writer saw is replaced; a version that arrived since then stays.
	seen := y.Items[one].Rev()
	must(t, x.Set("ann", t0.Add(4*time.Minute), one, a.Items[one].Rev(), text("ann again")))
	if got := len(x.Items[one].Versions); got != 2 {
		t.Fatalf("Bob's version was not on Ann's screen, so it must stay: %d", got)
	}
	must(t, y.Set("bob", t0.Add(5*time.Minute), one, seen, text("both agree")))
	if got := y.Items[one].Versions; len(got) != 1 {
		t.Fatalf("a choice between both ends the disagreement: %v", got)
	}
	// Removing what is no longer there, or what changed meanwhile, loses nothing.
	must(t, y.Remove(one, seen))
	if y.Get(one) == nil {
		t.Fatal("an item that changed since the person saw it must stay")
	}
	must(t, y.Remove("nothing", ""))
	// What was removed leaves no text behind; a change to it brings it back to its place.
	must(t, y.Remove(one, y.Items[one].Rev()))
	if got := enc(t, y); y.Get(one) != nil || strings.Contains(got, "agree") {
		t.Fatal("still there: " + got)
	}
	must(t, y.Set("bob", t0.Add(6*time.Minute), one, "", text("back")))
	if got := texts(y); !slices.Equal(got, []string{"top", "back", "two by bob"}) {
		t.Fatalf("%q", got)
	}
}

// TestCopiesAlwaysMeet: four people, random changes, joins of old and new copies in any order, twice; then all are the same.
func TestCopiesAlwaysMeet(t *testing.T) {
	for seed := range uint64(400) {
		r := rand.New(rand.NewPCG(seed, 1))
		docs := []*Doc{New(), New(), New(), New()}
		var old []*Doc
		for i := range 300 {
			n := r.IntN(4)
			d, by := docs[n], fmt.Sprintf("dev%d", n)
			now := t0.Add(time.Duration(r.IntN(200)) * time.Second) // clocks differ by minutes
			ids := d.Order()
			pick := ""
			if len(ids) > 0 {
				pick = ids[r.IntN(len(ids))]
			}
			switch k := r.IntN(10); {
			case k < 3 || pick == "":
				_, err := d.Add(by, now, pick, text(fmt.Sprint("t", i)))
				must(t, err)
			case k < 5:
				must(t, d.Set(by, now, pick, d.Items[pick].Rev(), text(fmt.Sprint("s", i))))
			case k < 6:
				must(t, d.Remove(pick, d.Items[pick].Rev()))
			case k < 7:
				if to := ids[r.IntN(len(ids))]; to != pick {
					must(t, d.Move(by, now, pick, to))
				}
			case k < 8:
				old = append(old, clone(t, d))
			case len(old) > 0:
				d.Merge(old[r.IntN(len(old))])
			}
		}
		for range 2 {
			for _, i := range r.Perm(4) {
				for _, j := range r.Perm(4) {
					docs[i].Merge(docs[j])
				}
			}
		}
		for _, d := range docs[1:] {
			if enc(t, d) != enc(t, docs[0]) {
				t.Fatalf("seed %d: copies differ", seed)
			}
		}
		before := enc(t, docs[0])
		for _, o := range old {
			docs[0].Merge(o)
		}
		if enc(t, docs[0]) != before {
			t.Fatalf("seed %d: an old copy changed the document", seed)
		}
	}
}

func TestPlaces(t *testing.T) {
	r := rand.New(rand.NewPCG(7, 7))
	list := []string{between("", "")}
	longest := 0
	for range 5000 {
		i := r.IntN(len(list) + 1)
		a, b := "", ""
		if i > 0 {
			a = list[i-1]
		}
		if i < len(list) {
			b = list[i]
		}
		p := between(a, b)
		if !posRe.MatchString(p) || (a != "" && p <= a) || (b != "" && p >= b) {
			t.Fatalf("%q is not between %q and %q", p, a, b)
		}
		longest = max(longest, len(p))
		list = slices.Insert(list, i, p)
	}
	if longest > 20 {
		t.Errorf("places grow too fast: %d", longest)
	}
	// A long page that grows at its end or at its top keeps short places; 700 lines typed at one spot still work.
	for _, up := range []bool{true, false} {
		p := between("", "")
		for range 10_000 {
			q := between(p, "")
			if !up {
				q = between("", p)
			}
			if (q > p) != up || len(q) != width {
				t.Fatalf("%q after %q", q, p)
			}
			p = q
		}
	}
	a, b := "V00001", "V00002"
	for range 700 {
		p := between(a, b)
		if p <= a || p >= b || len(p) > maxPos {
			t.Fatalf("%q", p)
		}
		a = p
	}
	if p := between("zzzzzz", ""); p <= "zzzzzz" {
		t.Error(p)
	}
	if p := between("V1", "V1"); p <= "V1" {
		t.Error("two items at one place: the new one goes behind", p)
	}
}

func TestHostileCopies(t *testing.T) {
	d := New()
	id, err := d.Add("ann", t0, "", text("x"))
	must(t, err)
	good := enc(t, d)
	if _, err := Parse([]byte(good), t0); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string][2]string{
		"other format":        {format, "nexus-shared-doc-v2"},
		"unknown field":       {`"items"`, `"x":1,"items"`},
		"doubled field":       {`"items"`, `"seen":{},"items"`},
		"spaces":              {`"items"`, ` "items"`},
		"item id":             {`"` + id + `"`, `"../x"`},
		"device":              {`"ann"`, `"a/b"`},
		"place":               {`"p":"`, `"p":"-`},
		"not an object":       {`{"kind":"p","text":"x"}`, `"x"`},
		"unsorted data":       {`{"kind":"p","text":"x"}`, `{"text":"x","kind":"p"}`},
		"unseen number":       {`"seen":{"ann":`, `"seen":{"ann":1,"bob":`},
		"text after the end":  {`}}}`, `}}} {}`},
		"nothing":             {good, "null"},
		"too large a version": {`"text":"x"`, `"text":"` + strings.Repeat("x", MaxData) + `"`},
	} {
		if bad := strings.Replace(good, change[0], change[1], 1); bad == good {
			t.Errorf("%s: the test changes nothing", name)
		} else if _, err := Parse([]byte(bad), t0); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	// SECURITY: a clock that is far ahead would win every later disagreement (CWE-345).
	if _, err := Parse([]byte(good), t0.Add(-time.Hour)); err == nil || !strings.Contains(err.Error(), "clock") {
		t.Errorf("%v", err)
	}
	for _, bad := range [][]byte{[]byte("[]"), []byte("{} {}"), []byte("null"), bytes.Repeat([]byte("x"), MaxData+1)} {
		if _, err := d.Add("ann", t0, "", bad); err == nil {
			t.Errorf("%.20q was accepted", bad)
		}
	}
	if _, err := d.Add("Ann!", t0, "", text("x")); err == nil {
		t.Error("a wrong device name was accepted")
	}
	if d.Set("ann", t0, "../x", "", text("x")) == nil || d.Move("ann", t0, id, id) == nil || d.Move("ann", t0, id, "none") == nil {
		t.Error("a wrong item was accepted")
	}
}

// TestLongPage: a pasted text of the largest size, in order and with short places, although the title came first.
func TestLongPage(t *testing.T) {
	d := New()
	must(t, d.SetTitle("ann", t0, "T"))
	data := make([][]byte, MaxItems-1)
	for i := range data {
		data[i] = text(fmt.Sprint(i))
	}
	ids, err := d.AddAll("ann", t0, "", data)
	must(t, err)
	if !slices.Equal(d.Blocks(), ids) || len(d.Items[ids[len(ids)-1]].Pos) != width {
		t.Fatal("wrong order or long places")
	}
	if _, err := d.Add("ann", t0, "", text("one too many")); err == nil {
		t.Error("more than the limit")
	}
	if _, err := d.AddAll("ann", t0, "", [][]byte{text("x"), []byte("bad")}); err == nil || len(d.Items) != MaxItems {
		t.Error("all or none")
	}
	if d.Move("ann", t0, ids[0], TitleID) == nil {
		t.Error("the title is not a place in the page")
	}
	_ = clone(t, d)
}

func FuzzParse(f *testing.F) {
	d := New()
	_, _ = d.Add("ann", t0, "", text("x"))
	b, _ := d.Encode()
	f.Add(b)
	f.Fuzz(func(t *testing.T, b []byte) {
		if d, err := Parse(b, t0); err == nil {
			d.Merge(d)
			if again, err := d.Encode(); err != nil || !bytes.Equal(again, b) {
				t.Fatal("not the same after joining with itself")
			}
			_ = d.HTML()
		}
	})
}

const sample = `# My page

First line
second line

## Part one

- a
    - b
1. c
- [x] done
- [ ] open

> said
> twice

` + "```\n<script>alert(1)</script>\n- no list\n```" + `

---

### Deeper
`

func TestMarkdown(t *testing.T) {
	d := New()
	title, blocks, err := ParseMarkdown(sample)
	must(t, err)
	must(t, d.SetTitle("ann", t0, title))
	after := ""
	for _, b := range blocks {
		data, err := b.Data()
		must(t, err)
		after, err = d.Add("ann", t0, after, data)
		must(t, err)
	}
	if got := d.Markdown(); got != sample {
		t.Errorf("changed on the way:\n%s", got)
	}
	// Other people's Markdown: Windows lines, other marks, a table that stays text, a file without a title.
	_, blocks, err = ParseMarkdown("\ufeff## H\r\n* a\r\n  * b\r\n2) c\r\n| x | y |\r\n")
	must(t, err)
	want := []Block{{Kind: "h1", Text: "H"}, {Kind: "li", Text: "a"}, {Kind: "li", Text: "b", Indent: 1}, {Kind: "ol", Text: "c"}, {Kind: "p", Text: "| x | y |"}}
	if !slices.Equal(blocks, want) {
		t.Errorf("%+v", blocks)
	}
	if _, _, err := ParseMarkdown("a\xff"); err == nil {
		t.Error("not text, but accepted")
	}
	if _, _, err := ParseMarkdown("```\nnever closed"); err != nil {
		t.Error(err)
	}
}

func TestHTMLIsSafe(t *testing.T) {
	d := New()
	must(t, d.SetTitle("ann", t0, `</title><script>alert(1)</script>`))
	for _, s := range []string{`<img src=x onerror=alert(1)>`, `[x](javascript:alert(1))`, `[y](https://a.example/"onmouseover="alert(1))`,
		`[ok](https://a.example/?q=1&r=2)`, "**bold** *it* `<b>`"} {
		_, err := d.Add("ann", t0, "", text(s))
		must(t, err)
	}
	code, _ := Block{Kind: "code", Text: "</code><script>"}.Data()
	_, err := d.Add("ann", t0, "", code)
	must(t, err)
	h := string(d.HTML())
	for _, no := range []string{"<script", "<img", `href="javascript`, `"onmouseover`} {
		if strings.Contains(h, no) {
			t.Errorf("%s is in the page", no)
		}
	}
	for _, yes := range []string{`<a href="https://a.example/?q=1&amp;r=2" rel="noopener noreferrer nofollow">ok</a>`, "<strong>bold</strong> <em>it</em> <code>&lt;b&gt;</code>"} {
		if !strings.Contains(h, yes) {
			t.Errorf("%s is missing", yes)
		}
	}
	if (Block{Kind: "html"}).valid() || BlockOf(Version{Data: []byte(`{"kind":"new","text":"t","indent":99}`)}) != (Block{Kind: "p", Text: "t", Indent: 6}) {
		t.Error("unknown kinds")
	}
}

func (b Block) valid() bool { _, err := b.Data(); return err == nil }
