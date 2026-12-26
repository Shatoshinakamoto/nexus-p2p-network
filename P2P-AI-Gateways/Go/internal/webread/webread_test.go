package webread

import (
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"
)

func addr(s string) *url.URL {
	u, err := url.Parse(s)
	if err != nil {
		panic(err)
	}
	return u
}

func TestRobots(t *testing.T) {
	const txt = `# rules
User-agent: *
Disallow: /private
Allow: /private/open
Disallow: /*.php$
Crawl-delay: 2.5

User-agent: badbot
User-agent: p2p-ai-web-fetch
Disallow: /only-us/
Disallow:
Sitemap: https://a.example/map.xml
`
	r := ParseRobots(txt, "other")
	for p, want := range map[string]bool{"/": true, "": true, "/private": false, "/private/x": false, "/private/open/x": true, "/a.php": false,
		"/a.php?x=1": true, "/a.phpx": true, "/only-us/x": true} {
		if got := r.Allowed(addr("https://a.example" + p)); got != want {
			t.Errorf("%s: %v", p, got)
		}
	}
	if r.Delay != 2500*time.Millisecond || len(r.Sitemaps) != 1 {
		t.Errorf("delay %v, sitemaps %v", r.Delay, r.Sitemaps)
	}
	us := ParseRobots(txt, "p2p-ai-web-fetch") // its own group replaces the general one
	if us.Allowed(addr("https://a.example/only-us/x")) || !us.Allowed(addr("https://a.example/private")) || us.Delay != 0 {
		t.Error("the named group was not used")
	}
	if DenyAll.Allowed(addr("https://a.example/x")) || !AllowAll.Allowed(addr("https://a.example/x")) {
		t.Error("the two fixed sets are wrong")
	}
	if d := ParseRobots("user-agent: *\ncrawl-delay: 1e300", "x").Delay; d != MaxDelay {
		t.Errorf("an endless delay became %v", d)
	}
	// The RFC's example: the longest rule wins, whatever the order.
	r = ParseRobots("User-Agent: *\nAllow: /example/page/\nDisallow: /example/page/disallowed.gif", "x")
	if r.Allowed(addr("https://a/example/page/disallowed.gif")) || !r.Allowed(addr("https://a/example/page/x")) {
		t.Error("the longest rule does not win")
	}
	fits := func(pattern, p string) bool { x, ok := newRule(pattern, false, maxStars); return ok && x.fits(p) }
	if !fits("/a*b*c$", "/axxbyybzzc") || fits("/a*b*c$", "/axxbyybzz") || !fits("/a*", "/a") || fits("/a$", "/ab") || !fits("/a***b", "/axb") {
		t.Error("wildcards")
	}
}

// TestHostileRobots: rules that are made to be slow are cut, and only ever become stricter (CWE-407).
func TestHostileRobots(t *testing.T) {
	path := "https://a.example/" + strings.Repeat("a", 2000)
	for name, line := range map[string]string{
		"many stars":     "Disallow: /" + strings.Repeat("*a", 100) + "b\n",
		"many rules":     "Disallow: /*" + strings.Repeat("a", 100) + "b\n",
		"many beginning": "Disallow: /" + strings.Repeat("a", 200) + "b\n",
	} {
		r := ParseRobots("User-agent: *\n"+strings.Repeat(line, 490<<10/len(line)), "x")
		start := time.Now()
		for range 1000 { // a sitemap can name 20,000 addresses
			r.Allowed(addr(path))
		}
		if d := time.Since(start); d > 3*time.Second {
			t.Errorf("%s: 1000 addresses took %v", name, d)
		}
	}
	long := "/a" + strings.Repeat("*b", maxStars) + "*never$"
	r := ParseRobots("User-agent: *\nDisallow: "+long, "x")
	if r.Allowed(addr("https://a.example/a" + strings.Repeat("b", maxStars))) {
		t.Error("a cut rule allows what it should forbid")
	}
	r = ParseRobots("User-agent: *\nDisallow: /a\nAllow: "+long, "x")
	if r.Allowed(addr("https://a.example/a" + strings.Repeat("b", maxStars))) {
		t.Error("an allow with too many stars was cut instead of left out")
	}
	r = ParseRobots("User-agent: *\n"+strings.Repeat("Disallow: /x*y\n", maxWild)+"Disallow: /q*z\nAllow: /q*1\n", "x")
	if r.Allowed(addr("https://a.example/q1")) || !r.Allowed(addr("https://a.example/x1")) {
		t.Error("rules beyond the limit are not stricter")
	}
}

func TestSitemapAndScope(t *testing.T) {
	got, nested := Sitemap("<urlset><url><loc> https://a.example/x?a=1&amp;b=2 </loc></url><url><loc><![CDATA[https://a.example/y]]></loc></url><loc>half", 10)
	if nested || !reflect.DeepEqual(got, []string{"https://a.example/x?a=1&b=2", "https://a.example/y"}) {
		t.Errorf("%v %v", got, nested)
	}
	if got, nested = Sitemap("<sitemapindex><loc>https://a.example/1.xml</loc><loc>https://a.example/2.xml</loc>", 1); !nested || len(got) != 1 {
		t.Errorf("%v %v", got, nested)
	}
	if got, _ = Sitemap("https://a.example/1\nnot one\nhttps://a.example/2\n", 9); len(got) != 2 {
		t.Errorf("text sitemap: %v", got)
	}
	s := Scope{Host: "a.example", Include: []string{"/docs/"}, Exclude: []string{"/docs/old/"}}
	for raw, want := range map[string]bool{"https://A.example./docs/x#top": true, "https://a.example/docs/old/x": false, "https://a.example/": false,
		"https://b.a.example/docs/x": false, "https://a.example.evil.example/docs/x": false, "https://a.example/docs/x.PDF": false} {
		u, ok := Clean(raw)
		if !ok || s.Has(u) != want {
			t.Errorf("%s: %v %v", raw, ok, u)
		}
	}
	for _, raw := range []string{"ftp://a.example/", "https://u:p@a.example/", "/x", "https:///x", "https://a.example/" + strings.Repeat("x", 2048)} {
		if _, ok := Clean(raw); ok {
			t.Errorf("%.40s accepted", raw)
		}
	}
}

func TestQuotesMustBeOnThePage(t *testing.T) {
	p := NewPage("# The **Widget**\n\nIt costs [1,299 euros](https://a.example/p) — tax\nincluded. “Fast” and `small`. Straße")
	for _, q := range []string{"the widget", "It costs 1,299 euros - tax included.", `"fast" and small`, "STRASSE"[:4], "straße"} {
		want := q != "STRA"
		if p.Has(q, 3) != want {
			t.Errorf("%q: %v", q, !want)
		}
	}
	for _, q := range []string{"", "it", "costs 299 euros", "idget", "tax included fast costs", "https://a.example/p"} {
		if p.Has(q, 3) {
			t.Errorf("%q counts as a quote", q)
		}
	}
}

func TestDiffAndSections(t *testing.T) {
	c := Diff("a\nb\n\nc  d\nx", "c d\na\nnew\nx\nx", 1)
	if !reflect.DeepEqual(c, &Change{Added: []string{"new"}, Removed: []string{"b"}, More: 1}) {
		t.Errorf("%+v", c)
	}
	if Diff("a\n b", "b\na\n", 5) != nil {
		t.Error("moved lines are no change")
	}
	big := Diff("", strings.Repeat("\x01", 400)+"\n"+strings.Repeat("<", 400)+"\nshort", 9)
	big.Trim(2500) // the first line alone takes 2400 bytes as JSON
	if len(big.Added) != 1 || big.More != 2 {
		t.Errorf("%+v", big)
	}
	got := Sections("intro\n# A\ntext\n```\n# no heading\n```\n## B\n")
	if len(got) != 3 || got[0].Text != "intro" || got[1].Heading != "A" || !strings.Contains(got[1].Text, "# no heading") || got[2].Level != 2 {
		t.Errorf("%+v", got)
	}
}

func TestSchema(t *testing.T) {
	s, err := ParseSchema([]byte(`{"type":"object","required":["price","stock"],"properties":{"price":{"type":"number","description":"with tax"},
		"name":{"type":"string"},"stock":{"type":"integer"},"tags":{"type":"array","items":{"type":"string"}},"sold":{"type":"boolean"},"size":{"type":"string","enum":["S","M"]}}}`))
	if err != nil || len(s.Fields) != 6 || !strings.Contains(s.Describe(), "- price (number): with tax") {
		t.Fatal(err)
	}
	page := NewPage("Blue lamp, only 1,299.00 euros. Red and green. Sold out. Size: L")
	rows, missing, err := s.Check([]byte(`{"price":{"value":1299,"quote":"only 1,299.00 euros"},"name":{"value":"Lamp in blue","quote":"Blue lamp"},
		"stock":{"value":7,"quote":"seven left"},"tags":{"value":["red","green"],"quote":"Red and green"},"sold":{"value":true,"quote":"Sold out"},
		"size":{"value":"L","quote":"Size: L"},"extra":{"value":1,"quote":"Blue"}}`), page)
	if err != nil || len(rows) != 1 || missing != 1 {
		t.Fatalf("%v %d %v", rows, missing, err)
	}
	r := rows[0]
	if !r["price"].Exact || r["name"].Exact || r["name"].Value == nil || !r["tags"].Exact || r["sold"].Value != true || len(r) != 6 {
		t.Errorf("%+v", r)
	}
	// SECURITY: a value without its words on the page is not passed on.
	if r["stock"].Value != nil || r["stock"].Reason != "quote_not_on_page" || r["size"].Reason != "wrong_type" {
		t.Errorf("%+v", r)
	}
	list, err := ParseSchema([]byte(`{"type":"array","items":{"type":"object","properties":{"n":{"type":"string"}}}}`))
	if err != nil || !list.List {
		t.Fatal(err)
	}
	rows, _, _ = list.Check([]byte(`{"items":[{"n":{"value":"Red","quote":"Red"}},{"n":{"value":"x","quote":"not there"}}]}`), page)
	if len(rows) != 1 {
		t.Errorf("a row without any source was kept: %v", rows)
	}
	for _, bad := range []string{`{}`, `[]`, `{"type":"object"}`, `{"type":"object","properties":{"a b":{"type":"string"}}}`,
		`{"type":"object","properties":{"a":{"type":"object","properties":{"b":{"type":"string"}}}}}`, `{"type":"object","properties":{"a":{"$ref":"file:///etc/passwd"}}}`,
		`{"type":"string"}`, `{"type":"array"}`} {
		if _, err := ParseSchema([]byte(bad)); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

func FuzzForeignText(f *testing.F) {
	f.Add("user-agent: *\ndisallow: /*a$", "[a](b) “x” <loc>https://a.example</loc>")
	f.Fuzz(func(t *testing.T, a, b string) {
		ParseRobots(a, "x").Allowed(addr("https://a.example/abc"))
		Sitemap(b, 5)
		Sections(b)
		Diff(a, b, 3)
		NewPage(a).Has(b, 1)
		_, _ = ParseSchema([]byte(a))
	})
}
