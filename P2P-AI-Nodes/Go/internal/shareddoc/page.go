package shareddoc

// page.go -- a page of blocks on top of doc.go: what a block may be, Markdown in and out, and the page as one HTML file.
//
// Inputs / trust boundaries: blocks written by other members, and Markdown files from anywhere. Both are plain text here: a text
// is never read as HTML, and nothing is loaded from the network.
// Outputs: Markdown for people; HTML for a published site.
//
// Security controls: CWE-79 every text is escaped and links are http, https or mailto only; the HTML has no script and says so
// in its own policy; CWE-20 closed list of kinds; CWE-1333 no regular expression that can run away (Go's RE2, linear time).
//
// Dependencies: Go standard library.

import (
	"encoding/json"
	"errors"
	"html"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// TitleID is the item that holds the page's title. It is not a block and has no meaning in the order.
const TitleID = "title"

// Kinds of a block. An unknown kind, from a newer program, is shown as a paragraph and kept as it is.
var Kinds = []string{"p", "h1", "h2", "h3", "li", "ol", "todo", "quote", "code", "rule"}

const maxIndent = 6

// Block is the content of an item of a page.
type Block struct {
	Kind   string `json:"kind"`
	Text   string `json:"text"`
	Indent int    `json:"indent,omitempty"` // 0-6, for lists
	Done   bool   `json:"done,omitempty"`   // todo only
}

// Data checks a block that a person wrote and returns it as item data.
func (b Block) Data() ([]byte, error) {
	if !slices.Contains(Kinds, b.Kind) || b.Indent < 0 || b.Indent > maxIndent || !utf8.ValidString(b.Text) {
		return nil, errors.New("this kind of block is not known")
	}
	return json.Marshal(b)
}

// BlockOf reads the content of a version. It never fails: what cannot be read is an empty paragraph.
func BlockOf(v Version) Block {
	var b Block
	_ = json.Unmarshal(v.Data, &b)
	if !slices.Contains(Kinds, b.Kind) {
		b.Kind = "p"
	}
	b.Indent = min(max(b.Indent, 0), maxIndent)
	return b
}

// Title returns the title of the page.
func (d *Doc) Title() string {
	if it := d.Get(TitleID); it != nil {
		return BlockOf(it.Versions[0]).Text
	}
	return ""
}

// SetTitle changes the title. Two titles at the same time: the later one counts.
func (d *Doc) SetTitle(by string, now time.Time, title string) error {
	title = strings.Join(strings.Fields(title), " ")
	if title == "" || utf8.RuneCountInString(title) > 200 {
		return errors.New("a title has 1 to 200 characters")
	}
	b, err := Block{Kind: "p", Text: title}.Data()
	if err != nil {
		return err
	}
	over := ""
	if it := d.Get(TitleID); it != nil {
		over = it.Rev()
	}
	return d.Set(by, now, TitleID, over, b)
}

// Blocks returns the names of the blocks in order, without the title.
func (d *Doc) Blocks() []string {
	return slices.DeleteFunc(d.Order(), func(id string) bool { return id == TitleID })
}

func (d *Doc) newest() []Block {
	var out []Block
	for _, id := range d.Blocks() {
		out = append(out, BlockOf(d.Items[id].Versions[0]))
	}
	return out
}

// Export writes the document in one format: md and html for all kinds, csv for a table, svg for a canvas. part names one view of
// a table or one frame of a canvas; "" is everything.
func (d *Doc) Export(kind, format, part string) ([]byte, error) {
	if part != "" && kind == KindPage {
		return nil, errors.New("a page has no views or frames")
	}
	body, err := "", error(nil)
	switch kind + " " + format {
	case "page md":
		return []byte(d.Markdown()), nil
	case "page html":
		return d.HTML(), nil
	case "table csv":
		return d.CSV(part)
	case "table md":
		body, err = d.tableMarkdown(part)
	case "table html":
		if body, err = d.tableHTML(part); err == nil {
			body = d.wholePage(body)
		}
	case "canvas svg":
		body, err = d.SVG(part)
	case "canvas html":
		if body, err = d.SVG(part); err == nil {
			body = d.wholePage(body)
		}
	default:
		return nil, errors.New("a " + kind + " cannot be written as " + format)
	}
	return []byte(body), err
}

// wholePage puts body, which is HTML that this package made, under the title.
func (d *Doc) wholePage(body string) string {
	t := html.EscapeString(d.Title())
	return pageHead + t + pageStyle + "<h1>" + t + "</h1>\n" + body + "</body>\n</html>\n"
}

// Markdown writes the page as Markdown. ParseMarkdown reads it back to the same blocks, as long as no paragraph looks like Markdown
// itself (a line that starts with "- ", an empty line).
func (d *Doc) Markdown() string {
	var w strings.Builder
	w.WriteString("# " + d.Title() + "\n")
	last := ""
	for _, b := range d.newest() {
		list := b.Kind == "li" || b.Kind == "ol" || b.Kind == "todo"
		if !list || (last != "li" && last != "ol" && last != "todo") {
			w.WriteString("\n")
		}
		last = b.Kind
		pad := strings.Repeat("    ", b.Indent)
		oneLine := strings.ReplaceAll(b.Text, "\n", " ")
		switch b.Kind {
		case "h1", "h2", "h3": // the title is the only # line, so headings start one step lower
			w.WriteString("#" + strings.Repeat("#", int(b.Kind[1]-'0')) + " " + oneLine + "\n")
		case "li":
			w.WriteString(pad + "- " + oneLine + "\n")
		case "ol":
			w.WriteString(pad + "1. " + oneLine + "\n")
		case "todo":
			mark := " "
			if b.Done {
				mark = "x"
			}
			w.WriteString(pad + "- [" + mark + "] " + oneLine + "\n")
		case "quote":
			w.WriteString("> " + strings.ReplaceAll(b.Text, "\n", "\n> ") + "\n")
		case "code":
			fence := "```"
			for strings.Contains(b.Text, fence) {
				fence += "`"
			}
			w.WriteString(fence + "\n" + b.Text + "\n" + fence + "\n")
		case "rule":
			w.WriteString("---\n")
		default:
			w.WriteString(b.Text + "\n")
		}
	}
	return w.String()
}

var (
	listRe = regexp.MustCompile(`^([ \t]*)(?:[-*+]|(\d{1,9})[.)])[ \t]+(?:\[([ xX])\][ \t]+)?(.*)$`)
	headRe = regexp.MustCompile(`^(#{1,6})[ \t]+(.*?)[ \t]*#*$`)
	ruleRe = regexp.MustCompile(`^ {0,3}(?:-[ \t]*){3,}$|^ {0,3}(?:\*[ \t]*){3,}$|^ {0,3}(?:_[ \t]*){3,}$`)
)

// ParseMarkdown reads Markdown into a title and blocks. The title is a first # line; without one it is "". What has no block of
// its own here, such as a table or an HTML tag, stays readable as text.
func ParseMarkdown(text string) (title string, out []Block, err error) {
	if len(text) > MaxDoc/2 || !utf8.ValidString(text) {
		return "", nil, errors.New("the file is too big or is not text")
	}
	lines := strings.Split(strings.ReplaceAll(strings.TrimPrefix(text, "\ufeff"), "\r\n", "\n"), "\n")
	var para []string
	flush := func() {
		if len(para) > 0 {
			out = append(out, Block{Kind: "p", Text: strings.Join(para, "\n")})
			para = nil
		}
	}
	for i := 0; i < len(lines); i++ {
		l := lines[i]
		t := strings.TrimSpace(l)
		if n := len(t) - len(strings.TrimLeft(t, "`")); n >= 3 && !strings.Contains(t[n:], "`") {
			flush()
			var code []string
			for i++; i < len(lines) && strings.TrimSpace(lines[i]) != t[:n]; i++ {
				code = append(code, lines[i])
			}
			out = append(out, Block{Kind: "code", Text: strings.Join(code, "\n")})
			continue
		}
		switch m := listRe.FindStringSubmatch(l); {
		case t == "":
			flush()
		case ruleRe.MatchString(l):
			flush()
			out = append(out, Block{Kind: "rule"})
		case headRe.MatchString(t):
			flush()
			h := headRe.FindStringSubmatch(t)
			if len(h[1]) == 1 && title == "" && len(out) == 0 {
				title = h[2]
				continue
			}
			out = append(out, Block{Kind: "h" + string("1123"[min(len(h[1]), 4)-1]), Text: h[2]})
		case m != nil:
			flush()
			indent := len(strings.ReplaceAll(m[1], "\t", "    "))
			b := Block{Kind: "li", Text: m[4], Indent: min((indent+2)/4, maxIndent)}
			switch {
			case m[3] != "":
				b.Kind, b.Done = "todo", m[3] != " "
			case m[2] != "":
				b.Kind = "ol"
			}
			out = append(out, b)
		case strings.HasPrefix(t, ">"):
			flush()
			var q []string
			for ; i < len(lines) && strings.HasPrefix(strings.TrimSpace(lines[i]), ">"); i++ {
				q = append(q, strings.TrimPrefix(strings.TrimSpace(lines[i])[1:], " "))
			}
			i--
			out = append(out, Block{Kind: "quote", Text: strings.Join(q, "\n")})
		default:
			para = append(para, strings.TrimRight(l, " \t"))
		}
	}
	flush()
	if len(out) > MaxItems {
		return "", nil, errors.New("the file has more than 10,000 parts")
	}
	return title, out, nil
}

// inlineRe finds code, links, bold and italic text in a text that was escaped already.
var inlineRe = regexp.MustCompile("`([^`\n]+)`" + `|\[([^\]\n]+)\]\(((?:https?://|mailto:)[^\s()]+)\)|\*\*([^*\n]+)\*\*|\*([^*\s][^*\n]*)\*`)

func inline(text string) string {
	// SECURITY: escaped first. What the replacement adds are fixed tags; a link is one of three schemes, and a quote in it is
	// already &#34; (CWE-79).
	t := inlineRe.ReplaceAllStringFunc(html.EscapeString(text), func(s string) string {
		m := inlineRe.FindStringSubmatch(s)
		switch {
		case m[1] != "":
			return "<code>" + m[1] + "</code>"
		case m[2] != "":
			return `<a href="` + m[3] + `" rel="noopener noreferrer nofollow">` + m[2] + "</a>"
		case m[4] != "":
			return "<strong>" + m[4] + "</strong>"
		}
		return "<em>" + m[5] + "</em>"
	})
	return strings.ReplaceAll(t, "\n", "<br>\n")
}

const pageHead = `<!doctype html>
<html>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>`

const pageStyle = `</title>
<style>
:root { color-scheme: light dark; }
body { margin: 0 auto; max-width: 44rem; padding: 2rem 1.25rem 4rem; font: 1.05rem/1.6 system-ui, sans-serif; overflow-wrap: anywhere; }
h1, h2, h3, h4 { line-height: 1.25; margin: 1.6em 0 .5em; }
h1 { margin-top: 0; }
p, blockquote, pre, .list { margin: 0 0 .9em; }
.item { display: flex; gap: .6em; }
.mark { flex: none; min-width: 1.2em; text-align: right; }
blockquote { border-left: .2em solid; padding-left: 1em; opacity: .85; }
table { border-collapse: collapse; }
th, td { border: 1px solid #8886; padding: .35em .6em; text-align: left; vertical-align: top; }
svg { max-width: 100%; height: auto; }
pre { padding: 1em; overflow-x: auto; background: #8882; border-radius: .4em; }
</style>
</head>
<body>
`

// HTML writes the page as one file without scripts and without anything to load.
func (d *Doc) HTML() []byte {
	var w strings.Builder
	w.WriteString(pageHead + html.EscapeString(d.Title()) + pageStyle + "<h1>" + html.EscapeString(d.Title()) + "</h1>\n")
	inList := false
	var count [maxIndent + 1]int
	for _, b := range d.newest() {
		list := b.Kind == "li" || b.Kind == "ol" || b.Kind == "todo"
		if list != inList {
			inList = list
			count = [maxIndent + 1]int{}
			if list {
				w.WriteString("<div class=\"list\" role=\"list\">\n")
			} else {
				w.WriteString("</div>\n")
			}
		}
		if list {
			mark := "\u2022"
			for i := b.Indent + 1; i <= maxIndent; i++ {
				count[i] = 0
			}
			switch {
			case b.Kind == "ol":
				count[b.Indent]++
				mark = strconv.Itoa(count[b.Indent]) + "."
			case b.Kind == "todo" && b.Done:
				mark = "\u2611"
			case b.Kind == "todo":
				mark = "\u2610"
			}
			if b.Kind != "ol" {
				count[b.Indent] = 0
			}
			w.WriteString(`<div class="item" role="listitem" style="margin-left:` + strconv.Itoa(2*b.Indent) + `em"><span class="mark">` + mark + "</span><span>" + inline(b.Text) + "</span></div>\n")
			continue
		}
		switch b.Kind {
		case "h1", "h2", "h3":
			tag := "h" + strconv.Itoa(int(b.Kind[1]-'0')+1)
			w.WriteString("<" + tag + ">" + inline(b.Text) + "</" + tag + ">\n")
		case "quote":
			w.WriteString("<blockquote>" + inline(b.Text) + "</blockquote>\n")
		case "code":
			w.WriteString("<pre><code>" + html.EscapeString(b.Text) + "</code></pre>\n")
		case "rule":
			w.WriteString("<hr>\n")
		default:
			w.WriteString("<p>" + inline(b.Text) + "</p>\n")
		}
	}
	if inList {
		w.WriteString("</div>\n")
	}
	w.WriteString("</body>\n</html>\n")
	return []byte(w.String())
}
