package webrunner

// htmltext.go -- turns an HTML page into plain text a language model can read
// (docs/features/web-fetch.md, "From page to text").
//
// Purpose: a model should get the words of a page, not its markup. One pass over the bytes:
// tags are dropped, scripts and styles are skipped, headings, lists, tables and code blocks keep
// a simple plain-text shape, and links are collected separately.
//
// Inputs / trust boundary: the page is written by anyone on the internet (untrusted). The output
// is still untrusted data for the caller; this file only makes it smaller and plainer.
//
// SECURITY:
//   - Not a browser: nothing is executed, no resource of the page is loaded, no script runs
//     (OWASP LLM01, LLM05).
//   - Text a person would not see is the usual carrier of injected instructions. Dropped here:
//     comments, scripts, styles, elements marked `hidden`, `aria-hidden="true"` or with an inline
//     `display:none` / `visibility:hidden`, and invisible characters (zero width, direction
//     overrides, Unicode tag characters, control characters). This lowers the risk and does not
//     remove it: text hidden by a style sheet still comes through (OWASP LLM01).
//   - Bounded: one pass, no recursion, no regular expressions, output capped by the caller's
//     limit (CWE-400, CWE-674, CWE-1333).
//   - Only the standard library: no HTML parser package to keep patched (NIST SP 800-161).
//
// Dependencies: standard library (`html` for character references).

import (
	"html"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Link is one link of a page: its visible text and its absolute address.
type Link struct {
	Text string `json:"text"`
	URL  string `json:"url"`
}

const (
	maxTitleRunes    = 200
	maxLinkTextRunes = 100
	maxLinkURLBytes  = 500
	// mainMinBytes: when the page marks its content with <main> or <article> and that part has at
	// least this much text, only that part is returned (menus and footers are left out).
	mainMinBytes = 400
)

// rawSkip are elements whose content is never text for a reader. Their content is skipped up to
// the closing tag without looking inside.
var rawSkip = map[string]bool{"script": true, "style": true, "noscript": true, "template": true,
	"svg": true, "math": true, "iframe": true, "object": true, "canvas": true, "textarea": true}

// voidTags have no content and no closing tag.
var voidTags = map[string]bool{"area": true, "base": true, "br": true, "col": true, "embed": true,
	"hr": true, "img": true, "input": true, "link": true, "meta": true, "source": true, "track": true, "wbr": true}

// blockBreaks is how many line breaks a tag asks for (before an opening tag and after a closing one).
var blockBreaks = map[string]int{
	"p": 2, "blockquote": 2, "ul": 2, "ol": 2, "dl": 2, "table": 2, "pre": 2, "hr": 2,
	"h1": 2, "h2": 2, "h3": 2, "h4": 2, "h5": 2, "h6": 2,
	"div": 1, "section": 1, "article": 1, "main": 1, "header": 1, "footer": 1, "nav": 1, "aside": 1,
	"li": 1, "tr": 1, "br": 1, "dt": 1, "dd": 1, "form": 1, "figure": 1, "figcaption": 1,
	"details": 1, "summary": 1, "title": 1, "address": 1, "fieldset": 1, "caption": 1,
}

// dropRune reports whether r must not reach the model: control characters (except line break and
// tab) and characters that are invisible or change the reading direction.
//
// SECURITY: such characters hide instructions from a person who reviews the text (OWASP LLM01).
func dropRune(r rune) bool {
	switch {
	case r == '\n' || r == '\t':
		return false
	case r < 0x20 || (r >= 0x7f && r < 0xa0): // C0, DEL, C1
		return true
	case r == 0xad: // soft hyphen
		return true
	case r >= 0x200b && r <= 0x200f: // zero width, direction marks
		return true
	case r >= 0x202a && r <= 0x202e: // direction embedding and override
		return true
	case r >= 0x2060 && r <= 0x206f: // word joiner, invisible operators, direction isolates
		return true
	case r == 0xfeff: // byte order mark, zero width no-break space
		return true
	case r >= 0xe0000 && r <= 0xe007f: // Unicode tag characters
		return true
	case r >= 0xfff9 && r <= 0xfffb: // interlinear annotation
		return true
	}
	return false
}

// isSpace reports whether r is white space for collapsing (a no-break space counts).
func isSpace(r rune) bool {
	return r == ' ' || r == '\n' || r == '\t' || r == '\r' || r == '\f' || r == '\v' || r == 0xa0 ||
		r == 0x2028 || r == 0x2029 || r == 0x3000 || (r >= 0x2000 && r <= 0x200a)
}

// textOut collects text with white space collapsed, at most max bytes.
type textOut struct {
	b     []byte
	max   int
	full  bool // text was dropped because max was reached
	nl    int  // line breaks at the end of b
	space bool // a space is owed before the next visible character
}

// put appends s unless the limit is reached. After the first piece that did not fit nothing more
// is taken, so the text ends at one clean cut.
func (t *textOut) put(s string) {
	if t.full || len(t.b)+len(s) > t.max {
		t.full = true
		return
	}
	t.b = append(t.b, s...)
}

// putRune is put for one character.
func (t *textOut) putRune(r rune) {
	if t.full || len(t.b)+utf8.RuneLen(r) > t.max {
		t.full = true
		return
	}
	t.b = utf8.AppendRune(t.b, r)
}

// brk makes the text end with at least n line breaks (never at the very start).
func (t *textOut) brk(n int) {
	t.space = false
	if len(t.b) == 0 {
		return
	}
	for t.nl < n {
		t.put("\n")
		t.nl++
	}
}

// lineEmpty reports whether nothing was written on the current line yet.
func (t *textOut) lineEmpty() bool { return len(t.b) == 0 || t.nl > 0 }

// write appends s. Outside a code block runs of white space become one space and leading white
// space of a line is dropped; inside (pre) the text is kept as written.
func (t *textOut) write(s string, pre bool) {
	for _, r := range s {
		if r == utf8.RuneError || dropRune(r) {
			continue
		}
		if pre {
			if r == '\r' {
				continue
			}
			if r == '\n' {
				t.put("\n")
				t.nl++
				continue
			}
			t.putRune(r)
			t.nl = 0
			continue
		}
		if isSpace(r) {
			if !t.lineEmpty() {
				t.space = true
			}
			continue
		}
		if t.space {
			t.put(" ")
			t.space = false
		}
		t.putRune(r)
		t.nl = 0
	}
}

func (t *textOut) String() string { return strings.TrimSpace(string(t.b)) }

// indexCloseTag returns the index in s of "</name" (any letter case) followed by a character that
// ends a tag name, or -1.
func indexCloseTag(s, name string) int {
	from := 0
	for {
		k := strings.Index(s[from:], "</")
		if k < 0 {
			return -1
		}
		at := from + k
		end := at + 2 + len(name)
		if end <= len(s) && strings.EqualFold(s[at+2:end], name) &&
			(end == len(s) || s[end] == '>' || s[end] == ' ' || s[end] == '\t' || s[end] == '\n' || s[end] == '\r' || s[end] == '/') {
			return at
		}
		from = at + 2
	}
}

// tagInfo is what the scanner keeps of one tag.
type tagInfo struct {
	name    string // lower case
	closing bool
	href    string
	hidden  bool
	end     int // index after the tag's '>' (or len(src))
}

// isNameStart reports whether c can start a tag name.
func isNameStart(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') }

// parseTag reads the tag that starts at src[i] == '<' (followed by a letter or by "/letter").
// Attribute values in quotes may hold '>'; a tag that is never closed runs to the end of src.
func parseTag(src string, i int) tagInfo {
	n := len(src)
	j := i + 1
	var t tagInfo
	if j < n && src[j] == '/' {
		t.closing = true
		j++
	}
	start := j
	for j < n && (isNameStart(src[j]) || (src[j] >= '0' && src[j] <= '9') || src[j] == '-' || src[j] == ':' || src[j] == '_') {
		j++
	}
	t.name = strings.ToLower(src[start:j])
	for j < n {
		// Between attributes.
		for j < n && (src[j] == ' ' || src[j] == '\t' || src[j] == '\n' || src[j] == '\r' || src[j] == '\f' || src[j] == '/') {
			j++
		}
		if j >= n {
			break
		}
		if src[j] == '>' {
			j++
			t.end = j
			return t
		}
		as := j
		for j < n && src[j] != '=' && src[j] != '>' && src[j] != ' ' && src[j] != '\t' && src[j] != '\n' && src[j] != '\r' && src[j] != '\f' && src[j] != '/' {
			j++
		}
		if j == as { // a lone '=': step over it so the loop always moves on
			j++
			continue
		}
		attr := src[as:j]
		for j < n && (src[j] == ' ' || src[j] == '\t' || src[j] == '\n' || src[j] == '\r' || src[j] == '\f') {
			j++
		}
		val := ""
		if j < n && src[j] == '=' {
			j++
			for j < n && (src[j] == ' ' || src[j] == '\t' || src[j] == '\n' || src[j] == '\r' || src[j] == '\f') {
				j++
			}
			if j < n && (src[j] == '"' || src[j] == '\'') {
				q := src[j]
				j++
				vs := j
				for j < n && src[j] != q {
					j++
				}
				val = src[vs:j]
				if j < n {
					j++
				}
			} else {
				vs := j
				for j < n && src[j] != '>' && src[j] != ' ' && src[j] != '\t' && src[j] != '\n' && src[j] != '\r' && src[j] != '\f' {
					j++
				}
				val = src[vs:j]
			}
		}
		if t.closing {
			continue
		}
		switch {
		case strings.EqualFold(attr, "href"):
			if t.href == "" {
				t.href = val
			}
		case strings.EqualFold(attr, "hidden"):
			// `hidden` and `hidden="hidden"` hide; `hidden="until-found"` is shown when searched for.
			t.hidden = t.hidden || !strings.EqualFold(strings.TrimSpace(val), "until-found")
		case strings.EqualFold(attr, "aria-hidden"):
			t.hidden = t.hidden || strings.EqualFold(strings.TrimSpace(val), "true")
		case strings.EqualFold(attr, "style"):
			if len(val) <= 2000 {
				s := strings.ToLower(strings.Join(strings.Fields(html.UnescapeString(val)), ""))
				t.hidden = t.hidden || strings.Contains(s, "display:none") || strings.Contains(s, "visibility:hidden")
			}
		}
	}
	t.end = n
	return t
}

// oneLine collapses white space in s, drops invisible characters and cuts it to maxRunes.
func oneLine(s string, maxRunes int) string {
	t := textOut{max: maxRunes * utf8.UTFMax}
	t.write(s, false)
	out := t.String()
	if utf8.RuneCountInString(out) > maxRunes {
		r := []rune(out)
		out = strings.TrimSpace(string(r[:maxRunes]))
	}
	return out
}

// HTMLToText returns the title of an HTML page, its readable text (at most maxText bytes; cut is
// true when text was dropped for that limit) and, when maxLinks > 0, up to maxLinks distinct
// http(s) links resolved against base.
//
// Parameters: src is the page, already valid UTF-8; base is the address the page came from (may
// be nil: then relative links are dropped).
//
// Security: see the file header. The result is untrusted text.
func HTMLToText(src string, base *url.URL, maxText, maxLinks int) (title, text string, links []Link, cut bool) {
	return htmlToText(src, base, maxText, maxLinks, false)
}

// HTMLToMarkdown is HTMLToText with the page's shape kept as Markdown: links in the text, inline code, numbered
// lists and table headers. Pictures are left out.
//
// SECURITY: only http and https addresses become links, and no picture is ever named: a program that shows Markdown would
// load it, and its address can carry data out (OWASP LLM02, LLM05).
func HTMLToMarkdown(src string, base *url.URL, maxText, maxLinks int) (title, text string, links []Link, cut bool) {
	return htmlToText(src, base, maxText, maxLinks, true)
}

// pageLink returns the absolute address of a link on a page, or "" when it is not one a reader may follow.
func pageLink(base *url.URL, href string) string {
	href = strings.TrimSpace(html.UnescapeString(href))
	if base == nil || href == "" || len(href) > maxLinkURLBytes || strings.HasPrefix(href, "#") {
		return ""
	}
	u, err := base.Parse(href)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return ""
	}
	u.Fragment = ""
	if abs := u.String(); len(abs) <= maxLinkURLBytes {
		return abs
	}
	return ""
}

// mdLabel makes text safe inside the brackets of a link, and mdAddress an address inside its parentheses.
var (
	mdLabel   = strings.NewReplacer("[", "\\[", "]", "\\]", "`", "'")
	mdAddress = strings.NewReplacer("(", "%28", ")", "%29", "<", "%3C", ">", "%3E", " ", "%20")
)

// linkFrom turns the text written since start into a Markdown link to abs. Text with a line break inside (a whole card that
// is one link) becomes one line. A cut text is left as it is.
func (t *textOut) linkFrom(start int, abs string) {
	if t.full || start < 0 || start > len(t.b) {
		return
	}
	piece := string(t.b[start:])
	lead := len(piece) - len(strings.TrimLeft(piece, " \n"))
	label := strings.TrimLeft(oneLine(piece, maxLinkTextRunes), "#-* ")
	if label == "" {
		return
	}
	keep := t.b[:start+lead]
	t.b = keep
	t.space = false
	t.put("[" + mdLabel.Replace(label) + "](" + mdAddress.Replace(abs) + ")")
	if t.nl = 0; t.full { // no room for the address: the words are worth more
		t.full = false
		t.put(label)
	}
}

func htmlToText(src string, base *url.URL, maxText, maxLinks int, md bool) (title, text string, links []Link, cut bool) {
	all := &textOut{max: maxText}
	mainOut := &textOut{max: maxText}
	mainDepth, preDepth := 0, 0
	titleDone := false
	emit := func(s string) {
		all.write(s, preDepth > 0)
		if mainDepth > 0 {
			mainOut.write(s, preDepth > 0)
		}
	}
	// lit appends fixed text (list marks, code fences) as it is.
	lit := func(s string) {
		for _, t := range []*textOut{all, mainOut} {
			if t == mainOut && mainDepth == 0 {
				continue
			}
			if t.space {
				t.put(" ")
				t.space = false
			}
			t.put(s)
			if strings.HasSuffix(s, "\n") {
				t.nl = 1
			} else {
				t.nl = 0
			}
		}
	}
	brk := func(n int) {
		all.brk(n)
		if mainDepth > 0 {
			mainOut.brk(n)
		}
	}
	seen := map[string]bool{}
	linkStart, linkMain, linkHref := -1, -1, ""
	closeLink := func() {
		if linkStart < 0 {
			return
		}
		start, abs := linkStart, pageLink(base, linkHref)
		linkStart, linkHref = -1, ""
		if abs == "" || start > len(all.b) {
			return
		}
		label := oneLine(string(all.b[start:]), maxLinkTextRunes)
		if md {
			all.linkFrom(start, abs)
			if mainDepth > 0 {
				mainOut.linkFrom(linkMain, abs)
			}
		}
		if label == "" || len(links) >= maxLinks || seen[abs] {
			return
		}
		seen[abs] = true
		links = append(links, Link{Text: label, URL: abs})
	}

	// Markdown only: the numbers of open lists (-1 for a list with marks), and the cells of the first table row.
	var lists []int
	cells, headRow := 0, false
	// mark writes an inline sign such as ` next to a word, never on its own between spaces.
	mark := func(s string, opening bool) {
		if !md || preDepth > 0 || linkStart >= 0 {
			return
		}
		if !opening {
			for _, t := range []*textOut{all, mainOut} {
				t.space = false // "word `" is no closing sign
			}
		}
		lit(s)
	}

	n := len(src)
	i := 0
	for i < n {
		lt := strings.IndexByte(src[i:], '<')
		if lt < 0 {
			emit(html.UnescapeString(src[i:]))
			break
		}
		if lt > 0 {
			emit(html.UnescapeString(src[i : i+lt]))
		}
		i += lt
		rest := src[i:]
		switch {
		case strings.HasPrefix(rest, "<!--"):
			if k := strings.Index(rest[4:], "-->"); k >= 0 {
				i += 4 + k + 3
			} else {
				i = n
			}
			continue
		case strings.HasPrefix(rest, "<![CDATA["):
			if k := strings.Index(rest[9:], "]]>"); k >= 0 {
				emit(rest[9 : 9+k])
				i += 9 + k + 3
			} else {
				emit(rest[9:])
				i = n
			}
			continue
		case strings.HasPrefix(rest, "<!") || strings.HasPrefix(rest, "<?"):
			if k := strings.IndexByte(rest, '>'); k >= 0 {
				i += k + 1
			} else {
				i = n
			}
			continue
		case len(rest) >= 2 && (isNameStart(rest[1]) || (rest[1] == '/' && len(rest) >= 3 && isNameStart(rest[2]))):
			// a tag: handled below
		default:
			emit("<") // a plain "<" in text, as in "a < b"
			i++
			continue
		}

		t := parseTag(src, i)
		i = t.end
		if t.closing {
			switch t.name {
			case "a":
				closeLink()
			case "code":
				mark("`", false)
			case "ul", "ol":
				if len(lists) > 0 {
					lists = lists[:len(lists)-1]
				}
			case "tr":
				if md && headRow && cells > 0 {
					brk(1)
					lit("|" + strings.Repeat(" --- |", min(cells, 64)))
				}
				headRow, cells = false, 0
			case "pre":
				if preDepth > 0 {
					brk(1)
					lit("```")
					preDepth--
				}
			case "main", "article":
				brk(blockBreaks[t.name])
				if mainDepth > 0 {
					mainDepth--
				}
				continue
			}
			if b := blockBreaks[t.name]; b > 0 && t.name != "br" {
				brk(b)
			}
			continue
		}

		// An opening tag.
		if t.name == "title" && !titleDone {
			// Only the first <title> is looked for, once: a page with thousands of unclosed
			// <title> tags must not cost a search to the end for each of them (CWE-407).
			titleDone = true
			if k := indexCloseTag(src[i:], "title"); k >= 0 {
				title = oneLine(html.UnescapeString(src[i:i+k]), maxTitleRunes)
				i += k
			}
			continue
		}
		if rawSkip[t.name] || (t.hidden && !voidTags[t.name]) {
			// Skip to the closing tag. For a hidden element, tags of the same name inside it are
			// counted, so the element ends at its own closing tag.
			depth := 1
			for depth > 0 && i < n {
				c := indexCloseTag(src[i:], t.name)
				if c < 0 {
					i = n
					break
				}
				if !rawSkip[t.name] {
					depth += countOpenTags(src[i:i+c], t.name)
				}
				depth--
				i = parseTag(src, i+c).end
			}
			continue
		}
		if b := blockBreaks[t.name]; b > 0 {
			brk(b)
		}
		switch t.name {
		case "main", "article":
			mainDepth++
			mainOut.brk(1)
		case "h1", "h2", "h3", "h4", "h5", "h6":
			lit(strings.Repeat("#", int(t.name[1]-'0')) + " ")
		case "ul":
			if len(lists) < 64 {
				lists = append(lists, -1)
			}
		case "ol":
			if len(lists) < 64 {
				lists = append(lists, 0)
			}
		case "li":
			if d := len(lists) - 1; md && d >= 0 {
				lit(strings.Repeat("  ", d))
				if lists[d] >= 0 {
					lists[d]++
					lit(strconv.Itoa(lists[d]) + ". ")
					continue
				}
			}
			lit("- ")
		case "code":
			mark("`", true)
		case "table":
			headRow = true
		case "td", "th":
			if cells++; md && cells == 1 {
				lit("| ")
			}
			if !all.lineEmpty() && (!md || cells > 1) {
				all.space, mainOut.space = false, false
				lit(" | ")
			}
		case "pre":
			preDepth++
			lit("```\n")
		case "a":
			closeLink() // a link inside a link is not valid HTML: the first one ends here
			if (md || maxLinks > 0) && t.href != "" {
				linkStart, linkMain, linkHref = len(all.b), len(mainOut.b), t.href
			}
		}
	}
	closeLink()
	text = all.String()
	cut = all.full
	if m := mainOut.String(); len(m) >= mainMinBytes {
		text, cut = m, mainOut.full
	}
	return title, text, links, cut
}

// countOpenTags counts the opening tags called name in s (comments are not looked at: a count
// that is too high only makes a hidden element end later).
func countOpenTags(s, name string) int {
	count, from := 0, 0
	for {
		k := strings.IndexByte(s[from:], '<')
		if k < 0 {
			return count
		}
		at := from + k + 1
		end := at + len(name)
		if end <= len(s) && strings.EqualFold(s[at:end], name) &&
			(end == len(s) || s[end] == '>' || s[end] == ' ' || s[end] == '\t' || s[end] == '\n' || s[end] == '\r' || s[end] == '/') {
			count++
		}
		from = at
	}
}

// PlainText cleans text that is not HTML: invalid bytes and invisible characters are dropped,
// line endings become "\n", and at most maxText bytes are kept (cut is true when text was dropped).
func PlainText(src string, maxText int) (text string, cut bool) {
	t := textOut{max: maxText}
	blank := 0
	for _, line := range strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n") {
		line = strings.TrimRight(line, " \t\r")
		if line == "" {
			if blank++; blank > 1 {
				continue // at most one empty line in a row
			}
		} else {
			blank = 0
		}
		t.write(line, true)
		t.put("\n")
		if t.full {
			break
		}
	}
	return t.String(), t.full
}
