package shareddoc

// canvas.go -- a drawing area as a shared document (row DSV-32): boxes, texts, notes, lines, frames, freehand lines and comments,
// and its picture as SVG (row DSV-35). The order of the items is what lies on top of what.
//
// Inputs / trust boundaries: shapes come from members, UNTRUSTED. Output: SVG and HTML that other people open in a browser.
//
// Security controls: CWE-79 / CWE-91 the picture is built from numbers that were checked, words of closed lists and escaped text;
// it has no script, no link and nothing to load. CWE-1284 caps on sizes and points.
//
// Dependencies: Go standard library.

import (
	"errors"
	"html"
	"math"
	"strconv"
	"strings"
	"unicode"
)

const (
	maxPoints  = 2000
	lineHeight = 1.3
	inset      = 8
)

// Colors are the names a person picks from, with the colour in the picture. The desktop app has the same list (canvas.ts).
var Colors = map[string]string{"black": "#1f2328", "grey": "#8b949e", "white": "#ffffff", "red": "#cf222e", "orange": "#e16f24",
	"yellow": "#f5d90a", "green": "#2da44e", "blue": "#0969da", "purple": "#8250df", "sand": "#fff3c4", "sky": "#cfe8ff", "mint": "#d3f5dc", "rose": "#ffd9dd"}

func colorOK(s string) bool { return s == "none" || Colors[s] != "" }

var coord = matches(`^-?[0-9]{1,6}(\.[0-9]{1,2})?$`)

var textSizes = map[string]float64{"s": 14, "m": 18, "l": 28, "xl": 44}

var canvasFields = map[string]map[string]check{
	"shape": {"kind": oneOf("rect", "ellipse", "text", "note", "line", "arrow", "draw", "frame"),
		"x": coord, "y": coord, "w": coord, "h": coord, "text": textOK(5000), "fill": colorOK, "stroke": colorOK,
		"width": oneOf("1", "2", "4", "8"), "size": oneOf("s", "m", "l", "xl"), "points": pointsOK},
	"comment": {"x": coord, "y": coord, "text": textOK(2000), "name": line(64), "done": oneOf("yes"), "to": ids(1), "at": matches(`^[0-9]{1,12}$`)},
}

// pointsOK checks "x,y x,y ...", measured from the corner of the shape.
func pointsOK(s string) bool {
	l := strings.Split(s, " ")
	if len(l) > maxPoints {
		return false
	}
	for _, p := range l {
		x, y, ok := strings.Cut(p, ",")
		if !ok || !coord(x) || !coord(y) {
			return false
		}
	}
	return true
}

func num(s string) float64 { f, _ := strconv.ParseFloat(s, 64); return f }

func n2(f float64) string { return strconv.FormatFloat(math.Round(f*100)/100, 'f', -1, 64) }

type box struct{ x0, y0, x1, y1 float64 }

func (r Record) box() box {
	x, y, w, h := num(r.Fields["x"]), num(r.Fields["y"]), num(r.Fields["w"]), num(r.Fields["h"])
	b := box{min(x, x+w), min(y, y+h), max(x, x+w), max(y, y+h)}
	if r.Fields["kind"] == "draw" && r.Fields["points"] != "" {
		for _, p := range strings.Split(r.Fields["points"], " ") {
			px, py, _ := strings.Cut(p, ",")
			b.x0, b.x1 = min(b.x0, x+num(px)), max(b.x1, x+num(px))
			b.y0, b.y1 = min(b.y0, y+num(py)), max(b.y1, y+num(py))
		}
	}
	return b
}

// maxLines is the most lines of one text that are drawn; "…" stands for the rest.
const maxLines = 200

// wrap cuts a text into lines of about width pixels. There are no font tables here: a letter counts as 0.56 of the size, a wide
// one (East Asian and most pictographs) as the whole size. canvas.ts has the same rule, so screen and picture match.
//
// SECURITY: the text comes from any member. Every letter is measured at most twice, and the number of lines has a limit
// (CWE-407, CWE-400).
func wrap(s string, width, size float64) (out []string) {
	wide := func(c rune) float64 {
		if c >= 0x1100 {
			return size
		}
		return 0.56 * size
	}
	width += 0.01 // sums of 0.56 are not exact
	for _, para := range strings.Split(s, "\n") {
		r := []rune(para)
		// The line so far is r[from:to], w wide. It is always one piece of the text, because words keep the space between them.
		from, to, w := 0, 0, 0.0
		for i := 0; i <= len(r); i = to + 1 {
			end, word := i, 0.0
			for ; end < len(r) && r[end] != ' '; end++ {
				word += wide(r[end])
			}
			switch {
			case to > from && w+wide(' ')+word <= width:
				w += wide(' ') + word
			case to > from:
				out = append(out, string(r[from:to]))
				fallthrough
			default:
				from, w = i, word
			}
			to = end
			for w > width && to-from > 1 { // one word that is longer than the line
				k, part := 1, wide(r[from])
				for k < to-from-1 && part+wide(r[from+k]) <= width {
					part += wide(r[from+k])
					k++
				}
				if out = append(out, string(r[from:from+k])); len(out) > maxLines {
					break
				}
				from, w = from+k, w-part
			}
			if len(out) > maxLines {
				break
			}
		}
		if out = append(out, string(r[from:to])); len(out) > maxLines {
			return append(out[:maxLines-1], "…")
		}
	}
	return out
}

func svgText(w *strings.Builder, r Record, b box) {
	f := r.Fields
	if f["text"] == "" {
		return
	}
	size := textSizes[f["size"]]
	if size == 0 {
		size = textSizes["m"]
	}
	color, x, y, anchor := Colors["black"], b.x0+inset, b.y0+inset, "start"
	lines := wrap(f["text"], max(b.x1-b.x0-2*inset, size), size)
	switch f["kind"] {
	case "rect", "ellipse":
		x, anchor = (b.x0+b.x1)/2, "middle"
		y = (b.y0+b.y1)/2 - float64(len(lines))*size*lineHeight/2
		if c := f["fill"]; c == "black" || c == "red" || c == "green" || c == "blue" || c == "purple" {
			color = Colors["white"]
		}
	case "text":
		if c := f["stroke"]; c != "" && c != "none" {
			color = Colors[c]
		}
	case "frame": // its name stands above it
		lines, y = lines[:1], b.y0-size*lineHeight-2
		x = b.x0
	case "line", "arrow", "draw":
		x, y, anchor = (b.x0+b.x1)/2, (b.y0+b.y1)/2-size*lineHeight, "middle"
	}
	w.WriteString(`<text font-size="` + n2(size) + `" fill="` + color + `" text-anchor="` + anchor + `">`)
	for i, l := range lines {
		l = strings.Map(func(c rune) rune { // SECURITY: a control character would make the file invalid XML
			if unicode.IsControl(c) || c == 0xfffe || c == 0xffff {
				return ' '
			}
			return c
		}, l)
		w.WriteString(`<tspan x="` + n2(x) + `" y="` + n2(y+(float64(i)*lineHeight+1)*size) + `">` + html.EscapeString(l) + "</tspan>")
	}
	w.WriteString("</text>\n")
}

// SVG draws the canvas, or only what lies in one frame. Comments are not part of the picture.
func (d *Doc) SVG(frame string) (string, error) {
	shapes := only(d.Parts(KindCanvas), "shape")
	const edge = 24
	b := box{math.Inf(1), math.Inf(1), math.Inf(-1), math.Inf(-1)}
	for _, s := range shapes {
		if x := s.box(); frame == "" {
			b = box{min(b.x0, x.x0-edge), min(b.y0, x.y0-edge), max(b.x1, x.x1+edge), max(b.y1, x.y1+edge)}
			if s.Fields["kind"] == "frame" && s.Fields["text"] != "" {
				b.y0 = min(b.y0, x.y0-3*edge)
			}
		} else if s.ID == frame && s.Fields["kind"] == "frame" {
			b = x
		}
	}
	if math.IsInf(b.x0, 0) {
		if frame != "" {
			return "", errors.New("there is no such frame")
		}
		b = box{0, 0, 400, 300}
	}
	w := &strings.Builder{}
	size := n2(max(b.x1-b.x0, 1)) + `" height="` + n2(max(b.y1-b.y0, 1))
	w.WriteString(`<svg xmlns="http://www.w3.org/2000/svg" width="` + size + `" viewBox="` + n2(b.x0) + " " + n2(b.y0) + " " + n2(max(b.x1-b.x0, 1)) + " " + n2(max(b.y1-b.y0, 1)) +
		`" font-family="system-ui, sans-serif" role="img"><title>` + html.EscapeString(d.Title()) + "</title>\n" +
		`<rect x="` + n2(b.x0) + `" y="` + n2(b.y0) + `" width="` + size + `" fill="#ffffff"/>` + "\n")
	for _, s := range shapes {
		if s.ID != frame {
			svgShape(w, s.Record)
		}
	}
	w.WriteString("</svg>\n")
	return w.String(), nil
}

// svgShape draws one shape. SECURITY: every value is a number written by n2, a colour of the list, or escaped text.
func svgShape(w *strings.Builder, r Record) {
	f, b := r.Fields, r.box()
	paint := func(field, or string) string {
		if c := f[field]; c == "none" {
			return "none"
		} else if c != "" {
			return Colors[c]
		}
		return or
	}
	width := f["width"]
	if width == "" {
		width = "2"
	}
	pen := `" stroke="` + paint("stroke", Colors["black"]) + `" stroke-width="` + width + `"`
	rect := `<rect x="` + n2(b.x0) + `" y="` + n2(b.y0) + `" width="` + n2(b.x1-b.x0) + `" height="` + n2(b.y1-b.y0)
	switch f["kind"] {
	case "rect":
		w.WriteString(rect + `" rx="4" fill="` + paint("fill", "none") + pen + "/>\n")
	case "note":
		w.WriteString(rect + `" rx="2" fill="` + paint("fill", Colors["sand"]) + `"/>` + "\n")
	case "frame":
		w.WriteString(rect + `" fill="` + paint("fill", "none") + `" stroke="` + Colors["grey"] + `" stroke-width="1"/>` + "\n")
	case "ellipse":
		w.WriteString(`<ellipse cx="` + n2((b.x0+b.x1)/2) + `" cy="` + n2((b.y0+b.y1)/2) + `" rx="` + n2((b.x1-b.x0)/2) + `" ry="` + n2((b.y1-b.y0)/2) + `" fill="` + paint("fill", "none") + pen + "/>\n")
	case "line", "arrow":
		x, y := num(f["x"]), num(f["y"])
		x2, y2 := x+num(f["w"]), y+num(f["h"])
		path := "M" + n2(x) + " " + n2(y) + "L" + n2(x2) + " " + n2(y2)
		if f["kind"] == "arrow" {
			a, l := math.Atan2(y2-y, x2-x), 8+2*num(width)
			for _, t := range []float64{a + 2.6, a - 2.6} {
				path += "M" + n2(x2) + " " + n2(y2) + "L" + n2(x2+l*math.Cos(t)) + " " + n2(y2+l*math.Sin(t))
			}
		}
		w.WriteString(`<path d="` + path + `" fill="none" stroke-linecap="round` + pen + "/>\n")
	case "draw":
		if f["points"] == "" {
			return
		}
		var path strings.Builder
		for i, p := range strings.Split(f["points"], " ") {
			x, y, _ := strings.Cut(p, ",")
			path.WriteString(map[bool]string{true: "M", false: "L"}[i == 0] + n2(num(f["x"])+num(x)) + " " + n2(num(f["y"])+num(y)))
		}
		w.WriteString(`<path d="` + path.String() + `" fill="none" stroke-linecap="round" stroke-linejoin="round` + pen + "/>\n")
	}
	svgText(w, r, b)
}
