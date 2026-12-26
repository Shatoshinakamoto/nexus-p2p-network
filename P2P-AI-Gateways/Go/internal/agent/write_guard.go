package agent

// write_guard.go -- pre-approval write_file escape repair and syntax gate
// (moved from package gateway agent_write_guard.go by ADR-051 R-3, PRC-F-28d, 2026-12-25;
// no behaviour change).
//
// Security controls:
//   - Only applies a fix when verified (PyQuickCheck, go/parser, encoding/json, or strict
//     whole-file escape checks for C-family/shell); JavaScript/TypeScript are never rewritten.
//   - Refusals and notes are fixed sentences plus line numbers; Go parser messages are cleaned
//     via CleanText (OWASP LLM01).
//   - Bounded to one pass over at most 1 MiB of text (CWE-400, CWE-674).
// Dependencies: standard library only (go/parser, encoding/json).

import (
	"encoding/json"
	"go/parser"
	"go/token"
	"path"
	"strconv"
	"strings"
)

// SrcFamily classifies how a file type writes strings and comments for the write guard.
type SrcFamily int

const (
	FamNone SrcFamily = iota
	FamPython
	FamGo
	FamJSON
	FamC
	FamShell
)

// WriteFamily maps a path to its SrcFamily. JavaScript and TypeScript are deliberately absent.
func WriteFamily(p string) SrcFamily {
	switch strings.ToLower(path.Ext(p)) {
	case ".py", ".pyi":
		return FamPython
	case ".go":
		return FamGo
	case ".json":
		return FamJSON
	case ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".java":
		return FamC
	case ".sh", ".bash":
		return FamShell
	}
	return FamNone
}

// WriteGuardExempt reports whether p is a fixture/testdata path excluded from rewriting and refusal.
func WriteGuardExempt(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if seg == "testdata" || seg == "fixtures" {
			return true
		}
	}
	return false
}

// LitEdit replaces n bytes at pos with repl.
type LitEdit struct {
	Pos, N int
	Repl   string
}

// LiteralEscapes finds backslash escapes outside strings (and outside comments for multi-line text).
func LiteralEscapes(fam SrcFamily, s string, oneLine bool) (edits []LitEdit, breaks, others int, ok bool) {
	n := len(s)
	tab := "\t"
	if fam == FamPython {
		tab = "    "
	}
	skipComment := func(i int) int {
		if oneLine {
			if k := strings.Index(s[i:], `\n`); k >= 0 {
				return i + k
			}
			return n
		}
		if k := strings.IndexByte(s[i:], '\n'); k >= 0 {
			return i + k
		}
		return n
	}
	i := 0
	for i < n {
		c := s[i]
		switch {
		case c == '\\':
			switch {
			case strings.HasPrefix(s[i:], `\r\n`):
				edits, breaks, i = append(edits, LitEdit{i, 4, "\n"}), breaks+1, i+4
			case i+1 < n && s[i+1] == 'n':
				edits, breaks, i = append(edits, LitEdit{i, 2, "\n"}), breaks+1, i+2
			case i+1 < n && s[i+1] == 't':
				edits, i = append(edits, LitEdit{i, 2, tab}), i+2
			case i+1 < n && (s[i+1] == '\n' || s[i+1] == '\r'):
				i += 2
			default:
				others++
				i += 2
			}
		case c == '#' && (fam == FamPython || fam == FamShell):
			i = skipComment(i)
		case c == '/' && (fam == FamGo || fam == FamC) && i+1 < n && s[i+1] == '/':
			i = skipComment(i)
		case c == '/' && (fam == FamGo || fam == FamC) && i+1 < n && s[i+1] == '*':
			if k := strings.Index(s[i+2:], "*/"); k >= 0 {
				i += k + 4
			} else {
				i = n
			}
		case fam == FamPython && (c == '"' || c == '\''):
			end, _, fine := PySkipString(s, i, 0)
			if !fine {
				return nil, 0, 0, false
			}
			i = max(end, i+1)
		case c == '"' || c == '\'' || (c == '`' && fam == FamGo):
			j := i + 1
			for j < n && s[j] != c {
				if s[j] == '\\' && c != '`' {
					j++
				} else if s[j] == '\n' && c != '`' {
					break
				}
				j++
			}
			i = min(j+1, n)
		default:
			i++
		}
	}
	return edits, breaks, others, true
}

func applyLitEdits(s string, edits []LitEdit) string {
	var b strings.Builder
	b.Grow(len(s))
	at := 0
	for _, e := range edits {
		b.WriteString(s[at:e.Pos])
		b.WriteString(e.Repl)
		at = e.Pos + e.N
	}
	b.WriteString(s[at:])
	return b.String()
}

// GoParses reports whether src parses as Go, returning a cleaned first error message on failure.
func GoParses(src string) (bool, string) {
	if _, err := parser.ParseFile(token.NewFileSet(), "file.go", src, parser.SkipObjectResolution); err != nil {
		return false, CleanText(err.Error(), 300)
	}
	return true, ""
}

// WriteTextFix converts literal `\n` sequences outside strings into real newlines when verified.
func WriteTextFix(p, text string) (string, int) {
	if !strings.Contains(text, `\n`) || len(text) > 1<<20 || WriteGuardExempt(p) {
		return "", 0
	}
	fam := WriteFamily(p)
	oneLine := !strings.Contains(strings.TrimRight(text, "\r\n"), "\n")
	minBreaks, needCode := 1, false
	switch fam {
	case FamPython:
		if _, msg := PyQuickCheck(text); msg != PyMsgBackslash {
			if msg != "" || !oneLine || !strings.HasPrefix(strings.TrimLeft(text, " "), "#") {
				return "", 0
			}
			minBreaks, needCode = 2, true
		}
	case FamGo:
		if fine, _ := GoParses(text); fine {
			return "", 0
		}
	case FamJSON:
		if json.Valid([]byte(text)) {
			return "", 0
		}
	case FamC:
		if !oneLine {
			return "", 0
		}
		minBreaks = 2
	case FamShell:
		if !oneLine || !strings.HasPrefix(text, "#!") {
			return "", 0
		}
		minBreaks = 2
	default:
		return "", 0
	}
	edits, breaks, _, ok := LiteralEscapes(fam, text, oneLine)
	if !ok || breaks < minBreaks {
		return "", 0
	}
	candidates := []string{applyLitEdits(text, edits)}
	if oneLine {
		var decoded string
		if json.Unmarshal([]byte(`"`+text+`"`), &decoded) == nil {
			candidates = append(candidates, decoded)
		}
	}
	for _, cand := range candidates {
		if cand != text && writeFixVerified(fam, cand) && (!needCode || hasCodeLine(cand)) {
			return cand, strings.Count(cand, "\n") - strings.Count(text, "\n")
		}
	}
	return "", 0
}

func hasCodeLine(text string) bool {
	for _, l := range strings.Split(text, "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			return true
		}
	}
	return false
}

func writeFixVerified(fam SrcFamily, cand string) bool {
	switch fam {
	case FamPython:
		if strings.ContainsAny(cand, "\t\f\v") {
			return false
		}
		_, msg := PyQuickCheck(cand)
		return msg == ""
	case FamGo:
		fine, _ := GoParses(cand)
		return fine
	case FamJSON:
		return json.Valid([]byte(cand))
	case FamC:
		_, breaks, others, ok := LiteralEscapes(fam, cand, false)
		return ok && breaks == 0 && others == 0
	case FamShell:
		_, breaks, _, ok := LiteralEscapes(fam, cand, false)
		first, _, _ := strings.Cut(cand, "\n")
		return ok && breaks == 0 && strings.HasPrefix(first, "#!") && !strings.Contains(first, `\n`)
	}
	return false
}

// WriteSyntaxProblem returns a fixed refusal sentence when Python or Go text cannot parse, else "".
func WriteSyntaxProblem(p, text string) string {
	if WriteGuardExempt(p) || len(text) > 1<<20 {
		return ""
	}
	const hint = " If you meant a line break: inside the JSON of the tool call a line break is written \\n, with ONE backslash."
	switch WriteFamily(p) {
	case FamPython:
		if line, msg := PyQuickCheck(text); msg != "" {
			out := "line " + strconv.Itoa(line) + ": " + msg + "."
			if msg == PyMsgBackslash {
				out += hint
			}
			return out
		}
	case FamGo:
		if fine, msg := GoParses(text); !fine {
			out := msg + "."
			if _, breaks, _, ok := LiteralEscapes(FamGo, text, !strings.Contains(text, "\n")); ok && breaks > 0 {
				out += hint
			}
			return out
		}
	}
	return ""
}

// AgentWriteGuard runs the pre-approval fix and syntax check for a write_file call.
func AgentWriteGuard(args map[string]any) (map[string]any, int, string) {
	p, _ := args["path"].(string)
	text, isText := args["text"].(string)
	if p == "" || !isText || text == "" {
		return args, 0, ""
	}
	fixed, breaks := WriteTextFix(p, text)
	if breaks > 0 {
		out := make(map[string]any, len(args))
		for k, v := range args {
			out[k] = v
		}
		out["text"] = fixed
		args, text = out, fixed
	}
	if problem := WriteSyntaxProblem(p, text); problem != "" {
		return args, 0, "the file was NOT written because its new text cannot parse: " + problem +
			" Fix the text and call write_file again with the whole file."
	}
	return args, breaks, ""
}
