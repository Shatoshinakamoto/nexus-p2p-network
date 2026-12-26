package agent

// py_quick.go -- small dependency-free check of Python source (moved from package gateway
// py_quick.go by ADR-051 R-3, PRC-F-28d, 2026-12-25; no behaviour change).
//
// What it checks:
//   - a backslash outside a string or comment not followed by a line break;
//   - an unexpected indent after a line that did not end with ':';
//   - a missing indented block after a line ending with ':';
//   - an unindent matching no enclosing block.
//
// Security: one pass, no recursion beyond PyMaxNesting, no regular expressions (CWE-400, CWE-674,
// CWE-1333); returns fixed sentences and line numbers only (OWASP LLM01).
// Dependencies: standard library only.

import "strings"

const (
	PyMsgBackslash = "unexpected character after a backslash outside a string"
	PyMsgIndent    = "unexpected indent"
	PyMsgBlock     = "expected an indented block after the line that ends with ':'"
	PyMsgUnindent  = "unindent does not match any outer indentation level"
)

// PyMaxNesting bounds how deep strings may sit inside replacement fields of f/t strings (CWE-674).
const PyMaxNesting = 6

// PyQuickCheck returns (0, "") when src shows none of the four problems, else the 1-based line and fixed message.
func PyQuickCheck(src string) (int, string) {
	if strings.ContainsAny(src, "\f\v") {
		return 0, ""
	}
	n := len(src)
	indents := []int{0}
	depth := 0
	line := 1
	atStart := true
	prevColon := false
	lastSig := byte(0)
	i := 0
	for i < n {
		if atStart {
			j, col := i, 0
			for j < n && (src[j] == ' ' || src[j] == '\t') {
				if src[j] == '\t' {
					return 0, ""
				}
				col++
				j++
			}
			if j >= n {
				break
			}
			switch src[j] {
			case '\n':
				i, line = j+1, line+1
				continue
			case '\r':
				i = j + 1
				continue
			case '#':
				k := strings.IndexByte(src[j:], '\n')
				if k < 0 {
					i = n
				} else {
					i, line = j+k+1, line+1
				}
				continue
			}
			top := indents[len(indents)-1]
			switch {
			case col > top:
				if !prevColon {
					return line, PyMsgIndent
				}
				indents = append(indents, col)
			case prevColon:
				return line, PyMsgBlock
			case col < top:
				for len(indents) > 1 && indents[len(indents)-1] > col {
					indents = indents[:len(indents)-1]
				}
				if indents[len(indents)-1] != col {
					return line, PyMsgUnindent
				}
			}
			atStart, prevColon, lastSig, i = false, false, 0, j
			continue
		}
		c := src[i]
		switch {
		case c == '\n':
			line++
			i++
			if depth == 0 {
				prevColon, atStart = lastSig == ':', true
			}
		case c == '\\':
			switch {
			case i+1 < n && src[i+1] == '\n':
				i, line = i+2, line+1
			case i+2 < n && src[i+1] == '\r' && src[i+2] == '\n':
				i, line = i+3, line+1
			case i+1 >= n:
				i++
			default:
				return line, PyMsgBackslash
			}
		case c == '#':
			k := strings.IndexByte(src[i:], '\n')
			if k < 0 {
				i = n
			} else {
				i += k
			}
		case c == '"' || c == '\'':
			end, added, ok := PySkipString(src, i, 0)
			if !ok {
				return 0, ""
			}
			i, line, lastSig = end, line+added, '"'
		case c == '(' || c == '[' || c == '{':
			depth++
			lastSig = c
			i++
		case c == ')' || c == ']' || c == '}':
			if depth > 0 {
				depth--
			}
			lastSig = c
			i++
		case c == ' ' || c == '\t' || c == '\r':
			i++
		default:
			lastSig = c
			i++
		}
	}
	if depth == 0 && ((atStart && prevColon) || (!atStart && lastSig == ':')) {
		return line, PyMsgBlock
	}
	return 0, ""
}

func pyStringIsF(src string, i int) bool {
	k, isF := i, false
	for k > 0 && i-k < 3 && strings.IndexByte("rRbBuUfFtT", src[k-1]) >= 0 {
		k--
		isF = isF || strings.IndexByte("fFtT", src[k]) >= 0
	}
	if k > 0 {
		if c := src[k-1]; c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80 {
			return false
		}
	}
	return isF
}

// PySkipString returns the index after the string literal starting at src[i], newlines inside it,
// and false if nesting exceeds PyMaxNesting.
func PySkipString(src string, i, level int) (int, int, bool) {
	if level > PyMaxNesting {
		return len(src), 0, false
	}
	n, q, lines := len(src), src[i], 0
	isF := pyStringIsF(src, i)
	triple := i+2 < n && src[i+1] == q && src[i+2] == q
	j := i + 1
	if triple {
		j = i + 3
	}
	for j < n {
		switch {
		case src[j] == '\\':
			if j+1 < n && src[j+1] == '\n' {
				lines++
			}
			j += 2
		case src[j] == '\n':
			if !triple {
				return j, lines, true
			}
			lines++
			j++
		case src[j] == q:
			if !triple {
				return j + 1, lines, true
			}
			if j+2 < n && src[j+1] == q && src[j+2] == q {
				return j + 3, lines, true
			}
			j++
		case isF && src[j] == '{':
			if j+1 < n && src[j+1] == '{' {
				j += 2
				continue
			}
			end, added, ok := pySkipField(src, j+1, level)
			if !ok {
				return n, lines, false
			}
			j, lines = end, lines+added
		default:
			j++
		}
	}
	return n, lines, true
}

func pySkipField(src string, i, level int) (int, int, bool) {
	n, lines, brackets, spec := len(src), 0, 0, false
	j := i
	for j < n {
		c := src[j]
		switch {
		case c == '\n':
			lines++
			j++
		case spec && c == '{':
			end, added, ok := pySkipField(src, j+1, level+1)
			if !ok {
				return n, lines, false
			}
			j, lines = end, lines+added
		case c == '}':
			if spec || brackets == 0 {
				return j + 1, lines, true
			}
			brackets--
			j++
		case spec:
			j++
		case c == '"' || c == '\'':
			end, added, ok := PySkipString(src, j, level+1)
			if !ok {
				return n, lines, false
			}
			j, lines = end, lines+added
		case c == '(' || c == '[' || c == '{':
			brackets++
			j++
		case c == ')' || c == ']':
			if brackets > 0 {
				brackets--
			}
			j++
		case c == ':' && brackets == 0:
			spec = true
			j++
		case c == '\\':
			j += 2
		default:
			j++
		}
	}
	return n, lines, true
}
