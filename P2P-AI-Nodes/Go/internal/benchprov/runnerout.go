package benchprov

// runnerout.go — shows what the runner prints, for an operator who looks for the reason of a failed run.
//
// The runner's own log lies in the workspace and goes with it. With `--runner-output` each line also reaches the log
// of p2pbench. That is off unless asked for: the output can contain test questions and answers, and a provider keeps
// nothing of a job (owner rule 2026-12-21; CWE-532).
//
// SECURITY: a runner prints what a model says, so the text is not trusted: control characters and line breaks are
// replaced, and the length and the number of lines are limited (CWE-117, CWE-150, CWE-400; NIST SI-10, AU-9).
//
// Dependencies: Go standard library.

import (
	"strings"
	"unicode"
)

const (
	outLine  = 500  // bytes shown of one line at a time; a longer one goes on in the next line of the log
	outLines = 2000 // per run
)

// runnerOut is a writer that passes text on line by line. Not for use by several goroutines at once.
type runnerOut struct {
	log  func(string, ...any)
	line []byte
	n    int
}

func (r *runnerOut) Write(p []byte) (int, error) {
	for _, b := range p {
		if b == '\n' {
			r.end()
			continue
		}
		if r.line = append(r.line, b); len(r.line) == outLine {
			r.end()
		}
	}
	return len(p), nil
}

// end passes the current line on. The caller also calls it once after the last Write.
func (r *runnerOut) end() {
	text := strings.TrimSpace(strings.Map(func(c rune) rune {
		if unicode.IsPrint(c) {
			return c
		}
		return ' '
	}, strings.ToValidUTF8(string(r.line), "?")))
	r.line = r.line[:0]
	if text == "" || r.n > outLines {
		return
	}
	if r.n++; r.n > outLines {
		text = "(more is not shown)"
	}
	r.log("runner: %s", text)
}
