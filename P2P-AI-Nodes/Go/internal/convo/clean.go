package convo

// clean.go -- what is taken out of a text before it is shown on another screen.
//
// Security controls: CWE-200 / CWE-522 (keys of a known shape, home folders with the account's name, and the words the
// person named), CWE-150 / CWE-451 (no control characters, no terminal commands, nothing invisible or direction-changing),
// CWE-176 (broken UTF-8), CWE-1333 (Go's regexp runs in linear time). Limit: a name, an address or a password in plain
// words is only found when the person names it; that is why a person reads the text before it leaves.
//
// Dependencies: Go standard library; internal/teleport for the rules of the secret scan.

import (
	"errors"
	"os"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/teleport"
)

// homeFolder matches the home folder of any account on the usual systems, up to and with the account's name.
var homeFolder = regexp.MustCompile(`(?i)(?:/home/|/Users/|\b[A-Z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/))[^/\\\s"'` + "`" + `:;,<>|()\[\]{}]+`)

// Plain returns s as text that can be shown: valid UTF-8, line feeds and tabs, and otherwise only what has a shape.
func Plain(s string) string {
	s = strings.ReplaceAll(strings.ToValidUTF8(s, "\uFFFD"), "\r\n", "\n")
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t' || r == 0x200D: // the joiner holds emoji together
			return r
		case unicode.Is(unicode.Zs, r):
			return ' '
		case !unicode.IsPrint(r):
			return -1
		}
		return r
	}, s)
}

// PlainLine is Plain for a title or a name: one line of at most n characters.
func PlainLine(s string, n int) string {
	s = strings.Join(strings.Fields(Plain(s)), " ")
	if utf8.RuneCountInString(s) > n {
		s = strings.TrimSpace(string([]rune(s)[:n-1])) + "…"
	}
	return s
}

// cut returns the first n bytes of s, without half a character at the end.
func cut(s string, n int) string {
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// Cleaner takes out what must not be shown.
type Cleaner struct {
	home  []string
	words []*regexp.Regexp
	tools bool
}

// NewCleaner returns a cleaner that also takes out words (whole or inside other words, upper and lower case alike). tools
// keeps the names of the tools that the agent used.
func NewCleaner(words []string, tools bool) (*Cleaner, error) {
	c := &Cleaner{tools: tools}
	if h, err := os.UserHomeDir(); err == nil && len(h) > 6 { // also a name with a space in it, which the pattern above cuts
		c.home = []string{strings.ReplaceAll(h, `\`, `\\`), h}
	}
	for _, w := range words {
		if n := utf8.RuneCountInString(w); n < 2 || n > 200 || strings.TrimSpace(w) != w || len(c.words) >= 100 {
			return nil, errors.New("a word to take out has 2 to 200 characters and no space at either end; at most 100 words")
		}
		c.words = append(c.words, regexp.MustCompile("(?i)"+regexp.QuoteMeta(w)))
	}
	return c, nil
}

// Text cleans one text and names the kinds of what was taken out.
func (c *Cleaner) Text(s string) (string, []string) {
	s, kinds := teleport.RedactSecrets(Plain(s))
	for _, h := range c.home {
		if strings.Contains(s, h) {
			s, kinds = strings.ReplaceAll(s, h, "~"), append(kinds, "a home folder")
		}
	}
	if homeFolder.MatchString(s) {
		s, kinds = homeFolder.ReplaceAllString(s, "~"), append(kinds, "a home folder")
	}
	for _, w := range c.words {
		if w.MatchString(s) {
			s, kinds = w.ReplaceAllLiteralString(s, "[removed]"), append(kinds, "a word you named")
		}
	}
	return s, kinds
}

// Clean cleans every message. kinds counts what was taken out. Messages that are empty afterwards are gone.
func (c *Cleaner) Clean(msgs []Message) (out []Message, kinds map[string]int) {
	kinds = map[string]int{}
	for _, m := range msgs {
		if m.Role == Tool && !c.tools {
			continue
		}
		t, ks := c.Text(m.Text)
		for _, k := range ks {
			kinds[k]++
		}
		if len(t) > MaxText { // the notes can be longer than what they replace
			t = cut(t, MaxText) + "\n[cut: the message is longer]"
		}
		if t = strings.TrimSpace(t); t != "" {
			out = append(out, Message{m.Role, t})
		}
	}
	return out, kinds
}

// Check holds messages from somebody else to the rules: known roles, limits, and text that can be shown as it is.
func Check(msgs []Message) error {
	size := 0
	for _, m := range msgs {
		size += len(m.Text)
		if !slices.Contains([]string{Person, Agent, Tool}, m.Role) || m.Text == "" || Plain(m.Text) != m.Text || len(m.Text) > MaxText+100 {
			return errors.New("a message outside the rules")
		}
	}
	if len(msgs) > MaxMessages || size > MaxTotal {
		return errors.New("too many messages")
	}
	return nil
}
