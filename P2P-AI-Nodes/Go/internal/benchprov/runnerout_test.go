package benchprov

// runnerout_test.go — what the runner prints reaches the log only when asked for, and never with control characters
// (runnerout.go; CWE-117, CWE-150, CWE-532).
//
// Dependencies: Go standard library.

import (
	"context"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode"
)

func TestRunnerOutputOnlyWhenAskedFor(t *testing.T) {
	for _, show := range []bool{false, true} {
		srv := httptest.NewServer(&fakeGW{lease: lease(1, 1)})
		c, scratch := newCfg(t, srv.URL, script(t, `echo 'question 1'
printf 'red \033[31mtext\r2026/12/26 bench: a made-up line\007\n' >&2
printf 'bad \377 byte, and no line break at the end'
exit 7`))
		var log []string
		c.Log = func(f string, a ...any) { log = append(log, fmt.Sprintf(f, a...)) }
		c.RunnerOutput = show
		out := c.RunOnce(context.Background())
		srv.Close()
		if out.Err == nil || strings.Contains(out.Err.Error(), "--runner-output") == show ||
			!strings.Contains(out.Err.Error(), "exit status 7") {
			t.Fatalf("show=%v: %v", show, out.Err)
		}
		var got []string
		for _, l := range log {
			if strings.ContainsFunc(l, unicode.IsControl) {
				t.Fatalf("a control character in the log: %q", l)
			}
			if strings.HasPrefix(l, "runner: ") {
				got = append(got, l)
			}
		}
		want := ""
		if show {
			want = "runner: question 1|runner: red  [31mtext 2026/12/26 bench: a made-up line|" +
				"runner: bad ? byte, and no line break at the end"
		}
		if strings.Join(got, "|") != want {
			t.Fatalf("show=%v: %q", show, got)
		}
		if l := leftovers(t, scratch); len(l) != 0 {
			t.Fatalf("left behind: %v", l)
		}
	}
}

func TestRunnerOutputIsLimited(t *testing.T) {
	var got []string
	r := &runnerOut{log: func(f string, a ...any) { got = append(got, fmt.Sprintf(f, a...)) }}
	_, _ = r.Write([]byte(strings.Repeat("x", outLine+3) + "\n"))
	if len(got) != 2 || got[1] != "runner: xxx" {
		t.Fatalf("a long line was not split: %d lines", len(got))
	}
	_, _ = r.Write([]byte(strings.Repeat("a\n\n", 2*outLines)))
	r.end()
	if len(got) != outLines+1 || got[outLines] != "runner: (more is not shown)" {
		t.Fatalf("%d lines, the last one %q", len(got), got[len(got)-1])
	}
}
