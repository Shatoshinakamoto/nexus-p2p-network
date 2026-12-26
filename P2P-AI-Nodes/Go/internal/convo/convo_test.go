package convo

// convo_test.go -- the known file forms, hostile files, and what the cleaner takes out. Keys are made up in the tests.

import (
	"encoding/json"
	"math/rand/v2"
	"reflect"
	"strings"
	"testing"
)

// random returns n characters that look like a generated key. It is no secret, so math/rand is enough.
func random(n int) string {
	const set = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
	b := make([]byte, n)
	for i := range b {
		b[i] = set[rand.IntN(len(set))]
	}
	b[0], b[1], b[2], b[3] = 'a', 'B', '7', '3'
	return string(b)
}

func TestParseForms(t *testing.T) {
	want := []Message{{Person, "Hello"}, {Agent, "Hi"}, {Tool, "read_file"}, {Agent, "Done"}}
	for name, in := range map[string]string{
		"object": `{"title":"T","messages":[{"role":"system","content":"be nice"},{"role":"user","content":"Hello"},
			{"role":"assistant","content":"Hi","tool_calls":[{"function":{"name":"read_file","arguments":"{\"path\":\"/secret\"}"}}]},
			{"role":"tool","content":"FILE BODY"},{"role":"assistant","content":[{"type":"text","text":"Done"}]}]}`,
		"list": `[{"role":"user","content":[{"type":"input_text","text":"Hello"},{"type":"image","source":{}}]},{"role":"assistant","content":"Hi"},
			{"type":"function_call","name":"read_file","arguments":"FILE BODY"},{"type":"function_call_output","output":"FILE BODY"},{"role":"assistant","content":"Done"}]`,
		"lines": `{"type":"summary","summary":"x"}
{"type":"user","message":{"role":"user","content":"Hello"},"cwd":"/home/anna"}
{"type":"assistant","message":{"role":"assistant","content":[{"type":"thinking","thinking":"FILE BODY"},{"type":"text","text":"Hi"},{"type":"tool_use","name":"read_file","input":{"p":"FILE BODY"}}]}}
{"type":"user","message":{"role":"user","content":[{"type":"tool_result","content":"FILE BODY"}]}}
{"type":"assistant","isSidechain":true,"message":{"role":"assistant","content":"FILE BODY"}}
{"type":"assistant","message":{"role":"assistant","content":"Done"}}
{"type":"assistant","message":{"role":"assis`,
		"payload": `{"type":"session_meta","payload":{"id":"FILE BODY"}}
{"type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"Hello"}]}}
{"type":"response_item","payload":{"type":"message","role":"assistant","content":[{"type":"output_text","text":"Hi"}]}}
{"type":"response_item","payload":{"type":"function_call","name":"read_file"}}
{"type":"response_item","payload":{"type":"reasoning","summary":"FILE BODY"}}
{"type":"response_item","payload":{"type":"message","role":"assistant","content":[{"type":"output_text","text":"Done"}]}}`,
	} {
		title, got, left, err := Parse([]byte(in))
		if err != nil || !reflect.DeepEqual(got, want) || (name == "object") != (title == "T") {
			t.Errorf("%s: %q %v %+v %v", name, title, got, left, err)
		}
		if left == (LeftOut{}) {
			t.Errorf("%s: nothing was counted as left out", name)
		}
	}
}

func TestParseHostile(t *testing.T) {
	for name, in := range map[string]string{
		"empty": "", "text": "hello", "number": "1", "null": "null", "no messages": `{"messages":[]}`, "wrong type": `{"messages":{"a":1}}`,
		"only a system text": `[{"role":"system","content":"x"}]`, "role": `[{"role":"root","content":"x"}]`, "broken line": "{\"role\":\"user\",\"content\":\"x\"}\n{oops}\n{\"role\":\"user\",\"content\":\"x\"}",
		"too many": "[" + strings.Repeat(`{"role":"user","content":"x"},`, MaxMessages) + `{"role":"user","content":"x"}]`,
		"deep":     `{"type":"user","message":{"type":"user","message":{"role":"user","content":"x"}}}`,
	} {
		if _, got, _, err := Parse([]byte(in)); err == nil {
			t.Errorf("%s: %v", name, got)
		}
	}
	// A tool name is no place for text, and a very long message is cut between two characters.
	_, got, _, err := Parse([]byte(`[{"type":"function_call","name":"rm -rf /home/anna"},{"role":"user","content":"` + strings.Repeat("ä", MaxText) + `"}]`))
	if err != nil || got[0].Text != "(no name)" || len(got[1].Text) > MaxText+100 || Plain(got[1].Text) != got[1].Text {
		t.Errorf("%v %v", err, got[0])
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(`[{"role":"user","content":"x"}]`))
	f.Add([]byte("{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":[{\"type\":\"text\",\"text\":\"\\u202e\\u001b[2J\"}]}}\n"))
	c, _ := NewCleaner([]string{"anna"}, true)
	f.Fuzz(func(t *testing.T, b []byte) {
		_, msgs, _, err := Parse(b)
		if err != nil {
			return
		}
		out, _ := c.Clean(msgs)
		if err := Check(out); err != nil {
			t.Fatalf("%q -> %q", b, out)
		}
	})
}

func TestCleaner(t *testing.T) {
	gh, tok := "ghp_"+random(36), random(44)
	key := "-----BEGIN OPENSSH " + "PRIVATE KEY-----\n" + strings.Repeat(random(64)+"\n", 5) + "-----END OPENSSH " + "PRIVATE KEY-----"
	c, err := NewCleaner([]string{"Mueller GmbH"}, false)
	if err != nil {
		t.Fatal(err)
	}
	in := []Message{
		{Person, "token " + gh + " and password = \"" + tok + "\" end"},
		{Agent, "before\n" + key + "\nafter"},
		{Agent, "cut key\n" + key[:200]},
		{Person, "see /home/anna/shop/a.go, C:\\Users\\Anna\\x, C:\\\\Users\\\\Anna\\\\x and /Users/anna"},
		{Person, "for MUELLER gmbh"},
		{Tool, "read_file"},
		{Agent, "a\x1b[31mred\x1b[0m\u202eevil\u200b\r\nnext\x00"},
		{Agent, "https://bob:hunter2hunter2@db.example.org/x"},
		{Agent, " \n"},
	}
	out, kinds := c.Clean(in)
	b, _ := json.Marshal(out)
	s := string(b)
	for _, bad := range []string{gh, tok, "OPENSSH", key[60:100], "anna", "Anna", "MUELLER", "read_file", `\u001b`, "\u202e", "\u200b", "hunter2"} {
		if strings.Contains(s, bad) {
			t.Errorf("%q is still there: %s", bad, s)
		}
	}
	for _, good := range []string{"token [removed: a GitHub token] and password", "end", "before", "after", "~/shop/a.go", "db.example.org", "for [removed]", `\nnext`} {
		if !strings.Contains(s, good) {
			t.Errorf("%q is missing: %s", good, s)
		}
	}
	if len(out) != 7 || kinds["a home folder"] != 1 || kinds["a word you named"] != 1 || Check(out) != nil {
		t.Errorf("%d %v %v", len(out), kinds, Check(out))
	}
	again, more := c.Clean(out)
	if len(more) != 0 || !reflect.DeepEqual(again, out) {
		t.Errorf("a clean text is not clean: %v", more)
	}
	for _, w := range []string{"", "a", " ab", strings.Repeat("x", 201)} {
		if _, err := NewCleaner([]string{w}, false); err == nil {
			t.Errorf("the word %q was taken", w)
		}
	}
}

func TestCheck(t *testing.T) {
	for _, m := range []Message{{"root", "x"}, {Person, ""}, {Person, "\x1b[2J"}, {Person, "\u202e"}, {Agent, strings.Repeat("x", MaxText+101)}, {Agent, "\xff"}} {
		if Check([]Message{m}) == nil {
			t.Errorf("%.20q passed", m)
		}
	}
	if PlainLine("a\n b\tc", 9) != "a b c" || PlainLine("abcdef", 4) != "abc…" {
		t.Error("PlainLine")
	}
}
