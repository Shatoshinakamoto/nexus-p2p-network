package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, name, s string) string {
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCLI(t *testing.T) {
	var tr strings.Builder
	for i := 0; i < 50; i++ {
		tr.WriteString(fmt.Sprintf(`{"at_ms":%d,"prompt_tokens":300,"out_tokens":60,"tenant":"a","model":"m"}`, (i%10)*100) + "\n")
	}
	tp, wp := write(t, "t.jsonl", tr.String()), write(t, "w.json", `{"queue":40}`)
	var o1, o2, e bytes.Buffer
	if c := run([]string{"--trace", tp, "--weights", wp, "--baseline", "--json"}, &o1, &e); c != 0 {
		t.Fatalf("exit %d: %s", c, e.String())
	}
	run([]string{"--trace", tp, "--weights", wp, "--baseline", "--json"}, &o2, &e)
	if o1.String() != o2.String() || !strings.Contains(o1.String(), "baseline") {
		t.Fatal("CLI output not deterministic or missing baseline")
	}
	if c := run([]string{"--trace", tp}, &o1, &e); c != 2 {
		t.Fatalf("missing flag exit %d", c)
	}
	if c := run([]string{"--trace", tp, "--weights", write(t, "b.json", `{"queue":-3}`)}, &o1, &e); c != 1 {
		t.Fatalf("bad weights exit %d", c)
	}
	if c := run([]string{"--trace", "/nonexistent", "--weights", wp}, &o1, &e); c != 1 {
		t.Fatalf("missing file exit %d", c)
	}
}

func TestSubcommands(t *testing.T) {
	var tr, ss strings.Builder
	for i := 0; i < 200; i++ {
		tr.WriteString(fmt.Sprintf(`{"at_ms":%d,"prompt_tokens":%d,"out_tokens":50,"tenant":"a","model":"%c"}`+"\n", i*50, 200+i%7*100, 'a'+i%4))
		ss.WriteString(fmt.Sprintf(`{"prompt_tokens":%d,"model_size_b":%d,"node_tps":%d,"latency_ms":%d}`+"\n", 100+i*13%900, 1+i%9, 20+i*7%90, 100+i*13%900+10*(1+i%9)))
	}
	tp, sp := write(t, "t.jsonl", tr.String()), write(t, "s.jsonl", ss.String())
	var o, e bytes.Buffer
	for _, a := range [][]string{{"search", "--trace", tp, "--generations", "3", "--lambda", "4", "--json"},
		{"costmodel", "--samples", sp}, {"evict", "--trace", tp, "--capacity", "3", "--json"}} {
		o.Reset()
		if c := run(a, &o, &e); c != 0 || o.Len() == 0 {
			t.Fatalf("%v exit %d %s", a[0], c, e.String())
		}
	}
	out := filepath.Join(t.TempDir(), "m.json")
	if c := run([]string{"costmodel", "--samples", sp, "--out", out}, &o, &e); c != 0 {
		t.Fatal(e.String())
	}
	if c := run([]string{"costmodel", "--samples", sp, "--out", out}, &o, &e); c != 1 { // O_EXCL: never overwrite
		t.Fatalf("overwrote existing file, exit %d", c)
	}
	if run([]string{"search", "--trace", tp, "--lambda", "9999"}, &o, &e) != 1 || run([]string{"evict"}, &o, &e) != 2 {
		t.Fatal("hostile flags not rejected")
	}
}
