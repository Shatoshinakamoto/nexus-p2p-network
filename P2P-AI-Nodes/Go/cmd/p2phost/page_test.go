package main

// page_test.go -- shared pages as two people use them on the command line, with a real provider: import, invite, join, write,
// sync, export, publish as a site, leave. Security: codes only over standard input, and no secret in what is printed.

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTableCommands(t *testing.T) {
	d := t.TempDir()
	ann, eve := filepath.Join(d, "ann"), filepath.Join(d, "eve")
	owner := ok(t, "init", "--home", ann)["owner_key"].(string)
	ok(t, "init", "--home", eve)
	conf := filepath.Join(d, "provider.json")
	b, _ := json.Marshal(map[string]any{"state": filepath.Join(d, "state"), "listen": "127.0.0.1:0", "keep_free_bytes": 1 << 20,
		"folders": []any{map[string]any{"path": filepath.Join(d, "disk"), "max_bytes": 64 << 20}},
		"owners":  []any{map[string]any{"key": owner, "max_bytes": 32 << 20}}})
	write(t, conf, string(b))
	key := ok(t, "key", "--config", conf)["provider_key"].(string)
	up := background(t, "serve", "--config", conf)
	ok(t, "provider", "add", key+"@"+up["listen"].(string), "--home", ann)
	in := func(v any, args ...string) (map[string]any, string, error) {
		t.Helper()
		b, _ := json.Marshal(v)
		return printed(t, func() error { return page(t.Context(), args, strings.NewReader(string(b))) })
	}

	write(t, filepath.Join(d, "guests.csv"), "Name;Seats\nJo;2\n")
	v := ok(t, "page", "new", "--home", ann, "--as", "Ann", "--kind", "table", "--file", filepath.Join(d, "guests.csv"))
	id := v["id"].(string)
	parts := v["parts"].([]any) // two columns, the view, the row
	if v["kind"] != "table" || v["title"] != "guests" || len(parts) != 4 {
		t.Fatal(v)
	}
	name := parts[0].(map[string]any)["id"].(string)
	made, _, err := in([]any{map[string]any{"do": "add", "is": "form", "fields": map[string]string{"title": "Party", "open": "yes"}}}, "edit", "--home", ann, "--page", id)
	if err != nil {
		t.Fatal(err)
	}
	code := ok(t, "page", "form", "--home", ann, "--page", id, "--form", made["ids"].([]any)[0].(string))["code"].(string)
	if f, _, err := in(map[string]any{"code": code}, "fill", "--home", eve); err != nil || f["title"] != "Party" || len(f["columns"].([]any)) != 2 {
		t.Fatal(f, err)
	}
	if r, _, err := in(map[string]any{"code": code, "cells": map[string]string{name: "=Eve"}}, "fill", "--home", eve); err != nil || r["sent_to"] != 1.0 {
		t.Fatal(r, err)
	}
	for _, bad := range []any{"x", map[string]any{"code": "x"}, map[string]any{"code": code, "cells": map[string]string{}}, map[string]any{"code": code, "more": 1}} {
		if _, _, err := in(bad, "fill", "--home", eve); err == nil {
			t.Errorf("%v was accepted", bad)
		}
	}
	ok(t, "page", "sync", "--home", ann, "--page", id)
	file := filepath.Join(d, "out.csv")
	ok(t, "page", "export", "--home", ann, "--page", id, "--out", file)
	if got, _ := os.ReadFile(file); string(got) != "Name,Seats\r\nJo,2\r\n'=Eve,\r\n" { // SECURITY: not a formula (CWE-1236)
		t.Errorf("%q", got)
	}
	if s := ok(t, "page", "publish", "--home", ann, "--page", id, "--site", "list", "--part", parts[2].(map[string]any)["id"].(string)); s["id"] == nil {
		t.Error(s)
	}
	c := ok(t, "page", "new", "--home", ann, "--as", "Ann", "--kind", "canvas", "--title", "Draw")
	svg := filepath.Join(d, "out.svg")
	ok(t, "page", "export", "--home", ann, "--page", c["id"].(string), "--out", svg)
	if got, _ := os.ReadFile(svg); !strings.HasPrefix(string(got), "<svg ") {
		t.Errorf("%s", got)
	}
	for _, args := range [][]string{{"new", "--as", "A", "--title", "x", "--kind", "film"}, {"new", "--as", "A", "--kind", "canvas", "--file", file},
		{"form", "--page", id, "--form", "nothing"}, {"export", "--page", id, "--out", filepath.Join(d, "t.svg")}, {"export", "--page", id, "--part", "nothing"}} {
		if _, _, err := call(t, append([]string{"page"}, append(args, "--home", ann)...)...); err == nil {
			t.Errorf("%v was accepted", args)
		}
	}
}

func TestPageCommands(t *testing.T) {
	d := t.TempDir()
	ann, bob := filepath.Join(d, "ann"), filepath.Join(d, "bob")
	owner := ok(t, "init", "--home", ann)["owner_key"].(string)
	ok(t, "init", "--home", bob)
	conf := filepath.Join(d, "provider.json")
	b, _ := json.Marshal(map[string]any{"state": filepath.Join(d, "state"), "listen": "127.0.0.1:0", "keep_free_bytes": 1 << 20,
		"folders": []any{map[string]any{"path": filepath.Join(d, "disk"), "max_bytes": 64 << 20}},
		"owners":  []any{map[string]any{"key": owner, "max_bytes": 32 << 20}}, "web": map[string]any{"listen": "127.0.0.1:0"}})
	write(t, conf, string(b))
	key := ok(t, "key", "--config", conf)["provider_key"].(string)
	up := background(t, "serve", "--config", conf)
	ok(t, "provider", "add", key+"@"+up["listen"].(string), "--home", ann)

	in := func(text string, args ...string) (map[string]any, string, error) {
		t.Helper()
		return printed(t, func() error { return page(t.Context(), args, strings.NewReader(text)) })
	}
	write(t, filepath.Join(d, "trip.md"), "# Trip\n\nPack <b>light</b>\n\n- [ ] tickets\n")
	p := ok(t, "page", "new", "--home", ann, "--as", "Ann", "--file", filepath.Join(d, "trip.md"))
	id := p["id"].(string)
	if p["title"] != "Trip" || p["role"] != "owner" || len(p["blocks"].([]any)) != 2 {
		t.Fatal(p)
	}
	inv := ok(t, "page", "invite", "--home", ann, "--page", id, "--name", "Bob")
	if inv["problem"] != "" {
		t.Fatal(inv)
	}
	code := inv["code"].(string)
	if _, _, err := call(t, "page", "join", "--home", bob, code); err == nil {
		t.Error("a code was taken as an argument")
	}
	q, _, err := in(code+"\n", "join", "--home", bob)
	if err != nil || q["title"] != "Trip" {
		t.Fatal(q, err)
	}
	todo := q["blocks"].([]any)[1].(map[string]any)
	edits, _ := json.Marshal([]any{map[string]any{"do": "set", "id": todo["id"], "rev": todo["rev"], "block": map[string]any{"kind": "todo", "text": "tickets", "done": true}}})
	if _, _, err := in(string(edits), "edit", "--home", bob, "--page", id); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "{}", `[{"do":"add","x":1}]`, "[] []"} {
		if _, _, err := in(bad, "edit", "--home", bob, "--page", id); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	ok(t, "page", "sync", "--home", bob, "--page", id)
	ok(t, "page", "sync", "--home", ann, "--page", id)
	file := filepath.Join(d, "out.md")
	ok(t, "page", "export", "--home", ann, "--page", id, "--out", file)
	if got, _ := os.ReadFile(file); string(got) != "# Trip\n\nPack <b>light</b>\n\n- [x] tickets\n" {
		t.Errorf("%s", got)
	}
	if m := ok(t, "page", "export", "--home", ann, "--page", id); !strings.HasPrefix(m["markdown"].(string), "# Trip") {
		t.Error(m)
	}
	if m, _, err := in("# Typed\n\nx", "new", "--home", bob, "--as", "Bob", "--file", "-"); err != nil || m["title"] != "Typed" {
		t.Error(m, err)
	}
	for _, out := range []string{file, filepath.Join(d, "out.exe")} {
		if _, _, err := call(t, "page", "export", "--home", ann, "--page", id, "--out", out); err == nil {
			t.Errorf("%s was written", out)
		}
	}

	// The page as a site; a site that came from a folder is not replaced by it.
	s := ok(t, "page", "publish", "--home", ann, "--page", id, "--site", "trip")
	ok(t, "push", "--home", ann)
	req, _ := http.NewRequestWithContext(t.Context(), "GET", "http://"+up["web"].(string)+"/", nil)
	req.Host = s["id"].(string) + ".localhost"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if html, _ := io.ReadAll(resp.Body); resp.StatusCode != 200 || !strings.Contains(string(html), "Pack &lt;b&gt;light") {
		t.Errorf("%d %s", resp.StatusCode, html)
	}
	ok(t, "page", "publish", "--home", ann, "--page", id, "--site", "trip")
	write(t, filepath.Join(d, "www", "index.html"), "hello")
	ok(t, "publish", "--home", ann, "--site", "home", "--dir", filepath.Join(d, "www"))
	if _, _, err := call(t, "page", "publish", "--home", ann, "--page", id, "--site", "home"); err == nil {
		t.Error("a site from a folder was replaced")
	}

	// SECURITY: what is printed never holds a secret of the page (CWE-532).
	raw, _ := os.ReadFile(filepath.Join(ann, "pages", id, "page.json"))
	var f struct {
		Door, Me, Owner string
		Others          map[string]string
	}
	if json.Unmarshal(raw, &f) != nil || len(f.Door) != 64 || len(f.Owner) != 64 || len(f.Others) != 1 {
		t.Fatal("the test does not know the file")
	}
	for _, args := range [][]string{{"page", "list", "--home", ann}, {"page", "show", "--home", ann, "--page", id}, {"page", "sync", "--home", ann}} {
		_, out, err := call(t, args...)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range append([]string{f.Door, f.Me, f.Owner, code}, f.Others[q["me"].(string)]) {
			if s == "" || strings.Contains(out, s) {
				t.Errorf("%v prints a secret", args)
			}
		}
	}
	if m := ok(t, "page", "remove", "--home", ann, "--page", id, "--member", q["me"].(string)); m["problem"] != "" {
		t.Error(m)
	}
	if _, _, err := call(t, "page", "sync", "--home", bob); err == nil {
		t.Error("a removed member synced")
	}
	ok(t, "page", "leave", "--home", bob, "--page", id)
	ok(t, "page", "leave", "--home", ann, "--page", id)
	for _, args := range [][]string{{}, {"fly"}, {"show"}, {"show", "--page", id}, {"new", "--as", "Ann"}, {"new", "--title", "x"}, {"publish", "--page", id}} {
		if _, _, err := call(t, append([]string{"page"}, append(args, "--home", ann)...)...); err == nil {
			t.Errorf("%v was accepted", args)
		}
	}
}
