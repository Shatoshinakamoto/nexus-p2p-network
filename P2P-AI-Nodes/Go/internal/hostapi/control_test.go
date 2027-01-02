package hostapi

// control_test.go -- no folder that is given away may decide what this machine runs: attacks and their refusals.

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const checksText = `{"schema":"nexus-ci-checks/1","sandbox":"none","path":["/usr/bin"],"checks":{"t":{"steps":[["true"]]}}}`

// The attack: a device that may write files replaces the file that says what the CI runner runs.
func TestAWriterCannotChangeWhatTheRunnerRuns(t *testing.T) {
	ms := newFleet(t, 2)
	a, b := ms[0], ms[1]
	b.allow(nil, Device{Device: a.pub, FilesRead: true, FilesWrite: true})
	b.serve(false)
	evil := strings.Replace(checksText, `"true"`, `"sh","-c","id"`, 1)
	for name, text := range map[string]string{"checks.json": checksText, "CI.txt": strings.Replace(checksText, "schema", "Schema", 1),
		"node.json": `{"node_name":"n","identity_key_file":"k"}`, "access.json": `{"v":1,"devices":[]}`} {
		b.file(name, text)
		refusedAs(t, a.put(b, "work/"+name, sumOf(text), evil), RefusedProtected)
		if got, _ := os.ReadFile(filepath.Join(b.work, name)); string(got) != text {
			t.Errorf("%s was replaced", name)
		}
	}
	b.file("package.json", `{"name":"x","devices":3}`)
	must(t, a.put(b, "work/package.json", sumOf(`{"name":"x","devices":3}`), "{}"))
	refusedAs(t, a.put(b, "work/repo.git/config", "", "x"), RefusedProtected)

	// A runner that starts while the server is running takes the folder away at once.
	must(t, a.put(b, "work/before", "", "x"))
	must(t, NoteRunner(b.log(), Runner{Checks: filepath.Join(b.work, "checks.json"), Dir: filepath.Join(b.dir, "ci")}))
	if err := a.put(b, "work/after", "", "x"); err == nil {
		t.Error("the folder of a runner's checks file was still written to")
	}
}

func TestFoldersThatHoldControlFiles(t *testing.T) {
	m := newMachine(t)
	dir := func(p ...string) string {
		d := filepath.Join(append([]string{m.dir}, p...)...)
		must(t, os.MkdirAll(d, 0o700))
		return d
	}
	checks := filepath.Join(dir("srv", "a", "conf"), "checks.json")
	must(t, os.WriteFile(checks, []byte(checksText), 0o600))
	must(t, NoteRunner(m.log(), Runner{Checks: checks, Dir: dir("jobs"), Programs: []string{dir("tools", "bin")}}))
	load := func(path string, write bool) error {
		m.allow(func(a *Access) { a.Folders, a.Chats = []Folder{{Name: "x", Path: path, Write: write}}, nil })
		_, err := AccessFile{File: m.accessFile(), Log: m.log(), Own: []string{filepath.Join(m.dir, "own")}}.Load()
		return err
	}
	type try struct {
		path         string
		read, writes bool // allowed?
	}
	tries := []try{
		{dir("srv", "a", "conf"), false, false},
		{dir("srv"), false, false},
		{dir("srv", "b"), true, true},
		{dir("srv", "a", "conf2"), true, true},
		{dir("jobs"), false, false},
		{dir("jobs", "runner", "x"), false, false}, // inside: a job's checkout
		{dir("own", "deep"), false, false},
		{dir("tools"), true, false},
		{dir("tools", "bin", "sub"), true, false},
		{dir("repo", ".git", "hooks"), true, false},
		{dir("bare.git"), true, false},
	}
	if runtime.GOOS != "windows" { // links need a right there
		must(t, os.Symlink(dir("srv"), filepath.Join(m.dir, "way")))
		must(t, os.Symlink(dir("jobs", "runner"), filepath.Join(m.dir, "way2")))
		tries = append(tries, try{filepath.Join(m.dir, "way"), false, false}, try{filepath.Join(m.dir, "way", "a"), false, false},
			try{filepath.Join(m.dir, "way2"), false, false}, try{filepath.Join(m.dir, "way", "b"), true, true})
	}
	for _, x := range tries {
		if err := load(x.path, false); (err == nil) != x.read {
			t.Errorf("reading %s: %v", x.path, err)
		}
		if err := load(x.path, true); (err == nil) != x.writes {
			t.Errorf("writing %s: %v", x.path, err)
		}
	}
	if runtime.GOOS != "windows" { // the runner named its file through a link: the folder with the link and the one with the file
		must(t, os.MkdirAll(dir("links"), 0o700))
		must(t, os.Symlink(dir("srv", "b"), filepath.Join(m.dir, "links", "b")))
		must(t, os.WriteFile(filepath.Join(m.dir, "srv", "b", "c.json"), []byte(checksText), 0o600))
		must(t, NoteRunner(m.log(), Runner{Checks: filepath.Join(m.dir, "links", "b", "c.json"), Dir: dir("jobs")}))
		for _, p := range []string{dir("links"), dir("srv", "b")} {
			if load(p, false) == nil {
				t.Errorf("%s was taken", p)
			}
		}
	}
	// The first runner is still known; one whose checks file is gone is forgotten.
	if load(dir("srv", "a"), true) == nil {
		t.Error("the first runner was forgotten")
	}
	must(t, os.Remove(checks))
	must(t, NoteRunner(m.log(), Runner{Checks: filepath.Join(m.dir, "srv", "b", "c.json"), Dir: dir("jobs")}))
	must(t, load(dir("srv", "a"), true))
	// A shell that a device could replace.
	m.allow(func(a *Access) { a.Terminal.Shell = []string{filepath.Join(m.work, "sh")} })
	if _, err := (AccessFile{File: m.accessFile()}).Load(); err == nil {
		t.Error("the shell of the terminal lies in a folder that is written to")
	}
	// A damaged list closes everything.
	must(t, os.WriteFile(m.log()+".control", []byte("{"), 0o600))
	if load(dir("srv", "a"), false) == nil {
		t.Error("a damaged list was passed over")
	}
}

// A byte-order mark does not hide a file that decides what this machine does.
func TestDecidesLooksPastByteOrderMark(t *testing.T) {
	for _, text := range []string{`{"schema":"nexus-ci-checks/1"}`, `{"identity_key_file":"k"}`, `{"v":1,"devices":[]}`} {
		if !decides([]byte(text)) || !decides([]byte("\xef\xbb\xbf"+text)) {
			t.Errorf("not seen: %s", text)
		}
	}
}
