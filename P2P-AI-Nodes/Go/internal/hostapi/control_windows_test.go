//go:build windows

package hostapi

// control_windows_test.go -- the other names that Windows has for one folder: capital letters, forward slashes, short 8.3
// names and junctions. None of them may hide what the folder holds.

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func short(t *testing.T, p string) string {
	t.Helper()
	name, err := windows.UTF16PtrFromString(p)
	must(t, err)
	buf := make([]uint16, 32768)
	n, err := windows.GetShortPathName(name, &buf[0], uint32(len(buf)))
	must(t, err)
	return windows.UTF16ToString(buf[:n])
}

func junction(t *testing.T, link, target string) {
	t.Helper()
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v %s", err, out)
	}
}

func TestOtherNamesOfAFolderOnWindows(t *testing.T) {
	m := newMachine(t)
	held := filepath.Join(m.dir, "a folder with a long name", "configuration")
	free := filepath.Join(m.dir, "another folder")
	must(t, os.MkdirAll(held, 0o700))
	must(t, os.MkdirAll(free, 0o700))
	checks := filepath.Join(held, "checks.json")
	must(t, os.WriteFile(checks, []byte(checksText), 0o600))
	must(t, NoteRunner(m.log(), Runner{Checks: checks, Dir: filepath.Join(m.dir, "jobs")}))
	way, over := filepath.Join(m.dir, "way"), filepath.Join(m.dir, "over")
	junction(t, way, held)
	junction(t, over, filepath.Dir(held))
	load := func(path string) error {
		m.allow(func(a *Access) { a.Folders, a.Chats = []Folder{{Name: "x", Path: path, Write: true}}, nil })
		_, err := AccessFile{File: m.accessFile(), Log: m.log()}.Load()
		return err
	}
	for _, p := range []string{held, strings.ToUpper(held), filepath.ToSlash(held), way, over, filepath.Join(over, "configuration")} {
		if load(p) == nil {
			t.Errorf("%s was taken", p)
		}
	}
	must(t, load(free))
	// A part of its own, so that a drive without short names shows as skipped and never as passed.
	t.Run("short names", func(t *testing.T) {
		s := short(t, held)
		if strings.EqualFold(s, held) {
			t.Skip("this drive makes no short 8.3 names, so there is no second name to try")
		}
		for _, p := range []string{s, short(t, filepath.Dir(held))} {
			if load(p) == nil {
				t.Errorf("%s was taken", p)
			}
		}
	})
	// The runner named its file through a junction: the folder where it really lies is held all the same.
	other := filepath.Join(m.dir, "second", "inner")
	must(t, os.MkdirAll(other, 0o700))
	must(t, os.WriteFile(filepath.Join(other, "c.json"), []byte(checksText), 0o600))
	junction(t, filepath.Join(m.dir, "way2"), other)
	must(t, NoteRunner(m.log(), Runner{Checks: filepath.Join(m.dir, "way2", "c.json"), Dir: filepath.Join(m.dir, "jobs")}))
	for _, p := range []string{other, filepath.Dir(other), strings.ToUpper(filepath.Dir(other))} {
		if load(p) == nil {
			t.Errorf("%s was taken", p)
		}
	}
}
