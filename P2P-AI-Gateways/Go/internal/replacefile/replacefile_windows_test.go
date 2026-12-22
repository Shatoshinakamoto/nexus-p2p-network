package replacefile

// replacefile_windows_test.go — Windows only: a program that has the file for itself for a moment, as some virus
// scanners do with a new file, holds Open and OpenFile up and does not make them fail.

import (
	"os"
	"syscall"
	"testing"
	"time"
)

func TestOpenWaitsForSoleUse(t *testing.T) {
	for name, open := range map[string]func(string) (*os.File, error){
		"Open":     Open,
		"OpenFile": func(p string) (*os.File, error) { return OpenFile(p, os.O_RDWR|os.O_APPEND, 0o600) },
	} {
		t.Run(name, func(t *testing.T) {
			_, target := pair(t)
			p, err := syscall.UTF16PtrFromString(target)
			if err != nil {
				t.Fatal(err)
			}
			h, err := syscall.CreateFile(p, syscall.GENERIC_READ, 0 /* nobody else */, nil, syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL, 0)
			if err != nil {
				t.Fatal(err)
			}
			if f, err := os.Open(target); err == nil || !inUse(err) {
				f.Close()
				t.Fatalf("a file in sole use: %v", err)
			}
			time.AfterFunc(100*time.Millisecond, func() { _ = syscall.CloseHandle(h) })
			f, err := open(target)
			if err != nil {
				t.Fatal(err)
			}
			f.Close()
		})
	}
}
