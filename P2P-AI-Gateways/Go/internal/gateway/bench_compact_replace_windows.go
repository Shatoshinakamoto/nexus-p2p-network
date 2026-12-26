//go:build windows

package gateway

import "golang.org/x/sys/windows"

// replaceFileAtomic uses MoveFileEx with replace-existing and write-through semantics.
// os.Rename does not replace an existing destination on Windows.
func replaceFileAtomic(src, dst string) error {
	from, err := windows.UTF16PtrFromString(src)
	if err != nil {
		return err
	}
	to, err := windows.UTF16PtrFromString(dst)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(from, to, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
}
