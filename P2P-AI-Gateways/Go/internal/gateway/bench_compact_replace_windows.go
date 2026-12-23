//go:build windows

package gateway

import "golang.org/x/sys/windows"

// replaceFileAtomic uses MoveFileEx with replace-existing and write-through semantics.
// os.Rename does not replace an existing destination on Windows.
func replaceFileAtomic(src, dst string) error {
	return windows.MoveFileEx(src, dst, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
}
