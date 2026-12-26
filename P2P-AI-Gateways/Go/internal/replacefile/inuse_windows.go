package replacefile

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

// inUse reports whether err may mean that somebody has the file open right now. Windows answers a rename over an open
// file with "access denied", so a missing permission looks the same and costs the full patience before it is returned.
func inUse(err error) bool {
	return errors.Is(err, windows.ERROR_SHARING_VIOLATION) || errors.Is(err, windows.ERROR_ACCESS_DENIED)
}

// rename is os.Rename that returns only when the change is on the disk. Other systems do that by syncing the folder
// after the rename; Windows cannot sync a folder, but takes this wish with the rename itself (MOVEFILE_WRITE_THROUGH).
func rename(from, to string) error {
	src, err := windows.UTF16PtrFromString(from) // refuses a path with a NUL in it, like os.Rename (CWE-158)
	if err != nil {
		return &os.LinkError{Op: "rename", Old: from, New: to, Err: err}
	}
	dst, err := windows.UTF16PtrFromString(to)
	if err != nil {
		return &os.LinkError{Op: "rename", Old: from, New: to, Err: err}
	}
	if err := windows.MoveFileEx(src, dst, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH); err != nil {
		return &os.LinkError{Op: "rename", Old: from, New: to, Err: err}
	}
	return nil
}
