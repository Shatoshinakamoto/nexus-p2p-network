//go:build windows

package hostapi

// realpath_windows.go -- the name of an existing file as the system itself gives it: without junctions and links, with long
// names in place of short 8.3 ones. filepath.EvalSymlinks does not follow junctions.
//
// Security controls: CWE-59 / CWE-41 (two names for one folder cannot hide what it holds). Dependencies: golang.org/x/sys/windows.

import (
	"errors"
	"strings"

	"golang.org/x/sys/windows"
)

// maxName is the longest name Windows gives, in UTF-16 units.
const maxName = 32768

// resolve opens p for no access at all, follows every reparse point and asks for the final name.
func resolve(p string) (string, error) {
	name, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return "", err
	}
	h, err := windows.CreateFile(name, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return "", err
	}
	defer func() { _ = windows.CloseHandle(h) }()
	var buf [maxName]uint16
	n, err := windows.GetFinalPathNameByHandle(h, &buf[0], maxName, 0) // SECURITY: the size is a constant, so no conversion can wrap (CWE-190)
	if err != nil || n == 0 || n >= maxName {
		return "", errors.New("no final name")
	}
	s := windows.UTF16ToString(buf[:n])
	if rest, ok := strings.CutPrefix(s, `\\?\UNC\`); ok {
		return `\\` + rest, nil
	}
	return strings.TrimPrefix(s, `\\?\`), nil
}
