//go:build windows

package diskfree

// windows.go — free disk space on Windows (GetDiskFreeSpaceExW; NBS-17, and the storage limits of internal/peerhost, DSV-71).
// Security: read-only system call on a folder the provider chose; no input from the network.

import "golang.org/x/sys/windows"

// Bytes returns the bytes the current user may still write under path, or -1 on error.
func Bytes(path string) int64 {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return -1
	}
	var avail, total, free uint64
	if err := windows.GetDiskFreeSpaceEx(p, &avail, &total, &free); err != nil {
		return -1
	}
	if avail > 1<<62 {
		return 1 << 62
	}
	return int64(avail)
}
