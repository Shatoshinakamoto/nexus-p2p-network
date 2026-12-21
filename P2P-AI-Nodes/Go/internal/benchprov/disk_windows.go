//go:build windows

package benchprov

// disk_windows.go — free disk space for the fit check on Windows (GetDiskFreeSpaceExW; NBS-17).
// Security: read-only system call on the provider's own scratch folder; no input from the network.

import "golang.org/x/sys/windows"

// freeDiskBytes returns the bytes the current user may still write under path, or -1 on error.
func freeDiskBytes(path string) int64 {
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
