//go:build !windows

package benchprov

// disk_unix.go — free disk space for the fit check on Linux and macOS (statfs; NBS-17).
// Security: read-only system call on the provider's own scratch folder; no input from the network.

import "golang.org/x/sys/unix"

// freeDiskBytes returns the bytes an unprivileged user may still write under path, or -1 on error.
func freeDiskBytes(path string) int64 {
	var s unix.Statfs_t
	if err := unix.Statfs(path, &s); err != nil {
		return -1
	}
	// SECURITY: Bavail (not Bfree) excludes blocks reserved for root, so the floor is real for this user.
	free := uint64(s.Bavail) * uint64(s.Bsize) //nolint:unconvert // field types differ between Linux and macOS
	if free > 1<<62 {
		return 1 << 62
	}
	return int64(free)
}
