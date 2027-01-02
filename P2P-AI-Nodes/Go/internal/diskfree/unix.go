//go:build !windows

package diskfree

// unix.go — free disk space on Linux and macOS (statfs; NBS-17, and the storage limits of internal/peerhost, DSV-71).
// Security: read-only system call on a folder the provider chose; no input from the network.

import "golang.org/x/sys/unix"

// Bytes returns the bytes an unprivileged user may still write under path, or -1 on error.
func Bytes(path string) int64 {
	var s unix.Statfs_t
	if err := unix.Statfs(path, &s); err != nil {
		return -1
	}
	// SECURITY: Bavail (not Bfree) excludes blocks reserved for root, so the floor is real for this user.
	// Bounded arithmetic, no unchecked sign or width conversion (CWE-190, gosec G115): Bsize is int64 on Linux and
	// uint32 on macOS, Bavail is uint64 on both.
	bs := int64(s.Bsize) //nolint:unconvert // field types differ between Linux and macOS
	if bs <= 0 || bs > 1<<24 {
		return -1 // no real file system reports a block size outside 1 B..16 MiB
	}
	avail := s.Bavail
	if avail > 1<<38 {
		avail = 1 << 38 // 2^38 blocks x at most 2^24 bytes stays below 2^62
	}
	return int64(avail) * bs
}
