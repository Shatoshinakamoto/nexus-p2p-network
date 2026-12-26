//go:build !windows

package gateway

import "os"

// replaceFileAtomic atomically replaces dst with a fully written sibling temp file.
func replaceFileAtomic(src, dst string) error { return os.Rename(src, dst) }
