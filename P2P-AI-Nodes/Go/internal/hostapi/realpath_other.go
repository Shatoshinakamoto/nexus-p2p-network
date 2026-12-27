//go:build !windows

package hostapi

// realpath_other.go -- the name of an existing file without links. Dependencies: none.

import "path/filepath"

func resolve(p string) (string, error) { return filepath.EvalSymlinks(p) }
