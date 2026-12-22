//go:build !windows

// File: idle_other.go — `p2phands serve --yield-idle-s` on systems without an input-idle reading (ENW-20).
// There is no one portable, unprivileged way to read input idle time on Linux and macOS desktops, so the
// flag is refused there and `--presence-file` is the supported switch. No inputs, no trust boundary.
package main

import "errors"

// idleSeconds always fails here; the caller refuses --yield-idle-s at start instead of guessing.
func idleSeconds() (int, error) {
	return 0, errors.New("input idle time is only read on Windows; use --presence-file")
}
