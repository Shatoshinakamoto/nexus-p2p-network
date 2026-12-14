//go:build !linux

// cleanup_other.go -- non-Linux stub for the final process sweep (see cleanup_linux.go).
//
// The ARTEX lab image is Linux-only; on other platforms (developer builds for compile-checking) there
// is no container PID namespace to sweep, so this is a no-op. Keeping the symbol lets main.go call it
// unconditionally. Security: a no-op cannot signal anything (fail-safe). Stdlib only.
package main

// reapLeftovers is a no-op on non-Linux platforms.
func reapLeftovers() {}
