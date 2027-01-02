//go:build !windows

package benchprov

// lowPriority is for the stand-in on Windows; on other systems stop_unix_test.go reads the nice value itself.
func lowPriority() bool { return false }
