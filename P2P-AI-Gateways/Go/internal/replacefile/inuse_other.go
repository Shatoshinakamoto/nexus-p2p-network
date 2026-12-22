//go:build !windows

package replacefile

// inUse: other systems replace and open a file no matter who has it open, so there is nothing to wait for.
func inUse(error) bool { return false }
