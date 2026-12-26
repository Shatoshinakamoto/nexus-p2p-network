//go:build !windows

package replacefile

import "os"

// inUse: other systems replace and open a file no matter who has it open, so there is nothing to wait for.
func inUse(error) bool { return false }

// rename is os.Rename. A caller for whom the change must be on the disk syncs the folder afterwards.
func rename(from, to string) error { return os.Rename(from, to) }
