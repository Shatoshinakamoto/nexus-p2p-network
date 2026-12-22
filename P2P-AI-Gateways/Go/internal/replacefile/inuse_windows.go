package replacefile

import (
	"errors"

	"golang.org/x/sys/windows"
)

// inUse reports whether err may mean that somebody has the file open right now. Windows answers a rename over an open
// file with "access denied", so a missing permission looks the same and costs the full patience before it is returned.
func inUse(err error) bool {
	return errors.Is(err, windows.ERROR_SHARING_VIOLATION) || errors.Is(err, windows.ERROR_ACCESS_DENIED)
}
