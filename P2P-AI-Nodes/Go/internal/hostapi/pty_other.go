//go:build !linux

package hostapi

// pty_other.go -- systems on which this version opens no terminal. Files and chats work there.
// Dependencies: none.

import "os"

type terminal struct{ *os.File }

func startTerminal(Shell, string, string, uint16, uint16) (*terminal, error) {
	return nil, refuse(RefusedNoTerminal, "this version opens a terminal on Linux only")
}

func (t *terminal) resize(uint16, uint16) {}
func (t *terminal) wait() int             { return 1 }
func (t *terminal) stop()                 {}
