//go:build !linux && !windows

package main

// rawterm_other.go -- systems whose window this version cannot switch over. Scripts (standard input is no terminal) work.
// Dependencies: Go standard library.

import (
	"context"
	"errors"
	"os"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/hostapi"
)

func rawTerminal(context.Context) (size hostapi.Size, sizes <-chan hostapi.Size, restore func(), err error) {
	if st, err := os.Stdin.Stat(); err == nil && st.Mode()&os.ModeCharDevice != 0 {
		return size, nil, nil, errors.New("--host-op terminal works from Linux and Windows windows only so far")
	}
	return hostapi.Size{Rows: 24, Cols: 80}, nil, func() {}, nil
}
