package main

// rawterm_windows.go -- this window as the end of a terminal on another machine (Windows). Compiled, not tried on a PC yet
// (SHP-PC-N10). Dependencies: golang.org/x/sys/windows (already used by this module).

import (
	"context"
	"errors"
	"os"
	"time"

	"golang.org/x/sys/windows"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/hostapi"
)

func windowSize() hostapi.Size {
	var i windows.ConsoleScreenBufferInfo
	if windows.GetConsoleScreenBufferInfo(windows.Handle(os.Stdout.Fd()), &i) == nil {
		rows, cols := int(i.Window.Bottom)-int(i.Window.Top)+1, int(i.Window.Right)-int(i.Window.Left)+1
		if rows > 0 && cols > 0 && rows < 1<<15 && cols < 1<<15 {
			return hostapi.Size{Rows: uint16(rows), Cols: uint16(cols)} // #nosec G115 -- judged in the line above
		}
	}
	return hostapi.Size{Rows: 24, Cols: 80}
}

// rawTerminal hands every key on as it is. When standard input is no console (a script), nothing is changed. restore puts
// the window back. Windows sends no signal for a new size, so it is looked for once a second.
func rawTerminal(ctx context.Context) (size hostapi.Size, sizes <-chan hostapi.Size, restore func(), err error) {
	ch := make(chan hostapi.Size, 1)
	in, out := windows.Handle(os.Stdin.Fd()), windows.Handle(os.Stdout.Fd())
	var oldIn, oldOut uint32
	if windows.GetConsoleMode(in, &oldIn) != nil || windows.GetConsoleMode(out, &oldOut) != nil {
		return windowSize(), ch, func() {}, nil
	}
	restore = func() { _ = windows.SetConsoleMode(in, oldIn); _ = windows.SetConsoleMode(out, oldOut) }
	raw := oldIn&^(windows.ENABLE_ECHO_INPUT|windows.ENABLE_LINE_INPUT|windows.ENABLE_PROCESSED_INPUT) | windows.ENABLE_VIRTUAL_TERMINAL_INPUT
	if windows.SetConsoleMode(in, raw) != nil ||
		windows.SetConsoleMode(out, oldOut|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING|windows.DISABLE_NEWLINE_AUTO_RETURN) != nil {
		restore()
		return size, nil, nil, errors.New("this window cannot be used as a terminal")
	}
	size = windowSize()
	ctx, cancel := context.WithCancel(ctx)
	go func(last hostapi.Size) {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			if now := windowSize(); now != last {
				last = now
				select {
				case ch <- now:
				case <-ctx.Done():
				}
			}
		}
	}(size)
	return size, ch, func() { cancel(); restore() }, nil
}
