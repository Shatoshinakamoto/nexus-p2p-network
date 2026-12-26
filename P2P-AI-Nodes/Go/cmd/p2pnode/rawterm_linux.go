package main

// rawterm_linux.go -- this window as the end of a terminal on another machine (Linux).
// Dependencies: golang.org/x/sys/unix (already used by this module).

import (
	"context"
	"errors"
	"os"
	"os/signal"

	"golang.org/x/sys/unix"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/hostapi"
)

func windowSize() hostapi.Size {
	if z, err := unix.IoctlGetWinsize(int(os.Stdout.Fd()), unix.TIOCGWINSZ); err == nil && z.Row > 0 && z.Col > 0 {
		return hostapi.Size{Rows: z.Row, Cols: z.Col}
	}
	return hostapi.Size{Rows: 24, Cols: 80}
}

// rawTerminal hands every key on as it is, so that Ctrl-C and the arrows work in the shell on the other side. When standard
// input is no terminal (a script), nothing is changed. restore puts the window back.
func rawTerminal(ctx context.Context) (size hostapi.Size, sizes <-chan hostapi.Size, restore func(), err error) {
	ch := make(chan hostapi.Size, 1)
	fd := int(os.Stdin.Fd())
	old, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return windowSize(), ch, func() {}, nil //nolint:nilerr // no terminal
	}
	raw := *old
	raw.Iflag &^= unix.IGNBRK | unix.BRKINT | unix.PARMRK | unix.ISTRIP | unix.INLCR | unix.IGNCR | unix.ICRNL | unix.IXON
	raw.Oflag &^= unix.OPOST
	raw.Lflag &^= unix.ECHO | unix.ECHONL | unix.ICANON | unix.ISIG | unix.IEXTEN
	raw.Cflag = raw.Cflag&^(unix.CSIZE|unix.PARENB) | unix.CS8
	raw.Cc[unix.VMIN], raw.Cc[unix.VTIME] = 1, 0
	if unix.IoctlSetTermios(fd, unix.TCSETS, &raw) != nil {
		return size, nil, nil, errors.New("this window cannot be used as a terminal")
	}
	changed := make(chan os.Signal, 1)
	signal.Notify(changed, unix.SIGWINCH)
	ctx, cancel := context.WithCancel(ctx)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-changed:
				select {
				case ch <- windowSize():
				case <-ctx.Done():
				}
			}
		}
	}()
	return windowSize(), ch, func() { signal.Stop(changed); cancel(); _ = unix.IoctlSetTermios(fd, unix.TCSETS, old) }, nil
}
