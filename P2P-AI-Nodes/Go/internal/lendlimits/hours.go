package lendlimits

// hours.go -- the times of the week at which a computer is lent.
//
// Purpose: one reading of "mon-fri 18:00-08:00" for every provider program. Moved here from internal/peerhost (DSV-71).
// Inputs / trust boundaries: text from the person's own settings; anything unclear is an error (CWE-20, fail closed).
// Dependencies: Go standard library.

import (
	"errors"
	"strings"
	"time"
)

// Window is one time of the week at which the provider works, in the computer's local time. To before From means the
// window goes over midnight and belongs to the day it starts on.
type Window struct {
	days     [7]bool // Sunday = 0
	from, to int     // minutes of the day; to may be 1440
}

var dayNames = map[string]int{"sun": 0, "mon": 1, "tue": 2, "wed": 3, "thu": 4, "fri": 5, "sat": 6}

// ParseWindow reads "daily 00:00-24:00", "mon-fri 18:00-08:00" or "sat,sun 09:30-23:00".
func ParseWindow(s string) (Window, error) {
	var w Window
	bad := errors.New(`hours must look like "mon-fri 18:00-08:00" or "daily 00:00-24:00"`)
	days, times, ok := strings.Cut(s, " ")
	from, to, ok2 := strings.Cut(times, "-")
	if !ok || !ok2 {
		return w, bad
	}
	for _, part := range strings.Split(days, ",") {
		if part == "daily" {
			w.days = [7]bool{true, true, true, true, true, true, true}
			continue
		}
		a, b, span := strings.Cut(part, "-")
		if !span {
			b = a
		}
		i, ok := dayNames[a]
		j, ok2 := dayNames[b]
		if !ok || !ok2 {
			return w, bad
		}
		for ; ; i = (i + 1) % 7 {
			w.days[i] = true
			if i == j {
				break
			}
		}
	}
	var ok3 bool
	if w.from, ok = minuteOf(from); !ok || w.from == 1440 {
		return w, bad
	}
	if w.to, ok3 = minuteOf(to); !ok3 || w.to == w.from {
		return w, bad
	}
	return w, nil
}

// ParseWindows reads a list of windows.
func ParseWindows(list []string) (ws []Window, err error) {
	for _, t := range list {
		w, err := ParseWindow(t)
		if err != nil {
			return nil, err
		}
		ws = append(ws, w)
	}
	return ws, nil
}

func minuteOf(s string) (int, bool) {
	if s == "24:00" {
		return 1440, true
	}
	t, err := time.Parse("15:04", s)
	if err != nil || len(s) != 5 {
		return 0, false
	}
	return t.Hour()*60 + t.Minute(), true
}

// Open reports whether t lies in the window.
func (w Window) Open(t time.Time) bool {
	m, d := t.Hour()*60+t.Minute(), int(t.Weekday())
	if w.from < w.to {
		return w.days[d] && m >= w.from && m < w.to
	}
	return (w.days[d] && m >= w.from) || (w.days[(d+6)%7] && m < w.to)
}

// AnyOpen reports whether t lies in one of the windows; no windows means always.
func AnyOpen(ws []Window, t time.Time) bool {
	if len(ws) == 0 {
		return true
	}
	for _, w := range ws {
		if w.Open(t) {
			return true
		}
	}
	return false
}
