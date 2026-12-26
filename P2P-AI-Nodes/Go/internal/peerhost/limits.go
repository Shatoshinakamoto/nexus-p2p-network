package peerhost

// limits.go -- what a provider is willing to give, enforced where the bytes move (DSV-71).
//
// Purpose: a person who lends a computer decides how much is sent per day, how fast, and at which hours. The storage caps
// are in pool.go. Every byte that leaves through an answer passes Meter.
//
// Inputs / trust boundaries: the provider's own settings (checked, fail closed). Outputs: yes or no, a wait, and a small
// state file with today's count, so a restart does not give the day's budget again.
//
// Security controls: CWE-770 / CWE-400 (NIST SC-5) daily budget and speed; CWE-20 strict reading of hours; the state file
// is written with a new name and a rename (CWE-367).
//
// Dependencies: Go standard library.

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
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

func (w Window) open(t time.Time) bool {
	m, d := t.Hour()*60+t.Minute(), int(t.Weekday())
	if w.from < w.to {
		return w.days[d] && m >= w.from && m < w.to
	}
	return (w.days[d] && m >= w.from) || (w.days[(d+6)%7] && m < w.to)
}

// Meter counts and paces the bytes a provider sends.
type Meter struct {
	PerDay    int64    // 0 = no daily limit
	PerSecond int64    // 0 = no speed limit
	Hours     []Window // none = always
	file      string
	now       func() time.Time

	mu    sync.Mutex
	day   string
	sent  int64
	saved int64
	next  time.Time // when the line is free again
}

type meterState struct {
	Day  string `json:"day"`
	Sent int64  `json:"sent"`
}

// NewMeter reads today's count from file when there is one. now nil means the real clock.
func NewMeter(file string, perDay, perSecond int64, hours []Window, now func() time.Time) *Meter {
	if now == nil {
		now = time.Now
	}
	m := &Meter{PerDay: perDay, PerSecond: perSecond, Hours: hours, file: file, now: now}
	var st meterState
	if b, err := os.ReadFile(file); err == nil && len(b) < 1024 && strictJSON(b, &st) == nil && st.Sent >= 0 {
		m.day, m.sent, m.saved = st.Day, st.Sent, st.Sent
	}
	return m
}

// Open reports whether the provider works now and has something left for today.
func (m *Meter) Open() bool {
	t := m.now()
	open := len(m.Hours) == 0
	for _, w := range m.Hours {
		open = open || w.open(t)
	}
	return open && m.Left() > 0
}

// Left is what may still be sent today.
func (m *Meter) Left() int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.roll()
	if m.PerDay <= 0 {
		return 1 << 62
	}
	return max(0, m.PerDay-m.sent)
}

func (m *Meter) roll() {
	if d := m.now().Format(time.DateOnly); d != m.day {
		m.day, m.sent, m.saved = d, 0, 0
	}
}

// take counts n bytes and returns how long the caller must wait before it sends them; false when today is used up.
func (m *Meter) take(n int64) (time.Duration, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.roll()
	if m.PerDay > 0 && m.sent+n > m.PerDay {
		return 0, false
	}
	m.sent += n
	if m.sent-m.saved >= 8<<20 {
		m.save()
	}
	if m.PerSecond <= 0 {
		return 0, true
	}
	t := m.now()
	if m.next.Before(t) {
		m.next = t
	}
	wait := m.next.Sub(t)
	m.next = m.next.Add(time.Duration(float64(n) / float64(m.PerSecond) * float64(time.Second)))
	return wait, true
}

// Save writes today's count; call it when the program ends.
func (m *Meter) Save() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.save()
}

func (m *Meter) save() {
	if m.file == "" {
		return
	}
	b, _ := json.Marshal(meterState{m.day, m.sent})
	if writeFile(m.file, b) == nil {
		m.saved = m.sent
	}
}

var errBudget = errors.New("the provider's budget for today is used up")

// meteredWriter is a ResponseWriter whose body bytes pass the meter in small steps.
type meteredWriter struct {
	http.ResponseWriter
	m    *Meter
	done <-chan struct{}
}

func (w meteredWriter) Write(b []byte) (int, error) {
	total := 0
	for len(b) > 0 {
		step := b[:min(len(b), 32<<10)]
		wait, ok := w.m.take(int64(len(step)))
		if !ok {
			return total, errBudget
		}
		if wait > 0 {
			t := time.NewTimer(wait)
			select {
			case <-t.C:
			case <-w.done: // the other side left: stop holding the slot
				t.Stop()
				return total, io.ErrClosedPipe
			}
		}
		n, err := w.ResponseWriter.Write(step)
		total += n
		if err != nil {
			return total, err
		}
		b = b[n:]
	}
	return total, nil
}

// writeFile replaces path with b in one step, readable by its owner only.
func writeFile(path string, b []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*") // mode 0600, O_EXCL (CWE-377, CWE-732)
	if err != nil {
		return errors.New("write_failed")
	}
	_, werr := f.Write(b)
	serr := f.Sync()
	cerr := f.Close()
	if werr != nil || serr != nil || cerr != nil || os.Rename(f.Name(), path) != nil {
		_ = os.Remove(f.Name())
		return errors.New("write_failed")
	}
	return nil
}
