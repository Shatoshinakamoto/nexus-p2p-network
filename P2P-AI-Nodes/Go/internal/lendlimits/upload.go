package lendlimits

// upload.go -- one budget of bytes sent per day for all provider programs together.
//
// Purpose: "10 GiB a day" must mean the whole computer. Each program takes a piece of the day's budget from a small counter
// file beside the limits file, under a lock, and spends it from memory. A program that crashes loses at most one piece, so a
// mistake counts too much and never too little.
//
// Inputs / trust boundaries: the counter belongs to the person who lends; a damaged one counts as "all used" for today.
// Security controls: CWE-770 / CWE-400 (NIST SC-5) one budget; CWE-362 lock between programs; CWE-367 a new file and a rename;
// CWE-190 the sum is compared without an overflow; CWE-636 fail closed. Dependencies: internal/fleet.

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
)

const piece = int64(4) << 20 // taken from the counter at once

type sent struct {
	Day  string `json:"day"` // the computer's local date
	Sent int64  `json:"sent"`
}

// readSent returns today's count. A missing file is 0; a damaged one is an error.
func readSent(path, day string) (int64, error) {
	f, err := fleet.OpenOwnerOnly(path)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer f.Close()
	var s sent
	b, err := io.ReadAll(io.LimitReader(f, 1024))
	if err != nil || json.Unmarshal(b, &s) != nil || s.Sent < 0 {
		return 0, errors.New("bad_counter")
	}
	if s.Day != day {
		return 0, nil
	}
	return s.Sent, nil
}

// change adds n (or gives back, when negative) to today's count while it stays within limit.
func (g *Guard) change(day string, n, limit int64) bool {
	file := g.path + ".sent"
	unlock, err := fleet.LockFile(g.path+".lock", 5*time.Second)
	if err != nil {
		return false
	}
	defer unlock()
	used, err := readSent(file, day)
	if err != nil {
		if day2 := g.modDay(file); day2 == day || day2 == "" {
			return false
		}
		used = 0 // a damaged counter of an earlier day says nothing about today
	}
	if n > 0 && used > limit-n {
		return false
	}
	b, _ := json.Marshal(sent{day, max(0, used+n)})
	return replace(file, b)
}

// modDay is the local date of the file's last change, "" when that is unknown.
func (g *Guard) modDay(file string) string {
	st, err := os.Lstat(file)
	if err != nil {
		return ""
	}
	return st.ModTime().Format(time.DateOnly)
}

// replace writes b to path in one step, readable by its owner only.
func replace(path string, b []byte) bool {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*") // mode 0600, O_EXCL (CWE-377, CWE-732)
	if err != nil {
		return false
	}
	_, werr := f.Write(b)
	cerr := f.Close()
	if werr != nil || cerr != nil || os.Rename(f.Name(), path) != nil {
		_ = os.Remove(f.Name())
		return false
	}
	return true
}

// TakeUpload counts n bytes that the program is about to send. false: today's budget of the computer is used up.
func (g *Guard) TakeUpload(n int64) bool {
	if g == nil || n <= 0 {
		return true
	}
	l, ok := g.limits()
	if !ok {
		return false
	}
	if l == nil || l.UploadPerDay == 0 {
		return true
	}
	g.upMu.Lock()
	defer g.upMu.Unlock()
	day := g.now().Format(time.DateOnly)
	if day != g.upDay {
		g.upDay, g.have = day, 0
	}
	if g.have < n {
		// A whole piece when there is room for it, else exactly what is needed: the last bytes of a day can be used too.
		need := n - g.have
		switch {
		case need < piece && g.change(day, piece, l.UploadPerDay):
			g.have += piece
		case g.change(day, need, l.UploadPerDay):
			g.have += need
		default:
			return false
		}
	}
	g.have -= n
	return true
}

// UploadLeft reports whether anything may still be sent today.
func (g *Guard) UploadLeft() bool {
	if g == nil {
		return true
	}
	l, ok := g.limits()
	if !ok {
		return false
	}
	if l == nil || l.UploadPerDay == 0 {
		return true
	}
	day := g.now().Format(time.DateOnly)
	g.upMu.Lock()
	defer g.upMu.Unlock()
	if g.upDay == day && g.have > 0 {
		return true
	}
	used, err := readSent(g.path+".sent", day)
	return err == nil && used < l.UploadPerDay
}

// SentToday is the count of all programs together, -1 when it cannot be read. It counts only while the file sets a budget.
func (g *Guard) SentToday() int64 {
	if g == nil {
		return 0
	}
	n, err := readSent(g.path+".sent", g.now().Format(time.DateOnly))
	if err != nil {
		return -1
	}
	return n
}

// Close gives the unused part of the last piece back. Call it when the program ends.
func (g *Guard) Close() {
	if g == nil {
		return
	}
	g.upMu.Lock()
	defer g.upMu.Unlock()
	if g.have > 0 && g.upDay == g.now().Format(time.DateOnly) {
		g.change(g.upDay, -g.have, 0)
	}
	g.have = 0
}
