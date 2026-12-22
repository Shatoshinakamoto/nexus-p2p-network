//go:build windows

// File: idle_windows.go — how long ago the person last used the keyboard or mouse, for `p2phands serve
// --yield-idle-s` (ENW-20, people first).
//
// Inputs: none. Output: seconds since the last input in this logon session.
// Trust boundary: the local Windows session only; nothing is read from the network.
// Security controls: the API (user32!GetLastInputInfo) returns a tick count and nothing about what was typed
// or clicked, so no personal data is read (CWE-359). user32.dll is loaded from the system folder only
// (NewLazySystemDLL), which rules out a planted DLL (CWE-427). A failed call is an error, and the caller then
// treats the person as present (fail safe).
// Dependencies: golang.org/x/sys/windows (already in go.mod for the workspace toolkit; Go team).
package main

import (
	"errors"
	"unsafe"

	"golang.org/x/sys/windows"
)

// lastInputInfo is the Win32 LASTINPUTINFO structure.
type lastInputInfo struct {
	cbSize uint32
	dwTime uint32
}

var (
	user32               = windows.NewLazySystemDLL("user32.dll") // SECURITY: system folder only (CWE-427)
	procGetLastInputInfo = user32.NewProc("GetLastInputInfo")
	kernel32             = windows.NewLazySystemDLL("kernel32.dll")
	procGetTickCount     = kernel32.NewProc("GetTickCount")
)

// idleSeconds returns how many whole seconds passed since the last keyboard or mouse input.
// Errors: the API is missing or the call failed.
func idleSeconds() (int, error) {
	if err := procGetLastInputInfo.Find(); err != nil {
		return 0, err
	}
	info := lastInputInfo{}
	info.cbSize = uint32(unsafe.Sizeof(info))
	if r, _, _ := procGetLastInputInfo.Call(uintptr(unsafe.Pointer(&info))); r == 0 {
		return 0, errors.New("GetLastInputInfo failed")
	}
	now, _, _ := procGetTickCount.Call()
	// Both counters are 32-bit milliseconds that wrap together; unsigned subtraction stays right across a wrap.
	return int((uint32(now) - info.dwTime) / 1000), nil
}
