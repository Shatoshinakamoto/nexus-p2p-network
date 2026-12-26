// Package hostapi lets the machines of one fleet reach chats, files and a terminal of a machine whose SSH is off
// (SHP-N10).
//
//	hostapi.go   this file: limits, the words of a refusal
//	access.go    the access file: which device may do what, and in which folders
//	wire.go      frames
//	files.go     folders: list, read, write
//	sessions.go  the list of open sessions, and "end now"
//	server.go    the machine that is reached
//	client.go    the machine that asks
//	pty_*.go     the terminal of the operating system
//
// Feature page: docs/features/fleet-host-access.md. Command: docs/commands/p2pnode-host.md.
//
// Security: treat this as SSH. A device with "terminal" can do all that the account of this program can do, and a device that
// writes files into a project can change what is started there later. So everything is off until the person writes the access file
// AND starts the server with the matching switch (CWE-1188, NIST AC-6, CM-7).
package hostapi

import (
	"errors"
	"time"
)

// ALPN is the TLS protocol name of this exchange.
const ALPN = "nexus-host/1"

// The abilities a device can have. Each one is given by itself.
const (
	Chats      = "chats"
	FilesRead  = "files_read"
	FilesWrite = "files_write"
	Terminal   = "terminal"
)

// Limits.
const (
	maxSessions   = 16 // at once
	maxPerDevice  = 4
	maxEntries    = 2000 // of one folder
	maxChatList   = 500
	handshakeWait = 10 * time.Second
	stepWait      = 60 * time.Second // for one frame
	transferLimit = time.Hour
	lookEvery     = 500 * time.Millisecond // how long a removed device or an "end now" can go unnoticed, at most twice this
)

// The words of a refusal. The other machine is believed only as far as this list goes (CWE-117).
const (
	RefusedMalformed  = "malformed"
	RefusedTooLarge   = "too_large"
	RefusedNotMember  = "not_member"
	RefusedRemoved    = "removed_device"
	RefusedSelf       = "this_device_not_member"
	RefusedNotAllowed = "not_allowed"
	RefusedNotFound   = "not_found"
	RefusedProtected  = "protected"
	RefusedExists     = "exists_already"
	RefusedChanged    = "changed_meanwhile"
	RefusedDamaged    = "damaged"
	RefusedBusy       = "busy"
	RefusedEnded      = "ended"
	RefusedIdle       = "idle"
	RefusedNoTerminal = "no_terminal_here"
	RefusedNoSession  = "no_session"
	RefusedFailed     = "failed"
)

// Refusal is an error with a word for programs and a sentence for a person.
type Refusal struct{ Word, Detail string }

func (r *Refusal) Error() string { return r.Detail }

func refuse(word, detail string) error { return &Refusal{word, detail} }

// Word returns the word of err, RefusedFailed for any other error and "" for nil.
func Word(err error) string {
	var r *Refusal
	switch {
	case err == nil:
		return ""
	case errors.As(err, &r):
		return r.Word
	}
	return RefusedFailed
}

// said is what a person reads for a word that the other machine sent, "" for a word that is not on the list.
func said(word string) string {
	switch word {
	case RefusedMalformed:
		return "the other machine did not accept the message. Are both programs the same version?"
	case RefusedTooLarge:
		return "that is larger than the other machine allows"
	case RefusedNotMember:
		return `this device is not in the other machine's copy of the fleet log. Run "p2pnode --fleet-op sync" there`
	case RefusedRemoved:
		return "this device was removed from the fleet"
	case RefusedSelf:
		return "the other machine is not a member in its own copy of the fleet log"
	case RefusedNotAllowed:
		return "the other machine does not allow this to this device (its access file, or its switches)"
	case RefusedNotFound:
		return "there is no such file or folder there"
	case RefusedProtected:
		return "the other machine never gives or takes this file: a link, a special file, a name that holds secrets, or git's own folder"
	case RefusedExists:
		return "there is such a file already. To replace it, name the content you saw with --host-expect"
	case RefusedChanged:
		return "the file there is not the one you expected any more. Get it again"
	case RefusedDamaged:
		return "the file did not arrive whole; nothing was changed"
	case RefusedBusy:
		return "the other machine has too many sessions right now"
	case RefusedEnded:
		return "the session was ended on the other machine"
	case RefusedIdle:
		return "the session was ended because it lasted too long or nothing happened in it"
	case RefusedNoTerminal:
		return "the other machine cannot open a terminal: this works on Linux only so far"
	case RefusedFailed:
		return "the other machine could not do it. Look at its own messages"
	}
	return ""
}
