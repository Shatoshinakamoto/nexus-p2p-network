package main

// logjson.go -- opt-in JSON structured logs for the Go node (PRC-B-17).
//
// Purpose: the node logs with the standard `log` package. When --log-json is given (or P2P_NODE_LOG_JSON=1),
// slog.SetDefault installs a JSON handler; Go then routes every log.Printf through it as one JSON object
// per line {time, level, msg}. Off by default so existing log parsers keep working.
// Trust boundary: log text may carry peer-influenced strings; the JSON encoder escapes quotes, newlines and
// control characters, so one log call is always exactly one line.
// SECURITY: CWE-117 (log injection), CWE-532 (no new fields; messages are unchanged); NIST AU-3, AU-9.
// Dependencies: Go standard library only (log/slog).

import (
	"io"
	"log/slog"
	"os"
)

// enableJSONLogs installs the JSON default logger writing to w. Caller must call it before starting work.
func enableJSONLogs(w io.Writer) {
	slog.SetDefault(slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: slog.LevelInfo})))
}

// jsonLogsWanted is true for --log-json or an env value of exactly "1" (allow-list, nothing else enables it).
func jsonLogsWanted(flagOn bool) bool { return flagOn || os.Getenv("P2P_NODE_LOG_JSON") == "1" }
