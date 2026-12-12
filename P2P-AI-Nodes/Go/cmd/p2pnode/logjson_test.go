package main

import (
	"bytes"
	"encoding/json"
	"log"
	"strings"
	"testing"
)

// SECURITY test: a hostile string with a newline and a forged JSON line must stay inside one record (CWE-117).
func TestJSONLogsOneRecordPerCall(t *testing.T) {
	var buf bytes.Buffer
	enableJSONLogs(&buf)
	log.Printf("job %s accepted", "x\n{\"level\":\"ERROR\",\"msg\":\"forged\"}\r\x00")
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("want 1 line, got %d: %q", len(lines), buf.String())
	}
	var rec map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &rec); err != nil {
		t.Fatal(err)
	}
	if rec["level"] != "INFO" || !strings.Contains(rec["msg"].(string), "forged") {
		t.Fatalf("unexpected record %v", rec)
	}
}

func TestJSONLogsWanted(t *testing.T) {
	t.Setenv("P2P_NODE_LOG_JSON", "yes")
	if jsonLogsWanted(false) {
		t.Fatal("only \"1\" may enable")
	}
	t.Setenv("P2P_NODE_LOG_JSON", "1")
	if !jsonLogsWanted(false) {
		t.Fatal("env 1 should enable")
	}
}
