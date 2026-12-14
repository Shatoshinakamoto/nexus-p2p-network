// log.ts -- tiny server-side logger with opt-in JSON structured logs (PRC-B-18).
//
// Purpose: replaces bare console.error calls. Default output is exactly what console.error printed before. With
// WEB_LOG_JSON=1 every call writes one JSON object per line to stderr: {"ts": RFC 3339 UTC, "level", "msg"} (same
// field names as the node logs).
// Trust boundary: messages may embed upstream or user-influenced strings (error messages, status text).
// SECURITY: JSON.stringify escapes quotes, backslash and all control characters < 0x20; DEL, U+2028 and U+2029 are
// escaped too, so one call is always one line (CWE-117, ASVS V7.3.1, NIST AU-3). Callers pass error MESSAGES only,
// never request bodies, tokens or keys (CWE-532, ASVS V7.1); Error objects are reduced to name and message, no stack.
// Dependencies: node:util (format). Not for browser code.
import { format } from "node:util";

/** True only for the exact value "1" (allow-list; nothing else enables JSON mode). */
export function jsonLogsOn(env: Record<string, string | undefined> = process.env): boolean {
  return env.WEB_LOG_JSON === "1";
}

/** Builds one JSON log line (no trailing newline). */
export function jsonLogLine(level: "info" | "warn" | "error", args: unknown[], now: Date = new Date()): string {
  // SECURITY: never format a stack (CWE-532).
  const safe = args.map((a) => (a instanceof Error ? `${a.name}: ${a.message}` : a));
  const json = JSON.stringify({ ts: now.toISOString(), level, msg: format(...safe) });
  return json.replace(new RegExp("[\\u007f\\u2028\\u2029]", "g"), (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"));
}

/** Logs an error-level line to stderr (JSON when WEB_LOG_JSON=1, else like console.error). */
export function logError(...args: unknown[]): void {
  if (jsonLogsOn()) console.error(jsonLogLine("error", args));
  else console.error(...args);
}
