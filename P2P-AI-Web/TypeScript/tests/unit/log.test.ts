// Tests of src/lib/log.ts (PRC-B-18): JSON fields ts/level/msg, one line per call, log injection cannot forge a
// line (CWE-117), Error stacks are not logged (CWE-532), only WEB_LOG_JSON=1 enables JSON mode.
import { describe, expect, it, vi, afterEach } from "vitest";
import { jsonLogLine, jsonLogsOn, logError } from "@/lib/log";

afterEach(() => { vi.restoreAllMocks(); vi.unstubAllEnvs(); });

describe("structured logs", () => {
  it("has ts, level, msg", () => {
    expect(JSON.parse(jsonLogLine("error", ["[x] failed", "a"], new Date(0)))).toEqual({ ts: "1970-01-01T00:00:00.000Z", level: "error", msg: "[x] failed a" });
  });
  it("escapes injection into one line", () => {
    const evil = 'a"\r\n{"level":"error","msg":"forged"}\x00\x1b' + String.fromCharCode(0x2028, 0x2029, 0x7f);
    const line = jsonLogLine("warn", ["peer", evil]);
    expect(new RegExp("[\\x00-\\x1f\\x7f\\u2028\\u2029]").test(line)).toBe(false);
    expect(JSON.parse(line).msg).toBe("peer " + evil);
  });
  it("drops stacks", () => {
    const e = new Error("boom"); e.stack = "Error: boom\n at /secret/file.ts:1";
    const line = jsonLogLine("error", [e]);
    expect(line).not.toContain("/secret/file.ts");
    expect(line).toContain("boom");
  });
  it("only WEB_LOG_JSON=1 enables", () => {
    expect(jsonLogsOn({ WEB_LOG_JSON: "true" })).toBe(false);
    expect(jsonLogsOn({})).toBe(false);
    expect(jsonLogsOn({ WEB_LOG_JSON: "1" })).toBe(true);
  });
  it("logError: text by default, JSON when enabled", () => {
    const spy = vi.spyOn(console, "error").mockImplementation(() => {});
    logError("[a] b", 1);
    expect(spy).toHaveBeenLastCalledWith("[a] b", 1);
    vi.stubEnv("WEB_LOG_JSON", "1");
    logError("[a] b\nc");
    expect(JSON.parse(spy.mock.calls[1][0]).msg).toBe("[a] b\nc");
  });
});
