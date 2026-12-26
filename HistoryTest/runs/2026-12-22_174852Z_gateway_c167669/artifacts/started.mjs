// Starts a built decentralized gateway with projects on, sends it the two requests that used to end it, and says after
// each one whether the program still answers. Loopback only; the admin key is made for this run and never printed.
// Usage: node started.mjs LABEL PATH/TO/gateway/dist/src/main.js alive|dead   (exit 0 when it ended as expected)
import net from "node:net";
import { randomBytes } from "node:crypto";
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
const [label, prog, want] = process.argv.slice(2);
const free = () => new Promise((ok) => { const s = net.createServer(); s.listen(0, "127.0.0.1", () => { const p = s.address().port; s.close(() => ok(p)); }); });
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const raw = (port, text, cut) => new Promise((ok) => { let a = ""; const s = net.connect(port, "127.0.0.1", () => { s.write(text); if (cut) setTimeout(() => s.destroy(), 100); }); s.on("data", (b) => { a += b; }); s.on("close", () => ok(a.split("\r\n")[0] || "no answer")); s.on("error", (e) => ok("refused (" + e.code + ")")); });
const CASES = [
  ["a request path that is not one", "GET // HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", false],
  ["a client that breaks off in a chat request", "POST /v1/chat/completions HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"model\"", true],
];
let bad = 0;
for (const [name, text, cut] of CASES) {
  const d = mkdtempSync(join(tmpdir(), "started-")); const port = await free(); let code = null;
  const p = spawn(process.execPath, [prog], { cwd: d, stdio: "ignore", env: { PATH: process.env.PATH, HOME: d, GATEWAY_LISTEN: `127.0.0.1:${port}`, GATEWAY_ADMIN_KEY: [REDACTED:secret]"hex"), DGW_PROJECTS_DIR: join(d, "projects") } });
  const gone = new Promise((r) => p.on("exit", (c) => { code = c; r(); }));
  for (let i = 0; i < 50 && !(await raw(port, "GET /health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")).includes(" 200 "); i++) await wait(100);
  const answer = await raw(port, text, cut); await wait(400);
  const health = await raw(port, "GET /health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
  const alive = code === null && health.includes(" 200 "); const good = alive === (want === "alive"); if (!good) bad = 1;
  console.log(`${good ? "ok" : "NOT AS EXPECTED"} | ${label} | ${name} | answer: ${cut ? "(connection cut)" : answer} | afterwards: ${alive ? "still serving" : "process ended with code " + code}`);
  if (code === null) p.kill(); await gone; rmSync(d, { recursive: true, force: true });
}
process.exit(bad);
