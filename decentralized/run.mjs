#!/usr/bin/env node
// File: decentralized/run.mjs
// Purpose: the one entry point for the decentralized/ folder. Installs, builds, tests and starts its parts, and runs the
//   interop checks that show the ORIGINAL nodes (P2P-AI-Nodes) and the original Go gateway work with it. Plain Node.js, so
//   it runs the same on Linux, macOS and Windows. See decentralized/README.md and docs/tutorials/decentralized-quickstart.md.
//
// Usage: node decentralized/run.mjs <command> [options]
//   setup                         npm ci + build: original TypeScript gateway (a dependency), protocol, directory, gateway, web
//   test                          every test suite of the folder (protocol, directory, gateway, web)
//   start [--port N] [--ollama URL] [--node-port N] [--signup closed|open]
//                                 starts the decentralized gateway with the web app on http://127.0.0.1:<port> (default 8180),
//                                 node attachment on 127.0.0.1:<node-port> (default 8091), dev keys in decentralized/.dev/
//   node-config [--lang L] [--ollama URL] [--node-port N]
//                                 writes decentralized/.dev/node.json for an original node and prints the command to run it
//   directory [--port N]          starts a discovery directory on 127.0.0.1:<port> (default 8787)
//   check-nodes [langs...]        real original nodes attach and answer a chat (default: every node that is built)
//   check-hub <federation-hub binary>
//                                 the decentralized gateway joins a real Go federation hub and answers a hub user's request
//   check-web                     the original web app P2P-Web (P2P-AI-Web/TypeScript) uses this gateway: status and the
//                                 Decentralized network admin page at phone width (needs `npx next build` there first)
//
// Inputs: the command line only. Outputs: console text; generated dev secrets in decentralized/.dev/ (git-ignored).
// Security controls:
//   - No shell: every child process is spawned with an argument list (CWE-78). Options are validated (ports 1-65535, URLs
//     must be http(s) to loopback or https elsewhere, languages from a fixed list) before use (CWE-20).
//   - Dev secrets (admin key, enrollment token, node attach key) come from the CSPRNG (crypto.randomBytes, CWE-338), are
//     written 0600 into a 0700 folder and handed to the gateway as *_FILE paths, never as command-line arguments or printed
//     in full (CWE-214, CWE-532). The admin key is printed once so the operator can sign in; it is a local dev key.
//   - Everything listens on 127.0.0.1 only; nothing here opens a port to the network (NIST SC-7).
// Dependencies: Node.js >= 20 and npm (already needed by every part). python3, Go, Rust or a C++ build only for the node
//   checks of those languages.
import { spawn, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const repo = path.resolve(here, "..");
const dev = path.join(here, ".dev");
const npm = process.platform === "win32" ? "npm.cmd" : "npm";
const PARTS = ["protocol", "directory", "gateway", "web"];
const LANGS = ["python", "go", "typescript", "rust", "cpp"];

/** Prints an error and exits with code 2 (bad usage). */
function usage(msg) { console.error("error: " + msg + "\nrun `node decentralized/run.mjs help` for the commands"); process.exit(2); }

/** Reads `--name value` from argv; returns def when absent. */
function opt(args, name, def) { const i = args.indexOf(name); if (i < 0) return def; if (!args[i + 1]) usage(name + " needs a value"); return args[i + 1]; }

/** SECURITY: allow-list for ports (CWE-20). */
function port(v, name) { const n = Number(v); if (!Number.isInteger(n) || n < 1 || n > 65535) usage(`${name} must be a port 1-65535`); return n; }

/** SECURITY: an Ollama URL must be http(s); plain http only to loopback (CWE-319). Returns it without a trailing slash. */
function ollamaUrl(v) {
  let u; try { u = new URL(v); } catch { usage("--ollama must be a URL such as http://127.0.0.1:11434"); }
  const loop = ["127.0.0.1", "localhost", "[::1]"].includes(u.hostname);
  if (!(u.protocol === "https:" || (u.protocol === "http:" && loop)) || u.username || u.password) usage("--ollama must be https, or http to 127.0.0.1/localhost");
  return u.origin;
}

/** Runs a command in a folder, inheriting the console; exits with its code on failure. No shell (CWE-78). */
function run(cmd, args, cwd, env = {}) {
  console.log(`\n> ${path.relative(repo, cwd) || "."}: ${cmd} ${args.join(" ")}`);
  const r = spawnSync(cmd, args, { cwd, stdio: "inherit", env: { ...process.env, ...env }, shell: process.platform === "win32" && cmd === npm });
  if (r.status !== 0) { console.error(`failed (exit ${r.status ?? r.signal}) in ${cwd}`); process.exit(r.status || 1); }
}

/** Creates (once) and returns a dev secret file: 0600 in a 0700 folder, random hex from the CSPRNG. */
function devSecret(name, bytes) {
  mkdirSync(dev, { recursive: true, mode: 0o700 });
  const f = path.join(dev, name);
  if (!existsSync(f)) { writeFileSync(f, randomBytes(bytes).toString("hex") + "\n", { mode: 0o600 }); }
  try { chmodSync(f, 0o600); } catch { /* Windows: the folder ACL applies */ }
  return f;
}

function setup() {
  // The decentralized gateway builds on its base library (package p2p-gateway, decentralized/gateway-core; it was the
  // standalone TypeScript gateway until ADR-031), so that is built first.
  const base = path.join(here, "gateway-core");
  run(npm, ["ci"], base); run(npm, ["run", "build"], base);
  for (const p of PARTS) { run(npm, ["ci"], path.join(here, p)); run(npm, ["run", "build"], path.join(here, p)); }
  console.log("\nsetup done. Next: node decentralized/run.mjs start");
}

function test() {
  for (const p of PARTS) run(npm, ["test"], path.join(here, p));
  console.log("\nall decentralized test suites passed");
}

function start(args) {
  const p = port(opt(args, "--port", "8180"), "--port"), np = port(opt(args, "--node-port", "8091"), "--node-port");
  const oll = opt(args, "--ollama", "");
  const signup = opt(args, "--signup", "closed"); if (signup !== "closed" && signup !== "open") usage("--signup must be closed or open");
  const web = path.join(here, "web", "dist");
  if (!existsSync(path.join(here, "gateway", "dist", "src", "main.js")) || !existsSync(web)) usage("not built yet: run `node decentralized/run.mjs setup` first");
  const admin = devSecret("admin.key", 24), token = devSecret("enroll.token", 24);
  mkdirSync(path.join(dev, "projects"), { recursive: true, mode: 0o700 });
  const env = {
    GATEWAY_LISTEN: `127.0.0.1:${p}`, GATEWAY_ADMIN_KEY_FILE: admin, GATEWAY_ENROLL_TOKEN_FILE: token,
    ...(oll ? { GATEWAY_OLLAMA_URL: ollamaUrl(oll) } : {}),
    DGW_WEB_DIR: web, DGW_PROJECTS_DIR: path.join(dev, "projects"), DGW_PEER_STATE_FILE: path.join(dev, "peers.json"),
    DGW_NODE_ATTACH: "on", DGW_NODE_KEY_FILE: path.join(dev, "node-attach.key"), DGW_NODE_LISTEN: `127.0.0.1:${np}`,
    // Email and password accounts; the operator creates them under Admin > Accounts unless --signup open (anyone on this machine).
    DGW_ACCOUNTS: "on", DGW_ACCOUNTS_FILE: path.join(dev, "accounts.json"), DGW_ACCOUNTS_SIGNUP: signup,
  };
  console.log(`
Decentralized gateway (development)
  Web app and API : http://127.0.0.1:${p}/
  Sign in with    : the admin key in ${path.relative(process.cwd(), admin)} ("API key"); people sign in with email
                    accounts (sign-up ${signup}${signup === "closed" ? ": create them under Admin > Accounts" : ""})
  Node attachment : http://127.0.0.1:${np}  (original nodes: node decentralized/run.mjs node-config)
  Models from     : ${oll ? ollamaUrl(oll) + " (this machine's Ollama)" : "attached nodes only (add --ollama http://127.0.0.1:11434 to use a local Ollama)"}
  Stop with Ctrl+C
`);
  const child = spawn(process.execPath, [path.join(here, "gateway", "dist", "src", "main.js")], { cwd: path.join(here, "gateway"), stdio: "inherit", env: { ...process.env, ...env } });
  const stop = () => child.kill("SIGTERM"); process.on("SIGINT", stop); process.on("SIGTERM", stop);
  child.on("exit", (c) => process.exit(c ?? 0));
}

async function nodeConfig(args) {
  const lang = opt(args, "--lang", "python"); if (!LANGS.includes(lang)) usage("--lang must be one of " + LANGS.join(", "));
  const np = port(opt(args, "--node-port", "8091"), "--node-port"), oll = ollamaUrl(opt(args, "--ollama", "http://127.0.0.1:11434"));
  const keyFile = path.join(dev, "node-attach.key"), token = path.join(dev, "enroll.token");
  if (!existsSync(keyFile) || !existsSync(token)) usage("start the gateway once first (`node decentralized/run.mjs start`): it creates the gateway's node key");
  // The node pins the gateway's id and PUBLIC key; both are derived from the attach key file, like the gateway does.
  const proto = await import(path.join(here, "protocol", "dist", "src", "index.js").replace(/\\/g, "/").replace(/^([A-Za-z]):/, "file:///$1:"));
  const seed = Buffer.from(readFileSync(keyFile, "utf8").trim(), "hex"); const k = new proto.GatewayKey(seed);
  const cfg = {
    node_name: `dev-${lang}-node`, gateway_url: `http://127.0.0.1:${np}`, gateway_id: k.id, gateway_public_key_hex: k.publicKey.toString("hex"),
    identity_key_file: path.join(dev, `node-${lang}.key`), enroll_token_file: token, ollama_url: oll, mode: "PUBLIC", heartbeat_interval_s: 5, status_listen: "",
  };
  const out = path.join(dev, "node.json"); writeFileSync(out, JSON.stringify(cfg, null, 2) + "\n", { mode: 0o600 });
  const how = {
    python: "cd P2P-AI-Nodes/Python && python3 -m p2pnode --config " + out,
    go: "cd P2P-AI-Nodes/Go && go run ./cmd/p2pnode --config " + out,
    typescript: "cd P2P-AI-Nodes/TypeScript && npm ci && npm run build && node dist/src/cli.js --config " + out,
    rust: "cd P2P-AI-Nodes/Rust && cargo run --release -- --config " + out,
    cpp: "build P2P-AI-Nodes/CPP (see its README), then: ./build/p2pnode --config " + out,
  }[lang];
  console.log(`wrote ${path.relative(process.cwd(), out)} (gateway id ${k.id})\nrun the original ${lang} node:\n  ${how}\nThe node shows up under Admin > Your nodes within a few seconds.`);
}

function directory(args) {
  const p = port(opt(args, "--port", "8787"), "--port");
  const main = path.join(here, "directory", "dist", "directory", "src", "main.js");
  if (!existsSync(main)) usage("not built yet: run `node decentralized/run.mjs setup` first");
  console.log(`discovery directory on http://127.0.0.1:${p}/v1/adverts (Ctrl+C stops it)`);
  const child = spawn(process.execPath, [main], { stdio: "inherit", env: { ...process.env, DIRECTORY_LISTEN: `127.0.0.1:${p}` } });
  // Both ways of stopping this script stop the directory too (a service manager sends SIGTERM).
  const stop = () => child.kill("SIGTERM"); process.on("SIGINT", stop); process.on("SIGTERM", stop);
  child.on("exit", (c) => process.exit(c ?? 0));
}

function checkNodes(args) {
  const langs = args.length ? args : LANGS;
  for (const l of langs) if (!LANGS.includes(l)) usage("unknown node language " + l);
  const results = [];
  for (const l of langs) {
    const r = spawnSync(process.execPath, [path.join(here, "gateway", "scripts", "interop-node.mjs"), l], { cwd: path.join(here, "gateway"), stdio: "inherit" });
    results.push([l, r.status === 0 ? "PASS" : r.status === 2 ? "not built (skipped)" : "FAIL"]);
  }
  console.log("\noriginal nodes attaching to the decentralized gateway:"); for (const [l, s] of results) console.log(`  ${l.padEnd(11)} ${s}`);
  process.exit(results.some(([, s]) => s === "FAIL") ? 1 : 0);
}

function checkHub(args) {
  if (!args[0]) usage("check-hub needs the path of a built Go federation-hub binary (cd P2P-AI-Gateways/Go && go build -o federation-hub ./cmd/federation-hub)");
  run(process.execPath, [path.join(here, "gateway", "scripts", "interop-go-hub.mjs"), path.resolve(args[0])], path.join(here, "gateway"));
}

/** check-web: runs gateway/scripts/interop-p2p-web.mjs (P2P-Web with this gateway as GATEWAY_URL). Exit code passes through. */
function checkWeb() { run(process.execPath, [path.join(here, "gateway", "scripts", "interop-p2p-web.mjs")], path.join(here, "gateway")); }

const [cmd, ...rest] = process.argv.slice(2);
const table = { setup, test, start: () => start(rest), "node-config": () => nodeConfig(rest), directory: () => directory(rest), "check-nodes": () => checkNodes(rest), "check-hub": () => checkHub(rest), "check-web": checkWeb };
if (!cmd || cmd === "help" || cmd === "--help" || !table[cmd]) {
  // Help = the Usage block of this file's header (from "// Usage" up to the blank comment line before "// Inputs").
  const lines = readFileSync(fileURLToPath(import.meta.url), "utf8").split("\n");
  const from = lines.findIndex((l) => l.startsWith("// Usage")), to = lines.findIndex((l) => l.startsWith("// Inputs"));
  console.log(lines.slice(from, to).map((l) => l.replace(/^\/\/ ?/, "")).join("\n").trim());
  process.exit(cmd && cmd !== "help" && cmd !== "--help" ? 2 : 0);
}
await table[cmd]();
