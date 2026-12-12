// Dependency-free, time-budgeted random-input property fuzz of the fs-workspace toolkit parsers (node --test).
//
// Purpose: PRC-B-13. HONEST SCOPE: this is NOT coverage-guided. It is a fixed-seed random generator with a
// wall-clock budget; it does not measure or follow code coverage. It complements the toolkit's own
// test/fuzz.test.mjs (mutation of valid documents) with properties on other parsers: checkRel (path grammar),
// splitLines + editScript (diff), htmlText, decodeText and detect on raw random bytes.
// It lives in scripts/ and imports the toolkit read-only; it changes nothing under P2P-AI-Nodes/.
//
// Run: node --test scripts/property_fuzz_toolkit.test.mjs
// Budget: FUZZ_BUDGET_MS (default 4000 ms in total), seed: FUZZ_SEED (default 1). A failure names the
// property, iteration and seed so it can be replayed.
//
// SECURITY: evidence for CWE-22 (no ".." or empty segment leaves checkRel), CWE-20, CWE-400 (time per input
// bounded), CWE-209 (only ToolError escapes) and NIST SI-10. Inputs are random bytes made here; no files, no
// network. A non-cryptographic generator is right for test data.

import assert from "node:assert/strict";
import { test } from "node:test";

const T = "../P2P-AI-Nodes/Go/internal/node/toolkits/fs-workspace/";
const { decodeText, detect, htmlText } = await import(T + "extract.mjs");
const { editScript, splitLines } = await import(T + "diff.mjs");
const { checkRel, ToolError } = await import(T + "paths.mjs");

const BUDGET = Math.max(400, Math.floor(Number(process.env.FUZZ_BUDGET_MS) || 4000));
const SEED = Math.floor(Number(process.env.FUZZ_SEED) || 1);
const SLICE = Math.floor(BUDGET / 5);

/** rng returns a fixed-seed xorshift32 generator of integers in [0, n). */
function rng(seed) {
  let x = seed >>> 0 || 1;
  return (n) => {
    x ^= x << 13;
    x >>>= 0;
    x ^= x >>> 17;
    x ^= x << 5;
    x >>>= 0;
    return x % n;
  };
}

/** run calls fn(i) until the slice budget is spent (at least 200 times); returns the count. */
function run(name, fn) {
  const end = Date.now() + SLICE;
  let i = 0;
  for (; i < 200 || Date.now() < end; i++) {
    const t0 = Date.now();
    try {
      fn(i);
    } catch (e) {
      e.message = `${name} iteration ${i} seed ${SEED}: ${e.message}`;
      throw e;
    }
    // SECURITY: no single input may take long (CWE-400).
    assert.ok(Date.now() - t0 < 1000, `${name} iteration ${i} seed ${SEED}: input took over 1 s`);
  }
  return i;
}

const PIECES = ["a", "b", ".", "..", "/", "//", "\\", ":", "\0", " ", "\n", "é", "<", ">", "‮", "x".repeat(300), "CON", "\u0001"];

test("property: checkRel returns only safe segments or ToolError(invalid_argument)", () => {
  const r = rng(SEED * 3 + 1);
  run("checkRel", () => {
    let s = "";
    for (let k = r(8); k >= 0; k--) s += PIECES[r(PIECES.length)];
    try {
      const segs = checkRel(s, { allowRoot: r(2) === 0 });
      for (const g of segs) {
        // SECURITY: a returned segment can never climb out or hide a separator (CWE-22).
        assert.ok(g !== "" && g !== "." && g !== "..", `unsafe segment from ${JSON.stringify(s)}`);
        assert.ok(!/[\\/:\0]/.test(g), `separator in ${JSON.stringify(s)}`);
      }
      assert.equal(segs.join("/"), s);
    } catch (e) {
      if (e instanceof assert.AssertionError) throw e;
      assert.ok(e instanceof ToolError && e.code === "invalid_argument", `unexpected ${e}`);
    }
  });
});

test("property: editScript turns a into b (random line lists, bounded budget)", () => {
  const r = rng(SEED * 5 + 2);
  run("editScript", () => {
    const mk = () => Array.from({ length: r(40) }, () => "l" + r(6));
    const a = mk();
    const b = r(3) === 0 ? a.slice().reverse() : mk();
    const ops = editScript(a, b, { steps: 0, max: 200_000 });
    const out = [];
    let ia = 0;
    for (const op of ops) {
      if (op === "=") {
        assert.equal(a[ia], b[out.length]);
        out.push(a[ia++]);
      } else if (op === "-") ia++;
      else if (op === "+") out.push(b[out.length]);
      else assert.fail(`bad op ${op}`);
    }
    assert.equal(ia, a.length);
    assert.deepEqual(out, b);
  });
});

test("property: splitLines round-trips", () => {
  const r = rng(SEED * 7 + 3);
  run("splitLines", () => {
    let t = "";
    for (let k = r(30); k > 0; k--) t += "ab\n"[r(3)];
    const { lines, finalNewline } = splitLines(t);
    assert.equal(lines.join("\n") + (t !== "" && finalNewline ? "\n" : ""), t);
  });
});

test("property: detect, decodeText and htmlText survive random bytes", () => {
  const r = rng(SEED * 11 + 4);
  const names = ["a.docx", "a.pdf", "a.html", "a.txt", "a.json", "noext", "a.b.c", ".hidden"];
  run("raw bytes", () => {
    const buf = Buffer.alloc(r(600));
    for (let k = 0; k < buf.length; k++) buf[k] = r(256);
    if (r(2) === 0 && buf.length > 4) buf.set([0x50, 0x4b, 3, 4]); // zip magic
    detect(buf.subarray(0, 4096), names[r(names.length)], buf);
    for (const f of [() => decodeText(buf, "utf-8"), () => decodeText(buf, "utf-16le"), () => htmlText(buf.toString("latin1"))]) {
      try {
        f();
      } catch (e) {
        assert.ok(e instanceof ToolError, `non-ToolError escaped: ${e}`); // CWE-209
      }
    }
  });
});

test("property: htmlText on tag-heavy random markup", () => {
  const r = rng(SEED * 13 + 5);
  const frag = ["<", ">", "<script>", "</script>", "<!--", "-->", "&amp;", "&#x", "&#", ";", '<a href="', '"', "x", " ", "<![CDATA[", "]]>", "<style>"];
  run("htmlText", () => {
    let s = "";
    for (let k = r(60); k > 0; k--) s += frag[r(frag.length)];
    try {
      htmlText(s);
    } catch (e) {
      assert.ok(e instanceof ToolError, `non-ToolError escaped: ${e}`); // CWE-209
    }
  });
});
