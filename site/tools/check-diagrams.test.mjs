/**
 * File: site/tools/check-diagrams.test.mjs
 * Purpose: Tests that the site checker (check.mjs) fails when a diagram could not be drawn at build time (such a
 *          diagram is shown to readers as raw source text), and that `<` and `>` in flowchart labels are kept (a
 *          lost sign turns "TLS >= 1.2" into "TLS = 1.2").
 * Run:     node --test site/tools/check-diagrams.test.mjs
 * Inputs:  a throw-away copy of the checker and a tiny stand-in site under the system temp folder (mkdtemp,
 *          removed afterwards). The real site folder is not touched.
 * Security: the mark file's text is attacker-influenced documentation text; the test confirms that control
 *           characters in it do not reach the report (CWE-117, NIST SP 800-53 SI-10) and that the report is bounded.
 * Dependencies: Node.js built-in test runner and modules only.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { copyFileSync, cpSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { keepAngleSigns, lostAngleSigns } from './lib/mermaid.mjs';

const TOOLS = dirname(fileURLToPath(import.meta.url));

/**
 * Make a stand-in site with a copy of the checker.
 * @returns {{root: string, run: () => {status: number, report: object}}} the folder and a function that runs the check
 */
function standIn() {
  const root = mkdtempSync(join(tmpdir(), 'nexus-site-check-'));
  mkdirSync(join(root, 'tools'));
  mkdirSync(join(root, 'diagrams'));
  mkdirSync(join(root, 'assets', 'lab', 'specs'), { recursive: true });
  mkdirSync(join(root, 'content', 'lab'), { recursive: true });
  for (const f of ['check.mjs', 'ecosystem.mjs', 'ecosystem.json', 'labs.mjs', 'lab-pages.mjs']) copyFileSync(join(TOOLS, f), join(root, 'tools', f));
  // The page helpers the checker loads need the builder's installed packages; a link is enough, nothing is written there.
  cpSync(join(TOOLS, 'lib'), join(root, 'tools', 'lib'), { recursive: true });
  symlinkSync(join(TOOLS, 'node_modules'), join(root, 'tools', 'node_modules'), 'junction');
  copyFileSync(join(TOOLS, '..', 'assets', 'lab', 'studio-model.js'), join(root, 'assets', 'lab', 'studio-model.js'));
  // Node must read the lab model as a module, as it does in the real folder.
  writeFileSync(join(root, 'package.json'), '{"type":"module"}\n');
  copyFileSync(join(TOOLS, '..', 'vercel.json'), join(root, 'vercel.json'));
  // The checker takes this file as the sign that the site was built.
  writeFileSync(join(root, '.generated.json'), '[]\n');
  writeFileSync(join(root, 'index.html'), '<!doctype html><html lang="en"><head><title>Stand-in</title></head><body><h1>Stand-in</h1></body></html>\n');
  const run = () => {
    const r = spawnSync(process.execPath, [join(root, 'tools', 'check.mjs'), '--json'], { encoding: 'utf8' });
    return { status: r.status, report: JSON.parse(r.stdout) };
  };
  return { root, run };
}

test('a diagram that was not drawn fails the site check, and the report is cleaned and bounded', () => {
  const s = standIn();
  try {
    const before = s.run().report.problems.filter((p) => p.kind === 'diagram');
    assert.deepEqual(before, []);
    writeFileSync(join(s.root, 'diagrams', '00000000000000aa.failed'), `page.evaluate: Error: Parse error on line 2:\nsource starts: flowchart LR / A[x (y)] --> B\u0007\u001b[31m ${'z'.repeat(600)}\nthird line is not printed\n`);
    const res = s.run();
    assert.equal(res.status, 1);
    const hits = res.report.problems.filter((p) => p.kind === 'diagram');
    assert.equal(hits.length, 1);
    assert.equal(hits[0].file, 'diagrams/00000000000000aa.failed');
    assert.match(hits[0].msg, /could not be drawn and shows as raw text: page\.evaluate: Error: Parse error on line 2: \| source starts: flowchart LR/);
    assert.ok(!/[\u0000-\u001f\u007f]/.test(hits[0].msg), 'no control character in the report');
    assert.ok(!hits[0].msg.includes('third line'));
    assert.ok(hits[0].msg.length < 320, String(hits[0].msg.length));
  } finally { rmSync(s.root, { recursive: true, force: true }); }
});

test('a drawn diagram (no mark) is not reported, and --links-only skips the diagram check', () => {
  const s = standIn();
  try {
    writeFileSync(join(s.root, 'diagrams', '00000000000000bb-dark.svg'), '<svg xmlns="http://www.w3.org/2000/svg"></svg>\n');
    assert.deepEqual(s.run().report.problems.filter((p) => p.kind === 'diagram'), []);
    writeFileSync(join(s.root, 'diagrams', '00000000000000cc.failed'), 'error\nsource starts: x\n');
    const r = spawnSync(process.execPath, [join(s.root, 'tools', 'check.mjs'), '--json', '--links-only'], { encoding: 'utf8' });
    assert.deepEqual(JSON.parse(r.stdout).problems.filter((p) => p.kind === 'diagram'), []);
  } finally { rmSync(s.root, { recursive: true, force: true }); }
});

test('no diagram of the real site is left undrawn', () => {
  const r = spawnSync(process.execPath, [join(TOOLS, 'check.mjs'), '--json'], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
  assert.deepEqual(JSON.parse(r.stdout).problems.filter((p) => p.kind === 'diagram'), []);
});

test('the signs < and > of flowchart labels become entities, and nothing else changes', () => {
  const src = [
    '%% a comment with > stays',
    'flowchart LR',
    '  A["TLS >= 1.2<br/>next line"] -->|"a > b"| B{p -> q}',
    '  B -->|n > 2| C(ask <id> once) --> D["two',
    'lines <x>"]',
    '  C -->|"x"| E -->|y| F',
    '  classDef big fill:#fff',
  ].join('\n');
  assert.equal(keepAngleSigns(src), [
    '%% a comment with > stays',
    'flowchart LR',
    '  A["TLS #gt;= 1.2<br/>next line"] -->|"a #gt; b"| B{p -#gt; q}',
    '  B -->|n #gt; 2| C(ask #lt;id#gt; once) --> D["two',
    'lines #lt;x#gt;"]',
    '  C -->|"x"| E -->|y| F',
    '  classDef big fill:#fff',
  ].join('\n'));
  // Sequence diagrams already draw both signs, and their arrows contain them.
  const seq = 'sequenceDiagram\n  A->>B: size > 3, id <n>';
  assert.equal(keepAngleSigns(seq), seq);
});

test('markup in a label can only become text, never new markup', () => {
  const out = keepAngleSigns('flowchart LR\n  A["<script>alert(1)</script><img src=x>"]');
  assert.ok(!/<(?!br)/.test(out), out);
});

test('a drawing that lost a sign is refused', () => {
  const prepared = keepAngleSigns('flowchart LR\n  A["a >= 1"] --> B["x <id> y"]');
  assert.equal(lostAngleSigns(prepared, '<svg><style>a > b {}</style><text>a &gt;= 1</text><text>x &lt;id&gt; y</text></svg>'), null);
  assert.equal(lostAngleSigns(prepared, '<svg><text>a >= 1</text><text>x &lt;id> y</text></svg>'), null);
  assert.match(lostAngleSigns(prepared, '<svg><text>a = 1</text><text>x &lt;id&gt; y</text></svg>'), /1 ">" sign/);
  assert.match(lostAngleSigns(prepared, '<svg><text>a &gt;= 1</text><text>x y &gt;</text></svg>'), /1 "<" sign/);
});
