/**
 * File: site/tools/lab-pages.test.mjs
 * Purpose: Tests for site/tools/lab-pages.mjs, which writes the page file of every Visual Lab that has a spec
 *          and renders that page's body. Run with: node --test site/tools/lab-pages.test.mjs
 * Inputs:  the example spec in site/tools/fixtures/example-lab.js plus small hostile copies made in memory, and
 *          this site's real lab pages for the last test. Writes only to a temporary folder that is removed.
 * Security: these are the negative tests for the controls named in lab-pages.mjs: spec text that tries to add
 *           front matter keys or markup to a page (CWE-116), spec text that tries to become HTML (CWE-79), and
 *           a hostile `order` line in an old page (CWE-20).
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { keptFields, labPageText, syncLabPages, labSpecHtml } from './lab-pages.mjs';
import { loadSpecs } from './labs.mjs';
import { makeRenderer } from './lib/md.mjs';
import { validateSpec } from '../assets/lab/studio-model.js';

const TOOLS_DIR = dirname(fileURLToPath(import.meta.url));
const SITE_DIR = resolve(TOOLS_DIR, '..');
const good = (await import(join(TOOLS_DIR, 'fixtures', 'example-lab.js'))).default;
const REPO_URL = 'https://github.com/example/repo';
const keep = { group: 'Storage', order: 7 };

/** The same front matter reading the site builder does (build.mjs `frontMatter`). */
function frontMatter(text) {
  const end = text.indexOf('\n---\n', 4);
  const meta = {};
  for (const line of text.slice(4, end).split('\n')) {
    const i = line.indexOf(':');
    meta[line.slice(0, i).trim()] = line.slice(i + 1).trim();
  }
  return { meta, body: text.slice(end + 5) };
}

/** A scratch site folder with an empty content/lab folder. */
function scratch() {
  const dir = mkdtempSync(join(tmpdir(), 'lab-pages-test-'));
  mkdirSync(join(dir, 'content/lab'), { recursive: true });
  return dir;
}

test('a lab page holds the spec\'s title and summary, the kept group and order, and one lab-spec block', () => {
  const text = labPageText(good, keep);
  const { meta, body } = frontMatter(text);
  assert.deepEqual(meta, { title: good.title, description: good.summary, group: 'Storage', order: '7', scene: good.id });
  assert.equal(body, `# ${good.title}\n\n\`\`\`gen lab-spec ${good.id}\n\`\`\`\n`);
});

test('a title or summary with a line break or control character is refused, so it cannot add front matter keys (CWE-116)', () => {
  for (const bad of ['Title\nlayout: app', 'Title\r\nhidden: true', 'Title\u2028status: verified', 'Title\u0000']) {
    assert.throws(() => labPageText({ ...good, title: bad }, keep), /line break or control character/);
    assert.throws(() => labPageText({ ...good, summary: bad }, keep), /line break or control character/);
  }
  assert.throws(() => labPageText(good, { group: 'A\nscene: other', order: 1 }), /line break or control character/);
});

test('markup characters in a title are escaped in the heading and reach the page as plain text (CWE-79, CWE-116)', () => {
  const title = 'a <b>bold</b> *x* _y_ `z` $t$ [l](u) & ~~s~~ # |';
  const { body } = frontMatter(labPageText({ ...good, title }, keep));
  const heading = body.split('\n')[0];
  // Rendered with the same settings the builder uses for site pages (raw HTML and TeX both on).
  const env = { resolveLink: (h) => ({ href: h }), resolveImage: (s) => s, root: '', gen: () => '' };
  const html = makeRenderer({ html: true, math: true }).render(`${heading}\n`, env);
  const h1 = /<h1[^>]*>([\s\S]*?)<\/h1>/.exec(html)[1];
  for (const tag of ['<b>', '<em>', '<code>', '<s>', '<a ', '<span', '<math']) assert.ok(!h1.includes(tag), `the heading must not contain ${tag}: ${h1}`);
  const shown = h1.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&').replace(/&quot;/g, '"');
  assert.equal(shown, title);
});

test('only a group and a plain whole-number order are kept from an old page (CWE-20)', () => {
  const dir = scratch();
  try {
    const file = join(dir, 'content/lab/x.page');
    assert.deepEqual(keptFields(file), { group: 'Visual Lab', order: 500 }, 'no file: the defaults');
    writeFileSync(file, '---\ntitle: Old\ngroup: Networking & Consensus\norder: 119\nstatus: verified\n---\n# Old\n');
    assert.deepEqual(keptFields(file), { group: 'Networking & Consensus', order: 119 });
    writeFileSync(file, '---\ngroup: G\norder: 12; rm -rf /\n---\n');
    assert.deepEqual(keptFields(file), { group: 'G', order: 500 }, 'an order that is not a whole number is ignored');
    writeFileSync(file, '# no front matter\n');
    assert.deepEqual(keptFields(file), { group: 'Visual Lab', order: 500 });
    writeFileSync(file, '---\ngroup: never closed\n');
    assert.deepEqual(keptFields(file), { group: 'Visual Lab', order: 500 });
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('syncLabPages reports an old page, rewrites it when asked, keeps its group and order, and drops old claims', () => {
  const dir = scratch();
  try {
    const file = join(dir, `content/lab/${good.id}.page`);
    writeFileSync(file, `---\ntitle: Old title\ngroup: Storage\norder: 7\nstatus: verified\nstatus_note: Deterministic 3D simulation.\n---\n# Old\n`);
    const entries = [{ id: good.id, spec: good, error: null }];
    assert.deepEqual(syncLabPages({ siteDir: dir, entries }), { changed: [], stale: [good.id] });
    assert.ok(readFileSync(file, 'utf8').includes('Old title'), 'a check never writes');
    assert.deepEqual(syncLabPages({ siteDir: dir, entries, write: true }), { changed: [good.id], stale: [] });
    const text = readFileSync(file, 'utf8');
    assert.equal(text, labPageText(good, keep));
    assert.ok(!text.includes('verified') && !text.includes('status'), 'the old status claim is gone');
    assert.deepEqual(syncLabPages({ siteDir: dir, entries }), { changed: [], stale: [] });
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('a spec that failed to load, has another id, or fails its shape check gets no page (fail closed)', () => {
  const dir = scratch();
  try {
    const entries = [
      { id: 'broken-lab', spec: null, error: 'the file could not be loaded (syntax error?)' },
      { id: 'other-name', spec: good, error: null },
      { id: good.id, spec: { ...good, status: 'verified' }, error: null },
    ];
    const res = syncLabPages({ siteDir: dir, entries, write: true, valid: (spec) => validateSpec(spec).length === 0 });
    assert.deepEqual(res, { changed: [], stale: [] });
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('the page body escapes every value from a spec and links only into the repository (CWE-79)', () => {
  const hostile = {
    ...good,
    summary: '<script>alert(1)</script>',
    statusNote: '"><img src=x onerror=alert(1)>',
    formula: '</code></pre><script src="//evil.example/x.js"></script>',
    sources: [{ path: 'a/"><svg onload=1>/b.rs', symbols: ['<i>x</i>'] }],
  };
  const html = labSpecHtml(hostile, REPO_URL);
  for (const bad of ['<script', '<img', '<svg', '<i>', 'onerror=alert(1)>"', '</pre><script']) assert.ok(!html.includes(bad), `must not contain ${bad}`);
  assert.ok(html.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
  const hrefs = [...html.matchAll(/href="([^"]*)"/g)].map((m) => m[1]);
  assert.equal(hrefs.length, 1);
  assert.ok(hrefs[0].startsWith(`${REPO_URL}/blob/main/`));
  // The real spec renders its lab, its status chip, its formula and one link per cited file.
  const ok = labSpecHtml(good, REPO_URL);
  assert.ok(ok.includes(`data-lab-scene="${good.id}"`));
  assert.ok(ok.includes('class="chip chip-warn"'), 'an opt-in feature gets the amber chip');
  assert.ok(ok.includes('They are not measurements.'));
  assert.equal([...ok.matchAll(/<li>/g)].length, good.sources.length);
});

test('every lab page of this site matches its spec', async () => {
  const entries = await loadSpecs(SITE_DIR);
  const res = syncLabPages({ siteDir: SITE_DIR, entries, valid: (spec) => validateSpec(spec).length === 0 });
  assert.deepEqual(res.stale, []);
});
