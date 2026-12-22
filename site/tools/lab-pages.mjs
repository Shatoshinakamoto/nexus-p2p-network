/**
 * File: site/tools/lab-pages.mjs
 * Purpose: For a site whose pages are `site/content/**.page` files, this keeps the page of every Visual Lab
 *          that has a spec (site/assets/lab/specs/<id>.js) in step with that spec, and renders the body of
 *          such a page. A lab page then says only what its spec says: title, summary, status, formula and
 *          the source files the model follows. Nothing on it is typed twice.
 * Used by: site/tools/build.mjs (writes the page files, renders the `gen lab-spec` block) and
 *          site/tools/check.mjs (fails when a page file is missing or out of date).
 * Inputs:  loaded specs (repository code) and the existing page file of each lab, read only for its
 *          `group` and `order` lines so a lab keeps its place in the lab list.
 * Outputs: page files under site/content/lab/, and one HTML fragment per lab page.
 * Trust boundary: spec text is repository text, but it is still treated as untrusted when it is written
 *          into a page: it is escaped for HTML where it becomes HTML and for Markdown where it becomes a
 *          heading, and a line break is refused where it would end a front matter line.
 * Security controls:
 *   - CWE-79 (cross-site scripting): every value from a spec goes through `esc` / `escAttr`; source links
 *     are built by labs.mjs from a fixed repository address with each path part percent-encoded.
 *   - CWE-22 (path traversal): a page file name is built only from an id that labs.mjs already matched
 *     against its lab id pattern; the folder is fixed.
 *   - CWE-116 (output encoding): the front matter values and the Markdown heading are encoded for their
 *     own format, not only for HTML.
 *   - NIST SI-10 (input validation), SSDF PW.7 (generated files are compared byte for byte by the check).
 * Dependencies: Node standard library, ./labs.mjs (spec loading and page words) and ./lib/md.mjs (the same
 *          two escape functions the rest of the builder uses).
 */

import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { labPageData } from './labs.mjs';
import { esc, escAttr } from './lib/md.mjs';

/** Where lab pages live, relative to the site folder. */
const PAGE_DIR = 'content/lab';
/** Group and position used when a lab has no page yet. */
const DEFAULT_GROUP = 'Visual Lab';
const DEFAULT_ORDER = 500;

/** SECURITY: characters that could start Markdown, HTML or TeX markup in a heading are backslash-escaped (CWE-116). */
const MD_SPECIAL = /[\\`*_[\]<>&$~#|]/g;

/**
 * One front matter value. A value must stay on one line, or it would add keys of its own.
 * @param {string} name Which value this is, for the error text.
 * @param {string} value Text from a spec or from the old page.
 * @returns {string} The value, trimmed.
 * @throws {Error} When the value holds a line break or another control character.
 */
function oneLine(name, value) {
  const s = String(value).trim();
  // SECURITY: refuse instead of repair, so a bad spec is fixed at its source (CWE-116, fail closed).
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f\u2028\u2029]/.test(s)) throw new Error(`lab page: the ${name} holds a line break or control character`);
  return s;
}

/**
 * Reads the two lines a lab keeps from its old page: its group and its position in that group.
 * @param {string} file Absolute path of the page file. It may not exist yet.
 * @returns {{group:string, order:number}}
 */
export function keptFields(file) {
  const keep = { group: DEFAULT_GROUP, order: DEFAULT_ORDER };
  if (!existsSync(file)) return keep;
  const text = readFileSync(file, 'utf8').replace(/\r\n/g, '\n');
  if (!text.startsWith('---\n')) return keep;
  const end = text.indexOf('\n---\n', 4);
  if (end === -1) return keep;
  for (const line of text.slice(4, end).split('\n')) {
    const i = line.indexOf(':');
    if (i === -1) continue;
    const key = line.slice(0, i).trim();
    const value = line.slice(i + 1).trim();
    if (key === 'group' && value) keep.group = value;
    // SECURITY: only a plain whole number is accepted as a position (CWE-20).
    if (key === 'order' && /^\d{1,6}$/.test(value)) keep.order = Number(value);
  }
  return keep;
}

/**
 * The exact text of a lab's page file.
 * @param {object} spec A valid spec (checked by labs.mjs before this is called).
 * @param {{group:string, order:number}} keep The lab's group and position.
 * @returns {string} File content.
 * @throws {Error} When a value cannot be written on one front matter line.
 */
export function labPageText(spec, keep) {
  const title = oneLine('title', spec.title);
  return `---
title: ${title}
description: ${oneLine('summary', spec.summary)}
group: ${oneLine('group', keep.group)}
order: ${Number(keep.order)}
scene: ${spec.id}
---
# ${title.replace(MD_SPECIAL, '\\$&')}

\`\`\`gen lab-spec ${spec.id}
\`\`\`
`;
}

/**
 * Compares, and when asked rewrites, the page file of every lab that has a valid spec.
 * @param {{siteDir:string, entries:{id:string, spec:(object|null), error:(string|null)}[], write?:boolean,
 *          valid?:(spec:object)=>boolean}} opts entries come from labs.mjs `loadSpecs`; `valid` says whether
 *          a spec passed its shape check (a spec that did not is skipped here and reported by the checker).
 * @returns {{changed:string[], stale:string[]}} Lab ids whose page was written, or is out of date.
 */
export function syncLabPages({ siteDir, entries, write = false, valid = () => true }) {
  const changed = [];
  const stale = [];
  for (const { id, spec, error } of entries) {
    if (error || !spec || spec.id !== id || !valid(spec)) continue;
    const file = join(siteDir, PAGE_DIR, `${id}.page`);
    const want = labPageText(spec, keptFields(file));
    if (existsSync(file) && readFileSync(file, 'utf8') === want) continue;
    if (write) { writeFileSync(file, want); changed.push(id); } else stale.push(id);
  }
  return { changed, stale };
}

/**
 * The body of a lab page: summary, status, the lab itself, how to read it, its formula and its sources.
 * @param {object} spec A valid spec.
 * @param {string} repoUrl Web address of this repository, for example "https://github.com/owner/name".
 * @returns {string} HTML. Every value from the spec is escaped (CWE-79).
 */
export function labSpecHtml(spec, repoUrl) {
  const pg = labPageData(spec, repoUrl);
  const chip = pg.status === 'on' ? 'chip-real' : (pg.status === 'planned' ? 'chip-req' : 'chip-warn');
  const sources = pg.sources.map((src) =>
    `<li><a rel="noopener noreferrer" href="${escAttr(src.url)}"><code>${esc(src.path)}</code></a>: ${src.symbols.map((y) => `<code>${esc(y)}</code>`).join(', ')}</li>`,
  ).join('\n');
  return `<p class="lead">${esc(pg.summary)}</p>
<p><span class="chip ${chip}">${esc(pg.statusLabel)}</span> ${esc(pg.statusNote)}</p>
<div class="lab-embed" data-lab-scene="${escAttr(spec.id)}"><noscript><p class="muted">This interactive lab needs JavaScript and WebGL.</p></noscript></div>
<aside class="callout plain"><p class="callout-title">How to read this lab</p><div class="callout-body">
<p>The <strong>Claude view</strong> walks through the steps one at a time. The <strong>Gemini view</strong> charts the main number across the whole range of the first slider and marks your setting. Move a slider or pick another case and both views work the result out again. ${esc(pg.note)}</p>
</div></aside>
<h2 id="formula">Formula</h2>
<div class="code" data-lang="text" data-title="Formula"><button class="copy" type="button" data-copy aria-label="Copy code">Copy</button><pre><code class="hljs">${esc(pg.formula)}</code></pre></div>
<h2 id="where-this-is-in-the-code">Where this is in the code</h2>
<p>The model in this lab follows these files. The names after each file are the functions, types or constants it uses.</p>
<ul>
${sources}
</ul>
`;
}
