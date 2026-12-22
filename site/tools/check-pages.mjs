#!/usr/bin/env node
/**
 * File: site/tools/check-pages.mjs
 * Purpose: Checks the hand-written pages (site/content, without the generated lab pages). Use it while writing a page.
 * Usage:   node site/tools/check-pages.mjs [--only <section>/<id>] [--json]
 *          With --only the page is also rendered as a trial (links, generators, facts); nothing is written.
 * Inputs:  site/content and the repository files that pages name. Read only, no network.
 * Exit codes: 0 no problem; 1 at least one problem; 2 wrong usage.
 * Security: arguments are matched against fixed patterns before use (CWE-20, CWE-22); the builder is started with a
 *          fixed argument list and without a shell (CWE-78). The rules are in lib/page-checks.mjs.
 * Dependencies: the pinned packages in site/tools/package.json (Markdown), for the trial render.
 */
import { spawnSync } from 'node:child_process';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkPages } from './lib/page-checks.mjs';

const TOOLS = dirname(fileURLToPath(import.meta.url));
const SITE = resolve(TOOLS, '..');
const args = process.argv.slice(2);
let only = ''; let json = false;
for (let i = 0; i < args.length; i += 1) {
  if (args[i] === '--json') json = true;
  else if (args[i] === '--only' && /^[a-z-]+\/[a-z0-9-]+$/.test(args[i + 1] || '')) { only = args[i + 1]; i += 1; } else {
    console.error('usage: node site/tools/check-pages.mjs [--only <section>/<id>] [--json]');
    process.exit(2);
  }
}
const res = checkPages({ siteDir: SITE, repoDir: resolve(SITE, '..'), only });
if (only && res.checked.length) {
  const r = spawnSync(process.execPath, [join(TOOLS, 'build.mjs'), '--page', only], { encoding: 'utf8', timeout: 120000 });
  const lines = `${r.stdout || ''}\n${r.stderr || ''}`.split('\n').map((l) => l.trim()).filter(Boolean);
  if (r.status !== 0) for (const l of lines.length ? lines : ['the trial render failed']) res.problems.push({ file: `${only}.page`, msg: l.replace(`${only}.page: `, '') });
}
if (json) console.log(JSON.stringify(res, null, 1));
else {
  for (const p of res.problems) console.log(`${p.file}: ${p.msg}`);
  console.log(`check-pages: ${res.checked.length} page(s) checked, ${res.problems.length} problem(s)`);
}
process.exit(res.problems.length ? 1 : 0);
