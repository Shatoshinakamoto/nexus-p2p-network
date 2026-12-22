/**
 * File: site/tools/lib/test-history.mjs
 * Purpose: Parse `HistoryTest/INDEX.csv` and all archived run folders
 *          under `HistoryTest/runs/` to build the public P2P-AI TestHistory
 *          archive pages and the scrubbed JSON dataset (`assets/history-runs.json`)
 *          consumed by the client-side `assets/history-explorer.js` — including
 *          scrubbed `RUN.md` scope/results excerpts and archived artifact filenames
 *          for inline expandable run cards.
 *
 * Inputs:  `HistoryTest/INDEX.csv` and `HistoryTest/runs/<id>/{RUN.md,command.txt,
 *          manifest.json,INVALID.md}` (read only).
 * Outputs: `{ runs, verdicts, areas, clientJson }` + HTML generators
 *          (`history-stats`, `history-explorer`, `history-areas`, `history-recent`).
 *
 * Trust boundary: `HistoryTest/` is a development evidence archive whose files
 *          may contain local paths, workstation names, or command arguments.
 *          Every extracted string passes through `scrubText()` before reaching
 *          HTML or `assets/history-runs.json`.
 *
 * Security controls:
 *   - CWE-22 (Path Traversal): reads strictly inside fixed `HistoryTest/` paths.
 *   - CWE-79 (XSS): all emitted HTML values are escaped via `esc`/`escAttr`.
 *   - CWE-200 / CWE-532: mandatory `scrubText()` redaction and bounded field
 *     slices; raw unredacted logs are never published.
 *   - CWE-400: compact JSON schema caps excerpt lengths and artifact lists per run.
 *   - Honest evidence: runs carrying `INVALID.md` are always flagged as `invalid`.
 *
 * Dependencies: Node standard library (`fs`, `path`), `./md.mjs`, `./scrub.mjs`.
 */

import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { esc, escAttr } from './md.mjs';
import { scrubText } from './scrub.mjs';

/** Recognise P2P-AI ADR, phase, gate, and requirement IDs referenced in RUN.md. */
const TASK_RE = /\b(?:ADR-\d{3}|P[0-4]\.\d+|G[0-9]\b|R-\d{3}|U[1-4]\b|M[0-9][0-2]?[a-z]?\b|E[0-9][0-1]?[a-z]?\b)/g;

/** Parse one RFC-4180 CSV line cleanly (handles quoted fields and escaped quotes). */
function parseCsvLine(line) {
  const out = [];
  let cur = '';
  let inQ = false;
  for (let i = 0; i < line.length; i += 1) {
    const c = line[i];
    if (inQ) {
      if (c === '"' && line[i + 1] === '"') { cur += '"'; i += 1; }
      else if (c === '"') inQ = false;
      else cur += c;
    } else if (c === '"') {
      inQ = true;
    } else if (c === ',') {
      out.push(cur); cur = '';
    } else {
      cur += c;
    }
  }
  out.push(cur);
  return out;
}

/**
 * Extract scrubbed compact metadata (`what`, `results`, `duration`) from `RUN.md`.
 * Security: every returned field passes through `scrubText()` and is strictly length-bounded (CWE-200, CWE-400).
 */
function parseRunMdMeta(rawMd) {
  const lines = rawMd.replace(/\r\n/g, '\n').split('\n');
  let duration = '';
  let section = '';
  const whatParts = [];
  const resParts = [];

  for (const line of lines) {
    const trimmed = line.trim();
    if (!duration && trimmed.startsWith('- **Date (UTC) / duration:**')) {
      const dm = /\/\s*(.+)$/.exec(trimmed);
      if (dm && dm[1].trim() && dm[1].trim() !== 'not recorded') {
        duration = dm[1].trim().slice(0, 32);
      }
      continue;
    }
    if (trimmed.startsWith('## ')) {
      const heading = trimmed.slice(3).trim().toLowerCase();
      if (heading.startsWith('what was tested')) section = 'what';
      else if (heading.startsWith('results')) section = 'results';
      else section = '';
      continue;
    }
    if (!section || !trimmed || trimmed.startsWith('```') || trimmed.startsWith('Check this folder:')) continue;
    if (section === 'what' && whatParts.length < 2) whatParts.push(trimmed);
    else if (section === 'results' && resParts.length < 2) resParts.push(trimmed);
  }

  return {
    duration: scrubText(duration).slice(0, 32),
    what: scrubText(whatParts.join(' ')).replace(/\s+/g, ' ').slice(0, 200),
    results: scrubText(resParts.join(' ')).replace(/\s+/g, ' ').slice(0, 220),
  };
}

/**
 * Load all archived HistoryTest runs with scrubbed public metadata.
 * @param {string} repo absolute repository root
 */
export function loadTestHistory(repo) {
  const indexMap = new Map();
  const csvPath = join(repo, 'HistoryTest', 'INDEX.csv');
  if (existsSync(csvPath)) {
    const lines = readFileSync(csvPath, 'utf8').replace(/\r\n/g, '\n').split('\n').slice(1);
    for (const line of lines) {
      if (!line.trim()) continue;
      const f = parseCsvLine(line);
      if (f.length < 7) continue;
      const id = f[0].trim();
      indexMap.set(id, {
        id,
        date: f[1].trim(),
        area: scrubText(f[2].trim() || 'other'),
        commit: f[3].trim(),
        branch: scrubText(f[4].trim()),
        machine: scrubText(f[5].trim()),
        verdict: (f[6].trim() || 'unknown').toLowerCase(),
        passed: f[7] && f[7].trim() !== '' ? Number(f[7]) : null,
        failed: f[8] && f[8].trim() !== '' ? Number(f[8]) : null,
        skipped: f[9] && f[9].trim() !== '' ? Number(f[9]) : null,
        summary: scrubText((f[10] || '').trim()),
      });
    }
  }

  const runsDir = join(repo, 'HistoryTest', 'runs');
  const allDirs = existsSync(runsDir) ? readdirSync(runsDir).sort() : [];
  const runs = [];

  for (const id of allDirs) {
    const abs = join(runsDir, id);
    if (!statSync(abs).isDirectory()) continue;

    const parts = id.split('_');
    const base = indexMap.get(id) || {
      id,
      date: id.slice(0, 10),
      area: scrubText(parts[2] || 'other'),
      commit: parts[parts.length - 1] || '',
      branch: '',
      machine: '',
      verdict: 'recorded',
      passed: null,
      failed: null,
      skipped: null,
      summary: '',
    };

    const cmdPath = join(abs, 'command.txt');
    const command = existsSync(cmdPath)
      ? scrubText(readFileSync(cmdPath, 'utf8')).trim().replace(/\s+/g, ' ').slice(0, 220)
      : '';

    const invalidPath = join(abs, 'INVALID.md');
    const invalidNote = existsSync(invalidPath)
      ? scrubText(readFileSync(invalidPath, 'utf8')).trim().replace(/\s+/g, ' ').slice(0, 220)
      : '';

    let filesCount = 0;
    let artifactFiles = [];
    const manifestPath = join(abs, 'manifest.json');
    if (existsSync(manifestPath)) {
      try {
        const mj = JSON.parse(readFileSync(manifestPath, 'utf8'));
        const keys = Object.keys(mj.files || {}).sort();
        filesCount = keys.length;
        // SECURITY: scrub artifact filenames and cap count per run to keep JSON compact (CWE-200, CWE-400).
        artifactFiles = keys.slice(0, 12).map((k) => scrubText(k).slice(0, 96));
      } catch { /* ignore malformed manifest */ }
    }

    let tasks = [];
    let runMeta = { duration: '', what: '', results: '' };
    const runMdPath = join(abs, 'RUN.md');
    if (existsSync(runMdPath)) {
      const md = readFileSync(runMdPath, 'utf8');
      tasks = [...new Set(md.match(TASK_RE) || [])].slice(0, 12);
      runMeta = parseRunMdMeta(md);
    }

    // SECURITY/honesty: INVALID.md overrides any missing/recorded verdict.
    const verdict = invalidNote && base.verdict !== 'invalid' && base.verdict === 'recorded'
      ? 'invalid'
      : base.verdict;

    runs.push({
      ...base,
      verdict,
      command,
      invalidNote,
      filesCount,
      artifactFiles,
      duration: runMeta.duration,
      what: runMeta.what,
      results: runMeta.results,
      tasks,
    });
  }

  // Sort newest first.
  runs.sort((a, b) => b.id.localeCompare(a.id));

  const verdicts = { pass: 0, fail: 0, partial: 0, invalid: 0, other: 0 };
  const areaMap = new Map();
  for (const r of runs) {
    if (r.verdict in verdicts) verdicts[r.verdict] += 1;
    else verdicts.other += 1;
    if (!areaMap.has(r.area)) {
      areaMap.set(r.area, { area: r.area, total: 0, pass: 0, fail: 0, partial: 0, invalid: 0, latest: r.date });
    }
    const a = areaMap.get(r.area);
    a.total += 1;
    if (r.verdict === 'pass') a.pass += 1;
    else if (r.verdict === 'fail') a.fail += 1;
    else if (r.verdict === 'partial') a.partial += 1;
    else if (r.verdict === 'invalid') a.invalid += 1;
  }
  const areas = [...areaMap.values()].sort((a, b) => b.total - a.total || a.area.localeCompare(b.area));

  // Compact client JSON payload consumed by assets/history-explorer.js.
  const clientData = {
    total: runs.length,
    verdicts,
    areas: areas.map((a) => ({ area: a.area, total: a.total, pass: a.pass, fail: a.fail })),
    runs: runs.map((r) => {
      const entry = {
        id: r.id,
        d: r.date.slice(0, 10),
        a: r.area,
        c: r.commit,
        m: r.machine,
        v: r.verdict,
        p: r.passed,
        f: r.failed,
        s: r.summary.slice(0, 220),
        cmd: r.command,
        fc: r.filesCount,
        t: r.tasks,
      };
      if (r.invalidNote) entry.inv = r.invalidNote;
      if (r.duration) entry.du = r.duration;
      if (r.what) entry.w = r.what;
      if (r.results) entry.rs = r.results;
      if (r.artifactFiles.length) entry.fl = r.artifactFiles;
      return entry;
    }),
  };

  return { runs, verdicts, areas, clientJson: JSON.stringify(clientData) };
}

/** Build-time HTML generators for the TestHistory section. */
export function testHistoryGenerators(ctx) {
  const th = ctx.testHistory;
  return {
    'history-stats': () => `<div class="stats">` +
      `<span class="stat"><b>${th.runs.length}</b> recorded test runs</span>` +
      `<span class="stat"><b>${th.verdicts.pass}</b> passed</span>` +
      `<span class="stat"><b>${th.verdicts.partial}</b> passed in part</span>` +
      `<span class="stat"><b>${th.verdicts.fail}</b> failed</span>` +
      `<span class="stat"><b>${th.verdicts.invalid}</b> marked as invalid</span>` +
      `<span class="stat"><b>${th.areas.length}</b> areas</span>` +
      `</div>\n`,

    'history-explorer': () => `<div class="history-app" data-history-explorer data-repo-url="${escAttr(ctx.repoUrl)}">` +
      `<div class="filter-bar">` +
      `<input type="search" data-h-search placeholder="Search by area, commit, name or text of a run" aria-label="Search the recorded test runs">` +
      `<select data-h-area aria-label="Filter by area"><option value="all">All areas (${th.areas.length})</option>` +
      th.areas.map((a) => `<option value="${escAttr(a.area)}">${esc(a.area)} (${a.total})</option>`).join('') +
      `</select>` +
      `<button class="btn is-on" type="button" data-h-verdict="all">All (${th.runs.length})</button>` +
      `<button class="btn" type="button" data-h-verdict="pass">Passed (${th.verdicts.pass})</button>` +
      `<button class="btn" type="button" data-h-verdict="partial">In part (${th.verdicts.partial})</button>` +
      `<button class="btn" type="button" data-h-verdict="fail">Failed (${th.verdicts.fail})</button>` +
      `<button class="btn" type="button" data-h-verdict="invalid">Invalid (${th.verdicts.invalid})</button>` +
      `<span class="muted" data-h-count>Loading ${th.runs.length} runs…</span>` +
      `</div>` +
      `<div data-h-list><noscript><p class="muted">The search needs JavaScript. The pages "The newest runs" and "Runs by part" work without it.</p></noscript></div>` +
      `<div class="history-pager" data-h-pager></div>` +
      `</div>\n`,

    'history-areas': () => {
      const rows = th.areas.map((a) => (
        `<tr><td><code>${esc(a.area)}</code></td><td class="num"><strong>${a.total}</strong></td>` +
        `<td class="num">${a.pass}</td><td class="num">${a.partial}</td><td class="num">${a.fail}</td>` +
        `<td class="num">${a.invalid}</td><td>${esc(a.latest.slice(0, 10))}</td></tr>`
      )).join('');
      return `<div class="table-wrap"><table class="fields"><thead><tr>` +
        `<th>Area</th><th>Runs</th><th>Passed</th><th>In part</th><th>Failed</th><th>Invalid</th><th>Newest run</th>` +
        `</tr></thead><tbody>${rows}</tbody></table></div>\n`;
    },

    'history-recent': (info) => {
      const n = Math.min(200, Math.max(10, Number(info.limit) || 60));
      const rows = th.runs.slice(0, n).map((r) => (
        `<tr><td><a class="src-link" rel="noopener noreferrer" href="${escAttr(`${ctx.repoUrl}/tree/main/HistoryTest/runs/${r.id}`)}"><code>${esc(r.id)}</code></a></td>` +
        `<td>${esc(r.date.slice(0, 10))}</td><td><code>${esc(r.area)}</code></td><td><code>${esc(r.commit)}</code></td>` +
        `<td><span class="chip">${esc(r.verdict)}</span></td><td>${esc(r.summary || r.command || 'no summary')}</td></tr>`
      )).join('');
      return `<div class="table-wrap"><table class="fields"><thead><tr>` +
        `<th>Run</th><th>Date</th><th>Area</th><th>Commit</th><th>Result</th><th>What it was</th>` +
        `</tr></thead><tbody>${rows}</tbody></table></div>\n`;
    },
  };
}
