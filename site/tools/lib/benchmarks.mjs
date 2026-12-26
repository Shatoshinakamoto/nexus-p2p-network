/**
 * File: site/tools/lib/benchmarks.mjs
 * Purpose: Discover, parse, scrub, and summarize all P2P-AI benchmark and
 *          performance runs archived in `HistoryTest/runs/`:
 *            - `tandemforge-model-bench` (`results/bench-gpu.json`, `results/bench-cpu.json`)
 *            - `autopilot` (`results/f1-bench.jsonl`)
 *            - `perf` and `tandemforge-bench` runs (honestly marking any run
 *              containing `INVALID.md` as `invalid`)
 *          Emits CSP-safe horizontal SVG bar charts and HTML tables for the
 *          public Benchmarks section.
 *
 * Inputs:  `HistoryTest/runs/*` (read only).
 * Outputs: structured benchmark inventory + HTML generators (`bench-tandemforge-chart`,
 *          `bench-tandemforge-table`, `bench-runs-list`).
 *
 * Trust boundary: benchmark JSON/JSONL/logs come from local PC and CI runs and
 *          may contain machine names, usernames, or filesystem paths. Every
 *          extracted string passes through `scrubText()` before HTML emission.
 *
 * Security controls:
 *   - CWE-22 (Path Traversal): reads only fixed directories below `HistoryTest/runs/`.
 *   - CWE-79 / CSP (`style-src 'self'`): all values escaped via `esc`/`escAttr`;
 *     SVG bar charts use CSS classes and numeric SVG attributes, zero inline `style`.
 *   - CWE-200 / CWE-532: mandatory `scrubText()` redaction; runs with `INVALID.md`
 *     are explicitly surfaced as `invalid` rather than hidden or misrepresented.
 *   - CWE-400: bounded file reads (skips oversized JSON/JSONL files > 4 MiB).
 *
 * Dependencies: Node standard library (`fs`, `path`), `./md.mjs`, `./scrub.mjs`.
 */

import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { esc, escAttr } from './md.mjs';
import { scrubText } from './scrub.mjs';

const MAX_READ_BYTES = 4 * 1024 * 1024;

/** Safely parse a bounded JSON file, scrubbing text first (CWE-200, CWE-400). */
function readJsonSafe(absPath) {
  if (!existsSync(absPath)) return null;
  const st = statSync(absPath);
  if (!st.isFile() || st.size > MAX_READ_BYTES) return null;
  try {
    return JSON.parse(scrubText(readFileSync(absPath, 'utf8')));
  } catch {
    return null;
  }
}

/** Safely parse a bounded JSONL file into an array of objects (CWE-200, CWE-400). */
function readJsonlSafe(absPath) {
  if (!existsSync(absPath)) return [];
  const st = statSync(absPath);
  if (!st.isFile() || st.size > MAX_READ_BYTES) return [];
  const out = [];
  for (const line of scrubText(readFileSync(absPath, 'utf8')).split('\n')) {
    const t = line.trim();
    if (!t) continue;
    try { out.push(JSON.parse(t)); } catch { /* skip malformed line */ }
  }
  return out;
}

/** Extract verdict from RUN.md, honoring INVALID.md above all else (truth rule). */
function detectVerdict(runAbs) {
  const invalidPath = join(runAbs, 'INVALID.md');
  if (existsSync(invalidPath)) {
    const note = scrubText(readFileSync(invalidPath, 'utf8')).trim().replace(/\s+/g, ' ').slice(0, 220);
    return { verdict: 'invalid', invalidNote: note };
  }
  const runMdPath = join(runAbs, 'RUN.md');
  if (existsSync(runMdPath)) {
    const md = readFileSync(runMdPath, 'utf8');
    // The heading that scripts/history_test.py writes comes first: the word can also stand in the text of a run.
    const vm = /^## Verdict:\s*`?(pass|fail|partial|invalid)\b/im.exec(md)
      || /\*\*Verdict:\*\*\s*`?([a-zA-Z0-9_-]+)`?/i.exec(md)
      || /^-\s*\*?\*?Verdict\*?\*?:\s*`?([a-zA-Z0-9_-]+)`?/im.exec(md)
      || /verdict[:\s]+`?(pass|fail|partial|invalid)`?/i.exec(md);
    if (vm) return { verdict: vm[1].toLowerCase(), invalidNote: '' };
  }
  return { verdict: 'recorded', invalidNote: '' };
}

/**
 * What a run was about: the title in the first line of its RUN.md, without the run id in front.
 * @param {string} runAbs folder of the run
 * @returns {string} plain text of at most 260 characters, or '' without a RUN.md
 */
function runTitle(runAbs) {
  const p = join(runAbs, 'RUN.md');
  if (!existsSync(p)) return '';
  const first = readFileSync(p, 'utf8').split('\n', 1)[0];
  // SECURITY: scrubbed like every text that comes from an archived run (CWE-532); escaped when it is written to a page.
  return scrubText(first.replace(/^#\s*/, '').replace(/^\d{4}-\d\d-\d\d_\d{6}Z_\S+\s+[\u2014\u2013-]\s+/, '')).trim().slice(0, 260);
}

/** Categorize a benchmark/perf HistoryTest run folder cleanly. */
function categorizeRun(runId) {
  const lower = runId.toLowerCase();
  if (lower.includes('tandemforge-model-bench')) return 'TandemForge GPU vs CPU';
  if (lower.includes('tandemforge-bench')) return 'TandemForge Harness';
  if (lower.includes('autopilot')) return 'Autopilot F1 Bench';
  if (lower.includes('perf')) return 'Perf / Throughput';
  return 'Benchmark';
}

/**
 * Load all P2P-AI benchmark and performance runs from `HistoryTest/runs/`.
 * @param {string} repo absolute repository root
 */
export function loadBenchmarks(repo) {
  const runsDir = join(repo, 'HistoryTest', 'runs');
  const tandemforge = [];
  const autopilotF1 = [];
  const perfSamples = [];
  const benchRuns = [];

  if (existsSync(runsDir)) {
    for (const runId of readdirSync(runsDir).sort()) {
      const runAbs = join(runsDir, runId);
      if (!statSync(runAbs).isDirectory()) continue;

      const lower = runId.toLowerCase();
      const f1Path = join(runAbs, 'results', 'f1-bench.jsonl');
      const hasF1 = existsSync(f1Path);
      const isBenchOrPerf = /bench|perf/.test(lower) || hasF1;
      if (!isBenchOrPerf) continue;

      const { verdict, invalidNote } = detectVerdict(runAbs);
      const summaryPath = join(runAbs, 'results', 'summary.txt');
      const rawSummary = existsSync(summaryPath)
        ? scrubText(readFileSync(summaryPath, 'utf8')).trim()
        : '';
      const summaryLine = invalidNote
        ? `INVALIDATED: ${invalidNote}`
        : runTitle(runAbs) || rawSummary.split('\n').filter((l) => l.trim()).slice(0, 3).join(' · ').slice(0, 260);

      benchRuns.push({
        id: runId,
        date: runId.slice(0, 10),
        commit: runId.split('_').pop() || '',
        category: categorizeRun(runId),
        verdict,
        invalid: verdict === 'invalid',
        summary: summaryLine,
      });

      // Parse TandemForge GPU and CPU benchmark JSON files.
      for (const kind of ['gpu', 'cpu']) {
        const j = readJsonSafe(join(runAbs, 'results', `bench-${kind}.json`));
        if (!j) continue;
        tandemforge.push({
          runId,
          commit: runId.split('_').pop() || '',
          when: scrubText(String(j.when || runId.slice(0, 10))),
          label: String(j.label || kind).toUpperCase(),
          model: scrubText(String(j.model || 'unknown')),
          ollama: scrubText(String(j.ollama || '')),
          os: scrubText(String(j.os || '')),
          cpuOnly: Boolean(j.options && j.options.cpu_only),
          numCtx: Number(j.options?.num_ctx || 0),
          maxTokens: Number(j.options?.max_tokens || 0),
          coldLoadS: Number(j.cold?.load_s || 0),
          coldTtftS: Number(j.cold?.ttft_s || 0),
          vramMb: Number(j.memory?.vram_mb || 0),
          ramMb: Number(j.memory?.ram_mb || 0),
          totalMb: Number(j.memory?.total_mb || 0),
          shortTtftS: Number(j.short?.ttft_s?.median || 0),
          shortPromptTps: Number(j.short?.prompt_tps?.median || 0),
          shortGenTps: Number(j.short?.gen_tps?.median || 0),
          shortWallS: Number(j.short?.wall_s?.median || 0),
          longTtftS: Number(j.long?.ttft_s?.median || 0),
          longPromptTps: Number(j.long?.prompt_tps?.median || 0),
          longGenTps: Number(j.long?.gen_tps?.median || 0),
          longWallS: Number(j.long?.wall_s?.median || 0),
          parallelReqs: Number(j.parallel?.requests || 0),
          parallelOk: Number(j.parallel?.ok || 0),
          parallelTotalTps: Number(j.parallel?.total_gen_tps || 0),
          parallelWallS: Number(j.parallel?.wall_s || 0),
          invalid: verdict === 'invalid',
        });
      }

      // Parse Autopilot f1-bench.jsonl rows.
      if (hasF1) {
        for (const row of readJsonlSafe(f1Path)) {
          autopilotF1.push({
            runId,
            label: scrubText(String(row.label || 'f1')),
            kind: scrubText(String(row.kind || '')),
            model: scrubText(String(row.model || '')),
            decodeTps: Number(row.decode_tps || 0),
            prefillTps: Number(row.prefill_tps || 0),
            evalCount: Number(row.eval_count || 0),
            promptTokens: Number(row.prompt_eval_count || 0),
            wallS: Number(row.wall_s || 0),
            numGpu: row.options?.num_gpu ?? null,
            numThread: row.options?.num_thread ?? null,
          });
        }
      }

      // Parse CPU/GPU perf JSONL outputs if present under results/ or logs/.
      if (lower.includes('_perf_')) {
        const candidates = [
          join(runAbs, 'results', 'results', 'cb1-results.jsonl'),
          join(runAbs, 'results', 'results', 'cb2-results.jsonl'),
          join(runAbs, 'results', 'cb3-results.jsonl'),
          join(runAbs, 'results', 'cb3b-results.jsonl'),
          join(runAbs, 'logs', 'step1', 'results.jsonl'),
          join(runAbs, 'logs', 'step3', 'results.jsonl'),
        ];
        for (const c of candidates) {
          if (!existsSync(c)) continue;
          const rows = readJsonlSafe(c);
          if (rows.length) {
            perfSamples.push({
              runId,
              file: c.slice(runAbs.length + 1).replace(/\\/g, '/'),
              count: rows.length,
              sample: rows[0],
            });
          }
        }
      }
    }
  }

  // Newest first for tables & charts.
  benchRuns.reverse();
  tandemforge.reverse();

  return {
    tandemforge,
    autopilotF1,
    perfSamples,
    benchRuns,
  };
}

/** Render a CSP-safe horizontal SVG bar chart (no inline styles). */
export function renderBarChart(title, rows) {
  const max = Math.max(...rows.map((r) => Number(r.value) || 0), 1);
  const body = rows.map((r) => {
    const pct = Math.max(1, Math.min(100, ((Number(r.value) || 0) / max) * 100));
    return `<div class="bench-bar-row${r.cls ? ` is-${escAttr(r.cls)}` : ''}"><span>${esc(r.label)}</span>` +
      `<svg viewBox="0 0 100 10" preserveAspectRatio="none" role="img" aria-label="${escAttr(`${r.label}: ${r.display}`)}"><rect x="0" y="0" width="${pct.toFixed(2)}" height="10"></rect></svg>` +
      `<span>${esc(r.display)}</span></div>`;
  }).join('\n');
  return `<div class="bench-chart"><p class="bench-chart-title">${esc(title)}</p>${body}</div>\n`;
}

/** Build-time HTML generators for the Benchmarks section. */
export function benchmarkGenerators(ctx) {
  const b = ctx.benchmarks;

  return {
    'bench-tandemforge-chart': () => {
      if (!b.tandemforge.length) {
        return '<p class="muted">No TandemForge benchmark JSON artifacts found under <code>HistoryTest/runs/</code>.</p>\n';
      }
      // Show the latest run's GPU vs CPU pair first, plus earlier runs for drift visibility.
      const latestRunId = b.tandemforge[0].runId;
      const latestPair = b.tandemforge.filter((r) => r.runId === latestRunId);
      const rows = [];
      for (const r of latestPair) {
        rows.push({
          label: `${r.label} · Short gen (${r.model})`,
          value: r.shortGenTps,
          display: `${r.shortGenTps.toFixed(1)} tok/s · TTFT ${(r.shortTtftS * 1000).toFixed(0)} ms`,
          cls: r.cpuOnly ? 'amber' : 'good',
        });
        rows.push({
          label: `${r.label} · Long 2.2k ctx gen`,
          value: r.longGenTps,
          display: `${r.longGenTps.toFixed(1)} tok/s · TTFT ${(r.longTtftS * 1000).toFixed(0)} ms`,
          cls: r.cpuOnly ? 'amber' : 'cyan',
        });
        if (r.parallelTotalTps > 0) {
          rows.push({
            label: `${r.label} · ${r.parallelReqs}× parallel aggregate`,
            value: r.parallelTotalTps,
            display: `${r.parallelTotalTps.toFixed(1)} tok/s (${r.parallelOk}/${r.parallelReqs} ok)`,
            cls: 'violet',
          });
        }
      }
      for (const r of b.autopilotF1) {
        rows.push({
          label: `Autopilot F1 · ${r.kind} (${r.numGpu === 0 ? 'CPU' : 'GPU'})`,
          value: r.decodeTps,
          display: `${r.decodeTps.toFixed(2)} tok/s · prefill ${r.prefillTps.toFixed(0)} tok/s`,
          cls: 'amber',
        });
      }
      return renderBarChart(
        `TandemForge GPU vs CPU Decode Throughput & Autopilot F1 (${latestRunId.slice(0, 10)})`,
        rows,
      );
    },

    'bench-tandemforge-table': () => {
      // A run that was marked invalid measured something else than its figures say. It is named below the table instead.
      const valid = b.tandemforge.filter((r) => !r.invalid);
      if (!valid.length) {
        return '<p class="muted">No TandemForge model benchmark records found.</p>\n';
      }
      const rows = valid.map((r) => (
        `<tr>` +
        `<td><a class="src-link" rel="noopener noreferrer" href="${escAttr(`${ctx.repoUrl}/tree/main/HistoryTest/runs/${r.runId}`)}"><code>${esc(r.commit)}</code></a><br><span class="muted">${esc(r.when.slice(0, 10))}</span></td>` +
        `<td><span class="chip${r.cpuOnly ? '' : ' chip-req'}">${esc(r.label)}</span></td>` +
        `<td><code>${esc(r.model)}</code></td>` +
        `<td class="num">${r.vramMb ? `${r.vramMb} MB VRAM` : `${r.ramMb} MB RAM`}</td>` +
        `<td class="num">${r.coldLoadS.toFixed(2)} s</td>` +
        `<td class="num"><strong>${r.shortGenTps.toFixed(1)}</strong> tok/s<br><span class="muted">TTFT ${(r.shortTtftS * 1000).toFixed(0)} ms</span></td>` +
        `<td class="num"><strong>${r.longGenTps.toFixed(1)}</strong> tok/s<br><span class="muted">prefill ${r.longPromptTps.toFixed(0)} tok/s</span></td>` +
        `<td class="num">${r.parallelTotalTps ? `<strong>${r.parallelTotalTps.toFixed(1)}</strong> tok/s (${r.parallelOk}/${r.parallelReqs})` : '—'}</td>` +
        `</tr>`
      )).join('');

      let out = `<div class="table-wrap"><table class="fields"><thead><tr>` +
        `<th>Run</th><th>Device</th><th>Model</th><th>Footprint</th><th>Cold Load</th>` +
        `<th>Short Prompt (52 tok)</th><th>Long Prompt (2.2k tok)</th><th>4× Parallel</th>` +
        `</tr></thead><tbody>${rows}</tbody></table></div>\n`;
      const left = [...new Set(b.tandemforge.filter((r) => r.invalid).map((r) => r.runId))];
      if (left.length) out += `<p class="muted">Left out, because the archive marks them as invalid: ${left.map((id) => `<a class="src-link" rel="noopener noreferrer" href="${escAttr(`${ctx.repoUrl}/tree/main/HistoryTest/runs/${id}`)}"><code>${esc(id)}</code></a>`).join(', ')}.</p>\n`;

      if (b.autopilotF1.length) {
        const f1Rows = b.autopilotF1.map((r) => (
          `<tr><td><code>${esc(r.label)}</code></td><td><span class="chip">${esc(r.kind)}</span></td>` +
          `<td><code>${esc(r.model)}</code></td><td class="num">${r.promptTokens}</td>` +
          `<td class="num">${r.prefillTps.toFixed(1)} tok/s</td><td class="num"><strong>${r.decodeTps.toFixed(2)}</strong> tok/s</td>` +
          `<td class="num">${r.wallS.toFixed(2)} s</td>` +
          `<td><a class="src-link" rel="noopener noreferrer" href="${escAttr(`${ctx.repoUrl}/tree/main/HistoryTest/runs/${r.runId}`)}"><code>${esc(r.runId.slice(0, 19))}</code></a></td></tr>`
        )).join('');
        out += `<h3>Autopilot CPU Prefix-Cache Benchmark (<code>f1-bench.jsonl</code>)</h3>\n` +
          `<div class="table-wrap"><table class="fields"><thead><tr>` +
          `<th>Profile</th><th>Phase</th><th>Model</th><th>Prompt Tokens</th><th>Prefill</th><th>Decode</th><th>Wall Time</th><th>Run</th>` +
          `</tr></thead><tbody>${f1Rows}</tbody></table></div>\n`;
      }
      return out;
    },

    'bench-runs-list': () => {
      if (!b.benchRuns.length) {
        return '<p class="muted">No archived benchmark or performance runs found.</p>\n';
      }
      const rows = b.benchRuns.map((r) => {
        const badgeCls = r.verdict === 'pass' ? 'status status-verified'
          : r.verdict === 'invalid' ? 'status status-blocked'
            : r.verdict === 'fail' ? 'status status-blocked'
              : r.verdict === 'partial' ? 'status status-partial'
                : 'chip';
        return `<tr>` +
          `<td><a class="src-link" rel="noopener noreferrer" href="${escAttr(`${ctx.repoUrl}/tree/main/HistoryTest/runs/${r.id}`)}"><code>${esc(r.id)}</code></a></td>` +
          `<td>${esc(r.date)}</td>` +
          `<td>${esc(r.category)}</td>` +
          `<td><span class="${badgeCls}">${esc(r.verdict)}</span></td>` +
          `<td>${esc(r.summary || 'Archived benchmark artifacts (JSON/JSONL/logs)')}</td>` +
          `</tr>`;
      }).join('');
      return `<div class="table-wrap"><table class="fields"><thead><tr>` +
        `<th>Archived Benchmark / Perf Run</th><th>Date</th><th>Category</th><th>Verdict</th><th>Summary &amp; Validity Notes</th>` +
        `</tr></thead><tbody>${rows}</tbody></table></div>\n`;
    },
  };
}
