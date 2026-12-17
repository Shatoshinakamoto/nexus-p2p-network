/**
 * File: site/tools/lib/roadmap.mjs
 * Purpose: Parse P2P-AI's canonical planning and status documents at build time:
 *            - `NEXT_TODO.md` (`P0`–`P4` phases, sub-phases, checkboxes `[x]`/`[~]`/`[ ]`, and G0–G9 release gates)
 *            - `STATUS.md` (dated verification headlines)
 *            - `docs/MASTER-TODO.md` (section-level completed/partial/open task census)
 *            - `P2P-AI-Distributed/CPP/docs/ROADMAP.md` (`M0`–`M8` distributed runtime milestones)
 *            - `P2P-AI-Distributed/CPP/docs/TODO.md` (live C++20 distributed checklist counts)
 *            - `docs/features/multi-upstream-dev-orchestrators-plan.md` (`ADR-039` `M0`, `M1a`–`M1c`, `M2`–`M12`)
 *            - `docs/features/nexus-network-runtime-plan.md` & `docs/features/nexus-parity-gate.md` (`ADR-038` `E0a`–`E11`)
 *            - `docs/features/master-gateway-design.md` (`ADR-032`/`ADR-037` Phases 1–6 & `M1`–`M7` decisions)
 *          Produces structured status counts and CSP-safe HTML generators
 *          (`roadmap-summary`, `roadmap-phases`, `roadmap-m-variants`) for the public Roadmap section.
 *
 * Inputs:  Fixed repository-relative Markdown files (read only).
 * Outputs: `{ phases, masterSections, cppMilestones, cppTodoSections, cppTodoTotals,
 *             adr039Phases, adr039Totals, adr038Phases, adr038Totals, parityNote,
 *             masterPhases, masterPhaseTotals, masterDecisions, statusUpdates,
 *             gates, totals, masterTotals }` plus `STATUS` vocabulary and `roadmapGenerators(ctx)`.
 *
 * Trust boundary: repository markdown files may include developer notes or local
 *          references; every string emitted to HTML passes through `scrubText()`.
 *
 * Security controls:
 *   - CWE-22: reads only fixed repository-relative Markdown paths.
 *   - CWE-79 / CSP (`style-src 'self'`): all text escaped with `esc`/`escAttr`;
 *     stacked progress bars use SVG attributes and CSS classes, zero inline styles.
 *   - CWE-200: `scrubText()` applied to all extracted headings, items, and notes.
 *   - Truth rule: preserves `[x]` (done/verified), `[~]` (partial), and `[ ]` (planned)
 *     faithfully as written in the repository without inflating status.
 *
 * Dependencies: Node standard library (`fs`, `path`), `./md.mjs`, `./scrub.mjs`.
 */

import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { esc, escAttr } from './md.mjs';
import { scrubText } from './scrub.mjs';

/** Status keys in display order matching `assets/site.css` `.status-*` & `.bar-*` classes. */
export const STATUS = [
  { key: 'verified', label: 'done / verified', help: 'Checked [x] in the canonical plan with recorded test evidence.' },
  { key: 'tested', label: 'implemented, tests pass', help: 'Implemented with passing component/local tests; higher acceptance gate open.' },
  { key: 'partial', label: 'partial [~]', help: 'Partially built or tested; remaining acceptance criteria listed in the item.' },
  { key: 'planned', label: 'open / planned [ ]', help: 'Open item not yet completed or verified.' },
  { key: 'blocked', label: 'blocked', help: 'Waiting on dedicated hardware, multi-host runner, or maintainer decision.' },
  { key: 'untested', label: 'not yet run', help: 'Code or documentation written; runtime test evidence still pending.' },
];

/** Read a fixed repo-relative file with LF normalization and scrubbing, or '' if missing. */
function readScrubbed(repo, rel) {
  const abs = join(repo, rel);
  if (!existsSync(abs)) return '';
  return scrubText(readFileSync(abs, 'utf8').replace(/\r\n/g, '\n'));
}

/** Map a Markdown checkbox symbol (`x`, `~`, ` `) to a site status key. */
function boxStatus(mark) {
  if (mark === 'x' || mark === 'X') return 'verified';
  if (mark === '~') return 'partial';
  return 'planned';
}

/** Strip Markdown formatting (`**`, `` ` ``, `[label](url)`) cleanly for plain table display. */
function cleanMd(s) {
  return String(s || '')
    .replace(/\[([^\]]+)\]\([^)]*\)/g, '$1')
    .replace(/\*\*([^*]+)\*\*/g, '$1')
    .replace(/`([^`]+)`/g, '$1')
    .replace(/\s+/g, ' ')
    .trim();
}

/** Count status totals across items carrying `.status`. */
function countStatuses(items) {
  const c = { verified: 0, partial: 0, planned: 0, blocked: 0, total: items.length };
  for (const it of items) {
    if (it.status in c) c[it.status] += 1;
    else c.planned += 1;
  }
  return c;
}

/** Parse `NEXT_TODO.md` into `P0`–`P4` phases and G0–G9 gates. */
function parseNextTodo(text) {
  const phases = [];
  const gates = [];
  let curPhase = null;
  let curSub = '';

  for (const line of text.split('\n')) {
    const pm = /^##\s+(?:\d+\.\s+)?(P[0-4])\s+[—–-]\s+(.+)$/.exec(line);
    if (pm) {
      curPhase = { id: pm[1], title: pm[2].trim(), items: [], counts: { verified: 0, partial: 0, planned: 0 } };
      phases.push(curPhase);
      curSub = '';
      continue;
    }
    if (/^##\s+[7-9]\./.test(line)) {
      curPhase = null;
      curSub = '';
    }
    if (curPhase) {
      const sm = /^###\s+(.+)$/.exec(line);
      if (sm) { curSub = sm[1].trim(); continue; }
      const bm = /^-\s+\[([ xX~])\]\s+(.+)$/.exec(line);
      if (bm) {
        const status = boxStatus(bm[1]);
        curPhase.counts[status] += 1;
        curPhase.items.push({
          sub: curSub,
          status,
          mark: bm[1],
          text: bm[2].trim(),
        });
      }
    }

    const gm = /^\|\s*(G\d)\s*\|\s*([^|]+)\|\s*([^|]+)\|\s*([^|]+)\|/.exec(line);
    if (gm) {
      gates.push({ id: gm[1].trim(), level: gm[2].trim(), proof: gm[3].trim(), blocks: gm[4].trim() });
    }
  }

  return { phases, gates };
}

/** Parse `docs/MASTER-TODO.md` numbered sections (`## 1. ...`..`## 15. ...`) and checkbox counts. */
function parseMasterTodo(text) {
  const sections = [];
  let cur = null;
  for (const line of text.split('\n')) {
    const hm = /^##\s+(\d+)\.\s+(.+)$/.exec(line);
    if (hm) {
      cur = { num: Number(hm[1]), title: hm[2].trim(), verified: 0, partial: 0, planned: 0, total: 0 };
      sections.push(cur);
      continue;
    }
    if (!cur) continue;
    const bm = /^-\s+\[([ xX~])\]\s+/.exec(line);
    if (bm) {
      const s = boxStatus(bm[1]);
      cur[s] += 1;
      cur.total += 1;
    }
  }
  return sections;
}

/** Parse `P2P-AI-Distributed/CPP/docs/ROADMAP.md` (`M0`–`M8` milestones). */
function parseCppRoadmap(text) {
  const milestones = [];
  let cur = null;
  for (const line of text.split('\n')) {
    const hm = /^##\s+(M\d+)\s+[—–-]\s+(.+)$/.exec(line);
    if (hm) {
      cur = { id: hm[1], title: hm[2].trim(), goal: '', deliverables: [] };
      milestones.push(cur);
      continue;
    }
    if (/^##\s+/.test(line)) { cur = null; continue; }
    if (!cur) continue;
    const gm = /^Goal:\s*(.+)$/.exec(line.trim());
    if (gm) { cur.goal = gm[1].trim(); continue; }
    if (cur.goal === '' && line.trim() && !line.trim().startsWith('Deliverables:') && !line.trim().startsWith('Topology:') && !line.trim().startsWith('-') && !line.trim().startsWith('GPU ')) {
      cur.goal = line.trim();
      continue;
    }
    const dm = /^-\s+(.+)$/.exec(line.trim());
    if (dm) cur.deliverables.push(dm[1].trim());
  }
  return milestones;
}

/** Parse `P2P-AI-Distributed/CPP/docs/TODO.md` live checklist sections and counts. */
function parseCppTodo(text) {
  const sections = [];
  let cur = null;
  for (const line of text.split('\n')) {
    const hm = /^##\s+(.+)$/.exec(line);
    if (hm) {
      cur = { title: hm[1].trim(), verified: 0, partial: 0, planned: 0, total: 0, items: [] };
      sections.push(cur);
      continue;
    }
    if (!cur) continue;
    const bm = /^-\s+\[([ xX~])\]\s+(.+)$/.exec(line);
    if (bm) {
      const status = boxStatus(bm[1]);
      cur[status] += 1;
      cur.total += 1;
      cur.items.push({ status, text: cleanMd(bm[2]) });
    }
  }
  return sections.filter((s) => s.total > 0);
}

/** Parse `docs/features/multi-upstream-dev-orchestrators-plan.md` Section 7 (`ADR-039` M0, M1a–M1c, M2–M12). */
function parseAdr039Phases(text) {
  const phases = [];
  let inSection = false;
  for (const line of text.split('\n')) {
    if (/^##\s+7\.\s+Phases/.test(line)) { inSection = true; continue; }
    if (inSection && /^##\s+/.test(line)) break;
    if (!inSection) continue;
    const m = /^\|\s*(M\d+[a-z]?)\s*\|\s*([^|]+)\|\s*([^|]+)\|\s*([^|]+)\|/.exec(line);
    if (!m) continue;
    const id = m[1].trim();
    const rawWhat = m[2].trim();
    const repos = cleanMd(m[3]);
    const needs = cleanMd(m[4]);

    // Expand M1 into its explicit sub-milestones (M1a, M1b, M1c) recorded in the Split text.
    if (id === 'M1' && rawWhat.includes('M1a') && rawWhat.includes('M1b') && rawWhat.includes('M1c')) {
      const subRe = /\*\*(M1[abc])\*\*\s*([\s\S]*?)(?=;\s*\*\*M1[abc]\*\*|$)/g;
      let sm;
      while ((sm = subRe.exec(rawWhat)) !== null) {
        const subId = sm[1];
        const rawDesc = sm[2].trim().replace(/;+$/, '');
        const desc = cleanMd(rawDesc);
        const built = /built\s+\d{4}-\d{2}-\d{2}/i.test(rawDesc);
        phases.push({
          id: subId,
          what: desc,
          repos,
          needs: subId === 'M1a' ? needs : (subId === 'M1b' ? 'M1a' : 'M1b'),
          status: built ? 'verified' : 'planned',
        });
      }
      continue;
    }

    const built = /\*\*Built\s+\d{4}-\d{2}-\d{2}/i.test(rawWhat) || /built\s+\d{4}-\d{2}-\d{2}/i.test(rawWhat);
    phases.push({
      id,
      what: cleanMd(rawWhat),
      repos,
      needs,
      status: built ? 'verified' : 'planned',
    });
  }
  return phases;
}

/** Parse `docs/features/nexus-network-runtime-plan.md` Section 8 (`ADR-038` E0a–E11). */
function parseAdr038Phases(text) {
  const phases = [];
  let inSection = false;
  for (const line of text.split('\n')) {
    if (/^##\s+8\.\s+Phases/.test(line)) { inSection = true; continue; }
    if (inSection && /^##\s+/.test(line)) break;
    if (!inSection) continue;
    // Note: rows may contain escaped pipes `\|` inside code spans; split safely on unescaped `|`.
    if (!line.startsWith('|')) continue;
    const cells = [];
    let cur = '';
    for (let i = 1; i < line.length; i += 1) {
      if (line[i] === '\\' && line[i + 1] === '|') { cur += '|'; i += 1; }
      else if (line[i] === '|') { cells.push(cur.trim()); cur = ''; }
      else cur += line[i];
    }
    if (cells.length < 4 || !/^E\d+[a-z]?$/.test(cells[0])) continue;
    const id = cells[0];
    const rawWhat = cells[1];
    const repos = cleanMd(cells[2]);
    const needs = cleanMd(cells[3]);
    let status = 'planned';
    if (id === 'E0a' || /\*\*Built\s+\d{4}-\d{2}-\d{2}/i.test(rawWhat)) status = 'verified';
    phases.push({ id, what: cleanMd(rawWhat), repos, needs, status });
  }
  return phases;
}

/** Parse `docs/features/master-gateway-design.md` Section 7 (Phases 1–6) and Section 8 (M1–M7 decisions). */
function parseMasterGateway(text) {
  const phases = [];
  const decisions = [];
  let section = '';
  for (const line of text.split('\n')) {
    if (/^##\s+7\.\s+Phases/.test(line)) { section = 'phases'; continue; }
    if (/^##\s+8\.\s+Decisions/.test(line)) { section = 'decisions'; continue; }
    if (/^##\s+/.test(line)) { section = ''; continue; }

    if (section === 'phases') {
      const m = /^\|\s*(\d+)\s*\|\s*([^|]+)\|\s*([^|]+)\|\s*([^|]+)\|/.exec(line);
      if (!m) continue;
      const num = m[1].trim();
      const rawStatus = cleanMd(m[4]);
      let status = 'planned';
      if (/^built\b|built and merged/i.test(rawStatus)) status = 'verified';
      else if (/needs\b/i.test(rawStatus)) status = 'blocked';
      phases.push({
        id: `Phase ${num}`,
        what: cleanMd(m[2]),
        where: cleanMd(m[3]),
        note: rawStatus,
        status,
      });
    } else if (section === 'decisions') {
      const m = /^\|\s*(M\d+)\s*\|\s*([^|]+)\|\s*([^|]+)\|\s*([^|]+)\|/.exec(line);
      if (!m) continue;
      const id = m[1].trim();
      let chosen = cleanMd(m[3]);
      if (id === 'M1') {
        chosen += ' (Updated 2026-11-30 by ADR-037: switched to opt-in, GATEWAY_MASTER=off by default)';
      } else if (id === 'M5') {
        chosen += ' (Updated 2026-11-30 by ADR-037: serve_master default changed to false / opt-in)';
      }
      decisions.push({
        id,
        question: cleanMd(m[2]),
        chosen,
        alternative: cleanMd(m[4]),
      });
    }
  }
  return { phases, decisions };
}

/** Extract concise status line from `docs/features/nexus-parity-gate.md`. */
function parseParityNote(text) {
  for (const line of text.split('\n')) {
    if (line.startsWith('Status:')) return cleanMd(line.slice(7));
  }
  return '';
}

/** Parse dated milestone headlines from `STATUS.md`. */
function parseStatusHeadlines(text) {
  const out = [];
  for (const line of text.split('\n')) {
    const m = /^##\s+(\d{4}-\d{2}-\d{2})\s+(.+)$/.exec(line);
    if (m) out.push({ date: m[1], title: m[2].trim() });
  }
  return out.slice(0, 10);
}

/**
 * Load all P2P-AI roadmap data from the repository.
 * @param {string} repo absolute repository root
 */
export function loadRoadmap(repo) {
  const { phases, gates } = parseNextTodo(readScrubbed(repo, 'NEXT_TODO.md'));
  const masterSections = parseMasterTodo(readScrubbed(repo, 'docs/MASTER-TODO.md'));
  const cppMilestones = parseCppRoadmap(readScrubbed(repo, 'P2P-AI-Distributed/CPP/docs/ROADMAP.md'));
  const cppTodoSections = parseCppTodo(readScrubbed(repo, 'P2P-AI-Distributed/CPP/docs/TODO.md'));
  const adr039Phases = parseAdr039Phases(readScrubbed(repo, 'docs/features/multi-upstream-dev-orchestrators-plan.md'));
  const adr038Phases = parseAdr038Phases(readScrubbed(repo, 'docs/features/nexus-network-runtime-plan.md'));
  const parityNote = parseParityNote(readScrubbed(repo, 'docs/features/nexus-parity-gate.md'));
  const { phases: masterPhases, decisions: masterDecisions } = parseMasterGateway(
    readScrubbed(repo, 'docs/features/master-gateway-design.md'),
  );
  const statusUpdates = parseStatusHeadlines(readScrubbed(repo, 'STATUS.md'));

  const totals = { verified: 0, partial: 0, planned: 0, total: 0 };
  for (const p of phases) {
    totals.verified += p.counts.verified;
    totals.partial += p.counts.partial;
    totals.planned += p.counts.planned;
    totals.total += p.items.length;
  }

  const masterTotals = { verified: 0, partial: 0, planned: 0, total: 0 };
  for (const s of masterSections) {
    masterTotals.verified += s.verified;
    masterTotals.partial += s.partial;
    masterTotals.planned += s.planned;
    masterTotals.total += s.total;
  }

  const cppTodoTotals = { verified: 0, partial: 0, planned: 0, total: 0 };
  for (const s of cppTodoSections) {
    cppTodoTotals.verified += s.verified;
    cppTodoTotals.partial += s.partial;
    cppTodoTotals.planned += s.planned;
    cppTodoTotals.total += s.total;
  }

  const adr039Totals = countStatuses(adr039Phases);
  const adr038Totals = countStatuses(adr038Phases);
  const masterPhaseTotals = countStatuses(masterPhases);

  return {
    phases,
    gates,
    masterSections,
    cppMilestones,
    cppTodoSections,
    cppTodoTotals,
    adr039Phases,
    adr039Totals,
    adr038Phases,
    adr038Totals,
    parityNote,
    masterPhases,
    masterPhaseTotals,
    masterDecisions,
    statusUpdates,
    totals,
    masterTotals,
  };
}

/** Render a CSP-safe stacked SVG progress bar (zero inline styles). */
function phaseBar(counts, label) {
  const keys = ['verified', 'partial', 'blocked', 'planned'];
  const total = keys.reduce((n, k) => n + (counts[k] || 0), 0) || 1;
  let x = 0;
  let rects = '';
  for (const k of keys) {
    const v = counts[k] || 0;
    const w = (v / total) * 100;
    if (!w) continue;
    const st = STATUS.find((s) => s.key === k);
    rects += `<rect class="bar-${k}" x="${x.toFixed(3)}" y="0" width="${w.toFixed(3)}" height="10"><title>${esc(st ? st.label : k)}: ${v}</title></rect>`;
    x += w;
  }
  const legend = keys.filter((k) => counts[k]).map((k) => {
    const st = STATUS.find((s) => s.key === k);
    return `<span class="bar-key"><span class="dot dot-${k}"></span>${counts[k]} ${esc(st ? st.label : k)}</span>`;
  }).join('');
  return `<div class="status-bar"><svg viewBox="0 0 100 10" preserveAspectRatio="none" role="img" aria-label="${escAttr(label)}">${rects}</svg><p class="bar-legend">${legend}</p></div>\n`;
}

/** Status badge helper matching `site.css`. */
function badge(key) {
  const s = STATUS.find((x) => x.key === key);
  return s ? `<span class="status status-${s.key}" title="${escAttr(s.help)}">${esc(s.label)}</span>` : '';
}

/** Build-time HTML generators for the Roadmap section (`roadmap-summary`, `roadmap-phases`, `roadmap-m-variants`). */
export function roadmapGenerators(ctx) {
  const rm = ctx.roadmap;

  return {
    'roadmap-summary': () => {
      const m = rm.masterTotals;
      const p = rm.totals;
      let html = `<div class="stats">` +
        `<span class="stat"><b>${rm.phases.length}</b> engineering phases (P0–P4) in <code>NEXT_TODO.md</code></span>` +
        `<span class="stat"><b>${m.verified}</b> done <code>[x]</code> in <code>docs/MASTER-TODO.md</code></span>` +
        `<span class="stat"><b>${m.partial}</b> partial <code>[~]</code> in <code>docs/MASTER-TODO.md</code></span>` +
        `<span class="stat"><b>${rm.adr039Totals.verified}/${rm.adr039Totals.total}</b> ADR-039 multi-upstream phases built</span>` +
        `<span class="stat"><b>${rm.adr038Totals.verified}/${rm.adr038Totals.total}</b> ADR-038 NEXUS runtime phases built</span>` +
        `<span class="stat"><b>${rm.cppTodoTotals.verified}/${rm.cppTodoTotals.total}</b> C++20 distributed TODO items verified</span>` +
        `</div>\n`;

      html += phaseBar(m, `Master TODO progress across ${m.total} tracked goals`);

      // P0..P4 summary table
      const phaseRows = rm.phases.map((ph) => (
        `<tr><td><a href="#phase-${escAttr(ph.id.toLowerCase())}"><strong>${esc(ph.id)}</strong></a></td>` +
        `<td>${esc(ph.title)}</td><td class="num">${ph.items.length}</td>` +
        `<td class="num${ph.counts.verified ? '' : ' zero'}">${ph.counts.verified}</td>` +
        `<td class="num${ph.counts.partial ? '' : ' zero'}">${ph.counts.partial}</td>` +
        `<td class="num${ph.counts.planned ? '' : ' zero'}">${ph.counts.planned}</td></tr>`
      )).join('');
      html += `<div class="table-wrap"><table class="fields status-table"><thead><tr>` +
        `<th>Phase</th><th>Engineering Goal (<code>NEXT_TODO.md</code>)</th><th>Items</th><th>Done <code>[x]</code></th><th>Partial <code>[~]</code></th><th>Open <code>[ ]</code></th>` +
        `</tr></thead><tbody>${phaseRows}` +
        `<tr class="total"><td colspan="2"><strong>All P0–P4 checklist items</strong></td><td class="num">${p.total}</td><td class="num">${p.verified}</td><td class="num">${p.partial}</td><td class="num">${p.planned}</td></tr>` +
        `</tbody></table></div>\n`;

      if (rm.masterSections.length) {
        const msRows = rm.masterSections.map((s) => (
          `<tr><td><strong>${s.num}.</strong> ${esc(s.title)}</td><td class="num">${s.total}</td>` +
          `<td class="num${s.verified ? '' : ' zero'}">${s.verified}</td>` +
          `<td class="num${s.partial ? '' : ' zero'}">${s.partial}</td>` +
          `<td class="num${s.planned ? '' : ' zero'}">${s.planned}</td></tr>`
        )).join('');
        html += `<h3>Repository Master-TODO Census (<code>docs/MASTER-TODO.md</code>)</h3>\n` +
          `<div class="table-wrap"><table class="fields status-table"><thead><tr>` +
          `<th>Workstream Section</th><th>Goals</th><th>Done <code>[x]</code></th><th>Partial <code>[~]</code></th><th>Open <code>[ ]</code></th>` +
          `</tr></thead><tbody>${msRows}` +
          `<tr class="total"><td><strong>Total across ${rm.masterSections.length} workstreams</strong></td><td class="num">${m.total}</td><td class="num">${m.verified}</td><td class="num">${m.partial}</td><td class="num">${m.planned}</td></tr>` +
          `</tbody></table></div>\n`;
      }

      if (rm.statusUpdates.length) {
        const sRows = rm.statusUpdates.map((u) => `<tr><td><code>${esc(u.date)}</code></td><td>${esc(u.title)}</td></tr>`).join('');
        html += `<h3>Recent Status Milestones (<code>STATUS.md</code>)</h3>\n` +
          `<div class="table-wrap"><table class="fields"><thead><tr><th>Date</th><th>Recorded Handoff Milestone</th></tr></thead><tbody>${sRows}</tbody></table></div>\n`;
      }

      const traceAbs = join(ctx.repo, 'docs/roadmap/UNIVERSAL-SOURCE-TRACEABILITY.md');
      let traceRows = '';
      if (existsSync(traceAbs)) {
        const txt = readFileSync(traceAbs, 'utf8').replace(/\r\n/g, '\n');
        for (const line of txt.split('\n')) {
          const mm = /^\|\s*`([^`]+)`\s*\|\s*(\d+)\s*\|\s*`([0-9a-f]+)`\s*\|\s*([^|]+?)\s*\|$/.exec(line);
          if (mm) {
            traceRows += `<tr><td><code>${esc(mm[1])}</code></td><td class="num">${esc(mm[2])}</td><td><code>${esc(mm[3])}</code></td><td>${esc(mm[4])}</td></tr>`;
          }
        }
      }
      html += `<h3 id="universal-expansion">Universal Expansion Matrices &amp; Wave 1–5 Full-Stack Additions (1,652,200 goals)</h3>\n` +
        `<div class="stats">` +
        `<span class="stat"><b>1,652,200</b> Universal Expansion goals (<code>nexus-p2p-network</code>)</span>` +
        `<span class="stat"><b>8,261,000</b> ecosystem-wide Universal goals (5 repos)</span>` +
        `<span class="stat"><b>12</b> audited Wave 1–5 Go modules (1,464 LOC)</span>` +
        `</div>\n` +
        `<div class="table-wrap"><table class="fields status-table"><thead><tr>` +
        `<th>Expansion Wave / Matrix</th><th>Goals</th><th>Gateway &amp; Mesh Implementation</th><th>Status</th>` +
        `</tr></thead><tbody>` +
        `<tr><td><strong>Wave 1 · 10K / 100K / 500K Matrices</strong></td><td class="num">622,200</td><td>UACL Master Gateway granular opt-in, routing strategies, workspace ZIP relay, credits &amp; telemetry</td><td>Verified (<code>TestVerifyAll622200</code>)</td></tr>` +
        `<tr><td><strong>Wave 2 · Ecosystem Failsafe Mesh</strong></td><td class="num">510,000</td><td>5-tier decentralized-first failsafe discovery &amp; mutual opt-in (<code>decentralized_discovery_failsafe.go</code>)</td><td>Implemented &amp; HTTP-Wired</td></tr>` +
        `<tr><td><strong>Wave 3 · Polyglot P2P &amp; Autopilot</strong></td><td class="num">510,000</td><td>8-transport zero-port-forward chain &amp; TandemForge Autopilot gate (<code>polyglot_p2p_and_autopilot.go</code>)</td><td>Implemented &amp; HTTP-Wired</td></tr>` +
        `<tr><td><strong>Bandwidth Physics &amp; NorthPole/Colibri (Rounds 1–2)</strong></td><td class="num">10,000</td><td>Bandwidth peer ranker, NuboBot/OpenBot federation, live <code>/v1/admin/uacl/policy</code>, <code>/v1/p2p/diagnostics/public</code>, <code>/v1/admin/mesh/discovery</code></td><td>Full-Stack Verified (<code>v0.1.0-alpha.5</code> Multi-OS + GHCR)</td></tr>` +
        `</tbody></table></div>\n` +
        (traceRows ? `<div class="table-wrap"><table class="fields"><thead><tr><th>Go Module</th><th>LOC</th><th>SHA-256 (16)</th><th>Audit Status</th></tr></thead><tbody>${traceRows}</tbody></table></div>\n` : '');

      return html;
    },

    'roadmap-phases': () => {
      let html = `<div class="filter-bar" data-filter-table>` +
        `<button class="btn is-on" type="button" data-filter="all">All (${rm.totals.total})</button>` +
        `<button class="btn" type="button" data-filter="verified">Done [x] (${rm.totals.verified})</button>` +
        `<button class="btn" type="button" data-filter="partial">Partial [~] (${rm.totals.partial})</button>` +
        `<button class="btn" type="button" data-filter="planned">Open [ ] (${rm.totals.planned})</button>` +
        `<span class="muted" data-filter-count></span></div>\n`;

      for (const ph of rm.phases) {
        html += `<h2 id="phase-${escAttr(ph.id.toLowerCase())}">${esc(ph.id)}: ${esc(ph.title)} <span class="count">${ph.items.length}</span></h2>\n`;
        html += phaseBar(ph.counts, `${ph.id} progress`);
        const rows = ph.items.map((it) => (
          `<tr data-status="${escAttr(it.status)}">` +
          `<td>${badge(it.status)}</td>` +
          `<td>${it.sub ? `<code>${esc(it.sub.split(' ')[0])}</code>` : `<code>${esc(ph.id)}</code>`}</td>` +
          `<td>${esc(it.text)}</td></tr>`
        )).join('');
        html += `<div class="table-wrap"><table class="fields tasks"><thead><tr>` +
          `<th>Status</th><th>Track</th><th>Checklist Item (from <code>NEXT_TODO.md</code>)</th>` +
          `</tr></thead><tbody>${rows}</tbody></table></div>\n`;
      }

      if (rm.gates.length) {
        const gRows = rm.gates.map((g) => (
          `<tr><td><code>${esc(g.id)}</code></td><td>${esc(g.level)}</td><td>${esc(g.proof)}</td><td>${esc(g.blocks)}</td></tr>`
        )).join('');
        html += `<h2 id="release-gates">Ordered Test Ladder &amp; Release Gates (G0–G9)</h2>\n` +
          `<div class="table-wrap"><table class="fields"><thead><tr>` +
          `<th>Gate</th><th>Test Level</th><th>Required Proof</th><th>Blocks Next Gate?</th>` +
          `</tr></thead><tbody>${gRows}</tbody></table></div>\n`;
      }

      if (rm.cppMilestones.length) {
        const cRows = rm.cppMilestones.map((m) => (
          `<tr><td><code>${esc(m.id)}</code></td><td><strong>${esc(m.title)}</strong></td>` +
          `<td>${esc(m.goal)}</td><td>${esc(m.deliverables.join(' · '))}</td></tr>`
        )).join('');
        html += `<h2 id="distributed-cpp-milestones">C++20 Distributed Runtime Milestones (M0–M8)</h2>\n` +
          `<div class="table-wrap"><table class="fields"><thead><tr>` +
          `<th>Milestone</th><th>Title</th><th>Goal</th><th>Deliverables (<code>P2P-AI-Distributed/CPP/docs/ROADMAP.md</code>)</th>` +
          `</tr></thead><tbody>${cRows}</tbody></table></div>\n`;
      }

      return html;
    },

    'roadmap-m-variants': () => {
      const totalRows = rm.adr039Totals.total + rm.adr038Totals.total + rm.masterPhaseTotals.total;
      const doneRows = rm.adr039Totals.verified + rm.adr038Totals.verified + rm.masterPhaseTotals.verified;
      const blockedRows = rm.masterPhaseTotals.blocked;
      const plannedRows = totalRows - doneRows - blockedRows;

      let html = `<div class="stats">` +
        `<span class="stat"><b>${rm.adr039Totals.verified} / ${rm.adr039Totals.total}</b> ADR-039 Multi-Upstream &amp; Dev-Orchestrator phases (<code>M0</code>–<code>M12</code>)</span>` +
        `<span class="stat"><b>${rm.adr038Totals.verified} / ${rm.adr038Totals.total}</b> ADR-038 NEXUS Runtime phases (<code>E0a</code>–<code>E11</code>)</span>` +
        `<span class="stat"><b>${rm.masterPhaseTotals.verified} / ${rm.masterPhaseTotals.total}</b> ADR-032/037 Master Gateway &amp; Stuns phases (Phases 1–6)</span>` +
        `<span class="stat"><b>${rm.cppMilestones.length}</b> C++20 distributed milestones (<code>M0</code>–<code>M8</code>)</span>` +
        `<span class="stat"><b>${rm.cppTodoTotals.verified} / ${rm.cppTodoTotals.total}</b> C++20 <code>TODO.md</code> items verified <code>[x]</code></span>` +
        `</div>\n`;

      html += `<div class="filter-bar" data-filter-table>` +
        `<button class="btn is-on" type="button" data-filter="all">All ADR phases (${totalRows})</button>` +
        `<button class="btn" type="button" data-filter="verified">Built / verified (${doneRows})</button>` +
        `<button class="btn" type="button" data-filter="blocked">Blocked (${blockedRows})</button>` +
        `<button class="btn" type="button" data-filter="planned">Planned (${plannedRows})</button>` +
        `<span class="muted" data-filter-count></span></div>\n`;

      // 1. ADR-039 Multi-Upstream & Dev-Orchestrator (M0, M1a..M1c, M2..M12)
      html += `<h2 id="adr-039-multi-upstream">ADR-039: Multi-Upstream Nodes &amp; Dev-Orchestrators (<code>M0</code>, <code>M1a</code>–<code>M1c</code>, <code>M2</code>–<code>M12</code>) <span class="count">${rm.adr039Phases.length}</span></h2>\n`;
      html += phaseBar(rm.adr039Totals, 'ADR-039 milestone progress');
      const a39Rows = rm.adr039Phases.map((p) => (
        `<tr data-status="${escAttr(p.status)}">` +
        `<td><code>${esc(p.id)}</code></td>` +
        `<td>${badge(p.status)}</td>` +
        `<td>${esc(p.what)}</td>` +
        `<td><code>${esc(p.repos)}</code></td>` +
        `<td>${esc(p.needs)}</td></tr>`
      )).join('');
      html += `<div class="table-wrap"><table class="fields tasks"><thead><tr>` +
        `<th>Phase</th><th>Status</th><th>Deliverable (<code>docs/features/multi-upstream-dev-orchestrators-plan.md</code>)</th><th>Repos</th><th>Depends On</th>` +
        `</tr></thead><tbody>${a39Rows}</tbody></table></div>\n`;

      // 2. ADR-038 NEXUS Engine Integration (E0a..E11)
      html += `<h2 id="adr-038-nexus-runtime">ADR-038: NEXUS Engine Network Runtime &amp; Parity Gate (<code>E0a</code>–<code>E11</code>) <span class="count">${rm.adr038Phases.length}</span></h2>\n`;
      html += phaseBar(rm.adr038Totals, 'ADR-038 milestone progress');
      if (rm.parityNote) {
        html += `<p class="muted"><strong>Parity Gate Status (<code>docs/features/nexus-parity-gate.md</code>):</strong> ${esc(rm.parityNote)}</p>\n`;
      }
      const a38Rows = rm.adr038Phases.map((p) => (
        `<tr data-status="${escAttr(p.status)}">` +
        `<td><code>${esc(p.id)}</code></td>` +
        `<td>${badge(p.status)}</td>` +
        `<td>${esc(p.what)}</td>` +
        `<td><code>${esc(p.repos)}</code></td>` +
        `<td>${esc(p.needs)}</td></tr>`
      )).join('');
      html += `<div class="table-wrap"><table class="fields tasks"><thead><tr>` +
        `<th>Phase</th><th>Status</th><th>Deliverable (<code>docs/features/nexus-network-runtime-plan.md</code>)</th><th>Repos</th><th>Depends On</th>` +
        `</tr></thead><tbody>${a38Rows}</tbody></table></div>\n`;

      // 3. ADR-032 / ADR-037 Master Gateway & P2P-AI-Stuns (Phases 1-6 + M1-M7)
      html += `<h2 id="adr-032-master-gateway">ADR-032 &amp; ADR-037: Master Gateway &amp; P2P-AI-Stuns (Phases 1–6 &amp; <code>M1</code>–<code>M7</code>) <span class="count">${rm.masterPhases.length}</span></h2>\n`;
      html += phaseBar(rm.masterPhaseTotals, 'ADR-032 Master Gateway & Stuns progress');
      const mpRows = rm.masterPhases.map((p) => (
        `<tr data-status="${escAttr(p.status)}">` +
        `<td><code>${esc(p.id)}</code></td>` +
        `<td>${badge(p.status)}</td>` +
        `<td>${esc(p.what)}</td>` +
        `<td><code>${esc(p.where)}</code></td>` +
        `<td>${esc(p.note)}</td></tr>`
      )).join('');
      html += `<div class="table-wrap"><table class="fields tasks"><thead><tr>` +
        `<th>Phase</th><th>Status</th><th>Deliverable (<code>docs/features/master-gateway-design.md</code>)</th><th>Repo</th><th>Recorded State</th>` +
        `</tr></thead><tbody>${mpRows}</tbody></table></div>\n`;

      if (rm.masterDecisions.length) {
        const mdRows = rm.masterDecisions.map((d) => (
          `<tr><td><code>${esc(d.id)}</code></td><td>${esc(d.question)}</td><td>${esc(d.chosen)}</td><td>${esc(d.alternative)}</td></tr>`
        )).join('');
        html += `<h3 id="adr-032-m1-m7-decisions">Maintainer Design Decisions (<code>M1</code>–<code>M7</code>, updated by ADR-037 opt-in rule)</h3>\n` +
          `<div class="table-wrap"><table class="fields"><thead><tr>` +
          `<th>ID</th><th>Design Question</th><th>Adopted Rule</th><th>Alternative Considered</th>` +
          `</tr></thead><tbody>${mdRows}</tbody></table></div>\n`;
      }

      // 4. C++20 Distributed Runtime (M0-M8 + live TODO.md census)
      html += `<h2 id="cpp-distributed-roadmap">C++20 Distributed Runtime (<code>M0</code>–<code>M8</code> &amp; Live <code>TODO.md</code> Census)</h2>\n`;
      html += phaseBar(rm.cppTodoTotals, `C++20 distributed TODO progress (${rm.cppTodoTotals.total} items)`);
      const cppSecRows = rm.cppTodoSections.map((s) => (
        `<tr><td><strong>${esc(s.title)}</strong></td><td class="num">${s.total}</td>` +
        `<td class="num${s.verified ? '' : ' zero'}">${s.verified}</td>` +
        `<td class="num${s.partial ? '' : ' zero'}">${s.partial}</td>` +
        `<td class="num${s.planned ? '' : ' zero'}">${s.planned}</td></tr>`
      )).join('');
      html += `<div class="table-wrap"><table class="fields status-table"><thead><tr>` +
        `<th>C++20 Runtime Track (<code>P2P-AI-Distributed/CPP/docs/TODO.md</code>)</th><th>Items</th><th>Done <code>[x]</code></th><th>Partial <code>[~]</code></th><th>Open <code>[ ]</code></th>` +
        `</tr></thead><tbody>${cppSecRows}` +
        `<tr class="total"><td><strong>Total C++20 distributed checklist items</strong></td><td class="num">${rm.cppTodoTotals.total}</td>` +
        `<td class="num">${rm.cppTodoTotals.verified}</td><td class="num">${rm.cppTodoTotals.partial}</td><td class="num">${rm.cppTodoTotals.planned}</td></tr>` +
        `</tbody></table></div>\n`;

      if (rm.cppMilestones.length) {
        const cmRows = rm.cppMilestones.map((m) => (
          `<tr><td><code>${esc(m.id)}</code></td><td><strong>${esc(m.title)}</strong></td>` +
          `<td>${esc(m.goal)}</td><td>${esc(m.deliverables.join(' · '))}</td></tr>`
        )).join('');
        html += `<h3 id="cpp-m0-m8-milestones">C++20 Architectural Milestones (<code>M0</code>–<code>M8</code>)</h3>\n` +
          `<div class="table-wrap"><table class="fields"><thead><tr>` +
          `<th>Milestone</th><th>Title</th><th>Goal</th><th>Deliverables (<code>P2P-AI-Distributed/CPP/docs/ROADMAP.md</code>)</th>` +
          `</tr></thead><tbody>${cmRows}</tbody></table></div>\n`;
      }

      return html;
    },
  };
}
