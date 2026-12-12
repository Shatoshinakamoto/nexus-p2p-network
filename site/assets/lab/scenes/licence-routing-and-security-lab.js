/**
 * File: site/assets/lab/scenes/licence-routing-and-security-lab.js
 * Purpose: Structural Visual Lab scene for project-licence capability routing
 *          (`GET /v1/projects/{id}/licence`) and fail-closed security gates.
 *
 * Security: Allow-listed modes; DOM text via LabPlayer APIs (CWE-20, CWE-79).
 * Dependencies: ../core.js
 */
import { THREE, lerp, snap } from '../core.js';

const MODES = new Set(['apache-open', 'noncommercial-block', 'unknown-fail-closed']);

function simulate(_p, rawMode) {
  const mode = MODES.has(rawMode) ? rawMode : 'apache-open';
  const denied = mode !== 'apache-open';
  const reason = mode === 'noncommercial-block'
    ? '403 licence_denied (commercial cluster requires permissive/compatible terms)'
    : mode === 'unknown-fail-closed'
      ? '403 licence_unknown (missing verified project licence manifest)'
      : '200 allowed (Apache-2.0 matches public volunteer pool policy)';
  const state = { mode, denied, reason, stage: 0, log: [] };
  const steps = [];
  const initial = snap(state);
  const push = (title, text, dur = 1.9) => steps.push({ title, text, dur, snap: snap(state) });

  state.stage = 1;
  state.log.push({ text: `Inspecting workspace licence fingerprint (${mode})`, cls: 'hot' });
  push('1. Client & IDE fingerprint repo licence', 'LICENSE / package metadata are matched deterministically before job submission.');

  state.stage = 2;
  state.log.push({ text: `Gateway policy intersection: ${denied ? 'REFUSE' : 'PASS'}`, cls: denied ? 'bad' : 'good' });
  push('2. Gateway enforces effective licence intersection', 'Effective set is the strict intersection of project policy, model licence, and provider node policy.');

  state.stage = 3;
  state.log.push({ text: reason, cls: denied ? 'bad' : 'good' });
  push('3. Routing verdict enforced fail-closed', reason);

  return { initial, steps };
}

function build(ctx) {
  const grp = new THREE.Group();
  ctx.root.add(grp);
  const src = ctx.box(2.5, 1.5, 1.4, 'accent', { opacity: 0.45 });
  src.position.set(-6.5, 0, 0);
  const gate = ctx.box(2.7, 2.1, 1.6, 'violet', { opacity: 0.45 });
  gate.position.set(0, 0, 0);
  const dst = ctx.box(2.5, 1.5, 1.4, 'green', { opacity: 0.45 });
  dst.position.set(6.5, 0, 0);
  grp.add(src, gate, dst, ctx.line([[-5.2, 0, 0], [-1.4, 0, 0]], 'muted', 0.8), ctx.line([[1.4, 0, 0], [5.2, 0, 0]], 'muted', 0.8));
  ctx.label('l1').set('Repo Licence', '', 'plain').at(-6.5, 1.4, 0).show();
  ctx.label('l2').set('Policy Intersection', '', 'plain').at(0, 1.65, 0).show();
  ctx.label('l3').set('Compute Node', '', 'plain').at(6.5, 1.4, 0).show();
  return { src, gate, dst };
}

function draw(view, _from, to, k, ctx) {
  ctx.paint(view.src, 'accent', { opacity: to.stage >= 1 ? 0.9 : 0.35 });
  ctx.paint(view.gate, to.denied && to.stage >= 2 ? 'red' : 'violet', { opacity: lerp(0.5, 0.92, k), emissive: to.stage === 2 ? 0.35 : 0 });
  ctx.paint(view.dst, to.denied ? 'red' : 'green', { opacity: to.stage >= 3 && !to.denied ? 0.9 : 0.25 });
}

function panel(to) {
  return [
    { kv: [['Policy input', to.mode, 'hot'], ['Gate result', to.denied ? 'DENIED (Fail Closed)' : 'ALLOWED', to.denied ? 'bad' : 'good']] },
    { title: 'Intersection Law', formula: 'E_eff = Policy_project ∩ Policy_model ∩ Policy_provider\nempty(E_eff) => HTTP 403 licence_denied' },
    { title: 'Security Audit Log', log: to.log },
  ];
}

export default {
  title: 'Licence Routing & Security Lab',
  camera: { pos: [0, 1.0, 20], target: [0, 0, 0], fov: 42 },
  legend: [['accent', 'repo licence'], ['violet', 'gateway gate'], ['green', 'permitted'], ['red', 'fail-closed block']],
  modes: { label: 'Licence profile', value: 'apache-open', options: [{ id: 'apache-open', label: 'Apache-2.0 (allowed)' }, { id: 'noncommercial-block', label: 'Non-commercial mismatch' }, { id: 'unknown-fail-closed', label: 'Unknown / stripped licence' }] },
  params: [],
  simulate,
  build,
  draw,
  panel,
};
