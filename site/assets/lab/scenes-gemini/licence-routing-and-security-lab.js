/**
 * File: site/assets/lab/scenes-gemini/licence-routing-and-security-lab.js
 * Purpose: Gemini 3D Packet & Math Simulation — Licence Routing Intersection & Fail-Closed Security Shield.
 *
 * Security: Allow-listed modes; fixed pools (CWE-20, CWE-400).
 * Dependencies: ../core.js
 */
import { THREE, lerp, snap } from '../core.js';

const MODES = new Set(['apache-open', 'noncommercial-block', 'unknown-fail-closed']);

function simulate(_p, rawMode) {
  const mode = MODES.has(rawMode) ? rawMode : 'apache-open';
  const denied = mode !== 'apache-open';
  const state = {
    mode,
    denied,
    stage: 0,
    intersectCount: denied ? 0 : 3,
    log: [],
  };
  const steps = [];
  const initial = snap(state);
  const push = (title, text, dur = 1.9) => steps.push({ title, text, dur, snap: snap(state) });

  state.stage = 1;
  state.log.push({ text: 'Compute P_project ∩ P_model ∩ P_provider', cls: 'hot' });
  push('1. Three-way licence policy intersection', 'Gateway intersects project terms, model licence, and provider node allow-list before scheduling.');

  state.stage = 2;
  state.log.push({ text: denied ? 'Empty intersection -> shield blocks job' : 'Intersection valid (3 policies agree)', cls: denied ? 'bad' : 'good' });
  push('2. Shield check before Ed25519 sign', denied ? 'Zero jobs are signed or forwarded when any policy conflicts or is unknown.' : 'All three policy planes overlap cleanly.');

  state.stage = 3;
  state.log.push({ text: denied ? 'HTTP 403 returned fail-closed' : 'Job dispatched cleanly', cls: denied ? 'bad' : 'good' });
  push('3. Audited API response', denied ? 'Audit entry appended and 403 licence_denied / licence_unknown returned.' : 'Execution lease signed with effective policy digest.');

  return { initial, steps };
}

function build(ctx) {
  const grp = new THREE.Group();
  ctx.root.add(grp);
  const plates = [
    { x: -5.5, c: 'accent', lbl: 'Project Policy' },
    { x: 0, c: 'violet', lbl: 'Model & Gateway Gate' },
    { x: 5.5, c: 'cyan', lbl: 'Provider Node Policy' },
  ].map((p, i) => {
    const m = ctx.box(2.4, 2.6, 0.8, p.c, { opacity: 0.45 });
    m.position.set(p.x, 0, 0);
    grp.add(m);
    ctx.label(`pl${i}`).set(p.lbl, '', 'plain').at(p.x, 2.0, 0).show();
    return m;
  });
  const shield = ctx.sphere(1.0, 'red', { opacity: 0.25, wire: true });
  grp.add(shield);
  return { plates, shield };
}

function draw(view, _from, to, k, ctx) {
  view.plates.forEach((m, i) => {
    const hot = to.stage >= i + 1;
    ctx.paint(m, to.denied && i === 1 && to.stage >= 2 ? 'red' : i === 0 ? 'accent' : i === 1 ? 'violet' : 'cyan', { opacity: hot ? lerp(0.5, 0.9, k) : 0.3, emissive: hot ? 0.25 : 0 });
  });
  ctx.paint(view.shield, to.denied ? 'red' : 'green', { opacity: to.stage >= 2 ? 0.65 : 0.15, wire: true });
}

function panel(to) {
  return [
    { kv: [['Profile', to.mode, 'hot'], ['Matching clauses', `${to.intersectCount}`, to.denied ? 'bad' : 'good'], ['Enforcement', to.denied ? '403 FAIL-CLOSED' : '200 ADMITTED', to.denied ? 'bad' : 'good']] },
    { title: 'Security Bound', formula: 'Unknown or conflicting licence ALWAYS resolves to HTTP 403' },
    { title: 'Gate Log', log: to.log },
  ];
}

export default {
  title: '3D Licence Intersection & Fail-Closed Shield',
  camera: { pos: [0, 1.0, 19], target: [0, 0, 0], fov: 42 },
  legend: [['accent', 'project policy'], ['violet', 'gateway intersection'], ['cyan', 'provider policy'], ['green', 'permitted'], ['red', 'fail-closed block']],
  modes: { label: 'Licence case', value: 'apache-open', options: [{ id: 'apache-open', label: 'Apache-2.0 allowed' }, { id: 'noncommercial-block', label: 'NC block (403)' }, { id: 'unknown-fail-closed', label: 'Unknown fail closed (403)' }] },
  params: [],
  simulate,
  build,
  draw,
  panel,
};
