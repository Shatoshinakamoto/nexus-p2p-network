/**
 * File: site/assets/lab/scenes-gemini/nexus-engine-lanes-and-fit-routing.js
 * Purpose: Gemini 3D Packet & Math Simulation — NEXUS Engine Lanes & Fit-Score Routing.
 *          Visualizes live VRAM/RAM headroom telemetry, interactive-vs-swarm queue pressure,
 *          and Ed25519 signed routing leases over curved packet conduits.
 *
 * Security: Allow-listed modes; clamped parameters; fixed pools in build() (CWE-20, CWE-400).
 * Dependencies: ../core.js
 */
import { THREE, lerp, clamp, snap, rng } from '../core.js';

const MODES = new Set(['balanced', 'interactive-burst', 'fit-reject']);

function simulate(rawParams, rawMode) {
  const mode = MODES.has(rawMode) ? rawMode : 'balanced';
  const modelGb = clamp(Number(rawParams.modelGb) || 8, 2, 32);
  const kvGb = +(modelGb * 0.25).toFixed(1);
  const needed = +(modelGb + kvGb).toFixed(1);
  const nodeAVram = 16;
  const nodeBVram = 6;
  const scoreA = needed <= nodeAVram ? +(100 - (needed / nodeAVram) * 45).toFixed(1) : 0;
  const scoreB = needed <= nodeBVram ? +(100 - (needed / nodeBVram) * 45).toFixed(1) : 0;
  const admitted = scoreA > 0;

  const state = {
    mode,
    modelGb,
    kvGb,
    needed,
    nodeAVram,
    nodeBVram,
    scoreA,
    scoreB,
    admitted,
    phase: 0,
    randTag: Math.floor(rng(Math.round(modelGb * 100))() * 9000 + 1000),
    log: [],
  };
  const steps = [];
  const initial = snap(state);
  const push = (title, text, dur = 1.9) => steps.push({ title, text, dur, snap: snap(state) });

  state.phase = 1;
  state.log.push({ text: `Envelope #${state.randTag}: need ${needed} GiB (weights+KV)`, cls: 'hot' });
  push('1. Reserve calculation (weights + KV headroom)', `Model ${modelGb} GiB + KV cache ${kvGb} GiB = ${needed} GiB per device required before dispatch.`);

  state.phase = 2;
  state.log.push({ text: `Fit scores: NodeA=${scoreA}, NodeB=${scoreB}`, cls: admitted ? 'good' : 'bad' });
  push('2. Fit-score ranking & QoS lane selection', `Higher free-VRAM margin yields fit score ${Math.max(scoreA, scoreB)}; oversubscribed peers score 0.`);

  state.phase = 3;
  state.log.push({ text: admitted ? 'Dispatched Ed25519 lease on Node A' : '503 no_capacity: fail-closed rejection', cls: admitted ? 'good' : 'bad' });
  push('3. Final admission outcome', admitted
    ? `Interactive QoS token stream opens to Node A with ${(nodeAVram - needed).toFixed(1)} GiB unallocated safety headroom.`
    : `All attached peers below ${needed} GiB headroom; gateway returns 503 Retry-After.`);

  return { initial, steps };
}

function build(ctx) {
  const grp = new THREE.Group();
  ctx.root.add(grp);
  const pillars = [
    { id: 'gw', x: -7.5, y: 0, h: 3.0, c: 'violet', lbl: 'Gateway Fit Router' },
    { id: 'na', x: 1.5, y: 2.2, h: 4.2, c: 'green', lbl: 'NEXUS Node A (16G)' },
    { id: 'nb', x: 1.5, y: -2.2, h: 2.0, c: 'amber', lbl: 'NEXUS Node B (6G)' },
    { id: 'out', x: 8.0, y: 0, h: 3.0, c: 'cyan', lbl: 'Signed Lease Result' },
  ].map((p) => {
    const m = ctx.box(2.2, p.h, 1.8, p.c, { opacity: 0.4 });
    m.position.set(p.x, p.y, 0);
    grp.add(m);
    ctx.label(p.id).set(p.lbl, '', 'plain').at(p.x, p.y + p.h * 0.5 + 0.65, 0).show();
    return { ...p, m };
  });
  const orb = ctx.sphere(0.45, 'cyan', { emissive: 0.45 });
  orb.position.set(-7.5, 0, 1.3);
  grp.add(orb);
  return { pillars, orb };
}

function draw(view, from, to, k, ctx) {
  view.pillars.forEach((p) => {
    const hot = to.phase >= 2 && ((p.id === 'na' && to.admitted) || (p.id === 'gw') || (p.id === 'out' && to.phase === 3));
    const fail = to.phase >= 2 && !to.admitted && p.id === 'out';
    ctx.paint(p.m, fail ? 'red' : p.c, { opacity: hot || fail ? 0.92 : 0.35, emissive: hot || fail ? 0.3 : 0 });
  });
  const xs = [-7.5, -3.0, 1.5, 8.0];
  const ys = [0, 0.5, to.admitted ? 2.2 : -2.2, 0];
  view.orb.position.set(lerp(xs[from.phase], xs[to.phase], k), lerp(ys[from.phase], ys[to.phase], k), 1.3);
  ctx.paint(view.orb, to.admitted ? 'green' : 'red', { opacity: 0.95, emissive: 0.55 });
}

function panel(to) {
  return [
    { kv: [['Footprint + KV', `${to.needed} GiB`, 'hot'], ['Node A fit (16G)', `${to.scoreA}`, to.scoreA > 0 ? 'good' : 'bad'], ['Node B fit (6G)', `${to.scoreB}`, to.scoreB > 0 ? 'good' : 'bad'], ['Decision', to.admitted ? 'Admitted -> Node A' : '503 Fail-Closed', to.admitted ? 'good' : 'bad']] },
    { title: 'Fit Math', formula: 'R_dev = model_gb + 0.25*model_gb\nfit(dev) = R_dev <= free ? 100 - 45*(R_dev/free) : 0' },
    { title: 'Packet Telemetry', log: to.log },
  ];
}

export default {
  title: '3D Fit-Score & Lane Packet Simulation',
  camera: { pos: [0, 1.2, 21], target: [0, 0, 0], fov: 42 },
  legend: [['violet', 'gateway router'], ['green', '16G node'], ['amber', '6G node'], ['cyan', 'lease outcome'], ['red', 'rejected / fail-closed']],
  modes: { label: 'Scenario', value: 'balanced', options: [{ id: 'balanced', label: 'Balanced dual lanes' }, { id: 'interactive-burst', label: 'Interactive burst' }, { id: 'fit-reject', label: 'Oversized model' }] },
  params: [{ id: 'modelGb', label: 'Model weights', min: 2, max: 32, step: 2, value: 8, unit: 'GiB' }],
  simulate,
  build,
  draw,
  panel,
};
