/**
 * File: site/assets/lab/scenes/nexus-engine-lanes-and-fit-routing.js
 * Purpose: Structural Visual Lab scene for NEXUS Engine lanes (interactive vs swarm),
 *          node fit scoring, and memory-ceiling admission routing.
 *
 * Security: Allow-listed modes; parameters clamped; DOM text via LabPlayer APIs (CWE-20, CWE-79).
 * Dependencies: ../core.js
 */
import { THREE, lerp, clamp, snap } from '../core.js';

const MODES = new Set(['balanced', 'interactive-burst', 'fit-reject']);

const NODES = [
  { id: 'gw', label: 'Go Gateway', x: -8.5, y: 0.4, c: 'violet' },
  { id: 'router', label: 'Fit-Score Router', x: -2.8, y: 0.4, c: 'cyan' },
  { id: 'lane_int', label: 'Interactive Lane', x: 3.2, y: 2.0, c: 'green' },
  { id: 'lane_swm', label: 'Swarm Bulk Lane', x: 3.2, y: -1.4, c: 'amber' },
  { id: 'node_hi', label: 'NEXUS Node A (16G)', x: 8.8, y: 2.0, c: 'accent' },
  { id: 'node_lo', label: 'NEXUS Node B (6G)', x: 8.8, y: -1.4, c: 'red' },
];

function simulate(rawParams, rawMode) {
  const mode = MODES.has(rawMode) ? rawMode : 'balanced';
  const modelGb = clamp(Number(rawParams.modelGb) || 8, 2, 32);
  const fitsA = modelGb <= 16;
  const fitsB = modelGb <= 6;

  const state = {
    mode,
    modelGb,
    fitsA,
    fitsB,
    step: 0,
    lane: mode === 'interactive-burst' ? 'interactive (QoS priority)' : 'balanced dual-lane',
    selected: fitsA ? 'NEXUS Node A' : '503 insufficient_vram (fail closed)',
    log: [],
  };
  const steps = [];
  const initial = snap(state);
  const push = (title, text, dur = 1.9) => steps.push({ title, text, dur, snap: snap(state) });

  state.step = 1;
  state.log.push({ text: `Model request: ${modelGb} GiB (${mode})`, cls: 'hot' });
  push('1. Gateway classifies workload lane', 'Requests arrive with lane hints (interactive chat vs swarm bulk indexing) and strict model memory requirements.');

  state.step = 2;
  state.log.push({ text: `Fit-score check: NodeA=${fitsA ? 'FIT' : 'TOO_BIG'}, NodeB=${fitsB ? 'FIT' : 'TOO_BIG'}`, cls: fitsA ? 'good' : 'bad' });
  push('2. Fit-score admission checks real device RAM/VRAM', 'Nodes report immutable per-device RAM/VRAM ceilings; aggregate node memory is never pooled as one virtual GPU.');

  state.step = 3;
  state.log.push({ text: `Route decision -> ${state.selected}`, cls: fitsA ? 'good' : 'bad' });
  push('3. Ed25519 signed lease dispatched to selected NEXUS node', fitsA
    ? `Selected ${state.selected} over ${state.lane}; zero oversubscription or silent CPU OOM.`
    : 'No eligible peer satisfies fit requirements; gateway fails closed with HTTP 503.');

  return { initial, steps };
}

function build(ctx) {
  const grp = new THREE.Group();
  ctx.root.add(grp);
  const boxes = NODES.map((n) => {
    const b = ctx.box(2.6, 1.4, 1.3, n.c, { opacity: 0.45 });
    b.position.set(n.x, n.y, 0);
    grp.add(b);
    ctx.label(n.id).set(n.label, '', 'plain').at(n.x, n.y + 1.2, 0).show();
    return { ...n, b };
  });
  grp.add(ctx.line([[-7.2, 0.4, 0], [-4.1, 0.4, 0], [1.9, 2.0, 0], [7.5, 2.0, 0]], 'muted', 0.8));
  grp.add(ctx.line([[-4.1, 0.4, 0], [1.9, -1.4, 0], [7.5, -1.4, 0]], 'muted', 0.6));
  const tok = ctx.sphere(0.42, 'cyan', { emissive: 0.45 });
  tok.position.set(-8.5, 0.4, 0.9);
  grp.add(tok);
  return { boxes, tok };
}

function draw(view, from, to, k, ctx) {
  view.boxes.forEach((n, i) => {
    const hot = (to.step === 1 && i <= 1) || (to.step === 2 && i >= 2 && i <= 3) || (to.step >= 3 && i >= 4);
    const bad = !to.fitsB && n.id === 'node_lo' && to.step >= 2;
    ctx.paint(n.b, bad ? 'red' : n.c, { opacity: hot ? 0.92 : 0.35, emissive: hot ? 0.28 : 0 });
  });
  const xs = [-8.5, -2.8, 3.2, to.fitsA ? 8.8 : -2.8];
  const ys = [0.4, 0.4, to.mode === 'fit-reject' ? -1.4 : 2.0, to.fitsA ? 2.0 : 0.4];
  const idx = Math.min(to.step, 3);
  const prev = Math.min(from.step, 3);
  view.tok.position.set(lerp(xs[prev], xs[idx], k), lerp(ys[prev], ys[idx], k), 0.9);
  ctx.paint(view.tok, to.fitsA ? 'green' : 'red', { opacity: 0.95, emissive: 0.5 });
}

function panel(to) {
  return [
    { kv: [['Mode', to.mode, 'hot'], ['Requested footprint', `${to.modelGb} GiB`], ['Lane', to.lane], ['Selected target', to.selected, to.fitsA ? 'good' : 'bad']] },
    { title: 'Admission Rule', formula: 'eligible(node, model) <=> free_device_mib >= model_mib + kv_reserve_mib\nInteractive lane pre-empts swarm bulk background leases' },
    { title: 'Router Log', log: to.log },
  ];
}

export default {
  title: 'NEXUS Engine Lanes & Fit Routing',
  camera: { pos: [0, 1.5, 22], target: [0, 0.3, 0], fov: 42 },
  legend: [['violet', 'gateway'], ['cyan', 'fit router'], ['green', 'interactive lane'], ['amber', 'bulk swarm lane'], ['accent', 'eligible node'], ['red', 'rejected / fail-closed']],
  modes: { label: 'Traffic profile', value: 'balanced', options: [{ id: 'balanced', label: 'Balanced dual lanes' }, { id: 'interactive-burst', label: 'Interactive burst QoS' }, { id: 'fit-reject', label: 'Oversized model (fail closed)' }] },
  params: [{ id: 'modelGb', label: 'Model footprint', min: 2, max: 32, step: 2, value: 8, unit: 'GiB' }],
  simulate,
  build,
  draw,
  panel,
};
