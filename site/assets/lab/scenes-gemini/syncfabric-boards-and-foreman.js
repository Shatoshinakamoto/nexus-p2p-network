/**
 * File: site/assets/lab/scenes-gemini/syncfabric-boards-and-foreman.js
 * Purpose: Gemini 3D Packet & Math Simulation — SyncFabric Boards & Foreman Epoch Fencing.
 *
 * Security: Allow-listed modes; clamped params; fixed pools (CWE-20, CWE-400).
 * Dependencies: ../core.js
 */
import { THREE, lerp, clamp, snap } from '../core.js';

const MODES = new Set(['converge', 'lease-expiry', 'split-merge']);

function simulate(rawParams, rawMode) {
  const mode = MODES.has(rawMode) ? rawMode : 'converge';
  const peers = clamp(Math.round(Number(rawParams.peers) || 3), 2, 5);
  const state = { mode, peers, stage: 0, epoch: 12, staleDrops: 0, log: [] };
  const steps = [];
  const initial = snap(state);
  const push = (title, text, dur = 1.9) => steps.push({ title, text, dur, snap: snap(state) });

  state.stage = 1;
  state.log.push({ text: `Broadcast SyncDelta(epoch=${state.epoch}) to ${peers} boards`, cls: 'hot' });
  push('1. Foreman stamps monotonic epoch token', 'Fencing token increases strictly on every lease handoff to prevent split-brain writes.');

  state.stage = 2;
  if (mode === 'lease-expiry') {
    state.staleDrops = 1;
    state.epoch += 1;
    state.log.push({ text: `Dropped 1 stale write with epoch 12 < ${state.epoch}`, cls: 'bad' });
  } else {
    state.log.push({ text: `Verified ${peers}/${peers} state hash ACKs`, cls: 'good' });
  }
  push('2. Parallel verification across mesh', 'Any stale worker delta failing epoch equality or signature checks is dropped at ingress.');

  state.stage = 3;
  state.log.push({ text: `Merkle board state aligned at epoch ${state.epoch}`, cls: 'good' });
  push('3. Converged board ring ready for next task', 'Zero unverified mutations enter the SyncFabric ledger.');

  return { initial, steps };
}

function build(ctx) {
  const grp = new THREE.Group();
  ctx.root.add(grp);
  const ring = [];
  for (let i = 0; i < 4; i++) {
    const a = (i * Math.PI) / 2;
    const x = Math.cos(a) * 5.2;
    const y = Math.sin(a) * 3.0;
    const m = ctx.box(2.0, 1.3, 1.3, i === 0 ? 'violet' : 'cyan', { opacity: 0.45 });
    m.position.set(x, y, 0);
    grp.add(m);
    ctx.label(`n${i}`).set(i === 0 ? 'Foreman Host' : `Worker Board ${i}`, '', 'plain').at(x, y + 1.1, 0).show();
    ring.push(m);
  }
  const hub = ctx.sphere(0.75, 'accent', { opacity: 0.8, emissive: 0.35 });
  grp.add(hub);
  return { ring, hub };
}

function draw(view, from, to, k, ctx) {
  const s = lerp(0.85, 1.25, to.stage / 3);
  view.hub.scale.setScalar(s);
  ctx.paint(view.hub, to.staleDrops > 0 && to.stage === 2 ? 'amber' : 'green', { opacity: 0.9, emissive: 0.4 });
  view.ring.forEach((m, i) => {
    const active = to.stage >= 2;
    ctx.paint(m, i === 0 ? 'violet' : active ? 'green' : 'cyan', { opacity: lerp(0.45, 0.92, k), emissive: active ? 0.25 : 0 });
  });
}

function panel(to) {
  return [
    { kv: [['Active epoch', `${to.epoch}`, 'hot'], ['Peer count', `${to.peers}`], ['Fenced stale writes', `${to.staleDrops}`, to.staleDrops ? 'warn' : 'good']] },
    { title: 'Convergence Invariant', formula: 'StateRoot_i == StateRoot_j for all honest peers after delta flush' },
    { title: 'Event Stream', log: to.log },
  ];
}

export default {
  title: '3D SyncFabric Epoch & Fencing Simulation',
  camera: { pos: [0, 0.8, 19], target: [0, 0, 0], fov: 42 },
  legend: [['violet', 'foreman'], ['cyan', 'syncing'], ['amber', 'stale fence'], ['green', 'aligned']],
  modes: { label: 'Fault mode', value: 'converge', options: [{ id: 'converge', label: 'Normal sync' }, { id: 'lease-expiry', label: 'Fenced stale write' }, { id: 'split-merge', label: 'Partition rejoin' }] },
  params: [{ id: 'peers', label: 'Workers', min: 2, max: 5, step: 1, value: 3, unit: 'boards' }],
  simulate,
  build,
  draw,
  panel,
};
