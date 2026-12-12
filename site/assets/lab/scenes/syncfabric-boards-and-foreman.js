/**
 * File: site/assets/lab/scenes/syncfabric-boards-and-foreman.js
 * Purpose: Structural Visual Lab scene for SyncFabric distributed task boards,
 *          foreman lease claims, and conflict-free convergence across peers.
 *
 * Security: Allow-listed modes; clamped params; DOM text via LabPlayer APIs (CWE-20, CWE-79).
 * Dependencies: ../core.js
 */
import { THREE, lerp, clamp, snap } from '../core.js';

const MODES = new Set(['converge', 'lease-expiry', 'split-merge']);

function simulate(rawParams, rawMode) {
  const mode = MODES.has(rawMode) ? rawMode : 'converge';
  const peers = clamp(Math.round(Number(rawParams.peers) || 3), 2, 5);
  const state = {
    mode,
    peers,
    stage: 0,
    epoch: 12,
    foreman: 'Node-1',
    leasesHeld: 1,
    converged: false,
    log: [],
  };
  const steps = [];
  const initial = snap(state);
  const push = (title, text, dur = 1.9) => steps.push({ title, text, dur, snap: snap(state) });

  state.stage = 1;
  state.log.push({ text: `Foreman ${state.foreman} opened board epoch ${state.epoch}`, cls: 'hot' });
  push('1. Foreman proposes task board epoch', `SyncFabric assigns single-writer task lease tokens over ${peers} participating peers with Lamport clock epoch ${state.epoch}.`);

  state.stage = 2;
  if (mode === 'lease-expiry') {
    state.epoch += 1;
    state.foreman = 'Node-2 (promoted)';
    state.log.push({ text: 'Lease TTL expired -> fenced Node-1, promoted Node-2', cls: 'warn' });
    push('2. Stale lease expires and foreman fences cleanly', 'Stale appends carrying epoch 12 are rejected fail-closed once epoch 13 is anchored.');
  } else {
    state.epoch += 1;
    state.log.push({ text: `Quorum signed delta replicated across ${peers} boards`, cls: 'good' });
    push('2. Signed delta replicated across peer boards', `Each worker checks parent hash + Ed25519 signature before committing task state transitions.`);
  }

  state.stage = 3;
  state.converged = true;
  state.log.push({ text: `All ${peers} SyncFabric boards share root #e${state.epoch}a9`, cls: 'good' });
  push('3. Converged SyncFabric state graph', 'Every worker board holds an identical append-only task ledger root.');

  return { initial, steps };
}

function build(ctx) {
  const grp = new THREE.Group();
  ctx.root.add(grp);
  const fm = ctx.box(2.6, 1.8, 1.5, 'violet', { opacity: 0.65 });
  fm.position.set(-5.8, 0.4, 0);
  grp.add(fm);
  ctx.label('fm').set('SyncFabric Foreman', 'Epoch & Lease Authority', 'plain').at(-5.8, 1.9, 0).show();
  const peers = [0, 1, 2].map((i) => {
    const y = (1 - i) * 2.3;
    const b = ctx.box(2.3, 1.4, 1.3, 'cyan', { opacity: 0.4 });
    b.position.set(4.8, y, 0);
    grp.add(b);
    grp.add(ctx.line([[-4.5, 0.4, 0], [3.6, y, 0]], 'muted', 0.7));
    ctx.label(`p${i}`).set(`Peer Board ${i + 1}`, '', 'plain').at(4.8, y + 1.15, 0).show();
    return b;
  });
  return { fm, peers };
}

function draw(view, _from, to, k, ctx) {
  ctx.paint(view.fm, to.mode === 'lease-expiry' && to.stage === 2 ? 'amber' : 'violet', { opacity: 0.9, emissive: to.stage === 1 ? 0.3 : 0.1 });
  view.peers.forEach((b, i) => {
    const ok = to.converged || to.stage >= 2;
    ctx.paint(b, ok ? 'green' : 'cyan', { opacity: ok ? lerp(0.5, 0.9, k) : 0.35, emissive: ok ? 0.2 : 0 });
  });
}

function panel(to) {
  return [
    { kv: [['Foreman', to.foreman, 'hot'], ['Epoch', `${to.epoch}`], ['Peers', `${to.peers}`], ['Converged', to.converged ? 'YES' : 'IN PROGRESS', to.converged ? 'good' : 'warn']] },
    { title: 'Lease Safety', formula: 'accept(op) iff op.epoch == cur_epoch && verify(sig, op)' },
    { title: 'SyncFabric Trace', log: to.log },
  ];
}

export default {
  title: 'SyncFabric Boards & Foreman State',
  camera: { pos: [0, 1.0, 19], target: [0, 0.2, 0], fov: 42 },
  legend: [['violet', 'foreman authority'], ['cyan', 'syncing peer'], ['amber', 'lease fenced'], ['green', 'converged root']],
  modes: { label: 'Cluster event', value: 'converge', options: [{ id: 'converge', label: 'Nominal delta converge' }, { id: 'lease-expiry', label: 'Stale foreman lease fence' }, { id: 'split-merge', label: 'Partition rejoin & merge' }] },
  params: [{ id: 'peers', label: 'Peer boards', min: 2, max: 5, step: 1, value: 3, unit: 'nodes' }],
  simulate,
  build,
  draw,
  panel,
};
