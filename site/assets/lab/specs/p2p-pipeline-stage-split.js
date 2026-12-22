/**
 * File: site/assets/lab/specs/p2p-pipeline-stage-split.js
 * Purpose: Visual Lab spec for splitting one model by layers across machines. It follows `parseNxmSlices`,
 *          `pickNxmStages` and `adminAutoPlan` in P2P-AI-Gateways/Go/internal/gateway/nxm_plans.go, and the
 *          layer check of `StageServer::serve_session` in P2P-AI-Distributed/CPP/runtime/src/stage_protocol.cpp.
 * Inputs:  slider values (where node A stops, where node B starts, layers in the model) cleaned by
 *          ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: whole-number arithmetic on bounded values (CWE-20 handled by the caller); text only (CWE-79). Each
 *           node is used at most once, so the search loop ends after at most 3 turns (CWE-400, CWE-835).
 * Source of every constant: `planMinStages` = 2 in P2P-AI-Gateways/Go/internal/gateway/plan_sign.go. The upper
 *          limits there (`planMaxStages` = 64 stages, `planMaxLayers` = 4096 layers) cannot be reached with
 *          three nodes and 128 layers. The third node's slice, the middle half of the model, and all slider
 *          positions are examples.
 */

/** planMinStages: a split plan has at least a first and a last part. */
const MIN_STAGES = 2;
/** serve_session and StageHead::check_config: the C++ programs take plans of exactly two parts. */
const CPP_STAGES = 2;

/**
 * `pickNxmStages`: covers the layers from 0 up. At each layer it takes the unused slice that starts at or
 * before this layer and reaches furthest. On a tie the earlier node in the list wins (the list is sorted by id).
 * @param {{name:string, begin:number, end:number}[]} slices Valid claims, sorted by name. `end` is not included.
 * @param {number} layers Layers in the model.
 * @returns {{stages:{name:string, from:number, to:number, exact:boolean}[], covered:number}}
 *          `covered` is the layer the search reached. `exact` says the part equals the node's whole slice.
 */
function pick(slices, layers) {
  const used = new Set();
  const stages = [];
  let pos = 0;
  while (pos < layers) {
    let best = null;
    for (const s of slices) {
      if (used.has(s.name) || s.begin > pos || s.end <= pos) continue;
      if (best === null || s.end > best.end) best = s;
    }
    if (best === null) break; // a gap: the code returns no plan
    used.add(best.name);
    stages.push({ name: best.name, from: pos, to: best.end, exact: best.begin === pos });
    pos = best.end;
  }
  return { stages, covered: pos };
}

/** Layers are counted from 0 and the end is not included, so [0, 32) is written "0 to 31". */
const range = (from, to) => (to - from === 1 ? `layer ${from}` : `layers ${from} to ${to - 1}`);

export default {
  id: 'p2p-pipeline-stage-split',
  title: 'Splitting the layers of one model across machines',
  summary: 'A large model is a stack of layers. Each node tells the gateway which layers it can run. The gateway picks as few nodes as it can so that every layer is covered, then signs a plan. If a layer is missing, or one node can run them all, it refuses to make a plan.',
  status: 'opt-in',
  statusNote: 'Off by default. The gateway needs GATEWAY_NXM_PLANS=on and GATEWAY_PLAN_KEY_FILE, and each node lists its layers in nxm_slices. An admin then calls POST /v1/admin/plans/auto.',
  sources: [
    { path: 'P2P-AI-Gateways/Go/internal/gateway/nxm_plans.go', symbols: ['pickNxmStages', 'parseNxmSlices', 'adminAutoPlan', 'slices_gap', 'single_node', 'no_slices', 'nxmPlansOn'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/plan_sign.go', symbols: ['planMinStages', 'planMaxStages', 'planMaxLayers'] },
    { path: 'P2P-AI-Nodes/Go/internal/node/nxm_slices.go', symbols: ['NxmSlice', 'checkNxmSlices'] },
    { path: 'P2P-AI-Distributed/CPP/runtime/src/stage_protocol.cpp', symbols: ['StageServer', 'serve_session', 'StageHead', 'NotAssigned'] },
  ],
  formula: 'at layer p: take the unused slice with start ≤ p that ends furthest; its part is p to its end; repeat.  Refuse on a gap or with fewer than 2 parts',
  archetype: 'pipeline',
  nodes: ['Layers on each node', 'Gateway picks nodes', 'Signed plan', 'C++ stage programs'],
  controls: [
    { id: 'aEnd', label: 'Layers node A can run', min: 1, max: 128, step: 1, value: 32, unit: 'from layer 0' },
    { id: 'bStart', label: 'First layer node B can run', min: 0, max: 127, step: 1, value: 32, unit: 'layer' },
    { id: 'layers', label: 'Layers in the model', min: 8, max: 128, step: 4, value: 64, unit: 'layers' },
  ],
  modes: [
    { id: 'two', label: 'Two nodes' },
    { id: 'three', label: 'A third node in the middle' },
  ],

  /**
   * @param {{aEnd:number, bStart:number, layers:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'two' (nodes A and B) or 'three' (node C also holds the middle half of the model).
   */
  model(p, mode) {
    const L = p.layers;
    const claims = [
      { name: 'Node A', begin: 0, end: p.aEnd },
      { name: 'Node B', begin: p.bStart, end: L },
    ];
    // The layer slider moves in steps of 4, so a quarter of it is a whole number.
    if (mode === 'three') claims.push({ name: 'Node C', begin: L / 4, end: (3 * L) / 4 });
    // parseNxmSlices skips a claim whose start is not below its end, or whose end is past the last layer.
    const valid = (s) => s.begin < s.end && s.end <= L;
    const usable = claims.filter(valid);
    const r = pick(usable, L);
    const full = r.covered === L;

    // adminAutoPlan: the answer, in the order of the code.
    let refusal = '';
    if (usable.length === 0) refusal = 'no_slices';
    else if (!full) refusal = 'slices_gap';
    else if (r.stages.length < MIN_STAGES) refusal = 'single_node';
    const signed = refusal === '';
    // serve_session: exactly two parts, and each program must have loaded exactly the layers of its part.
    const fits = signed && r.stages.length === CPP_STAGES && r.stages.every((s) => s.exact);

    const planText = {
      '': `Every layer is covered by ${r.stages.length} nodes. The gateway signs the plan with its own key. A machine that gets the plan can check that it came from this gateway.`,
      no_slices: 'No node has a usable claim for this model. The gateway answers no_slices and signs nothing.',
      slices_gap: `No unused node can run layer ${r.covered}. The gateway answers slices_gap and signs nothing. A plan with a missing layer could never run.`,
      single_node: 'One node can run the whole model. The gateway answers single_node. It is simpler to run the model there than to split it.',
    }[refusal];
    let workerText = 'There is no plan, so there is nothing to run.';
    if (fits) workerText = 'The C++ programs p2p_stage_head and p2p_stage_worker take a plan of exactly two parts. Each one also checks that it loaded exactly the layers of its part. Both checks pass here.';
    else if (signed && r.stages.length !== CPP_STAGES) workerText = `The plan has ${r.stages.length} parts. The C++ programs p2p_stage_head and p2p_stage_worker take exactly ${CPP_STAGES}, so they refuse this plan.`;
    else if (signed) workerText = 'One node would run only a part of the layers it listed. A C++ worker that has loaded all of them refuses the plan, because its loaded layers must be exactly the layers in the plan.';

    return {
      metric: { label: 'Layers covered', value: r.covered, unit: 'layers', limit: L },
      steps: [
        {
          title: 'Each node lists its layers',
          text: usable.length === claims.length
            ? 'The owner of a node writes down which layers it can run. The gateway takes this as a claim. It only decides who is named in the plan.'
            : 'The gateway skips a claim that is empty or goes past the last layer of the model. The other claims are still used. The Go node itself refuses to start with such a setting.',
          node: 0,
          state: usable.length === claims.length ? 'ok' : 'warn',
          table: {
            title: 'Claims',
            head: ['Node', 'Claim', 'Used'],
            rows: claims.map((s) => ({
              cells: [s.name, s.begin < s.end ? range(s.begin, s.end) : 'empty', valid(s) ? 'yes' : 'skipped'],
              cls: valid(s) ? 'good' : 'warn',
            })),
          },
        },
        {
          title: 'The gateway picks the longest reach',
          text: `It starts at layer 0 and takes the node that can go furthest from there. Then it does the same from the next open layer. Each node is used once. It reached ${r.covered} of ${L} layers.`,
          node: 1,
          state: full ? 'ok' : 'bad',
          table: r.stages.length > 0
            ? { title: 'Parts picked', head: ['Part', 'Node', 'Runs'], rows: r.stages.map((s, i) => ({ cells: [`${i + 1}`, s.name, range(s.from, s.to)], cls: 'good' })) }
            : { title: 'Parts picked', head: ['Part', 'Node', 'Runs'], rows: [{ cells: ['none', 'none', 'none'], cls: 'bad' }] },
          meter: {
            title: 'Layers covered',
            total: L,
            parts: [
              { value: r.covered, cls: full ? 'ok' : 'used' },
              { value: L - r.covered, cls: 'over' },
            ],
            left: `Covered ${r.covered}`,
            right: `Missing ${L - r.covered}`,
          },
        },
        {
          title: signed ? 'It signs the plan' : 'It refuses to make a plan',
          text: planText,
          node: 2,
          state: signed ? 'ok' : 'bad',
          kv: [['Answer', signed ? 'signed plan' : refusal, signed ? 'good' : 'bad'], ['Parts', `${r.stages.length}, at least ${MIN_STAGES} needed`]],
        },
        {
          title: 'The C++ programs check the plan',
          text: workerText,
          node: 3,
          state: fits ? 'ok' : 'bad',
          kv: [['Accepted by the C++ programs', signed ? (fits ? 'yes' : 'no') : 'no plan to check', fits ? 'good' : 'bad']],
        },
      ],
    };
  },

  // Worked by hand from pickNxmStages and adminAutoPlan. Layers are counted from 0.
  // 1. Two nodes, 64 layers, A runs 0 to 45, B from 46: A reaches 46, B reaches 64. Two parts, both whole slices.
  // 2. A runs 0 to 39, B from 46: A reaches 40 and nobody can run layer 40. slices_gap with 40 covered.
  // 3. A runs 0 to 63: A alone reaches 64. One part is below 2, so single_node, with 64 covered.
  // 4. A runs 0 to 39, B from 30: B's part is 40 to 63 but its slice is 30 to 63. Signed, but a C++ worker that
  //    loaded 30 to 63 refuses it.
  // 5. Three nodes, A runs 0 to 19, B from 44, C has 16 to 47: A reaches 20, C reaches 48, B reaches 64. Three
  //    parts: signed, but the C++ programs take two.
  // 6. A claims 100 layers of a 64 layer model, B from 46: A's claim is skipped, nobody starts at 0, 0 covered.
  checks: [
    { params: { aEnd: 46, bStart: 46, layers: 64 }, mode: 'two', metric: 64, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { aEnd: 40, bStart: 46, layers: 64 }, mode: 'two', metric: 40, states: ['ok', 'bad', 'bad', 'bad'] },
    { params: { aEnd: 64, bStart: 46, layers: 64 }, mode: 'two', metric: 64, states: ['ok', 'ok', 'bad', 'bad'] },
    { params: { aEnd: 40, bStart: 30, layers: 64 }, mode: 'two', metric: 64, states: ['ok', 'ok', 'ok', 'bad'] },
    { params: { aEnd: 20, bStart: 44, layers: 64 }, mode: 'three', metric: 64, states: ['ok', 'ok', 'ok', 'bad'] },
    { params: { aEnd: 100, bStart: 46, layers: 64 }, mode: 'two', metric: 0, states: ['warn', 'bad', 'bad', 'bad'] },
  ],
};
