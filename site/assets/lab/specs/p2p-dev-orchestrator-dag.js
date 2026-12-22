/**
 * File: site/assets/lab/specs/p2p-dev-orchestrator-dag.js
 * Purpose: Visual Lab spec for the places a Dev-Orchestrator gives to helper nodes. A Dev-Orchestrator is a gateway
 *          that lets computers join without the owner's token, but only into a fixed number of places. It follows
 *          `placeLocked`, `standbyRoomLocked`, `slotAdmit` and `measureClass` in
 *          P2P-AI-Gateways/Go/internal/gateway/orchestrator_slots.go.
 * Inputs:  slider values (nodes that ask, model size, memory each node reports) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no other files.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79); no loops
 *           (CWE-400).
 * Source of every constant: `orchModelPools` in P2P-AI-Gateways/Go/internal/gateway/orchestrator.go sets the places
 *          (big 10 and 5, medium 20 and 10, small 40 and 20 for Nexus and Ollama). `orchClassOf` in
 *          orchestrator_slots.go sets the class limits 600 and 30 billion parameters, and `orchMemGBPerB` = 0.5 GB
 *          for each billion parameters. The check question must be answered within `orchCheckTimeout` = 120 s, and
 *          `slotAdmit` tells a refused node to ask again after 300 s.
 */

/** orchestrator.go `orchModelPools`: places for each class and engine. */
const POOLS = {
  nexus: { big: 10, medium: 20, small: 40 },
  ollama: { big: 5, medium: 10, small: 20 },
};
/** orchestrator_slots.go `orchClassOf`: class limits in billions of parameters. */
const BIG_FROM = 600;
const MEDIUM_FROM = 30;
/** orchestrator_slots.go `orchMemGBPerB`: least memory in GB for one billion parameters on an Ollama node. */
const GB_PER_B = 0.5;
/** orchestrator_slots.go `orchCheckTimeout` in seconds, and the retry time `slotAdmit` sends with a refusal. */
const CHECK_S = 120;
const RETRY_S = 300;

/**
 * `orchClassOf`: the class of a model.
 * @param {number} b Size in billions of parameters.
 * @returns {'big'|'medium'|'small'} The class.
 */
function classOf(b) {
  if (b >= BIG_FROM) return 'big';
  return b >= MEDIUM_FROM ? 'medium' : 'small';
}

export default {
  id: 'p2p-dev-orchestrator-dag',
  title: 'Places for helper nodes on a Dev-Orchestrator',
  summary: 'A Dev-Orchestrator is a gateway that lets computers join without the owner\'s token. It has a fixed number of places for each model size. A node gets a free place, or waits on a standby list, or is refused. Its model is measured before the place is used.',
  status: 'experimental',
  statusNote: 'Experimental and off by default. GATEWAY_ROLE=dev-orchestrator switches it on. The GATEWAY_ORCH_SLOTS_ settings can lower the number of places but never raise it.',
  sources: [
    { path: 'P2P-AI-Gateways/Go/internal/gateway/orchestrator_slots.go', symbols: ['orchClassOf', 'takePlacesLocked', 'placeLocked', 'standbyRoomLocked', 'slotAdmit', 'measureClass', 'orchMemGBPerB', 'orchCheckTimeout'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/orchestrator.go', symbols: ['orchModelPools', 'slotCap', 'roleDevOrchestrator'] },
    { path: 'docs/features/dev-orchestrator.md', symbols: ['EXPERIMENTAL', 'GATEWAY_ROLE'] },
  ],
  formula: 'class: big ≥ 600, medium ≥ 30, else small (billion parameters);  placed = min(nodes, places);  standby = min(rest, places);  Ollama node blocked if memory < size × 0.5 GB',
  archetype: 'tiers',
  nodes: ['Nodes that ask', 'Places in the pool', 'Standby list', 'Size check'],
  controls: [
    { id: 'nodes', label: 'Nodes that ask to join', min: 1, max: 100, step: 1, value: 30, unit: 'nodes' },
    { id: 'size', label: 'Size of their model', min: 1, max: 1000, step: 1, value: 7, unit: 'billion' },
    { id: 'memory', label: 'Memory each node reports', min: 1, max: 1024, step: 1, value: 16, unit: 'GB' },
  ],
  modes: [
    { id: 'ollama', label: 'Nodes that run Ollama' },
    { id: 'nexus', label: 'Nodes with a Nexus engine' },
  ],

  /**
   * @param {{nodes:number, size:number, memory:number}} p Clean slider values. All nodes are alike, they state
   *        their model size truthfully, they bring no sandbox (a node with one can also get a tools place, which
   *        this lab leaves out), they answer the check question in time and nobody leaves.
   * @param {string} mode 'ollama' or 'nexus': which pool the nodes belong to.
   */
  model(p, mode) {
    const ollama = mode !== 'nexus';
    const cls = classOf(p.size);
    const cap = POOLS[ollama ? 'ollama' : 'nexus'][cls];
    const firstPlaced = Math.min(p.nodes, cap);
    const firstStandby = Math.min(p.nodes - firstPlaced, cap);
    const refused = p.nodes - firstPlaced - firstStandby;
    const need = p.size * GB_PER_B;
    // measureClass: an Ollama node must hold the whole model. Nexus nodes may split a model, so they are not held
    // to this rule. A blocked node's place goes to the next node on standby, which is blocked for the same reason.
    const blocked = ollama && p.memory < need;
    const placed = blocked ? 0 : firstPlaced;
    const standby = blocked ? 0 : firstStandby;
    const poolName = `${cls}, ${ollama ? 'Ollama' : 'Nexus'}`;

    return {
      metric: { label: 'Nodes with a checked place', value: placed, unit: 'nodes', limit: cap },
      steps: [
        {
          title: 'The model size picks the pool',
          text: `Each node says it serves a model with ${p.size} billion parameters. Parameters are the numbers a model has learned. Big starts at ${BIG_FROM} billion and medium at ${MEDIUM_FROM} billion, so this is the ${cls} class. In this lab the nodes bring only a model.`,
          node: 0,
          state: 'ok',
          kv: [['Nodes that ask', p.nodes], ['Pool', poolName], ['Places in this pool', cap]],
        },
        {
          title: p.nodes <= cap ? 'Every node finds a free place' : 'The pool fills up',
          text: p.nodes <= cap
            ? `The pool has ${cap} places and ${p.nodes} ${p.nodes === 1 ? 'node asks' : 'nodes ask'}, so each one gets a place.`
            : `The pool has ${cap} places. The first ${cap} nodes get them. ${p.nodes - cap === 1 ? 'One more node has' : `The other ${p.nodes - cap} have`} to wait or ${p.nodes - cap === 1 ? 'is' : 'are'} refused.`,
          node: 1,
          state: p.nodes <= cap ? 'ok' : 'warn',
          kv: [['Places given', firstPlaced], ['Places left', cap - firstPlaced]],
          meter: {
            title: 'Nodes that ask',
            total: p.nodes,
            parts: [
              { value: firstPlaced, cls: 'ok' },
              { value: firstStandby, cls: 'warn' },
              { value: refused, cls: 'over' },
            ],
            left: `Placed ${firstPlaced}, standby ${firstStandby}`,
            right: `Refused ${refused}`,
          },
        },
        {
          title: refused > 0 ? 'The standby list is full too' : (firstStandby > 0 ? 'Some nodes wait on standby' : 'Nobody has to wait'),
          text: refused > 0
            ? `The standby list is as long as the pool, so ${firstStandby} nodes wait there. ${refused === 1 ? 'One more is' : `The other ${refused} are`} refused with "no free slot" and told to ask again after ${RETRY_S} seconds.`
            : (firstStandby > 0
              ? `${firstStandby} ${firstStandby === 1 ? 'node waits' : 'nodes wait'} on the standby list. When a place becomes free, the node that has waited longest gets it.`
              : 'The standby list stays empty. It would take as many nodes as the pool has places.'),
          node: 2,
          state: refused > 0 ? 'bad' : (firstStandby > 0 ? 'warn' : 'ok'),
          kv: [['On standby', firstStandby], ['Room on the list', cap], ['Refused', refused, refused > 0 ? 'bad' : 'good']],
        },
        {
          title: blocked ? 'The model cannot fit' : 'The model is measured',
          text: blocked
            ? `An Ollama node needs at least ${need} GB for this model and reports ${p.memory} GB. The gateway takes that as a false claim and blocks the node's key. The nodes on standby move up and are blocked for the same reason.`
            : (ollama
              ? `A node needs at least ${need} GB for this model and reports ${p.memory} GB, graphics memory and RAM together. It must also answer a short question within ${CHECK_S} seconds. Only then does it get work.`
              : `Nexus nodes may split a model between them, so their memory is not compared with its size. Each node must still answer a short question within ${CHECK_S} seconds before it gets work.`),
          node: 3,
          state: blocked ? 'bad' : 'ok',
          kv: [
            ['Memory needed', ollama ? `${need} GB` : 'not checked'],
            ['Memory reported', `${p.memory} GB`, blocked ? 'bad' : 'good'],
            ['Checked places', placed, blocked ? 'bad' : 'good'],
            ['Still on standby', standby],
          ],
        },
      ],
    };
  },

  // Worked by hand from orchModelPools, orchClassOf, placeLocked, standbyRoomLocked and measureClass.
  // 1. 7 billion is small. Small Ollama has 20 places. 30 nodes: 20 placed, 10 on standby. Memory needed is
  //    7 × 0.5 = 3.5 GB and 16 GB is reported, so the check passes. 20.
  // 2. The same nodes with a Nexus engine: small Nexus has 40 places, so all 30 are placed.
  // 3. 70 billion is medium. Medium Ollama has 10 places: 10 placed, 10 on standby, 10 refused. 70 × 0.5 = 35 GB
  //    is more than 16 GB, so every node is blocked. 0.
  // 4. 70 billion with Nexus: 20 places, 10 on standby, no memory rule. 20.
  // 5. 600 billion is big. Big Ollama has 5 places: 5 placed, 5 on standby, 20 refused. 600 × 0.5 = 300 GB and
  //    512 GB is reported, so the check passes. 5.
  checks: [
    { params: { nodes: 30, size: 7, memory: 16 }, mode: 'ollama', metric: 20, states: ['ok', 'warn', 'warn', 'ok'] },
    { params: { nodes: 30, size: 7, memory: 16 }, mode: 'nexus', metric: 30, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { nodes: 30, size: 70, memory: 16 }, mode: 'ollama', metric: 0, states: ['ok', 'warn', 'bad', 'bad'] },
    { params: { nodes: 30, size: 70, memory: 16 }, mode: 'nexus', metric: 20, states: ['ok', 'warn', 'warn', 'ok'] },
    { params: { nodes: 30, size: 600, memory: 512 }, mode: 'ollama', metric: 5, states: ['ok', 'warn', 'bad', 'ok'] },
  ],
};
