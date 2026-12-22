/**
 * File: site/assets/lab/specs/p2p-speculative-peer-draft.js
 * Purpose: Visual Lab spec for sorting nodes by two hints from their owners: "this node can draft" and "this
 *          node runs with capped power". It follows `phaseOrder` in
 *          P2P-AI-Gateways/Go/internal/gateway/phase_routing.go and `reorderInTiers` in engine_routing.go.
 * Inputs:  slider values (planned place of the drafting node, prompt length) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: whole-number arithmetic and one sort of five fixed names (CWE-400); text only (CWE-79).
 * Source of every constant: phase_routing.go sets `phaseShortPrompt` = 2048 and `phaseLongPrompt` = 8192 tokens
 *          and ranks a node with draft x 3 + eco. The list of five nodes is an example. All five are in the same
 *          tier, because the code never moves a node to another tier.
 */

/** phaseShortPrompt: below this many tokens, writing the answer is most of the work. */
const SHORT_PROMPT = 2048;
/** phaseLongPrompt: from this many tokens, reading the prompt is most of the work. */
const LONG_PROMPT = 8192;

/** The drafting node. Its hint is one of the `draftless_spec` names the gateway knows. */
const DRAFTER = { name: 'Drafting node', hint: 'ngram', eco: false, at: 5 };
/** The other four nodes, in the order the gateway planned them. `at` is the node's index in the drawing. */
const OTHERS = [
  { name: 'Plain node 1', hint: '', eco: false, at: 1 },
  { name: 'Low-power node', hint: '', eco: true, at: 2 },
  { name: 'Plain node 2', hint: '', eco: false, at: 3 },
  { name: 'Tool-call node', hint: 'grammar_jump', eco: false, at: 4 },
];

/**
 * The rank function inside `phaseOrder`. A lower rank goes first.
 * @param {{hint:string, eco:boolean}} node One node.
 * @param {{prompt:number, copyHeavy:boolean, tools:boolean}} need What the request wants, as in `phaseNeed`.
 * @returns {number} 0 to 5.
 */
function rank(node, need) {
  const draft = (need.copyHeavy && node.hint === 'ngram') || (need.tools && node.hint === 'grammar_jump') ? 0 : 1;
  let eco = 1;
  if (node.eco && need.prompt < SHORT_PROMPT) eco = 0;
  else if (node.eco && need.prompt >= LONG_PROMPT) eco = 2;
  return draft * 3 + eco;
}

export default {
  id: 'p2p-speculative-peer-draft',
  title: 'Which node goes first: drafting and low-power hints',
  summary: 'Some nodes can draft. They guess the next words from text they already have, and check the guess themselves. Other nodes run with capped power. Owners declare this, and the gateway uses it to sort nodes of the same tier. One node never drafts for another.',
  status: 'opt-in',
  statusNote: 'Off by default. GATEWAY_PHASE_ROUTING=on on the gateway turns it on. The owner of a Go node declares the hints with draftless_spec and power_mode in the node config.',
  sources: [
    { path: 'P2P-AI-Gateways/Go/internal/gateway/phase_routing.go', symbols: ['phaseOrder', 'phaseNeed', 'hasDraft', 'phaseHintsOf', 'phaseRoute', 'phaseRouteRun', 'phaseShortPrompt', 'phaseLongPrompt'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/engine_routing.go', symbols: ['reorderInTiers'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/run_affinity.go', symbols: ['stickToRunNode', 'RunAffinity'] },
    { path: 'P2P-AI-Nodes/Go/internal/node/phase_hints.go', symbols: ['draftlessModes', 'validatePhaseHints', 'phaseHintsWire'] },
  ],
  formula: 'rank = 3 × draft + power, lowest first.  draft = 0 if the hint fits the request, else 1.  power = 1; a low-power node gets 0 below 2,048 tokens and 2 from 8,192',
  archetype: 'mesh',
  nodes: ['Gateway', 'Plain node 1', 'Low-power node', 'Plain node 2', 'Tool-call node', 'Drafting node'],
  controls: [
    { id: 'place', label: 'Planned place of drafter', min: 1, max: 5, step: 1, value: 4, unit: 'of 5' },
    { id: 'prompt', label: 'Prompt length', min: 256, max: 12288, step: 256, value: 1024, unit: 'tokens' },
  ],
  modes: [
    { id: 'copy', label: 'Agent just read a file' },
    { id: 'tools', label: 'Request offers tools' },
    { id: 'plain', label: 'Plain question' },
  ],

  /**
   * @param {{place:number, prompt:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'copy' (an agent step right after read_file, which also offers tools), 'tools' or 'plain'.
   */
  model(p, mode) {
    const need = { prompt: p.prompt, copyHeavy: mode === 'copy', tools: mode !== 'plain' };
    const planned = OTHERS.slice();
    planned.splice(p.place - 1, 0, DRAFTER);
    // reorderInTiers: a stable sort by rank, so nodes with the same rank keep their planned order.
    const sorted = planned
      .map((node, i) => ({ node, i, r: rank(node, need) }))
      .sort((a, b) => a.r - b.r || a.i - b.i);
    const place = sorted.findIndex((s) => s.node === DRAFTER) + 1;
    const first = sorted[0].node;
    const short = p.prompt < SHORT_PROMPT;
    const long = p.prompt >= LONG_PROMPT;

    const hintText = {
      copy: 'After reading a file, an agent often repeats parts of it. A drafting node can guess those parts, so it moves up. The step also offers tools, so the tool-call node moves up as well.',
      tools: 'The request offers tools. Much of a tool call has a fixed form, and the tool-call node can fill that in by itself. It moves up. The drafting node does not.',
      plain: 'The request offers no tools and does not follow a file read. Neither hint fits, so no node moves up in this step.',
    }[mode];
    let powerText = `The prompt has at least ${SHORT_PROMPT.toLocaleString('en-US')} but fewer than ${LONG_PROMPT.toLocaleString('en-US')} tokens. The low-power node is treated like any other.`;
    if (short) powerText = 'The prompt is short, so most of the work is writing the answer. Capped power slows that only a little. The low-power node goes before other nodes with the same draft result.';
    else if (long) powerText = 'The prompt is long, so most of the work is reading it. Capped power slows that more. The low-power node goes after other nodes with the same draft result.';

    return {
      metric: { label: 'Place of the drafting node', value: place, unit: 'of 5', limit: 5 },
      steps: [
        {
          title: 'The gateway has a list of nodes',
          text: 'Five nodes of the same tier may serve this request. The trust and licence rules have already been applied. The next steps only change the order. They never add or remove a node.',
          node: 0,
          state: 'ok',
          kv: planned.map((node, i) => [`Planned place ${i + 1}`, node.name, node === DRAFTER ? 'hot' : '']),
        },
        {
          title: 'Does a drafting hint fit the request?',
          text: hintText,
          node: mode === 'tools' ? 4 : 5,
          state: mode === 'copy' ? 'ok' : 'warn',
          kv: [
            ['Drafting node moves up', need.copyHeavy ? 'yes' : 'no', need.copyHeavy ? 'good' : 'warn'],
            ['Tool-call node moves up', need.tools ? 'yes' : 'no', need.tools ? 'good' : 'warn'],
          ],
        },
        {
          title: 'How long is the prompt?',
          text: powerText,
          node: 2,
          state: long ? 'warn' : 'ok',
          kv: [
            ['Prompt', `${p.prompt.toLocaleString('en-US')} tokens`],
            ['Low-power node', short ? 'moves up' : (long ? 'moves back' : 'stays'), long ? 'warn' : 'good'],
          ],
        },
        {
          title: 'The list is sorted by rank',
          text: mode === 'copy'
            ? `First by rank: ${first.name}. Equal ranks keep their planned order. After this sort, an agent run still puts the node that served its last step first, when that node is free. GATEWAY_RUN_AFFINITY=false turns that off.`
            : `Now first: ${first.name}. Nodes with the same rank keep their planned order. A node that drafts also checks its own drafts. No node sends drafts to another one.`,
          node: first.at,
          state: 'ok',
          table: {
            title: 'New order',
            head: ['Place', 'Node', 'Rank'],
            rows: sorted.map((s, i) => ({ cells: [`${i + 1}`, s.node.name, `${s.r}`], cls: s.node === DRAFTER ? 'hot' : '' })),
          },
        },
      ],
    };
  },

  // Worked by hand from phaseOrder. P1 and P2 are the plain nodes, E the low-power node, G the tool-call node and
  // D the drafting node. Without D the planned list is P1, E, P2, G. A plain node always has rank 1 x 3 + 1 = 4.
  // 1. Plain question, D planned 4th, 1,024 tokens: E has rank 3, all others 4. E, P1, P2, D, G: D is 4th.
  // 2. After a file read with tools, D planned 4th: D and G have rank 1, and D was planned before G. D is 1st.
  // 3. The same with D planned 5th: G was planned before D. G, D, E, P1, P2: D is 2nd.
  // 4. Tools only, D planned 4th, 1,024 tokens: G rank 1, E rank 3, others 4. G, E, P1, P2, D: D is 5th.
  // 5. Plain question, D planned 4th, 9,216 tokens: E has rank 5 and goes last. P1, P2, D, G, E: D is 3rd.
  // 6. Plain question, D planned 1st, 2,048 tokens: that is not below 2,048, so E stays. D is 1st.
  checks: [
    { params: { place: 4, prompt: 1024 }, mode: 'plain', metric: 4, states: ['ok', 'warn', 'ok', 'ok'] },
    { params: { place: 4, prompt: 1024 }, mode: 'copy', metric: 1, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { place: 5, prompt: 1024 }, mode: 'copy', metric: 2, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { place: 4, prompt: 1024 }, mode: 'tools', metric: 5, states: ['ok', 'warn', 'ok', 'ok'] },
    { params: { place: 4, prompt: 9216 }, mode: 'plain', metric: 3, states: ['ok', 'warn', 'warn', 'ok'] },
    { params: { place: 1, prompt: 2048 }, mode: 'plain', metric: 1, states: ['ok', 'warn', 'ok', 'ok'] },
  ],
};
