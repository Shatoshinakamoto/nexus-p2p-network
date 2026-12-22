/**
 * File: site/assets/lab/specs/p2p-fit-card-preflight.js
 * Purpose: Visual Lab spec for speed cards. It follows `fitRates` and `fitTime` in
 *          P2P-AI-Gateways/Go/internal/gateway/fit_routing.go: which answer speed the gateway trusts for a
 *          node, and the finish time it works out from that speed to sort the nodes of one tier.
 * Inputs:  slider values (claimed speed, timed speed, jobs already running) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); every speed slider starts
 *           at 1, so nothing is divided by zero (CWE-369); text only (CWE-79); no loops (CWE-400).
 * Source of every constant: the const block of fit_routing.go sets `fitMinSamples` = 3 timed jobs,
 *          `fitDiscountAt` = 0.8, `fitDefaultOut` = 256 answer tokens and `fitMaxModels` = 64 models on one card.
 *          Slider positions are the reader's own examples. They are not speeds of any real machine.
 */

/** fitMinSamples: timed jobs before the gateway's own speed replaces the card. */
const MIN_SAMPLES = 3;
/** fitDiscountAt: a timed speed below this share of the claim marks the card down at once. */
const DISCOUNT_AT = 0.8;
/** fitDefaultOut: answer tokens assumed when the request sets no limit. */
const DEFAULT_OUT = 256;
/** fitMaxModels: models one card may list. */
const MAX_MODELS = 64;

/** Jobs of this model that the gateway has already timed on the node, for each case. */
const SAMPLES = { none: 0, first: 1, three: 3 };

/**
 * The part of `fitRates` that chooses the answer speed, for a node that sent an unsigned card.
 * @param {number} claim Speed on the card, tokens a second (1 or more).
 * @param {number} measured Speed the gateway timed, tokens a second (1 or more). Ignored with no timed job.
 * @param {number} samples Timed jobs, 0 or more. Every job ran at `measured`, so the running average is `measured`.
 * @returns {{decode:number, source:string, discounted:boolean}} source is 'measured' or 'card', as in the code.
 */
function rates(claim, measured, samples) {
  if (samples >= MIN_SAMPLES) return { decode: measured, source: 'measured', discounted: false };
  if (samples > 0 && measured < DISCOUNT_AT * claim) return { decode: measured, source: 'measured', discounted: true };
  return { decode: claim, source: 'card', discounted: false };
}

export default {
  id: 'p2p-fit-card-preflight',
  title: 'Speed cards decide which node goes first',
  summary: 'A node can send a card with the answer speed it claims for each model. The gateway times real jobs and stops trusting a card that claims too much. With fit routing on, nodes of the same group are sorted by their estimated finish time. No node is refused.',
  status: 'opt-in',
  statusNote: 'Off by default. GATEWAY_FIT_ROUTING=on on the gateway turns on the sorting. A Go node sends a card when its config sets fit_report and fit_models.',
  sources: [
    { path: 'P2P-AI-Gateways/Go/internal/gateway/fit_routing.go', symbols: ['fitRates', 'fitTime', 'fitOrder', 'fitRoute', 'fitMinSamples', 'fitDiscountAt', 'fitDefaultOut', 'fitMaxModels'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/fit_host.go', symbols: ['fitInflightOf', 'fitHostInflight'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/nexus_fabric_config.go', symbols: ['FitRouting'] },
    { path: 'P2P-AI-Nodes/Go/internal/node/fit_card.go', symbols: ['LoadFitCard', 'parseFitReport'] },
  ],
  formula: 'speed = timed if 3 or more jobs were timed, or if timed < 0.8 × claimed; else claimed.  time = 256 ÷ speed × (1 + jobs already running)',
  archetype: 'pipeline',
  nodes: ['Card from the node', 'Gateway timing', 'Finish time', 'Order in the tier'],
  controls: [
    { id: 'claim', label: 'Speed the card claims', min: 1, max: 200, step: 1, value: 40, unit: 'tokens/s' },
    { id: 'measured', label: 'Speed the gateway timed', min: 1, max: 200, step: 1, value: 25, unit: 'tokens/s' },
    { id: 'inflight', label: 'Jobs already running', min: 0, max: 8, step: 1, value: 0, unit: 'jobs' },
  ],
  modes: [
    { id: 'none', label: 'No job timed yet' },
    { id: 'first', label: 'First job timed' },
    { id: 'three', label: 'Three jobs timed' },
  ],

  /**
   * @param {{claim:number, measured:number, inflight:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'none', 'first' or 'three': how many jobs the gateway has timed on this node.
   */
  model(p, mode) {
    const samples = SAMPLES[mode] ?? 0;
    const r = rates(p.claim, p.measured, samples);
    // fitTime: out / decode for this answer, plus the same time once more for every job already running.
    const answer = DEFAULT_OUT / r.decode;
    const wait = p.inflight * answer;
    const total = answer + wait;

    let timing;
    if (samples === 0) timing = 'No job of this model has finished on this node yet. The card is the only source, so the gateway uses the claim.';
    else if (r.discounted) timing = `The first job ran at ${p.measured} tokens a second. That is below 80 % of the claim, so the card is marked down to the timed speed at once.`;
    else if (samples < MIN_SAMPLES) timing = `The first job ran at ${p.measured} tokens a second. That is not below 80 % of the claim, so the card stays in use until ${MIN_SAMPLES} jobs are timed.`;
    else timing = `${samples} jobs have been timed. From now on the speed the gateway timed replaces the card, whether it is lower or higher.`;

    return {
      metric: { label: 'Estimated finish time', value: total, unit: 's' },
      steps: [
        {
          title: 'The node sends a speed card',
          text: 'The card lists, for each model, the answer speed the node claims. Speed is counted in tokens a second. A token is a short piece of text. The card is optional, and it is only a claim.',
          node: 0,
          state: 'ok',
          kv: [['Claimed speed', `${p.claim} tokens/s`], ['Models on one card', `at most ${MAX_MODELS}`]],
        },
        {
          title: 'The gateway times real jobs',
          text: timing,
          node: 1,
          state: r.discounted ? 'warn' : 'ok',
          kv: [
            ['Jobs timed', `${samples}`],
            ['Timed speed', samples > 0 ? `${p.measured} tokens/s` : 'none yet'],
            ['80 % of the claim', `${(DISCOUNT_AT * p.claim).toFixed(1)} tokens/s`],
            ['Speed used', `${r.decode} tokens/s, from the ${r.source === 'card' ? 'card' : 'timing'}`, r.discounted ? 'warn' : 'good'],
          ],
        },
        {
          title: 'It estimates the finish time',
          text: `The gateway assumes ${DEFAULT_OUT} answer tokens when the request sets no limit. Each job running on the node adds that time again. If the card names its machine, all jobs there count. The card gives no reading speed, so reading time is left out.`,
          node: 2,
          state: p.inflight > 0 ? 'warn' : 'ok',
          kv: [
            ['Time for this answer', `${answer.toFixed(2)} s`],
            ['Added for running jobs', `${wait.toFixed(2)} s`, p.inflight > 0 ? 'warn' : 'good'],
          ],
          meter: {
            title: 'Estimated time',
            total,
            parts: [
              { value: wait, cls: 'warn' },
              { value: answer, cls: 'accent' },
            ],
            left: `Wait ${wait.toFixed(2)} s`,
            right: `Answer ${answer.toFixed(2)} s`,
          },
        },
        {
          title: 'Nodes are sorted by this time',
          text: 'Nodes are kept in groups called tiers. Inside one tier, the shortest estimate goes first. A node with no known speed gets the middle time of its tier. No node is removed, and none changes tier. Agent runs skip this sorting.',
          node: 3,
          state: r.discounted ? 'warn' : 'ok',
          kv: [['Sorted by', `${total.toFixed(2)} s`, 'hot'], ['Card marked down', r.discounted ? 'yes' : 'no', r.discounted ? 'warn' : 'good']],
        },
      ],
    };
  },

  // Worked by hand from fitRates and fitTime, with no reading speed on the card.
  // 1. No job timed, claim 20, nothing running: the claim is used. 256 / 20 = 12.8 s.
  // 2. First job timed at 10, claim 20: 0.8 x 20 = 16 and 10 < 16, so the card is marked down. 256 / 10 = 25.6 s.
  // 3. First job timed at 18, claim 20: 18 is not below 16, so the card stays. 256 / 20 = 12.8 s.
  // 4. Three jobs timed at 18, claim 20, one job running: 256 / 18 = 14.2222, twice that is 28.4444 s.
  // 5. Three jobs timed at 64, claim 32, nothing running: timing replaces the card upward too. 256 / 64 = 4 s.
  checks: [
    { params: { claim: 20, measured: 10, inflight: 0 }, mode: 'none', metric: 12.8, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { claim: 20, measured: 10, inflight: 0 }, mode: 'first', metric: 25.6, states: ['ok', 'warn', 'ok', 'warn'] },
    { params: { claim: 20, measured: 18, inflight: 0 }, mode: 'first', metric: 12.8, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { claim: 20, measured: 18, inflight: 1 }, mode: 'three', metric: 28.4444, states: ['ok', 'ok', 'warn', 'ok'] },
    { params: { claim: 32, measured: 64, inflight: 0 }, mode: 'three', metric: 4, states: ['ok', 'ok', 'ok', 'ok'] },
  ],
};
