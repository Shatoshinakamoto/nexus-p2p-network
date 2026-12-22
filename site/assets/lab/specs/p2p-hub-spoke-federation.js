/**
 * File: site/assets/lab/specs/p2p-hub-spoke-federation.js
 * Purpose: Visual Lab spec for hubs that are members of other hubs. It follows the limits and the loop check in
 *          P2P-AI-Gateways/Go/internal/federation/nested.go (`Loops`, `MaxFederationDepth`, `MaxHubPath`), the
 *          count a hub reports in `nestedFacts` (gateway/federation_nested.go) and the rule that decides which
 *          members get work in `hubEntries` (gateway/federation_hub.go).
 * Inputs:  slider values (hub levels, members under each hub) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79);
 *           at most 5 x 30 loop turns for one run (CWE-400).
 * Source of every constant: nested.go sets MaxFederationDepth 3, MaxHubPath 4 and MaxGateways 100000. The code has
 *          no default for the shape of the tree, so the slider start values are only an example.
 */

const MAX_DEPTH = 3; // nested.go MaxFederationDepth: the deepest member a hub sends work to
const MAX_PATH = 4; // nested.go MaxHubPath: the most hubs one request may pass
const MAX_GATEWAYS = 100000; // nested.go MaxGateways: the most gateways a hub counts

/**
 * nestedFacts for a regular tree: every hub has the same number of members, and the lowest hubs have plain
 * gateways as members. Every member is approved, connected and offers a model.
 * @param {number} levels Hub levels, 1 to 5.
 * @param {number} members Members under each hub.
 * @returns {{reach:number, memberDepth:number}} What the top hub counts, and how deep its direct members are.
 */
function nested(levels, members) {
  let memberCount = 1; // a plain gateway counts itself...
  let memberDepth = 0; // ...and has depth 0
  let reach = 1;
  let depthBelow = 0;
  for (let level = 1; level <= levels; level++) {
    depthBelow = memberDepth;
    reach = 1; // nestedFacts starts with the hub itself
    // hubEntries: a member deeper than the limit gets no routing entry, so it is not counted either.
    if (memberDepth <= MAX_DEPTH) {
      for (let i = 0; i < members; i++) reach = Math.min(MAX_GATEWAYS, reach + memberCount);
      memberDepth += 1;
    } else {
      memberDepth = 0;
    }
    memberCount = reach;
  }
  return { reach, memberDepth: depthBelow };
}

/** Same number format everywhere: 12345 becomes "12,345". */
const group = (n) => String(n).replace(/\B(?=(\d{3})+$)/g, ',');

export default {
  id: 'p2p-hub-spoke-federation',
  title: 'Hubs under hubs: how far one request can travel',
  summary: 'A hub is a gateway that passes requests on to member gateways. A member can be a hub too, so hubs can form a tree. Fixed limits stop a request from going too deep or running in a circle. Trust can only go down on the way, never up.',
  status: 'opt-in',
  statusNote: 'Off by default. GATEWAY_FEDERATION_HUB=on makes a gateway a hub. GATEWAY_FEDERATION=on makes it a member of another hub. A gateway in the middle of the tree has both on.',
  sources: [
    { path: 'P2P-AI-Gateways/Go/internal/federation/nested.go', symbols: ['MaxFederationDepth', 'MaxHubPath', 'MaxGateways', 'Loops', 'ParseHubPath', 'LoopCode'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/federation_nested.go', symbols: ['nestedFacts', 'hubMaxGateways'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/federation_hub.go', symbols: ['hubEntries', 'MaxFederationDepth', 'fedChainFrom', 'memberTrust'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/federation_member.go', symbols: ['startInfer', 'fedLoopCode'] },
  ],
  formula: 'refuse if 4 hubs were passed or this hub is on the list;  use a member if its depth ≤ 3;  hub depth = 1 + deepest member;  gateways = min(100,000, 1 + sum over members)',
  archetype: 'tree',
  nodes: ['This hub', 'Its members', 'Gateways below', 'Gateway that answers'],
  controls: [
    { id: 'levels', label: 'Hub levels', min: 1, max: 5, step: 1, value: 2, unit: 'levels' },
    { id: 'members', label: 'Members under each hub', min: 1, max: 30, step: 1, value: 3 },
  ],
  modes: [
    { id: 'fresh', label: 'A new request' },
    { id: 'came-back', label: 'The request came back' },
    { id: 'public-members', label: 'Members are only "public"' },
  ],

  /**
   * @param {{levels:number, members:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'fresh', 'came-back' (this hub is already on the request's list) or 'public-members'
   *        (the request needs trusted gateways, but every member is marked public).
   */
  model(p, mode) {
    const looped = mode === 'came-back';
    const lowTrust = mode === 'public-members';
    const tree = nested(p.levels, p.members);
    const tooDeep = tree.memberDepth > MAX_DEPTH;
    // Loops refuses the whole request (0). Members that are too deep or not trusted enough leave this hub alone (1).
    const reach = looped ? 0 : (lowTrust ? 1 : tree.reach);
    const capped = reach >= MAX_GATEWAYS;
    const resultState = reach === 0 ? 'bad' : (reach === 1 || capped ? 'warn' : 'ok');

    let resultText = 'The request may be answered by this hub itself or by any gateway below it. This lab assumes that all of them are approved, connected and offer the model.';
    if (looped) resultText = 'Nobody answers here. The request goes back with the code federation_loop.';
    else if (reach === 1) resultText = 'Only this hub is left. It can answer with its own computers, or not at all.';
    else if (capped) resultText = `The tree holds more gateways than a hub counts. The count stops at ${group(MAX_GATEWAYS)}.`;

    return {
      metric: { label: 'Gateways that may answer', value: reach, unit: 'gateways', limit: MAX_GATEWAYS },
      steps: [
        {
          title: 'A request arrives at a hub',
          text: looped
            ? 'Each request carries a list of the hubs it has passed. This hub is already on that list, so the request is running in a circle. The hub refuses it before doing any work.'
            : `Each request carries a list of the hubs it has passed. A hub refuses the request if its own name is on the list, or if the list already holds ${MAX_PATH} names. This list is empty, so the request goes on.`,
          node: 0,
          state: looped ? 'bad' : 'ok',
          kv: [['This hub on the list', looped ? 'yes' : 'no', looped ? 'bad' : 'good'], ['Most hubs on one request', `${MAX_PATH}`]],
        },
        {
          title: 'How deep are the members?',
          text: looped
            ? 'Not reached. The request was already refused.'
            : (tooDeep
              ? `The depth of a plain gateway is 0. A hub is one deeper than its deepest member. The members here are at depth ${tree.memberDepth}, over the limit of ${MAX_DEPTH}, so they get no work.`
              : `The depth of a plain gateway is 0. A hub is one deeper than its deepest member. The members here are at depth ${tree.memberDepth}, within the limit of ${MAX_DEPTH}.`),
          node: 1,
          state: looped || tooDeep ? 'bad' : 'ok',
          kv: [['Depth of the members', `${tree.memberDepth}`, tooDeep ? 'bad' : 'good'], ['Limit', `${MAX_DEPTH}`]],
          meter: {
            title: 'Depth of the members',
            total: MAX_DEPTH + 1,
            parts: [{ value: tree.memberDepth, cls: tooDeep ? 'over' : 'ok' }],
            marks: [{ value: MAX_DEPTH }],
            left: `Depth ${tree.memberDepth}`,
            right: `Limit ${MAX_DEPTH}`,
          },
        },
        {
          title: 'Is the trust level high enough?',
          text: looped
            ? 'Not reached. The request was already refused.'
            : (lowTrust
              ? 'The hub\'s owner marks each member trusted or public. This request needs trusted computers, but every member is marked public. None of them gets it, even if a member calls itself trusted.'
              : 'The hub\'s owner marks each member trusted or public. A request gets the lowest level found on its way down. Here every member is trusted enough for this request.'),
          node: 2,
          state: looped || lowTrust ? 'bad' : 'ok',
          kv: [['Request needs', 'trusted'], ['Members are marked', lowTrust ? 'public' : 'trusted', lowTrust ? 'bad' : 'good']],
        },
        {
          title: 'Who may answer?',
          text: resultText,
          node: reach > 1 ? 3 : 0,
          state: resultState,
          kv: [['Gateways that may answer', group(reach), resultState === 'ok' ? 'good' : resultState], ['Hub levels', `${p.levels}`], ['Members under each hub', `${p.members}`]],
        },
      ],
    };
  },

  // Worked by hand from Loops, hubEntries and nestedFacts.
  // 1. 2 levels, 3 members: a low hub counts 1 + 3 = 4. This hub counts 1 + 3 x 4 = 13. Its members have depth 1.
  // 2. 4 levels, 10 members: 1 + 10 = 11, 1 + 10 x 11 = 111, 1 + 10 x 111 = 1,111, 1 + 10 x 1,111 = 11,111. The
  //    members have depth 3, which is just allowed.
  // 3. 5 levels, 3 members: the members have depth 4, over the limit of 3, so only this hub is left: 1.
  // 4. 4 levels, 20 members: 21, 421, 8,421, then 1 + 20 x 8,421 = 168,421. The count stops at 100,000.
  // 5. The request came back: Loops refuses it, so 0.
  // 6. Trusted needed, members public: only this hub is left: 1.
  checks: [
    { params: { levels: 2, members: 3 }, mode: 'fresh', metric: 13, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { levels: 4, members: 10 }, mode: 'fresh', metric: 11111, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { levels: 5, members: 3 }, mode: 'fresh', metric: 1, states: ['ok', 'bad', 'ok', 'warn'] },
    { params: { levels: 4, members: 20 }, mode: 'fresh', metric: 100000, states: ['ok', 'ok', 'ok', 'warn'] },
    { params: { levels: 2, members: 3 }, mode: 'came-back', metric: 0, states: ['bad', 'bad', 'bad', 'bad'] },
    { params: { levels: 2, members: 3 }, mode: 'public-members', metric: 1, states: ['ok', 'ok', 'bad', 'warn'] },
  ],
};
