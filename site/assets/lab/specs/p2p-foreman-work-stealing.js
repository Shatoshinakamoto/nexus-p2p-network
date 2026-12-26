/**
 * File: site/assets/lab/specs/p2p-foreman-work-stealing.js
 * Purpose: Visual Lab spec for the budget of a foreman grant. A grant lets one computer work on a task by
 *          itself and call AI models through the gateway. The lab follows `createForemanGrant` and
 *          `nodeModelCall` in the Go gateway and `foremanLoop` in the Go node.
 * Inputs:  slider values (steps the task needs, call limit, tokens for each call) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79);
 *           no loops (CWE-400).
 * Source of every constant: `createForemanGrant` in P2P-AI-Gateways/Go/internal/gateway/foreman.go takes
 *          max_calls 100 by default (1 to `foremanMaxCalls` = 2000) and max_tokens 1,000,000 by default (1000 to
 *          `foremanMaxTokens` = 20,000,000). `parseForemanGrant` in P2P-AI-Nodes/Go/internal/node/foreman.go
 *          lowers the call limit to `foremanMaxSteps` = 200. The default of 4,000 tokens for one call is only an
 *          example: the code has no such number, and real calls differ in size.
 * Taken for granted: the grant names a project (project_id). Then only the computer that holds the ready copy of
 *          that project can get the grant, and the loop has file tools. Without a project the gateway picks the
 *          approved computer with the fewest active jobs, and the loop ends after its first answer because it has
 *          no tools (`foremanLoop`). Left out: the end time of the grant (ttl_s, 1800 seconds by default), a stop by
 *          the user, the caller's own rate limit and monthly quota, and the licence rule of the project, which
 *          `nodeModelCall` applies to every call.
 */

/** Node foreman.go `foremanMaxSteps`: most steps of one agent loop. */
const NODE_MAX_STEPS = 200;
/** Gateway foreman.go: token limit of each case. 1,000,000 is the default, the others are the ends of the range. */
const TOKEN_LIMITS = { 'default-limit': 1000000, 'highest-limit': 20000000, 'lowest-limit': 1000 };

/** @param {number} n A whole number. @returns {string} The number with thousands separators. */
const fmt = (n) => n.toLocaleString('en-US');

export default {
  id: 'p2p-foreman-work-stealing',
  title: 'How far one agent grant can go',
  summary: 'A foreman grant lets one computer work on a task by itself. An agent there asks an AI model what to do, uses a tool, and asks again. The grant limits the number of model calls and the number of tokens. A token is a small piece of text. The gateway checks both limits before each call.',
  status: 'opt-in',
  statusNote: 'Off until the gateway has GATEWAY_FOREMAN=on and the computer has "foreman": true and "role": "tools" in its node settings. The agent gets file tools only when the grant names a project that has a copy on that computer.',
  sources: [
    { path: 'P2P-AI-Gateways/Go/internal/gateway/foreman.go', symbols: ['createForemanGrant', 'nodeModelCall', 'foremanMaxCalls', 'foremanMaxTokens', 'budget_exhausted'] },
    { path: 'P2P-AI-Nodes/Go/internal/node/foreman.go', symbols: ['foremanLoop', 'parseForemanGrant', 'foremanMaxSteps', 'foremanTools'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/nexus_fabric_config.go', symbols: ['Foreman'] },
  ],
  formula: 'a call is refused if calls ≥ call limit or tokens ≥ token limit;  calls made = min(steps needed, call limit, 200, token limit ÷ tokens per call rounded up)',
  archetype: 'pipeline',
  nodes: ['Grant', 'Agent loop', 'Budget check', 'End of the run'],
  controls: [
    { id: 'need', label: 'Steps the task needs', min: 1, max: 300, step: 1, value: 40, unit: 'steps' },
    { id: 'calls', label: 'Call limit of the grant', min: 1, max: 300, step: 1, value: 100, unit: 'calls' },
    { id: 'size', label: 'Tokens for each call', min: 500, max: 40000, step: 500, value: 4000, unit: 'tokens' },
  ],
  modes: [
    { id: 'default-limit', label: 'Token limit 1,000,000' },
    { id: 'highest-limit', label: 'Token limit 20,000,000' },
    { id: 'lowest-limit', label: 'Token limit 1,000' },
  ],

  /**
   * @param {{need:number, calls:number, size:number}} p Clean slider values (whole numbers).
   * @param {string} mode Which token limit the grant has (a key of TOKEN_LIMITS).
   */
  model(p, mode) {
    const tokenLimit = TOKEN_LIMITS[mode] ?? TOKEN_LIMITS['default-limit'];
    const loopLimit = Math.min(p.calls, NODE_MAX_STEPS); // parseForemanGrant
    // nodeModelCall adds the tokens after a call and refuses the next one once tokens >= limit. So call number
    // k starts while (k - 1) x size < limit, which allows limit / size calls, rounded up.
    const byTokens = Math.ceil(tokenLimit / p.size);
    const allowed = Math.min(loopLimit, byTokens);
    const made = Math.min(p.need, allowed);
    const done = p.need <= allowed; // foremanLoop returns "done" when the model needs no more tools
    const tokens = made * p.size;
    const over = Math.max(0, tokens - tokenLimit);
    // When both limits are reached at the same call, the loop ends by itself and no further call is sent.
    const tokensStop = !done && byTokens < loopLimit;

    return {
      metric: { label: 'Model calls made', value: made, unit: 'calls', limit: allowed },
      steps: [
        {
          title: 'The gateway gives a grant',
          text: 'The grant names one model and sets two limits. The gateway sends it to the approved computer that holds the copy of the project. That computer cannot change them. Left out here: the end time, and the licence rule of the project, which holds for every call.',
          node: 0,
          state: 'ok',
          kv: [['Call limit', fmt(p.calls)], ['Token limit', fmt(tokenLimit)]],
        },
        {
          title: 'The agent works in a loop',
          text: p.calls > NODE_MAX_STEPS
            ? `Each step is one model call, then the tools the model asked for. The grant allows ${fmt(p.calls)} calls, but the computer stops a loop after ${NODE_MAX_STEPS} steps.`
            : `Each step is one model call, then the tools the model asked for. The loop may take up to ${fmt(loopLimit)} step${loopLimit === 1 ? '' : 's'}.`,
          node: 1,
          state: p.calls > NODE_MAX_STEPS ? 'warn' : 'ok',
          kv: [['Steps needed', fmt(p.need)], ['Most steps', fmt(loopLimit), p.calls > NODE_MAX_STEPS ? 'warn' : ''], ['Tokens for each call', fmt(p.size)]],
        },
        {
          title: tokensStop ? 'The token limit is reached' : 'The gateway checks each call',
          text: tokensStop
            ? `After ${fmt(made)} call${made === 1 ? '' : 's'} the grant has used ${fmt(tokens)} tokens. The next call is refused with the word budget_exhausted.`
            : `Before each call the gateway compares the calls and tokens so far with the limits. The tokens would allow ${fmt(byTokens)} call${byTokens === 1 ? '' : 's'} of this size.`,
          node: 2,
          state: tokensStop ? 'warn' : 'ok',
          kv: [
            ['Tokens used', fmt(tokens)],
            ['Token limit', fmt(tokenLimit)],
            ['Over the limit', over === 0 ? 'nothing' : `${fmt(over)} from the last call`, over === 0 ? 'good' : 'warn'],
          ],
          meter: {
            title: 'Tokens of the grant',
            total: Math.max(tokenLimit, tokens),
            parts: [{ value: tokens - over, cls: 'used' }, { value: over, cls: 'over' }],
            marks: [{ value: tokenLimit }],
            left: `Used ${fmt(tokens)}`,
            right: `Limit ${fmt(tokenLimit)}`,
          },
        },
        {
          title: done ? 'The task is finished' : 'The budget ends the run',
          text: done
            ? 'The model answers without asking for another tool. The loop ends and the computer reports "done" with a short summary.'
            : `The task needed ${fmt(p.need)} steps but only ${fmt(made)} could run. The computer reports "budget". Changes it already made are not undone.`,
          node: 3,
          state: done ? 'ok' : 'bad',
          kv: [['Report', done ? 'done' : 'budget', done ? 'good' : 'bad'], ['Steps left undone', fmt(p.need - made), done ? 'good' : 'bad']],
          meter: {
            title: 'Steps of the task',
            total: p.need,
            parts: [{ value: made, cls: 'ok' }, { value: p.need - made, cls: 'over' }],
            left: `Done ${fmt(made)}`,
            right: `Not done ${fmt(p.need - made)}`,
          },
        },
      ],
    };
  },

  // Worked by hand from nodeModelCall (refuse when calls >= limit or tokens >= limit) and foremanMaxSteps = 200.
  // 1. 40 steps, 100 calls, 4,000 tokens each, limit 1,000,000: 40 x 4,000 = 160,000. All 40 run.
  // 2. 150 steps, 100 calls: the loop ends after 100. 100 x 4,000 = 400,000 is below the token limit.
  // 3. 300 steps, 300 calls, 500 tokens each: the computer stops at 200. The tokens would allow 1,000,000 / 500 = 2,000.
  // 4. 100 steps, 100 calls, 40,000 each: after 25 calls the total is 1,000,000, which is the limit, so call 26 is refused.
  // 5. Limit 1,000 with 4,000 for each call: the first call starts at 0 tokens and ends at 4,000. Call 2 is refused.
  checks: [
    { params: { need: 40, calls: 100, size: 4000 }, mode: 'default-limit', metric: 40, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { need: 150, calls: 100, size: 4000 }, mode: 'default-limit', metric: 100, states: ['ok', 'ok', 'ok', 'bad'] },
    { params: { need: 300, calls: 300, size: 500 }, mode: 'highest-limit', metric: 200, states: ['ok', 'warn', 'ok', 'bad'] },
    { params: { need: 100, calls: 100, size: 40000 }, mode: 'default-limit', metric: 25, states: ['ok', 'ok', 'warn', 'bad'] },
    { params: { need: 40, calls: 100, size: 4000 }, mode: 'lowest-limit', metric: 1, states: ['ok', 'ok', 'warn', 'bad'] },
  ],
};
