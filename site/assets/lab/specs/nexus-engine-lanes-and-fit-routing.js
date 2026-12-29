/**
 * File: site/assets/lab/specs/nexus-engine-lanes-and-fit-routing.js
 * Purpose: Visual Lab spec for the gateway's engine choice. It follows `heaviness`, `classify` and
 *          `applyEnginePolicy` in P2P-AI-Gateways/Go/internal/gateway/engine_routing.go: a request gets a score
 *          from its prompt length, its tools and its context window, and the score decides whether NEXUS Engine
 *          computers or plain Ollama computers are asked first. For an agent step it also follows
 *          `preferNexusInCluster` in agent_runs_exec.go, which runs just before that rule.
 * Inputs:  slider values (prompt length, tools offered, context window asked for) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79);
 *           fixed work for one run, no loop that depends on a slider (CWE-400).
 * Source of every constant: the weights 0.35, 0.25, 0.20 and 0.10, the divisors 2048, 4 and 8, `heavyAt` 0.45,
 *          `lightAt` 0.30, `classEps` 1e-9 and `longContextTokens` 32768 are in engine_routing.go. The slider ends
 *          come from `maxNumCtx` 131072 in options.go, and the context default from `DefaultContextTokens` 4096 in
 *          config.go. The prompt and tool defaults are examples.
 * What the lab assumes: three example computers in one memory class, listed in the order the scheduler gave them;
 *          no X-P2P-Route header; for an agent run the start request carried X-P2P-Engine-Policy: auto and the run
 *          named no engine. Computer 2 has declared that it hands tool calls back (without that, `toolSafeNodes`
 *          leaves it out of every request with tools). The agent case is the first step of a run: from the second
 *          step on, `stickToRunNode` in run_affinity.go (GATEWAY_RUN_AFFINITY, on by default) puts the computer of
 *          the last step first while it is free. The code also has a fifth part, 0.10 for steering, but neither of
 *          the two calls that route real requests sets it, so it is left out here.
 */

/** engine_routing.go: heavyAt = 0.45 */
const HEAVY_AT = 0.45;
/** engine_routing.go: lightAt = 0.30 */
const LIGHT_AT = 0.30;
/** engine_routing.go: classEps = 1e-9, absorbs rounding of the sum */
const CLASS_EPS = 1e-9;
/** engine_routing.go: longContextTokens = 32768 */
const LONG_CONTEXT = 32768;

/**
 * Three example computers of one memory class, in the scheduler's order. `nexus` and `ollama` are the values that
 * `nexusRank` and `ollamaRank` give to such a computer; the lower value is asked first. `proxy` marks the one that
 * `preferNexusInCluster` moves up for an agent step with tools (model engine "nexus-proxy").
 */
const COMPUTERS = [
  { name: 'Computer 1', runs: 'Ollama only', nexus: 2, ollama: 0, proxy: 0 },
  { name: 'Computer 2', runs: 'NEXUS Engine in front of Ollama', nexus: 1, ollama: 2, proxy: 1 },
  { name: 'Computer 3', runs: 'NEXUS Engine runtime and Ollama', nexus: 0, ollama: 1, proxy: 0 },
];

/**
 * The four parts of `heaviness` that a real request can have.
 * @param {number} prompt Estimated prompt tokens.
 * @param {number} tools Tool definitions sent with the request.
 * @param {number} ctx Context window asked for, or 0 when the caller does not pass one.
 * @param {boolean} agent True for a step of an agent run.
 * @returns {{prompt:number, tools:number, agent:number, long:number, total:number}} Parts and their sum, at most 1.
 */
function heaviness(prompt, tools, ctx, agent) {
  const parts = {
    prompt: 0.35 * Math.min(1, Math.log2(1 + prompt / 2048) / 4),
    tools: 0.25 * Math.min(1, tools / 8),
    agent: agent ? 0.20 : 0,
    long: ctx >= LONG_CONTEXT || prompt >= LONG_CONTEXT ? 0.10 : 0,
  };
  return { ...parts, total: Math.min(1, parts.prompt + parts.tools + parts.agent + parts.long) };
}

/** `classify`: heavy at 0.45 or more, light at 0.30 or less, neutral between. */
function classify(h) {
  if (h >= HEAVY_AT - CLASS_EPS) return 'heavy';
  if (h <= LIGHT_AT + CLASS_EPS) return 'light';
  return 'neutral';
}

/** Rounds a score part for display. */
const show = (x) => x.toFixed(3);

export default {
  id: 'nexus-engine-lanes-and-fit-routing',
  title: 'Heavy requests go to the NEXUS Engine first',
  summary: 'Some volunteer computers run plain Ollama, others run the NEXUS Engine. The gateway gives each request a score from its prompt length, its tools and its context window. A high score puts NEXUS Engine computers first in the list, a low score puts plain Ollama first.',
  status: 'opt-in',
  statusNote: 'Off by default. GATEWAY_ENGINE_ROUTING=auto turns it on. With "shadow" the gateway only records what it would have done. For an agent run, the start request must also carry an X-P2P-Engine-Policy or X-P2P-Route header.',
  sources: [
    { path: 'P2P-AI-Gateways/Go/internal/gateway/engine_routing.go', symbols: ['heaviness', 'classify', 'heavyAt', 'lightAt', 'longContextTokens', 'nexusRank', 'ollamaRank', 'applyEnginePolicy'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/run_route.go', symbols: ['applyRunRoute', 'rememberRunRoute'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/engine_lanes.go', symbols: ['EnginePool', 'hasNexusLane', 'lanesOrLegacy'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/nexus_fabric_config.go', symbols: ['EngineRouting', 'engineRoutingOn'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/options.go', symbols: ['maxNumCtx'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/agent_runs_exec.go', symbols: ['preferNexusInCluster', 'completeOnceEngine'] },
  ],
  formula: 'score = 0.35 × min(1, log2(1 + prompt ÷ 2048) ÷ 4) + 0.25 × min(1, tools ÷ 8) + 0.20 if agent run + 0.10 if prompt or context ≥ 32768;  heavy ≥ 0.45, light ≤ 0.30',
  archetype: 'pipeline',
  nodes: ['Request', 'Score', 'Class', 'Who is asked first'],
  controls: [
    { id: 'prompt', label: 'Prompt length', min: 512, max: 65536, step: 512, value: 8192, unit: 'tokens' },
    { id: 'tools', label: 'Tools offered', min: 0, max: 16, step: 1, value: 4, unit: 'tools' },
    { id: 'ctx', label: 'Context window asked for', min: 4096, max: 131072, step: 4096, value: 4096, unit: 'tokens' },
  ],
  modes: [
    { id: 'chat', label: 'One chat request' },
    { id: 'agent', label: 'First step of an agent run' },
  ],

  /**
   * @param {{prompt:number, tools:number, ctx:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'chat' (`featuresOf`: prompt, tools, context) or 'agent' (`applyRunRoute`: prompt, tools
   *                      and the agent part, but no context window).
   */
  model(p, mode) {
    const agent = mode === 'agent';
    // applyRunRoute does not pass ContextTokens, so an agent step is judged by its prompt alone.
    const h = heaviness(p.prompt, p.tools, agent ? 0 : p.ctx, agent);
    const cls = classify(h.total);
    // preferNexusInCluster: an agent step that sends tools already has the proxy computer first in its memory class.
    const toolsFirst = agent && p.tools > 0;
    const order = [...COMPUTERS];
    if (toolsFirst) order.sort((a, b) => b.proxy - a.proxy);
    // reorderInTiers: a stable sort inside one memory class. Neutral leaves the order alone.
    if (cls === 'heavy') order.sort((a, b) => a.nexus - b.nexus);
    if (cls === 'light') order.sort((a, b) => a.ollama - b.ollama);
    const state = cls === 'neutral' ? 'warn' : 'ok';
    const total = Math.round(h.total * 1e4) / 1e4;
    // stickToRunNode: runs after this rule and only from the second step of a run on.
    const later = agent ? ' Later steps of the run stay with the computer that served the last step while it is free.' : '';

    return {
      metric: { label: 'Heaviness score', value: total, unit: '', limit: HEAVY_AT },
      steps: [
        {
          title: 'The gateway counts, it does not read',
          text: agent
            ? 'The first step of an agent run arrives. An agent run is a task the model works on in many steps. The gateway uses counts only: a token estimate of the prompt and the number of tools. The context slider plays no part for an agent step.'
            : 'One chat request arrives. The gateway uses counts only: a token estimate of the prompt, the number of tools and the context window asked for. A token is a small piece of text.',
          node: 0,
          state: 'ok',
          kv: [
            ['Prompt', `${p.prompt} tokens`],
            ['Tools offered', `${p.tools}`],
            ['Context window', agent ? 'not looked at' : `${p.ctx} tokens`],
          ],
        },
        {
          title: 'The parts are added up',
          text: 'Each part has a fixed top value, so the sum stays between 0 and 1. The prompt part grows slowly and is full at 30720 tokens. The tool part is full at 8 tools.',
          node: 1,
          state: 'ok',
          kv: [
            ['Prompt part, up to 0.35', show(h.prompt)],
            ['Tool part, up to 0.25', show(h.tools)],
            ['Agent run part, 0 or 0.20', show(h.agent)],
            ['Long context part, 0 or 0.10', show(h.long)],
            ['Score', show(h.total), 'hot'],
          ],
          meter: {
            title: 'Score from 0 to 1',
            total: 1,
            parts: [
              { value: h.prompt, cls: 'cyan' },
              { value: h.tools, cls: 'violet' },
              { value: h.agent, cls: 'orange' },
              { value: h.long, cls: 'accent' },
            ],
            marks: [{ value: LIGHT_AT }, { value: HEAVY_AT }],
            left: `Score ${show(h.total)}`,
            right: 'Marks at 0.30 and 0.45',
          },
        },
        {
          title: cls === 'heavy' ? 'The request is heavy' : (cls === 'light' ? 'The request is light' : 'The request is in between'),
          text: cls === 'heavy'
            ? 'The score is 0.45 or more. The NEXUS Engine should take this work if it can.'
            : (cls === 'light'
              ? 'The score is 0.30 or less. Plain Ollama should take this work, so the NEXUS Engine stays free for heavy work.'
              : 'The score is between 0.30 and 0.45. The gateway leaves the order alone, so that a run does not jump between engines from step to step.'),
          node: 2,
          state,
          kv: [['Class', cls, cls === 'neutral' ? 'warn' : 'good'], ['Heavy from', '0.45'], ['Light up to', '0.30']],
        },
        {
          title: `${order[0].name} is asked first`,
          text: (cls === 'neutral'
            ? (toolsFirst
              ? 'This rule changes nothing. For an agent step with tools the gateway had already put the NEXUS Engine in front of Ollama first.'
              : 'The list stays in the order the scheduler gave it. If the first computer fails, the next one is asked.')
            : 'The three examples have the same memory class. Only their order changes, no computer is added or removed. If the first one fails, the next one is asked.') + later,
          node: 3,
          state,
          table: {
            title: 'Order after this rule',
            head: ['Place', 'Computer', 'Runs'],
            rows: order.map((c, i) => ({ cells: [`${i + 1}`, c.name, c.runs], cls: i === 0 ? 'hot' : '' })),
          },
        },
      ],
    };
  },

  // Worked by hand from heaviness and classify. States: the class step and the order step are "warn" when neutral.
  // 1. Chat, 512 tokens, no tools: log2(1.25) = 0.32193, divided by 4 = 0.08048, times 0.35 = 0.02817. Light.
  // 2. Chat, 6144 tokens, 8 tools: log2(4) = 2, 2 / 4 x 0.35 = 0.175; tools 0.25. Sum 0.425. Neutral.
  // 3. The same as a step of an agent run: 0.425 + 0.20 = 0.625. Heavy.
  // 4. Chat, 65536 tokens, no tools: log2(33) = 5.04, over 4, so the prompt part is full: 0.35. The prompt is over
  //    32768: 0.10. Sum 0.45. Heavy, exactly on the line.
  // 5. Chat, 2048 tokens, context 32768: log2(2) = 1, 1 / 4 x 0.35 = 0.0875; context 0.10. Sum 0.1875. Light.
  // 6. Chat, 14336 tokens: log2(8) = 3, 3 / 4 x 0.35 = 0.2625. Light.
  // 7. Agent step, 2048 tokens, 2 tools: 0.0875 + 2 / 8 x 0.25 = 0.0625 + 0.20. Sum 0.35. Neutral, and computer 2
  //    stays first because the step has tools.
  checks: [
    { params: { prompt: 512, tools: 0, ctx: 4096 }, mode: 'chat', metric: 0.0282, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { prompt: 6144, tools: 8, ctx: 4096 }, mode: 'chat', metric: 0.425, states: ['ok', 'ok', 'warn', 'warn'] },
    { params: { prompt: 6144, tools: 8, ctx: 4096 }, mode: 'agent', metric: 0.625, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { prompt: 65536, tools: 0, ctx: 4096 }, mode: 'chat', metric: 0.45, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { prompt: 2048, tools: 0, ctx: 32768 }, mode: 'chat', metric: 0.1875, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { prompt: 14336, tools: 0, ctx: 4096 }, mode: 'chat', metric: 0.2625, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { prompt: 2048, tools: 2, ctx: 4096 }, mode: 'agent', metric: 0.35, states: ['ok', 'ok', 'warn', 'warn'] },
  ],
};
