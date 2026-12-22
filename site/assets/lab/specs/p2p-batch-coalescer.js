/**
 * File: site/assets/lab/specs/p2p-batch-coalescer.js
 * Purpose: Visual Lab spec for how a node with two model engines decides how many requests each engine runs at
 *          once. It follows `SplitSlots` in P2P-AI-Nodes/Go/internal/node/slot_split.go, which tries every pair of
 *          counts and keeps the best one that fits the memory and the node's job limit.
 * Inputs:  slider values (job limit, free memory, demand share) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79);
 *           at most 2 x 41 x 21 loop turns for one run (CWE-400).
 * Source of every constant: `slotContention` 0.15, `minDemandShare` 0.05 and `classSlotCaps` are in
 *          slot_split.go. `recomputeSlots` there uses 131072 bytes of cache for each token of context when nothing
 *          is set. `MaxContextTokens` 8192 and `MaxConcurrentJobs` 2 are defaults in
 *          P2P-AI-Nodes/Go/internal/node/config.go. 131072 x 8192 bytes is exactly 1 GB (counted as 2^30 bytes,
 *          like the constant `gb` in node.go). The 8 GB of free memory is only an example: `recomputeSlots` uses
 *          slot_split.memory_gb when it is set, else it measures free memory. Demand 50% is what it uses until the
 *          gateway has sent a share.
 */

/** `slotContention`: how much each extra request slows the others on the same engine. */
const CONTENTION = 0.15;
/** `minDemandShare`: the smallest weight an engine can have. */
const MIN_SHARE = 0.05;
/** `classSlotCaps`: most requests at once for [native engine, Ollama], by size of the largest model. */
const CAPS = { small: [40, 20], medium: [20, 10], big: [10, 5] };
/** Memory for one request with the defaults: 131072 bytes a token x 8192 tokens = 2^30 bytes. */
const GB_EACH = (131072 * 8192) / 2 ** 30;

/** `value` in SplitSlots: demand weight x requests, less what is lost because they share one engine. */
function worth(weight, count) {
  return count === 0 ? 0 : (weight * count) / (1 + CONTENTION * (count - 1));
}

/**
 * `SplitSlots`: tries every pair of counts and keeps the best that fits.
 * The first pass gives each engine at least one request. The second pass drops that rule when nothing fits.
 * @param {number} mem Memory in GB. @param {number} jobs Node limit. @param {number} share Demand for the
 *        native engine, 0 to 1. @param {number[]} caps Class caps [native, Ollama].
 * @returns {{native:number, ollama:number}} Requests at once for each engine.
 */
function splitSlots(mem, jobs, share, caps) {
  const wn = Math.max(share, MIN_SHARE);
  const wo = Math.max(1 - share, MIN_SHARE);
  let best = -1;
  let native = 0;
  let ollama = 0;
  for (let pass = 0; pass < 2 && best < 0; pass++) {
    const least = pass === 0 ? 1 : 0;
    for (let sn = least; sn <= caps[0]; sn++) {
      for (let so = least; so <= caps[1]; so++) {
        if (sn + so > jobs || (sn + so) * GB_EACH > mem) continue;
        const v = worth(wn, sn) + worth(wo, so);
        if (v > best + 1e-12) { best = v; native = sn; ollama = so; }
      }
    }
  }
  return { native, ollama };
}

export default {
  id: 'p2p-batch-coalescer',
  title: 'Sharing one computer between two model engines',
  summary: 'A node can run two programs that answer with models: Ollama and a second one, the native engine. Both use the same memory. The node works out how many requests each may run at once, so it never promises the same memory twice. It does not merge requests into one batch.',
  status: 'opt-in',
  statusNote: 'Off until nexus_runtime_url and nexus_runtime_token_file are set in node.json. Then it is automatic while both engines have a model to serve. The slot_split setting changes the memory, context size and cache size.',
  sources: [
    { path: 'P2P-AI-Nodes/Go/internal/node/slot_split.go', symbols: ['SplitSlots', 'slotContention', 'minDemandShare', 'classSlotCaps', 'recomputeSlots', 'slotGate', 'SlotSplitConfig'] },
    { path: 'P2P-AI-Nodes/Go/internal/node/config.go', symbols: ['MaxConcurrentJobs', 'MaxContextTokens', 'SlotSplit'] },
    { path: 'P2P-AI-Nodes/Go/internal/node/model_class.go', symbols: ['ModelClass'] },
  ],
  formula: 'pick the n and o with the highest share_n × n ÷ (1 + 0.15(n − 1)) + share_o × o ÷ (1 + 0.15(o − 1));  n + o ≤ job limit;  (n + o) × 1 GB ≤ free memory;  n and o ≤ their caps;  each at least 1 when that fits',
  archetype: 'matrix',
  nodes: ['Free memory', 'Demand', 'Native engine', 'Ollama'],
  controls: [
    { id: 'jobs', label: 'Jobs at once (node limit)', min: 1, max: 40, step: 1, value: 2 },
    { id: 'mem', label: 'Free memory for context', min: 0, max: 32, step: 1, value: 8, unit: 'GB' },
    { id: 'share', label: 'Demand for native engine', min: 0, max: 100, step: 5, value: 50, unit: '%' },
  ],
  modes: [
    { id: 'medium', label: 'Medium model, or unknown' },
    { id: 'small', label: 'Small model' },
    { id: 'big', label: 'Big model' },
  ],

  /**
   * @param {{jobs:number, mem:number, share:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'small', 'medium' or 'big': the size class from `ModelClass`.
   */
  model(p, mode) {
    const caps = CAPS[mode] || CAPS.medium;
    const r = splitSlots(p.mem, p.jobs, p.share / 100, caps);
    const total = r.native + r.ollama;
    const fits = Math.floor(p.mem / GB_EACH);
    const size = {
      small: 'under 30 billion parameters',
      medium: '30 to under 600 billion parameters',
      big: '600 billion parameters or more',
    }[mode] || 'unknown';
    const reason = total === 0
      ? 'not enough memory'
      : (total === p.jobs ? 'the job limit of the node' : (total === fits ? 'the free memory' : 'the caps for this model size'));
    // One engine is left out only when two requests cannot fit; that is SplitSlots' second pass.
    const engineState = (n) => (n > 0 ? 'ok' : (total > 0 ? 'warn' : 'bad'));

    return {
      metric: { label: 'Requests at once', value: total, unit: 'requests', limit: p.jobs },
      steps: [
        {
          title: 'How many requests fit in memory',
          text: `Each running request keeps its text so far, its context, in memory. With the default sizes (8192 tokens, 131072 bytes each) that takes ${GB_EACH} GB for one request. A token is a word or part of a word. The node measures its free memory by itself.`,
          node: 0,
          state: fits >= 2 ? 'ok' : (fits === 1 ? 'warn' : 'bad'),
          kv: [['Free memory', `${p.mem} GB`], ['One request needs', `${GB_EACH} GB`], ['Fit in memory', `${fits}`, fits >= 2 ? 'good' : 'warn']],
        },
        {
          title: 'What the network asks for',
          text: 'The gateway tells the node what share of requests goes to each engine. Until it does, the node uses half and half. No share counts as less than 5 percent, so a quiet engine is not forgotten.',
          node: 1,
          state: 'ok',
          kv: [['Native engine', `${p.share}%`], ['Ollama', `${100 - p.share}%`], ['Model size', size]],
          meter: {
            title: 'Share of demand',
            total: 100,
            parts: [{ value: p.share, cls: 'accent' }, { value: 100 - p.share, cls: 'cyan' }],
            left: 'Native engine',
            right: 'Ollama',
          },
        },
        {
          title: 'Places for the native engine',
          text: r.native > 0
            ? 'The node tries every pair of counts. Each extra request on an engine slows the others there, so it is worth a little less than the one before. The best pair that fits wins.'
            : (total > 0
              ? 'There is room for one request only, and the other engine is worth more or the same. This engine gets no place.'
              : 'Not even one request fits in memory, so this engine takes no requests.'),
          node: 2,
          state: engineState(r.native),
          kv: [['Native engine, at once', `${r.native}`, r.native > 0 ? 'good' : 'warn'], ['Most for this model size', `${caps[0]}`]],
        },
        {
          title: 'Places for Ollama',
          text: total === 0
            ? 'Not even one request fits in memory, so this engine takes no requests either.'
            : `The node runs ${total} at once. What holds it there: ${reason}. A request for an engine with no free place is refused at once as "busy", so the gateway can use another node.`,
          node: 3,
          state: engineState(r.ollama),
          kv: [['Ollama, at once', `${r.ollama}`, r.ollama > 0 ? 'good' : 'warn'], ['Most for this model size', `${caps[1]}`], ['Held back by', reason]],
          meter: {
            title: 'Jobs at once',
            total: p.jobs,
            parts: [
              { value: r.native, cls: 'accent' },
              { value: r.ollama, cls: 'cyan' },
              { value: p.jobs - total, cls: 'dim' },
            ],
            left: `Native ${r.native}, Ollama ${r.ollama}`,
            right: `Node limit ${p.jobs}`,
          },
        },
      ],
    };
  },

  // Worked by hand from SplitSlots. One request needs 1 GB. Worth of s requests on one engine at full weight:
  // f(1) = 1, f(2) = 2/1.15 = 1.739, f(3) = 3/1.3 = 2.308, f(4) = 4/1.45 = 2.759, f(5) = 5/1.6 = 3.125,
  // f(6) = 6/1.75 = 3.429, f(7) = 7/1.9 = 3.684. f always rises, so the total is always as large as allowed.
  // 1. Job limit 2, 8 GB, half and half: each engine keeps one. 1 + 1 = 2.
  // 2. Limit 40, 8 GB, half and half, medium: 8 fit. 4 + 4 is worth 2.759, 3 + 5 only 2.716. Total 8.
  // 3. Limit 40, 32 GB, big (caps 10 and 5): both caps are reached. 10 + 5 = 15.
  // 4. Limit 40, 1 GB: two do not fit, so one engine is dropped. 0 + 1 and 1 + 0 are worth the same and the first
  //    one tried, 0 + 1, stays. Total 1, on Ollama.
  // 5. Limit 40, 0 GB: nothing fits. 0.
  // 6. Limit 1, 8 GB, all demand on the native engine: 1 + 0 is worth 1 and 0 + 1 only 0.05. Total 1, native.
  checks: [
    { params: { jobs: 2, mem: 8, share: 50 }, mode: 'medium', metric: 2, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { jobs: 40, mem: 8, share: 50 }, mode: 'medium', metric: 8, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { jobs: 40, mem: 32, share: 50 }, mode: 'big', metric: 15, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { jobs: 40, mem: 1, share: 50 }, mode: 'medium', metric: 1, states: ['warn', 'ok', 'warn', 'ok'] },
    { params: { jobs: 40, mem: 0, share: 50 }, mode: 'medium', metric: 0, states: ['bad', 'ok', 'bad', 'bad'] },
    { params: { jobs: 1, mem: 8, share: 100 }, mode: 'medium', metric: 1, states: ['ok', 'ok', 'ok', 'warn'] },
  ],
};
