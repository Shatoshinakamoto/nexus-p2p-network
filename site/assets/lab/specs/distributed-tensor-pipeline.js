/**
 * File: site/assets/lab/specs/distributed-tensor-pipeline.js
 * Purpose: Visual Lab spec for the memory check of one machine that runs a part of a split model. It follows
 *          `GgmlStageExecutor::load` in P2P-AI-Distributed/CPP/runtime/src/ggml_stage.cpp: the weights are loaded
 *          once, every conversation slot gets its own KV cache, a reserve is added, and a GPU with too little free
 *          memory is refused before anything is allocated.
 * Inputs:  slider values (conversations at once, context length, free GPU memory) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79); no
 *           loops (CWE-400).
 * Source of every constant: the 5 % and 256 MiB of reserve and the 4 bytes for one number are in
 *          `GgmlStageExecutor::load`. `kMaxStageSessions` = 16 and the defaults `sessions` = 1 and `n_ctx` = 512
 *          are in ggml_stage.hpp. A model is split into exactly two stages (stage_head.cpp refuses any other plan),
 *          and p2p_stage_worker runs the last one. The stage itself (12 layers, 234 MiB of weights, 6 MiB of KV cache at a context
 *          of 512) is the example line in docs/commands/p2p-stage-worker.md, not a measurement of this lab.
 */

/** Weights of the example stage in MiB: "weights 234 MiB" in docs/commands/p2p-stage-worker.md. */
const WEIGHTS_MIB = 234;

/** Layers of the example stage: "--layers 12:24" on the same page, so 24 - 12. */
const LAYERS = 12;

/**
 * Numbers stored for one position in one cache table. It follows from the same example line:
 * 6 MiB = 2 tables x 12 layers x KV_DIM x 512 positions x 4 bytes, so KV_DIM = 128.
 */
const KV_DIM = 128;

/** Bytes of one stored number: sizeof(float) in `GgmlStageExecutor::load`. */
const FLOAT_BYTES = 4;

/** Fixed part of the reserve in MiB: "256ull << 20" bytes in `GgmlStageExecutor::load`. */
const RESERVE_MIB = 256;

/** Bytes in one MiB. */
const MIB = 1024 * 1024;

/** Writes "1 thing" or "3 things". */
const count = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;

export default {
  id: 'distributed-tensor-pipeline',
  title: 'How many conversations one part of a split model can hold',
  summary: 'A large model can be split by layers over two machines. Each machine loads the weights of its own layers once. Every conversation then needs its own KV cache, which is the model\'s working memory for that text. Before it starts on a GPU, the machine adds all of this up and refuses if it does not fit.',
  status: 'opt-in',
  statusNote: 'Runs only when you start p2p_stage_worker, built with -DP2PGPU_WITH_LLAMA=ON. It uses the processor unless --backend names a GPU. --sessions sets the conversations (1 to 16, default 1), --n-ctx the context length (default 512).',
  sources: [
    { path: 'P2P-AI-Distributed/CPP/runtime/src/ggml_stage.cpp', symbols: ['GgmlStageExecutor', 'need_kv', 'need_w', 'free_b', 'gpu_dev', 'kv_dim', 'ResourceExhausted'] },
    { path: 'P2P-AI-Distributed/CPP/runtime/include/p2pgpu/ggml_stage.hpp', symbols: ['GgmlStageConfig', 'kMaxStageSessions', 'n_ctx', 'sessions'] },
    { path: 'P2P-AI-Distributed/CPP/runtime/src/stage_worker.cpp', symbols: ['run_stage_worker', 'busy', 'freed'] },
    { path: 'docs/commands/p2p-stage-worker.md', symbols: ['p2p_stage_worker', 'ResourceExhausted', 'Vulkan0'] },
  ],
  formula: 'cache = 2 × layers × 128 × context × 4 bytes × conversations;  needed = (weights + cache) × 1.05 + 256 MiB;  on a GPU: refuse if needed > free',
  archetype: 'pipeline',
  nodes: ['Weights, once', 'A cache for each', 'Memory check', 'Open places'],
  controls: [
    { id: 'sessions', label: 'Conversations at once', min: 1, max: 16, step: 1, value: 1 },
    { id: 'ctx', label: 'Context length', min: 512, max: 32768, step: 512, value: 512, unit: 'tokens' },
    { id: 'free', label: 'Free GPU memory', min: 256, max: 8192, step: 256, value: 1024, unit: 'MiB' },
  ],
  modes: [
    { id: 'gpu', label: 'On a GPU' },
    { id: 'cpu', label: 'On the processor (CPU)' },
  ],

  /**
   * @param {{sessions:number, ctx:number, free:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'gpu' (the free memory is checked) or 'cpu' (the code makes no such check).
   */
  model(p, mode) {
    const gpu = mode !== 'cpu';
    // load: need_kv = 2 * nl * kv_dim * n_ctx * sizeof(float) * sessions
    const oneCache = (2 * LAYERS * KV_DIM * p.ctx * FLOAT_BYTES) / MIB;
    const caches = oneCache * p.sessions;
    // load: need = need_w + need_kv + (need_w + need_kv) / 20 + 256 MiB
    const reserve = (WEIGHTS_MIB + caches) / 20 + RESERVE_MIB;
    const need = WEIGHTS_MIB + caches + reserve;
    // load: only when gpu_dev is set: refuse if free_b > 0 and need > free_b
    const refused = gpu && need > p.free;
    const places = refused ? 0 : p.sessions;
    const mib = (v) => `${v.toFixed(1)} MiB`;
    const spare = Math.max(0, p.free - need);

    return {
      metric: { label: 'Memory needed', value: need, unit: 'MiB', limit: gpu ? p.free : null },
      steps: [
        {
          title: 'Count the weights of its own layers',
          text: `Weights are the learned numbers of a model. The machine in this example runs the last ${LAYERS} layers. It loads only those and the output part of the model. All conversations share this one copy.`,
          node: 0,
          state: 'ok',
          kv: [['Layers on this machine', `${LAYERS}`], ['Weights', mib(WEIGHTS_MIB)], ['Copies', '1']],
        },
        {
          title: 'Add a KV cache for each conversation',
          text: `The KV cache holds what the model worked out about the text so far. It has room for ${p.ctx} tokens, which are pieces of words. Conversations never share a cache, so ${count(p.sessions, 'cache')} must fit.`,
          node: 1,
          state: 'ok',
          kv: [['One cache', mib(oneCache)], ['Caches', `${p.sessions}`], ['All caches', mib(caches), 'hot']],
        },
        {
          title: gpu ? 'Compare with the free GPU memory' : 'No such check on the processor',
          text: !gpu
            ? 'The program adds up the same amount, but it compares it with free memory only on a GPU. On the processor it goes straight on. If the computer has too little memory, loading can fail later.'
            : (refused
              ? 'With a reserve of 5 percent and 256 MiB, this is more than the free memory. The program stops before it uses any of it. It says to use fewer layers, fewer sessions or a smaller context.'
              : 'With a reserve of 5 percent and 256 MiB, everything fits in the free memory. The program goes on and loads the weights.'),
          node: 2,
          state: refused ? 'bad' : (gpu ? 'ok' : 'warn'),
          kv: [
            ['Reserve', mib(reserve)],
            ['Needed', mib(need), refused ? 'bad' : 'good'],
            ['Free on the GPU', gpu ? mib(p.free) : 'not checked'],
          ],
          meter: {
            title: 'Memory',
            total: gpu ? Math.max(p.free, need) : need,
            parts: [
              { value: WEIGHTS_MIB, cls: 'cyan' },
              { value: caches, cls: refused ? 'over' : 'violet' },
              { value: reserve, cls: 'amber' },
              { value: gpu ? spare : 0, cls: 'dim' },
            ],
            left: 'weights, caches, reserve',
            right: gpu ? `${mib(p.free)} free` : 'not compared',
          },
        },
        {
          title: refused ? 'The machine does not start' : 'Wait for conversations',
          text: refused
            ? 'Nothing was loaded, so this machine cannot serve any conversation of the split model.'
            : `The machine serves ${count(p.sessions, 'conversation')} at the same time. While every place is taken it accepts no new connection. A new caller waits for a free place and may give up after its own time limit.`,
          node: 3,
          state: refused ? 'bad' : 'ok',
          kv: [['Open places', `${places}`, refused ? 'bad' : 'good'], ['Most the code allows', '16']],
        },
      ],
    };
  },

  // Worked by hand from GgmlStageExecutor::load. One cache is 2 x 12 x 128 x context x 4 bytes, which is
  // context x 12 / 1024 MiB: 6 MiB at 512 tokens and 384 MiB at 32768.
  // 1. 1 conversation at 512: 234 + 6 = 240; 240 x 1.05 = 252; plus 256 = 508. 508 <= 1024, so it starts.
  // 2. 16 conversations at 512: 234 + 96 = 330; 330 x 1.05 = 346.5; plus 256 = 602.5. It starts.
  // 3. 1 conversation at 512 with 256 MiB free: 508 > 256, so it is refused.
  // 4. 16 conversations at 32768: 234 + 6144 = 6378; x 1.05 = 6696.9; plus 256 = 6952.9. 6952.9 > 1024: refused.
  // 5. The same on the processor: still 6952.9, but nothing is compared, so it goes on.
  checks: [
    { params: { sessions: 1, ctx: 512, free: 1024 }, mode: 'gpu', metric: 508, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { sessions: 16, ctx: 512, free: 1024 }, mode: 'gpu', metric: 602.5, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { sessions: 1, ctx: 512, free: 256 }, mode: 'gpu', metric: 508, states: ['ok', 'ok', 'bad', 'bad'] },
    { params: { sessions: 16, ctx: 32768, free: 1024 }, mode: 'gpu', metric: 6952.9, states: ['ok', 'ok', 'bad', 'bad'] },
    { params: { sessions: 16, ctx: 32768, free: 1024 }, mode: 'cpu', metric: 6952.9, states: ['ok', 'ok', 'warn', 'ok'] },
  ],
};
