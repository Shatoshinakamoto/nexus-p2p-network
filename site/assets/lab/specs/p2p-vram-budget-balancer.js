/**
 * File: site/assets/lab/specs/p2p-vram-budget-balancer.js
 * Purpose: Visual Lab spec for the layer planner that shares one model between two GPUs. It follows
 *          `plan_pipeline` in P2P-AI-Distributed/CPP/runtime/include/p2pgpu/pipeline_planner.hpp: check the
 *          link, work out how many layers each GPU can hold, refuse if the sum is too small, and otherwise
 *          share the layers in proportion.
 * Inputs:  slider values (layers in the model, free memory of GPU A and GPU B) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no other files.
 * Security: pure arithmetic on bounded whole numbers far below 2^53 (CWE-20, CWE-190); text only (CWE-79);
 *           no loops (CWE-400).
 * Source of every constant: `PlannerInput` in pipeline_planner.hpp has the defaults `reserve_permille` = 50 and
 *          `max_link_latency_us` = 2000. The example model (480 MiB of weights and 32 MiB of working memory for
 *          each layer, 1 GiB of overhead for each GPU, a 300 µs link) is the one in
 *          P2P-AI-Distributed/CPP/runtime/src/smoke_main.cpp. The 45,000 µs far link is the one `test_planner`
 *          in P2P-AI-Distributed/CPP/runtime/tests/test_runtime.cpp expects to be refused.
 */

const MIB = 1048576;
const GIB = 1024 * MIB;
/** pipeline_planner.hpp `reserve_permille`: 50 of every 1000 bytes of free memory stay unused (5%). */
const RESERVE_PERMILLE = 50;
/** pipeline_planner.hpp `max_link_latency_us`: a slower link between two GPUs is refused. */
const MAX_LINK_US = 2000;
/** smoke_main.cpp `weight_bytes_per_layer` + `kv_bytes_per_layer`: memory for one layer. */
const PER_LAYER = 480 * MIB + 32 * MIB;
/** smoke_main.cpp `runtime_overhead_bytes`: memory each GPU needs before it holds any layer. */
const OVERHEAD = GIB;
/** smoke_main.cpp `link_latency_us` and the refused link in test_runtime.cpp `test_planner`. */
const NEAR_US = 300;
const FAR_US = 45000;

/**
 * The capacity part of `plan_pipeline` for one GPU.
 * @param {number} gib Free GPU memory in GiB.
 * @param {number} layers Layers in the model.
 * @returns {{usable:number, max:number}} Usable bytes and the most layers this GPU can hold.
 */
function capacity(gib, layers) {
  const afterReserve = Math.floor((gib * GIB) / 1000) * (1000 - RESERVE_PERMILLE);
  const usable = afterReserve > OVERHEAD ? afterReserve - OVERHEAD : 0;
  return { usable, max: Math.min(Math.floor(usable / PER_LAYER), layers) };
}

/** Bytes as GiB with one decimal. */
const gib = (bytes) => `${(bytes / GIB).toFixed(1)} GiB`;

export default {
  id: 'p2p-vram-budget-balancer',
  title: 'Sharing one model between two GPUs',
  summary: 'A model is a stack of layers. The planner works out how many layers fit in the free memory of each GPU, keeps a small reserve, and shares the layers in proportion. It never adds the memory of two GPUs into one big pool. A link that is too slow is refused.',
  status: 'experimental',
  statusNote: 'Planner code that no live job uses yet. Only a small test program (CMake target smoke) and the tests call plan_pipeline. Live split jobs take their layer ranges from the plan the gateway signs, not from this rule.',
  sources: [
    { path: 'P2P-AI-Distributed/CPP/runtime/include/p2pgpu/pipeline_planner.hpp', symbols: ['plan_pipeline', 'PlannerInput', 'DeviceInfo', 'reserve_permille', 'max_link_latency_us', 'InsufficientCapacity', 'LatencyTooHigh'] },
    { path: 'P2P-AI-Distributed/CPP/runtime/src/smoke_main.cpp', symbols: ['layer_count', 'weight_bytes_per_layer', 'kv_bytes_per_layer', 'runtime_overhead_bytes', 'link_latency_us'] },
    { path: 'P2P-AI-Distributed/CPP/runtime/tests/test_runtime.cpp', symbols: ['test_planner', 'LatencyTooHigh', 'InsufficientCapacity'] },
  ],
  formula: 'max = min(layers, floor((free × 95% − 1 GiB) ÷ 512 MiB));  refuse if maxA + maxB < layers;  share = floor(layers × max ÷ (maxA + maxB)), leftover to the largest remainder',
  archetype: 'tiers',
  nodes: ['Link between GPUs', 'GPU A', 'GPU B', 'Layer plan'],
  controls: [
    { id: 'layers', label: 'Layers in the model', min: 1, max: 160, step: 1, value: 80, unit: 'layers' },
    { id: 'gpuA', label: 'Free memory on GPU A', min: 1, max: 48, step: 1, value: 24, unit: 'GiB' },
    { id: 'gpuB', label: 'Free memory on GPU B', min: 1, max: 48, step: 1, value: 24, unit: 'GiB' },
  ],
  modes: [
    { id: 'near', label: 'Close link, 0.3 ms' },
    { id: 'far', label: 'Far link, 45 ms' },
  ],

  /**
   * @param {{layers:number, gpuA:number, gpuB:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'near' (300 µs between the GPUs) or 'far' (45,000 µs).
   */
  model(p, mode) {
    const link = mode === 'far' ? FAR_US : NEAR_US;
    const linkOk = link <= MAX_LINK_US;
    const a = capacity(p.gpuA, p.layers);
    const b = capacity(p.gpuB, p.layers);
    const sum = a.max + b.max;
    const fits = sum >= p.layers;
    let onA = 0;
    let onB = 0;
    if (linkOk && fits) {
      onA = Math.floor((p.layers * a.max) / sum);
      onB = Math.floor((p.layers * b.max) / sum);
      // At most one layer is left over with two GPUs. It goes to the larger remainder; a tie goes to GPU A.
      if (onA + onB < p.layers) {
        if ((p.layers * a.max) % sum >= (p.layers * b.max) % sum) onA += 1;
        else onB += 1;
      }
    }

    const gpuStep = (name, node, free, cap, share) => ({
      title: linkOk ? `How much fits on ${name}` : `${name} is not looked at`,
      text: linkOk
        ? `${name} has ${free} GiB free. The planner keeps 5% in reserve. In this example 1 GiB more is needed before any layer is loaded and each layer takes 512 MiB, so there is room for at most ${cap.max} here. The model has ${p.layers}.`
        : `The slow link already stopped the plan, so the free memory of ${name} does not matter.`,
      node,
      state: linkOk && cap.max > 0 ? 'ok' : 'warn',
      kv: linkOk
        ? [['Free memory', `${free} GiB`], ['Usable for layers', gib(cap.usable)], ['Most layers', cap.max, cap.max > 0 ? 'good' : 'warn'], ['Layers given', share]]
        : [['Free memory', `${free} GiB`], ['Layers given', 0]],
      meter: !linkOk ? undefined : {
        title: `Memory of ${name}`,
        total: free * GIB,
        parts: [
          { value: share * PER_LAYER, cls: 'ok' },
          { value: Math.min(OVERHEAD, free * GIB), cls: 'dim' },
        ],
        left: `Layers ${gib(share * PER_LAYER)}`,
        right: `Free ${free} GiB`,
      },
    });

    const planned = linkOk && fits;
    let lastTitle = 'The layers are shared';
    let lastText = `The model has ${p.layers} ${p.layers === 1 ? 'layer' : 'layers'} and both GPUs together have room for ${sum}. GPU A gets ${onA} and GPU B gets ${onB}, in proportion to what each can hold.`;
    if (!linkOk) {
      lastTitle = 'No plan';
      lastText = 'The planner answers LatencyTooHigh. No layer is given to any GPU.';
    } else if (!fits) {
      lastTitle = 'The model does not fit';
      lastText = `The model has ${p.layers} ${p.layers === 1 ? 'layer' : 'layers'}, but both GPUs together have room for only ${sum}. The planner answers InsufficientCapacity and gives out nothing.`;
    }

    return {
      metric: { label: 'Layers on GPU A', value: onA, unit: 'layers' },
      steps: [
        {
          title: linkOk ? 'The link is fast enough' : 'The link is too slow',
          text: linkOk
            ? `Every piece of the answer crosses this link, so it is checked first. It takes ${link} µs and up to ${MAX_LINK_US} µs is allowed.`
            : `Every piece of the answer crosses this link, so it is checked first. It takes ${link} µs, more than the ${MAX_LINK_US} µs that are allowed.`,
          node: 0,
          state: linkOk ? 'ok' : 'bad',
          kv: [['Link delay', `${link} µs`, linkOk ? 'good' : 'bad'], ['Most allowed', `${MAX_LINK_US} µs`]],
        },
        gpuStep('GPU A', 1, p.gpuA, a, onA),
        gpuStep('GPU B', 2, p.gpuB, b, onB),
        {
          title: lastTitle,
          text: lastText,
          node: 3,
          state: planned ? 'ok' : 'bad',
          kv: [
            ['Layers in the model', p.layers],
            ['Both GPUs could hold', linkOk ? sum : 'not worked out', planned ? 'good' : 'bad'],
            ['GPU A', onA],
            ['GPU B', onB],
          ],
          meter: {
            title: 'Layers of the model',
            total: p.layers,
            parts: [
              { value: onA, cls: 'cyan' },
              { value: onB, cls: 'violet' },
              { value: p.layers - onA - onB, cls: 'over' },
            ],
            left: `Placed ${onA + onB}`,
            right: `Not placed ${p.layers - onA - onB}`,
          },
        },
      ],
    };
  },

  // Worked by hand from plan_pipeline. One layer is 480 + 32 = 512 MiB = 536,870,912 bytes.
  // 24 GiB = 25,769,803,776 bytes. / 1000 = 25,769,803. × 950 = 24,481,312,850. − 1 GiB = 23,407,571,026.
  //   / 536,870,912 = 43.6, so 43 layers.
  // 12 GiB: 12,884,901 × 950 − 1 GiB = 11,166,914,126. / 536,870,912 = 20.8, so 20 layers.
  //  8 GiB:  8,589,934 × 950 − 1 GiB =  7,086,695,476. / 536,870,912 = 13.2, so 13 layers.
  // 1. 80 layers, 24 and 24 GiB: 43 + 43 = 86 is enough. 80 × 43 / 86 = 40 each.
  // 2. 60 layers, 24 and 12 GiB: 43 + 20 = 63. 60 × 43 / 63 = 40 rest 60. 60 × 20 / 63 = 19 rest 3. One layer is
  //    left and goes to the larger rest: GPU A gets 41.
  // 3. 48 layers, 24 and 8 GiB: 43 + 13 = 56. 48 × 43 / 56 = 36 rest 48. 48 × 13 / 56 = 11 rest 8. GPU A gets 37.
  // 4. 80 layers, 24 and 8 GiB: 56 is less than 80, so InsufficientCapacity.
  // 5. A 45,000 µs link is slower than 2000 µs, so LatencyTooHigh before any memory is looked at.
  checks: [
    { params: { layers: 80, gpuA: 24, gpuB: 24 }, mode: 'near', metric: 40, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { layers: 60, gpuA: 24, gpuB: 12 }, mode: 'near', metric: 41, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { layers: 48, gpuA: 24, gpuB: 8 }, mode: 'near', metric: 37, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { layers: 80, gpuA: 24, gpuB: 8 }, mode: 'near', metric: 0, states: ['ok', 'ok', 'ok', 'bad'] },
    { params: { layers: 80, gpuA: 24, gpuB: 24 }, mode: 'far', metric: 0, states: ['bad', 'warn', 'warn', 'bad'] },
  ],
};
