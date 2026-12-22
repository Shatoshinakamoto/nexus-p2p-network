/**
 * File: site/assets/lab/specs/p2p-moe-expert-offload.js
 * Purpose: Visual Lab spec for the gateway's speed estimate of a mixture-of-experts model whose data is spread
 *          over GPU memory, main memory and disk. It follows `predictFromMeasured` in
 *          P2P-AI-Gateways/Go/internal/gateway/diag_benchmark.go and `PredictPeerMoETokPerSec` in
 *          P2P-AI-Gateways/Go/internal/gateway/bandwidth_peer_ranker.go.
 * Inputs:  slider values (read speed of main memory, GPU memory and disk) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); a speed of 0 is replaced by the
 *           code's stand-in before it is used, so nothing is divided by zero (CWE-369); text only (CWE-79).
 * Source of every constant: `PredictPeerMoETokPerSec` replaces a missing GPU or main memory speed by 1 GB/s and
 *          a missing disk speed by 0.5 GB/s. The public diagnostics route in fullstack_uacl_and_mesh_api.go
 *          calls `predictFromMeasured` with 12.0, 0.75 and 0.05 GB. Slider positions are the reader's own
 *          examples. They are not speeds of any real machine.
 */

/** Data read for one token, in GB, as the diagnostics route passes it: often used, sometimes used, seldom used. */
const HOT_GB = 12;
const WARM_GB = 0.75;
const COLD_GB = 0.05;
/** Stand-ins of PredictPeerMoETokPerSec for a speed that is not known, in GB/s. */
const MEMORY_STAND_IN = 1;
const DISK_STAND_IN = 0.5;

/** The speed used in the sum: the known one, or the stand-in when it is 0 or less. */
const orStandIn = (speed, standIn) => (speed <= 0 ? standIn : speed);

export default {
  id: 'p2p-moe-expert-offload',
  title: 'Speed estimate for a mixture-of-experts model',
  summary: 'A mixture-of-experts model has many small parts, called experts, and uses only a few for each token. A token is a short piece of text. The gateway can estimate how fast it would run such a model from how fast each kind of storage can be read.',
  status: 'opt-in',
  statusNote: 'Off by default. An admin grants the scope diagnostics_benchmarks_public with POST /v1/admin/uacl/policy. Then GET /v1/p2p/diagnostics/public shows the estimate.',
  sources: [
    { path: 'P2P-AI-Gateways/Go/internal/gateway/bandwidth_peer_ranker.go', symbols: ['PeerBandwidthSpec', 'PredictPeerMoETokPerSec', 'VramBwGBs', 'RamBwGBs', 'NvmeBwGBs'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/diag_benchmark.go', symbols: ['predictFromMeasured', 'measureLocalPeerSpec', 'MeasuredPeerSpec', 'VRAMPresent'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/fullstack_uacl_and_mesh_api.go', symbols: ['predictFromMeasured', 'UaclDiagnosticsBenchmarksPublic'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/uacl_opt_in.go', symbols: ['diagnostics_benchmarks_public'] },
  ],
  formula: 'seconds per token = 12 ÷ GPU speed + 0.75 ÷ memory speed + 0.05 ÷ disk speed;  tokens a second = 1 ÷ that;  no GPU: GPU speed = memory speed',
  archetype: 'tiers',
  nodes: ['Often used: 12 GB', 'Less used: 0.75 GB', 'Seldom used: 0.05 GB', 'Estimate'],
  controls: [
    { id: 'ram', label: 'Main memory read speed', min: 0, max: 400, step: 5, value: 50, unit: 'GB/s' },
    { id: 'vram', label: 'GPU memory read speed', min: 0, max: 2000, step: 50, value: 500, unit: 'GB/s' },
    { id: 'disk', label: 'Disk read speed', min: 0, max: 20, step: 1, value: 0, unit: 'GB/s' },
  ],
  modes: [
    { id: 'nogpu', label: 'No GPU' },
    { id: 'gpu', label: 'With a GPU' },
  ],

  /**
   * @param {{ram:number, vram:number, disk:number}} p Clean slider values in GB/s. 0 means not measured.
   * @param {string} mode 'nogpu' (often used data is read from main memory) or 'gpu'.
   */
  model(p, mode) {
    const gpu = mode === 'gpu';
    // predictFromMeasured: without a GPU the often used data lives in main memory, so it gets that speed.
    const hotKnown = gpu ? p.vram : p.ram;
    const hotSpeed = orStandIn(hotKnown, MEMORY_STAND_IN);
    const warmSpeed = orStandIn(p.ram, MEMORY_STAND_IN);
    const coldSpeed = orStandIn(p.disk, DISK_STAND_IN);
    const hot = HOT_GB / hotSpeed;
    const warm = WARM_GB / warmSpeed;
    const cold = COLD_GB / coldSpeed;
    const seconds = hot + warm + cold;
    const guessed = [hotKnown, p.ram, p.disk].filter((v) => v <= 0).length;
    const ms = (s) => `${(s * 1000).toFixed(1)} ms`;
    const used = (known, speed) => (known > 0 ? `${speed} GB/s` : `${speed} GB/s, a stand-in`);

    return {
      metric: { label: 'Estimated speed', value: 1 / seconds, unit: 'tokens/s' },
      steps: [
        {
          title: gpu ? 'Often used experts, from GPU memory' : 'Often used experts, from main memory',
          text: gpu
            ? 'The code assumes 12 GB of often used data is read for each token. That is a fixed number in the code. The gateway has no GPU speed test today, so a real gateway always takes the case without a GPU.'
            : 'The code assumes 12 GB of often used data is read for each token. That is a fixed number in the code. Without a GPU this data sits in main memory, so it is read at that speed.',
          node: 0,
          state: hotKnown > 0 ? 'ok' : 'warn',
          kv: [['Speed used', used(hotKnown, hotSpeed), hotKnown > 0 ? 'good' : 'warn'], ['Time for one token', ms(hot)]],
        },
        {
          title: 'Less used experts, from main memory',
          text: 'Another 0.75 GB comes from main memory. This is the one speed the gateway measures itself. It copies a block of memory again and again for a short time.',
          node: 1,
          state: p.ram > 0 ? 'ok' : 'warn',
          kv: [['Speed used', used(p.ram, warmSpeed), p.ram > 0 ? 'good' : 'warn'], ['Time for one token', ms(warm)]],
        },
        {
          title: 'Seldom used experts, from disk',
          text: `The last 0.05 GB comes from disk. The gateway has no disk speed test today, so a real gateway always uses the stand-in of ${DISK_STAND_IN} GB/s. Set the slider above 0 to see what a known speed would change.`,
          node: 2,
          state: p.disk > 0 ? 'ok' : 'warn',
          kv: [['Speed used', used(p.disk, coldSpeed), p.disk > 0 ? 'good' : 'warn'], ['Time for one token', ms(cold)]],
        },
        {
          title: 'The three times are added',
          text: 'One divided by the sum is the estimate. It counts only the time to read data, so it is not a test result. Nothing here reads experts from another machine. That is not built.',
          node: 3,
          state: guessed > 0 ? 'warn' : 'ok',
          kv: [
            ['Time for one token', ms(seconds)],
            ['Estimate', `${(1 / seconds).toFixed(2)} tokens/s`, 'hot'],
            ['Speeds not known', `${guessed} of 3`, guessed > 0 ? 'warn' : 'good'],
          ],
          meter: {
            title: 'Where the time goes',
            total: seconds,
            parts: [
              { value: hot, cls: 'accent' },
              { value: warm, cls: 'green' },
              { value: cold, cls: 'amber' },
            ],
            left: `Often used ${ms(hot)}`,
            right: `Others ${ms(warm + cold)}`,
          },
        },
      ],
    };
  },

  // Worked by hand from predictFromMeasured and PredictPeerMoETokPerSec.
  // 1. No GPU, memory 50, disk not known: 12/50 + 0.75/50 + 0.05/0.5 = 0.24 + 0.015 + 0.1 = 0.355 s.
  //    1 / 0.355 = 2.816901.
  // 2. GPU 900, memory 50, disk 5: 12/900 + 0.75/50 + 0.05/5 = 0.0133333 + 0.015 + 0.01 = 0.0383333 s.
  //    1 / 0.0383333 = 26.086957.
  // 3. No GPU, nothing known: 12/1 + 0.75/1 + 0.05/0.5 = 12.85 s. 1 / 12.85 = 0.0778210.
  // 4. GPU present but its speed not known, memory 50, disk 5: 12/1 + 0.015 + 0.01 = 12.025 s. 1 / 12.025 =
  //    0.0831601.
  checks: [
    { params: { ram: 50, vram: 500, disk: 0 }, mode: 'nogpu', metric: 2.816901, states: ['ok', 'ok', 'warn', 'warn'] },
    { params: { ram: 50, vram: 900, disk: 5 }, mode: 'gpu', metric: 26.086957, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { ram: 0, vram: 0, disk: 0 }, mode: 'nogpu', metric: 0.077821, states: ['warn', 'warn', 'warn', 'warn'] },
    { params: { ram: 50, vram: 0, disk: 5 }, mode: 'gpu', metric: 0.0831601, states: ['warn', 'ok', 'ok', 'warn'] },
  ],
};
