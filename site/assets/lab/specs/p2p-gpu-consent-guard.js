/**
 * File: site/assets/lab/specs/p2p-gpu-consent-guard.js
 * Purpose: Visual Lab spec for the owner's yes before a gateway may use an idle computer for extra model work.
 *          It follows `idleWorkAllowed` and `IdleBlockers` in P2P-AI-Nodes/Go/internal/node/selftrain.go: the node
 *          refuses the job unless its owner opted in, and it lists every reason why it is not idle right now.
 * Inputs:  slider values (GPU use, time since the last key press, idle minutes used today) cleaned by
 *          ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure comparisons on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79).
 * Source of every constant: `defaultSelfTraining` sets Enabled false, Kinds ["eval"], IdleAfterS 600,
 *          MaxMinutesPerDay 180, MaxGPUUtilPct 10, RequireNoUserInput true and AllowGPUWithLoadedModels false.
 *          The comparisons are the ones in `IdleBlockers`: GPU use above the limit, input younger than IdleAfterS,
 *          minutes at or above the daily limit. `evalMaxTasks` in selftrain_eval.go is 16. The gateway's own list
 *          of settings (admin_ui.go) marks SELF_TRAINING as experimental, so the lab does too.
 */

/** MaxGPUUtilPct: above this share of GPU use the node is not idle. */
const GPU_LIMIT_PCT = 10;
/** IdleAfterS: 600 seconds, here in minutes. */
const IDLE_AFTER_MIN = 600 / 60;
/** MaxMinutesPerDay: idle work allowed on one day. */
const DAY_LIMIT_MIN = 180;

export default {
  id: 'p2p-gpu-consent-guard',
  title: 'Your yes before others use your idle GPU for tests',
  summary: 'When a computer is idle, a gateway can send it short test questions for a model it already has loaded. The node refuses unless its owner allowed this in the settings of that computer. Even then the node checks itself first and says no while the GPU or a person is busy.',
  status: 'experimental',
  statusNote: 'Off by default on both sides. The owner sets "enabled": true under self_training in node.json, or P2P_NODE_SELF_TRAINING=1 for a container. The gateway needs GATEWAY_SELF_TRAINING, which it marks as experimental.',
  sources: [
    { path: 'P2P-AI-Nodes/Go/internal/node/selftrain.go', symbols: ['defaultSelfTraining', 'IdleBlockers', 'idleWorkAllowed', 'MaxGPUUtilPct', 'IdleAfterS', 'MaxMinutesPerDay', 'AllowGPUWithLoadedModels', 'RequireNoUserInput'] },
    { path: 'P2P-AI-Nodes/Go/internal/node/selftrain_eval.go', symbols: ['handleEvalJob', 'evalStopReason', 'evalMaxTasks', 'evalModelLoaded'] },
    { path: 'P2P-AI-Nodes/Go/internal/node/node.go', symbols: ['idleWorkAllowed', 'self_training_disabled'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/admin_ui.go', symbols: ['SELF_TRAINING', 'EXPERIMENTAL'] },
  ],
  formula: 'reasons = not opted in + (GPU use > 10 %, or no GPU reading with a model loaded) + (last key press < 600 s ago) + (minutes today ≥ 180);  start only at 0 reasons, held for 600 s',
  archetype: 'shield',
  nodes: ['Gateway', 'Owner\'s setting', 'Idle checks', 'Test on this computer'],
  controls: [
    { id: 'gpu', label: 'GPU in use', min: 0, max: 100, step: 1, value: 5, unit: '%' },
    { id: 'away', label: 'Since last key or mouse use', min: 0, max: 30, step: 1, value: 15, unit: 'min' },
    { id: 'used', label: 'Idle work done today', min: 0, max: 240, step: 5, value: 30, unit: 'min' },
  ],
  modes: [
    { id: 'yes', label: 'Owner said yes' },
    { id: 'blind', label: 'Yes, GPU use not readable' },
    { id: 'off', label: 'Default: owner said nothing' },
  ],

  /**
   * @param {{gpu:number, away:number, used:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'yes' (opted in, the GPU reports its use), 'blind' (opted in, no GPU reading, one model
   *   loaded) or 'off' (the default settings).
   * The rules left out here (jobs running, CPU, memory, heat, time window, battery, disk) are taken as met.
   */
  model(p, mode) {
    const enabled = mode !== 'off';
    const known = mode !== 'blind';
    // IdleBlockers, in the order of the code. The words are the fixed tokens the node reports.
    const optOut = !enabled;
    const gpuBusy = known ? p.gpu > GPU_LIMIT_PCT : true;
    const person = p.away < IDLE_AFTER_MIN;
    const spent = p.used >= DAY_LIMIT_MIN;
    const words = [];
    if (optOut) words.push('disabled');
    if (gpuBusy) words.push(known ? 'gpu_util' : 'gpu_unknown_model_loaded');
    if (person) words.push('user_input');
    if (spent) words.push('minutes_budget');
    const n = words.length;
    const seen = (busy) => (busy ? 'warn' : 'ok');

    return {
      metric: { label: 'Reasons to say no', value: n, unit: 'reasons' },
      steps: [
        {
          title: 'The gateway sends test questions',
          text: 'The gateway wants to know how well a model answers. It sends short questions to a computer that says it is idle. The model must already be loaded. This job never loads one.',
          node: 0,
          state: 'ok',
          kv: [['Name of the job', 'eval_job'], ['Largest number of questions', '16']],
        },
        {
          title: 'Did the owner say yes?',
          text: enabled
            ? 'The owner turned this on in the settings of this computer. The setting belongs to the computer. A gateway cannot change it.'
            : 'The owner did not turn this on. The node refuses the job before any of its work starts, whatever the gateway believes.',
          node: 1,
          state: enabled ? 'ok' : 'bad',
          kv: enabled
            ? [['Setting', 'self_training enabled', 'good'], ['Allowed kinds', 'eval']]
            : [['Setting', 'self_training off (default)', 'bad'], ['Answer', 'self_training_disabled', 'bad']],
        },
        {
          title: 'Is the GPU free?',
          text: known
            ? (gpuBusy
              ? `The GPU is ${p.gpu} % in use. Above ${GPU_LIMIT_PCT} % the node counts as busy, so the work of its owner is not disturbed.`
              : `The GPU is ${p.gpu} % in use. Up to ${GPU_LIMIT_PCT} % counts as idle.`)
            : 'This computer cannot say how busy its GPU is, and a model is loaded. The node then plays safe and counts as busy, unless the owner allows it with one more setting.',
          node: 2,
          state: seen(gpuBusy),
          kv: [['GPU in use', known ? `${p.gpu} %` : 'not readable', gpuBusy ? 'warn' : 'good'], ['Limit', `${GPU_LIMIT_PCT} %`]],
          meter: known ? { title: 'GPU in use', total: 100, parts: [{ value: p.gpu, cls: gpuBusy ? 'warn' : 'ok' }], marks: [{ value: GPU_LIMIT_PCT }], left: `${p.gpu} %`, right: `Limit ${GPU_LIMIT_PCT} %` } : undefined,
        },
        {
          title: 'Is a person using the computer?',
          text: person
            ? `The last key press or mouse move was ${p.away} min ago. The node waits until ${IDLE_AFTER_MIN} min have passed. Only Windows reports this time to the node.`
            : `Nobody touched the computer for ${p.away} min. The rule asks for at least ${IDLE_AFTER_MIN} min. Only Windows reports this time to the node.`,
          node: 2,
          state: seen(person),
          kv: [['Last key or mouse use', `${p.away} min ago`, person ? 'warn' : 'good'], ['Needed', `${IDLE_AFTER_MIN} min`]],
        },
        {
          title: 'Is there time left today?',
          text: spent
            ? `The idle work of today already took ${p.used} min. The limit for one day is ${DAY_LIMIT_MIN} min, so nothing more starts until tomorrow.`
            : `Idle work took ${p.used} min today. The limit for one day is ${DAY_LIMIT_MIN} min.`,
          node: 2,
          state: seen(spent),
          kv: [['Left today', `${Math.max(0, DAY_LIMIT_MIN - p.used)} min`, spent ? 'warn' : 'good']],
          meter: { title: 'Idle work today', total: 240, parts: [{ value: p.used, cls: spent ? 'over' : 'used' }], marks: [{ value: DAY_LIMIT_MIN }], left: `${p.used} min`, right: `Limit ${DAY_LIMIT_MIN} min` },
        },
        {
          title: n === 0 ? 'The test may start' : 'The test does not start',
          text: n === 0
            ? `No reason speaks against it. The node still waits until this has been true for ${IDLE_AFTER_MIN} min without a break. When a real request arrives or a person comes back, a running test stops.`
            : (optOut
              ? 'Without the owner\'s yes the answer is always no. The other rules cannot change that.'
              : `The node reports ${n === 1 ? 'one reason' : `${n} reasons`} and refuses with "not_idle". It looks again later.`),
          node: 3,
          state: n === 0 ? 'ok' : (optOut ? 'bad' : 'warn'),
          kv: words.length ? words.map((w, i) => [`Reason ${i + 1}`, w, w === 'disabled' ? 'bad' : 'warn']) : [['Reasons', 'none', 'good']],
        },
      ],
    };
  },

  // Worked by hand from IdleBlockers with the default limits (10 %, 600 s, 180 min).
  // 1. Opted in, GPU 5 %, away 15 min, 30 min used: 5 is not above 10, 900 s is not below 600 s, 30 < 180. 0.
  // 2. Opted in, GPU 10 %, away 10 min, 175 min used: 10 is not above 10, 600 s is not below 600 s, 175 < 180. 0.
  // 3. Opted in, GPU 11 %, away 9 min, 180 min used: 11 > 10, 540 s < 600 s, 180 is not below 180. 1 + 1 + 1 = 3.
  // 4. No GPU reading and a model loaded, away 15 min, 30 min used: only the GPU rule speaks against it. 1.
  // 5. Default settings, GPU 50 %, away 15 min, 30 min used: not opted in and the GPU is busy. 1 + 1 = 2.
  checks: [
    { params: { gpu: 5, away: 15, used: 30 }, mode: 'yes', metric: 0, states: ['ok', 'ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { gpu: 10, away: 10, used: 175 }, mode: 'yes', metric: 0, states: ['ok', 'ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { gpu: 11, away: 9, used: 180 }, mode: 'yes', metric: 3, states: ['ok', 'ok', 'warn', 'warn', 'warn', 'warn'] },
    { params: { gpu: 5, away: 15, used: 30 }, mode: 'blind', metric: 1, states: ['ok', 'ok', 'warn', 'ok', 'ok', 'warn'] },
    { params: { gpu: 50, away: 15, used: 30 }, mode: 'off', metric: 2, states: ['ok', 'bad', 'warn', 'ok', 'ok', 'bad'] },
  ],
};
