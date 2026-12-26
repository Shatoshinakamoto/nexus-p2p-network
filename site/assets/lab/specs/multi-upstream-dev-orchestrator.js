/**
 * File: site/assets/lab/specs/multi-upstream-dev-orchestrator.js
 * Purpose: Visual Lab spec for a node that works for two gateways. It follows `AllowLoad` and `mainIdle` in
 *          P2P-AI-Nodes/Go/internal/node/scheduler.go: the second gateway may make the node load or unload a
 *          model only when the main gateway has no work there and has been quiet long enough.
 * Inputs:  slider values (seconds since the last job, quiet time needed, jobs of the main gateway) cleaned by
 *          ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79); no
 *           loops (CWE-400).
 * Source of every constant: the defaults in P2P-AI-Nodes/Go/internal/node/config.go: `MainIdleS` = 30 seconds
 *          and `MaxConcurrentJobs` = 2, with `QueueDepth` = 2 waiting jobs, so the third slider stops at 4 jobs.
 *          `UpstreamMainFirst` is the default mode. The code allows a quiet time of
 *          0 to `MaxMainIdleS` = 3600 seconds; the slider stops at 120. A refused `load_model` or `unload_model`
 *          is answered with resource_exhausted, "main upstream busy" (node.go). The node asks `AllowLoad` when
 *          either command arrives, and for `unload_model` once more when it runs.
 */

/** Jobs that run at the same time on the node: `MaxConcurrentJobs` in config.go. More jobs wait. */
const RUN_AT_ONCE = 2;

/** Writes "1 job" or "3 jobs". */
const jobs = (n) => `${n} job${n === 1 ? '' : 's'}`;

export default {
  id: 'multi-upstream-dev-orchestrator',
  title: 'When a second gateway may make your node load or unload a model',
  summary: 'A node can work for several gateways. The first one is the main gateway. Loading a model can push out another one, and unloading can take away the model that the main gateway uses. So a second gateway may ask for either only when the main gateway has no job on the node and has sent none for a while.',
  status: 'opt-in',
  statusNote: 'Used only when the node has a second gateway, for example under "upstreams" in its config. "main_idle_s" sets the quiet time (default 30 seconds). "upstream_mode" is main-first by default; "parallel" turns this rule off.',
  sources: [
    { path: 'P2P-AI-Nodes/Go/internal/node/scheduler.go', symbols: ['AllowLoad', 'mainIdle', 'lastMain', 'MainIdle', 'MaxMainIdleS', 'UpstreamMainFirst', 'UpstreamParallel', 'SetOnline'] },
    { path: 'P2P-AI-Nodes/Go/internal/node/node.go', symbols: ['AllowLoad', 'load_model', 'unload_model', 'resource_exhausted'] },
    { path: 'P2P-AI-Nodes/Go/internal/node/config.go', symbols: ['MainIdleS', 'main_idle_s', 'upstream_mode', 'MaxConcurrentJobs'] },
  ],
  formula: 'allow if no main job is running, and (main is offline, or no main job waits and seconds since its last job ≥ quiet time);  parallel mode: always allow',
  archetype: 'shield',
  nodes: ['Main gateway', 'Second gateway', 'Load check', 'Model memory'],
  controls: [
    { id: 'quiet', label: 'Since the last main job', min: 0, max: 120, step: 1, value: 10, unit: 's' },
    { id: 'need', label: 'Quiet time needed', min: 0, max: 120, step: 1, value: 30, unit: 's' },
    { id: 'main', label: 'Main jobs on the node now', min: 0, max: 4, step: 1, value: 0, unit: 'jobs' },
  ],
  modes: [
    { id: 'connected', label: 'Main gateway connected' },
    { id: 'offline', label: 'Main gateway offline' },
    { id: 'parallel', label: 'Parallel mode' },
  ],

  /**
   * @param {{quiet:number, need:number, main:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'connected', 'offline' (main-first in both) or 'parallel'.
   */
  model(p, mode) {
    const parallel = mode === 'parallel';
    const offline = mode === 'offline';
    const running = Math.min(p.main, RUN_AT_ONCE);
    const waiting = p.main - running;
    // mainIdle: offline -> true; else the main queue is empty and now - lastMain >= MainIdle
    const missing = parallel || offline ? 0 : Math.max(0, p.need - p.quiet);
    const idle = offline || (waiting === 0 && missing === 0);
    // AllowLoad: parallel -> true; else running[main] == 0 and mainIdle()
    const allowed = parallel || (running === 0 && idle);
    const skip = 'not asked';

    const rows = [
      { cells: ['Main jobs running', `${running}`, parallel ? skip : (running === 0 ? 'fine' : 'stops it')], cls: parallel ? 'dim' : (running === 0 ? 'good' : 'bad') },
      { cells: ['Main jobs waiting', `${waiting}`, parallel || offline ? skip : (waiting === 0 ? 'fine' : 'stops it')], cls: parallel || offline ? 'dim' : (waiting === 0 ? 'good' : 'bad') },
      { cells: ['Seconds of quiet', `${p.quiet} of ${p.need}`, parallel || offline ? skip : (missing === 0 ? 'fine' : 'stops it')], cls: parallel || offline ? 'dim' : (missing === 0 ? 'good' : 'bad') },
    ];

    return {
      metric: { label: 'Quiet time still missing', value: missing, unit: 's', limit: null },
      steps: [
        {
          title: 'What the main gateway is doing',
          text: `The node notes when the main gateway last sent a job. That was ${p.quiet} s ago. ${p.main === 0 ? 'None of its jobs is on the node now.' : `It has ${jobs(p.main)} on the node now: ${running} running, ${waiting} waiting. The node runs ${RUN_AT_ONCE} at a time.`}`,
          node: 0,
          state: p.main > 0 && !parallel ? 'warn' : 'ok', // in parallel mode the jobs of main do not matter
          kv: [['Main gateway', offline ? 'offline' : 'connected'], ['Running', `${running}`], ['Waiting', `${waiting}`]],
        },
        {
          title: 'The second gateway wants to change the memory',
          text: 'It asks the node to load a model into memory, or to unload one. The main gateway may always do this. A second gateway has to pass a check first, so the two cannot push out each other\'s models again and again.',
          node: 1,
          state: 'ok',
          kv: [['Request', 'load or unload a model'], ['Rule in use', parallel ? 'parallel' : 'main-first', 'hot']],
        },
        {
          title: parallel ? 'No check in parallel mode' : 'The node checks for quiet',
          text: parallel
            ? 'In parallel mode every gateway may load and unload models at any time. The node does not look at the work of the main gateway.'
            : (offline
              ? 'The main gateway is offline. Then only its running jobs count. The node does not wait for quiet time.'
              : 'All three answers must be fine. The quiet time starts when the main gateway sends a job, not when the job ends.'),
          node: 2,
          state: allowed ? 'ok' : 'bad',
          table: { title: 'What the node looks at', head: ['Question', 'Now', 'Answer'], rows },
        },
        {
          title: allowed ? 'The node may change the memory' : 'The node says no',
          text: allowed
            ? 'The request passes this check. Before it unloads a model, the node checks the same once more. Before it loads one, its other rules follow, such as which models are allowed and how much memory is free.'
            : (running > 0
              ? 'A job of the main gateway is running, so the node answers "main upstream busy". This holds even if the quiet time is long enough. The second gateway can ask again later.'
              : `The node answers "main upstream busy". The main gateway was active a short time ago. If it sends nothing for ${missing} s more, a new request passes.`),
          node: 3,
          state: allowed ? 'ok' : 'bad',
          kv: [['Load or unload', allowed ? 'allowed' : 'refused', allowed ? 'good' : 'bad'], ['Quiet time missing', `${missing} s`, missing > 0 ? 'warn' : 'good']],
          meter: {
            title: 'Quiet time',
            total: Math.max(1, p.need, p.quiet),
            parts: [
              { value: p.quiet, cls: allowed ? 'ok' : 'warn' },
              { value: missing, cls: 'dim' },
            ],
            left: `Quiet for ${p.quiet} s`,
            right: `Needed ${parallel || offline ? 'none' : `${p.need} s`}`,
          },
        },
      ],
    };
  },

  // Worked by hand from AllowLoad and mainIdle.
  // 1. 10 s quiet, 30 needed, no jobs: 30 - 10 = 20 s are missing, so it is refused.
  // 2. 30 s quiet, 30 needed, no jobs: 30 >= 30, nothing is missing, allowed.
  // 3. 40 s quiet, 30 needed, 1 job running: no quiet time is missing, but running is 1, not 0. Refused.
  // 4. 10 s quiet, main offline, no jobs: mainIdle is true at once. 0 missing, allowed.
  // 5. 10 s quiet, main offline, 1 job still running: running must be 0 also when main is offline. Refused.
  // 6. 10 s quiet, 2 jobs, parallel mode: AllowLoad is always true. 0 missing, allowed.
  checks: [
    { params: { quiet: 10, need: 30, main: 0 }, mode: 'connected', metric: 20, states: ['ok', 'ok', 'bad', 'bad'] },
    { params: { quiet: 30, need: 30, main: 0 }, mode: 'connected', metric: 0, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { quiet: 40, need: 30, main: 1 }, mode: 'connected', metric: 0, states: ['warn', 'ok', 'bad', 'bad'] },
    { params: { quiet: 10, need: 30, main: 0 }, mode: 'offline', metric: 0, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { quiet: 10, need: 30, main: 1 }, mode: 'offline', metric: 0, states: ['warn', 'ok', 'bad', 'bad'] },
    { params: { quiet: 10, need: 30, main: 2 }, mode: 'parallel', metric: 0, states: ['ok', 'ok', 'ok', 'ok'] },
  ],
};
