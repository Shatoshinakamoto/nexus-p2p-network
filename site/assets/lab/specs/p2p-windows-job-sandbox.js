/**
 * File: site/assets/lab/specs/p2p-windows-job-sandbox.js
 * Purpose: Visual Lab spec for the limits on test code under Windows. It follows `newJob` and `ConfineExec` in
 *          confine_windows.go of the Go sandbox runner: each command runs in a Windows job object that limits
 *          processes and memory and ends everything when the command is over.
 * Inputs:  slider values (processes, memory of each, memory limit) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79);
 *           no loops (CWE-400).
 * Source of every constant: P2P_SANDBOX_MAX_PROCS defaults to 256 (`readLimits` in
 *          P2P-AI-Nodes/Go/cmd/p2psandbox/config.go) and P2P_SANDBOX_MAX_JOB_MEMORY_MB defaults to 4096, where 0
 *          means no limit (cmd/p2psandbox/main_windows.go). `newJob` allows one process more than the limit
 *          because the helper program is in the job object too, so the test code itself gets 256.
 *          P2P_SANDBOX_KILL_ALL is 0 by default; deploy/volunteer/windows/oem/p2p/config.ps1 sets it to 1.
 *          The other Windows backends (codex-elevated, windows-mxc) use other helpers and are not shown here.
 *          How many processes a command starts and how much memory each one asks for are examples.
 */

/** config.go P2P_SANDBOX_MAX_PROCS default: most processes of the test code at one time. */
const MAX_PROCS = 256;

/** @param {number} n A whole number. @returns {string} The number with thousands separators. */
const fmt = (n) => n.toLocaleString('en-US');

export default {
  id: 'p2p-windows-job-sandbox',
  title: 'Limits for test code on Windows',
  summary: 'On Windows each test command runs inside a job object. A job object is a Windows group. A program in it cannot leave, and the programs it starts join it too. The group limits the number of processes and their memory. When the command is over, Windows ends every process that is still in the group.',
  status: 'experimental',
  statusNote: 'Only in the Windows virtual machine of the volunteer setup (deploy/volunteer/setup.sh --windows), which is marked experimental. P2P_SANDBOX_MAX_PROCS and P2P_SANDBOX_MAX_JOB_MEMORY_MB change the limits.',
  sources: [
    { path: 'P2P-AI-Nodes/Go/internal/sandbox/confine_windows.go', symbols: ['newJob', 'ConfineExec', 'lowIntegrityToken', 'jobObjectLimitKillOnJobClose', 'ActiveProcessLimit', 'JobMemoryLimit'] },
    { path: 'P2P-AI-Nodes/Go/internal/sandbox/sys_windows.go', symbols: ['killGroup', 'reap', 'KillAll'] },
    { path: 'P2P-AI-Nodes/Go/cmd/p2psandbox/config.go', symbols: ['readLimits', 'P2P_SANDBOX_MAX_PROCS'] },
    { path: 'P2P-AI-Nodes/Go/cmd/p2psandbox/main_windows.go', symbols: ['P2P_SANDBOX_MAX_JOB_MEMORY_MB', 'P2P_SANDBOX_KILL_ALL'] },
  ],
  formula: 'running = min(processes, 256);  memory in use = min(running × memory of each, memory limit), or no limit when it is set to 0',
  archetype: 'tree',
  nodes: ['Start helper', 'Process limit', 'Memory limit', 'End of the command'],
  controls: [
    { id: 'procs', label: 'Processes it starts', min: 1, max: 600, step: 1, value: 20, unit: 'processes' },
    { id: 'each', label: 'Memory each asks for', min: 1, max: 512, step: 1, value: 100, unit: 'MB' },
    { id: 'cap', label: 'Memory limit (0 = none)', min: 0, max: 16384, step: 256, value: 4096, unit: 'MB' },
  ],
  modes: [
    { id: 'ends', label: 'The command ends' },
    { id: 'time-limit', label: 'It passes its time limit' },
  ],

  /**
   * The small memory of the helper program is left out. Each process is taken to ask for memory in small pieces.
   * @param {{procs:number, each:number, cap:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'ends' (the command finishes) or 'time-limit' (the runner has to stop it).
   */
  model(p, mode) {
    const late = mode === 'time-limit';
    const running = Math.min(p.procs, MAX_PROCS); // ActiveProcessLimit = 256 + 1, the helper is the 1
    const blocked = p.procs - running;
    const wanted = running * p.each;
    const capped = p.cap > 0; // newJob sets JobMemoryLimit only when the number is above 0
    const used = capped ? Math.min(wanted, p.cap) : wanted;
    const denied = wanted - used;

    return {
      metric: { label: 'Memory in use by the job', value: used, unit: 'MB', limit: capped ? p.cap : undefined },
      steps: [
        {
          title: 'A helper sets the limits first',
          text: 'A small helper creates the job object, sets the limits and joins it. Only then does it start the command, with fewer rights. It can write in its work folder and in a few places Windows opens to such programs. If a step fails, the command does not start.',
          node: 0,
          state: 'ok',
          kv: [['Processes at most', `${MAX_PROCS}`], ['Memory at most', capped ? `${fmt(p.cap)} MB` : 'no limit', capped ? '' : 'warn'], ['Rights', 'reduced (Windows low integrity)', 'good']],
        },
        {
          title: blocked > 0 ? 'Too many processes' : 'The processes fit',
          text: blocked > 0
            ? `The command tries to start ${fmt(p.procs)} processes. Windows allows ${MAX_PROCS} at one time in this group, plus the helper. The other ${fmt(blocked)} do not start.`
            : `The command runs ${fmt(running)} process${running === 1 ? '' : 'es'}. Everything it starts is in the same group and counts toward the limit of ${MAX_PROCS}.`,
          node: 1,
          state: blocked > 0 ? 'warn' : 'ok',
          kv: [['Running', fmt(running)], ['Did not start', fmt(blocked), blocked > 0 ? 'warn' : 'good']],
          meter: {
            title: 'Processes',
            total: Math.max(p.procs, MAX_PROCS),
            parts: [{ value: running, cls: 'used' }, { value: blocked, cls: 'over' }],
            marks: [{ value: MAX_PROCS }],
            left: `Running ${fmt(running)}`,
            right: `Limit ${MAX_PROCS}`,
          },
        },
        {
          title: !capped ? 'There is no memory limit' : (denied > 0 ? 'The memory limit is reached' : 'The memory fits'),
          text: !capped
            ? `The limit is switched off, so the group may use all ${fmt(wanted)} MB it asks for. A runaway command could fill the machine.`
            : (denied > 0
              ? `Together the processes ask for ${fmt(wanted)} MB. The group may have ${fmt(p.cap)} MB. When that is used up, Windows refuses to give more to any process in the group.`
              : `Together the processes ask for ${fmt(wanted)} MB. The limit of ${fmt(p.cap)} MB counts for the whole group, not for each process.`),
          node: 2,
          state: !capped || denied > 0 ? 'warn' : 'ok',
          kv: [['Asked for', `${fmt(wanted)} MB`], ['In use', `${fmt(used)} MB`], ['Refused', `${fmt(denied)} MB`, denied > 0 ? 'warn' : 'good']],
          meter: {
            title: 'Memory of the job',
            total: Math.max(wanted, capped ? p.cap : wanted),
            parts: [{ value: used, cls: 'used' }, { value: denied, cls: 'over' }],
            marks: capped ? [{ value: p.cap }] : [],
            left: `In use ${fmt(used)} MB`,
            right: capped ? `Limit ${fmt(p.cap)} MB` : 'No limit',
          },
        },
        {
          title: late ? 'The runner stops the command' : 'The command ends',
          text: late
            ? 'The command passes its time limit, so the runner ends the helper. That closes the job object, and Windows ends every process left in the group. After that the runner also ends all other programs of its account (P2P_SANDBOX_KILL_ALL=1).'
            : 'The helper ends, the job object closes, and Windows ends every process left in the group. A program started through a Windows service is outside it. After the last command the runner also ends all other programs of its account (P2P_SANDBOX_KILL_ALL=1).',
          node: 3,
          state: late ? 'warn' : 'ok',
          kv: [['Result', late ? 'timed out' : 'finished', late ? 'warn' : 'good'], ['Processes left in the group', '0', 'good']],
        },
      ],
    };
  },

  // Worked by hand from ActiveProcessLimit = 256 + 1 and JobMemoryLimit.
  // 1. 20 processes of 100 MB, limit 4096: 20 x 100 = 2,000 MB, which is below 4096.
  // 2. 50 processes of 100 MB: 5,000 MB asked, 4,096 given, 904 refused.
  // 3. 300 processes of 10 MB: 256 run and 44 do not start. 256 x 10 = 2,560 MB.
  // 4. Limit 0, 50 processes of 100 MB: no limit, so 5,000 MB.
  // 5. Case 1 again, but the command runs too long: same memory, the last step is a time out.
  checks: [
    { params: { procs: 20, each: 100, cap: 4096 }, mode: 'ends', metric: 2000, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { procs: 50, each: 100, cap: 4096 }, mode: 'ends', metric: 4096, states: ['ok', 'ok', 'warn', 'ok'] },
    { params: { procs: 300, each: 10, cap: 4096 }, mode: 'ends', metric: 2560, states: ['ok', 'warn', 'ok', 'ok'] },
    { params: { procs: 50, each: 100, cap: 0 }, mode: 'ends', metric: 5000, states: ['ok', 'ok', 'warn', 'ok'] },
    { params: { procs: 20, each: 100, cap: 4096 }, mode: 'time-limit', metric: 2000, states: ['ok', 'ok', 'ok', 'warn'] },
  ],
};
