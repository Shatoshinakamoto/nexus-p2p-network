/**
 * File: site/assets/lab/specs/p2p-cgroup-cpu-quota.js
 * Purpose: Visual Lab spec for the CPU and time limits of a container test on a volunteer's machine. It follows
 *          `ParseRequest` in P2P-AI-Nodes/Go/internal/composebroker/server.go (time limit), the CPU rule in
 *          policy.go of the same folder (one service) and `BuildPlan` in plan.go (all services together).
 * Inputs:  slider values (services, CPUs asked for by each service, time limit) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no other files.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79); no loops
 *           (CWE-400).
 * Source of every constant: policy.go sets `composeCPUDefault` = 1.0 and `composeCPUMax` = 2.0. `DefaultLimits` in
 *          plan.go sets `MaxServices` = 5, `CPUBudget` = 4 and `MaxTimeout` = 600 s. `ParseRequest` refuses a
 *          `timeout_s` below 30. No memory limit is named in this lab, so each service gets `composeMemDefault`
 *          (512 MiB). Five of them need 2.5 GiB, below the 4 GiB `MemoryBudget`, so memory never refuses here.
 *          `Run` in run.go reports and cleans up after the time limit, in contexts of their own. That time is not
 *          counted, so the main number covers the time limit only.
 */

/** policy.go `composeCPUDefault`: CPUs of a service that names none. */
const CPU_DEFAULT = 1;
/** policy.go `composeCPUMax`: the most CPUs of one service. A larger number is changed to this. */
const CPU_MAX = 2;
/** plan.go `DefaultLimits`: `MaxServices`, `CPUBudget` and `MaxTimeout` (seconds). */
const MAX_SERVICES = 5;
const CPU_BUDGET = 4;
const MAX_TIMEOUT_S = 600;
/** server.go `ParseRequest`: the shortest time limit a request may name (seconds). */
const MIN_TIMEOUT_S = 30;

/** "1 CPU", "0.5 CPUs", "2 CPUs". */
const cpuText = (v) => `${v} ${v === 1 ? 'CPU' : 'CPUs'}`;

export default {
  id: 'p2p-cgroup-cpu-quota',
  title: 'CPU and time limits for a container test',
  summary: 'A volunteer can let the network start a small set of containers for a test. A compose file lists them, and each one is called a service. Before anything starts, the CPUs of all services are added up and compared with the volunteer\'s limit. A time limit ends the test.',
  status: 'opt-in',
  statusNote: 'Off by default. The gateway needs GATEWAY_COMPOSE_TESTS=true with GATEWAY_WORKSPACE_TOOLS and GATEWAY_EXEC. The volunteer runs setup.sh with --docker-tests. The P2P_COMPOSE_ settings change the limits.',
  sources: [
    { path: 'P2P-AI-Nodes/Go/internal/composebroker/plan.go', symbols: ['Limits', 'DefaultLimits', 'MaxServices', 'CPUBudget', 'MaxTimeout', 'BuildPlan', 'NanoCPUs'] },
    { path: 'P2P-AI-Nodes/Go/internal/composebroker/policy.go', symbols: ['composeCPUDefault', 'composeCPUMax', 'composeMemDefault'] },
    { path: 'P2P-AI-Nodes/Go/internal/composebroker/server.go', symbols: ['ParseRequest', 'timeout_s'] },
    { path: 'P2P-AI-Nodes/Go/internal/composebroker/run.go', symbols: ['Run', 'NanoCpus', 'cleanup'] },
    { path: 'P2P-AI-Nodes/Go/cmd/p2pcompose/main.go', symbols: ['P2P_COMPOSE_MAX_SERVICES', 'P2P_COMPOSE_CPU_BUDGET', 'P2P_COMPOSE_MAX_TIMEOUT_S'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/config.go', symbols: ['ComposeTests', 'GATEWAY_COMPOSE_TESTS', 'GATEWAY_WORKSPACE_TOOLS', 'GATEWAY_EXEC'] },
  ],
  formula: 'CPUs of a service = 1 if none named, else min(named, 2);  refuse if services > 5 or total CPUs > 4 or time < 30 s;  CPU time in the time limit ≤ total CPUs × time limit',
  archetype: 'shield',
  nodes: ['Test request', 'Time limit', 'CPU limits', 'Test containers'],
  controls: [
    { id: 'services', label: 'Services in the test', min: 1, max: 16, step: 1, value: 3, unit: 'services' },
    { id: 'cpus', label: 'CPUs asked per service', min: 0.25, max: 4, step: 0.25, value: 1, unit: 'CPUs' },
    { id: 'timeout', label: 'Time limit asked for', min: 10, max: 600, step: 10, value: 300, unit: 's' },
  ],
  modes: [
    { id: 'named', label: 'The file names CPU limits' },
    { id: 'unset', label: 'The file names no limit' },
  ],

  /**
   * @param {{services:number, cpus:number, timeout:number}} p Clean slider values.
   * @param {string} mode 'named' (every service asks for `cpus`) or 'unset' (no service names a CPU limit).
   */
  model(p, mode) {
    const named = mode !== 'unset';
    const each = named ? Math.min(p.cpus, CPU_MAX) : CPU_DEFAULT;
    const lowered = named && p.cpus > CPU_MAX;
    const total = each * p.services;
    // The order of the real code: ParseRequest (time), then BuildPlan (services, then CPUs).
    const timeOk = p.timeout >= MIN_TIMEOUT_S && p.timeout <= MAX_TIMEOUT_S;
    const servicesOk = p.services <= MAX_SERVICES;
    const cpuOk = total <= CPU_BUDGET + 1e-9;
    const starts = timeOk && servicesOk && cpuOk;
    const cpuSeconds = starts ? total * p.timeout : 0;

    let limitText = `Each service gets ${cpuText(each)}, which makes ${cpuText(total)} for the whole test. The volunteer allows ${CPU_BUDGET}.`;
    if (!timeOk) limitText = 'The request was already refused, so its services are not looked at.';
    else if (!servicesOk) limitText = `The test has ${p.services} services and this volunteer allows ${MAX_SERVICES}. The test is refused.`;
    else if (!cpuOk) limitText = `Each service gets ${cpuText(each)}, which makes ${cpuText(total)} for the whole test. The volunteer allows ${CPU_BUDGET}, so the test is refused.`;
    else if (lowered) limitText = `Each service asked for ${cpuText(p.cpus)} and is set to ${CPU_MAX}, the most for one service. Together they need ${total} of the ${CPU_BUDGET} CPUs allowed.`;
    let limitState = 'ok';
    if (!timeOk) limitState = 'warn';
    else if (!servicesOk || !cpuOk) limitState = 'bad';
    else if (lowered) limitState = 'warn';

    return {
      metric: { label: 'CPU time in the time limit', value: cpuSeconds, unit: 'CPU-seconds', limit: CPU_BUDGET * MAX_TIMEOUT_S },
      steps: [
        {
          title: 'A test request arrives',
          text: named
            ? `The compose file lists ${p.services} ${p.services === 1 ? 'service' : 'services'} and asks for ${cpuText(p.cpus)} for each. The volunteer's machine checks the file again and does not trust the gateway's check.`
            : `The compose file lists ${p.services} ${p.services === 1 ? 'service' : 'services'} and names no CPU limit. A service without a limit gets ${CPU_DEFAULT} CPU, never the whole machine.`,
          node: 0,
          state: 'ok',
          kv: [['Services', p.services], ['CPUs asked for each', named ? p.cpus : 'none named']],
        },
        {
          title: timeOk ? 'The time limit is accepted' : 'The time limit is too short',
          text: timeOk
            ? `The request asks for ${p.timeout} seconds. It must be from ${MIN_TIMEOUT_S} to ${MAX_TIMEOUT_S} seconds. Loading the container images counts as part of this time.`
            : `The request asks for ${p.timeout} seconds. It must be from ${MIN_TIMEOUT_S} to ${MAX_TIMEOUT_S} seconds, so the request is refused.`,
          node: 1,
          state: timeOk ? 'ok' : 'bad',
          kv: [['Asked for', `${p.timeout} s`, timeOk ? 'good' : 'bad'], ['Allowed', `${MIN_TIMEOUT_S} to ${MAX_TIMEOUT_S} s`]],
        },
        {
          title: 'The CPUs are added up',
          text: limitText,
          node: 2,
          state: limitState,
          kv: timeOk
            ? [['CPUs for each service', each, lowered ? 'warn' : 'good'], ['Services allowed', MAX_SERVICES, servicesOk ? 'good' : 'bad'], ['CPUs in total', total, cpuOk ? 'good' : 'bad']]
            : [['CPUs in total', 'not checked']],
          meter: {
            title: 'CPUs of all services',
            total: Math.max(CPU_BUDGET, total),
            parts: [
              { value: Math.min(total, CPU_BUDGET), cls: 'ok' },
              { value: Math.max(0, total - CPU_BUDGET), cls: 'over' },
            ],
            marks: [{ value: CPU_BUDGET }],
            left: `Needs ${total}`,
            right: `Allowed ${CPU_BUDGET}`,
          },
        },
        {
          title: starts ? 'The containers run inside the limits' : 'Nothing starts',
          text: starts
            ? `Docker holds each container to its CPU limit. After ${p.timeout} seconds the test is ended if it is still running. Then the containers, networks and volumes of the test are removed. The short time this clean-up takes is not counted here.`
            : 'The test was refused before any image was loaded or any container was made, so it uses no CPU time.',
          node: 3,
          state: starts ? 'ok' : 'bad',
          kv: [['CPU time in the time limit', `${cpuSeconds} CPU-seconds`, starts ? 'good' : 'bad'], ['Ends after', starts ? `${p.timeout} s` : 'never started']],
        },
      ],
    };
  },

  // Worked by hand from ParseRequest, the CPU rule in policy.go and BuildPlan.
  // 1. 3 services × 1 CPU = 3 CPUs, within 4. 3 × 300 s = 900 CPU-seconds.
  // 2. 5 services × 1 CPU = 5 CPUs, more than 4: refused.
  // 3. 2 services ask for 4 CPUs each. Each is set to 2. 2 × 2 = 4 CPUs, just allowed. 4 × 600 = 2400.
  // 4. 6 services are more than 5: refused, although 6 × 0.5 = 3 CPUs would fit.
  // 5. 4 services with no limit named get 1 CPU each. 4 × 300 = 1200.
  // 6. 20 seconds is below 30: refused before the services are looked at.
  checks: [
    { params: { services: 3, cpus: 1, timeout: 300 }, mode: 'named', metric: 900, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { services: 5, cpus: 1, timeout: 300 }, mode: 'named', metric: 0, states: ['ok', 'ok', 'bad', 'bad'] },
    { params: { services: 2, cpus: 4, timeout: 600 }, mode: 'named', metric: 2400, states: ['ok', 'ok', 'warn', 'ok'] },
    { params: { services: 6, cpus: 0.5, timeout: 300 }, mode: 'named', metric: 0, states: ['ok', 'ok', 'bad', 'bad'] },
    { params: { services: 4, cpus: 2, timeout: 300 }, mode: 'unset', metric: 1200, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { services: 3, cpus: 1, timeout: 20 }, mode: 'named', metric: 0, states: ['ok', 'bad', 'warn', 'bad'] },
  ],
};
