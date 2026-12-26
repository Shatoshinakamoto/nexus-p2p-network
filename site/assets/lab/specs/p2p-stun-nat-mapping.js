/**
 * File: site/assets/lab/specs/p2p-stun-nat-mapping.js
 * Purpose: Visual Lab spec for the check that finds out how a home router changes this computer's address. It
 *          follows `Check` and `classify` in P2P-AI-Nodes/Go/internal/reach/natcheck.go: ask up to 8 servers,
 *          repeat the question to the silent ones, compare the answers.
 * Inputs:  slider values (servers asked, silent servers, time limit) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); fixed text only (CWE-79).
 *           The lab asks no server and shows no real address (CWE-200).
 * Source of every constant: natcheck.go sets `maxServers` = 8, `retransmits` = 3 sends in all and `retryEvery` =
 *          500 ms, doubled after each round, so the sends start at 0, 0.5 and 1.5 s. `PublicSTUNServers` has 3
 *          entries, the start value of the first slider. `BuildBindingRequest` in stun.go makes a request of 20
 *          bytes. `--timeout` in P2P-AI-Nodes/Go/cmd/p2preach/main.go is 5 s by default and takes 1 to 30 s.
 * What the lab assumes: a server that answers does so within half a second, looking up server names takes no
 *          time, and one kind of address (IPv4 or IPv6) is checked. By default the command checks both.
 */

/** natcheck.go: maxServers = 8. */
const MAX_SERVERS = 8;
/** natcheck.go: retransmits = 3 sends in all. */
const SENDS = 3;
/** natcheck.go: retryEvery = 0.5 s, doubled each round. These are the start times of the three sends. */
const SEND_AT_S = [0, 0.5, 1.5];
/** The first round always waits this long, also when every answer is already in. */
const FIRST_ROUND_S = 0.5;
/** stun.go: BuildBindingRequest makes a header of 20 bytes and nothing else. */
const REQUEST_BYTES = 20;

/** The words `p2preach natcheck` uses for each result, with the same meaning in plain language. */
const VERDICT = {
  open: { state: 'ok', name: 'open', text: 'The servers see the same address this computer has. No router changes it. A firewall may still block traffic that nobody asked for.' },
  cone: { state: 'ok', name: 'cone', text: 'Every server saw the same address and port. Another computer can use that address too, so a direct connection should work.' },
  symmetric: { state: 'warn', name: 'symmetric', text: 'The servers saw different ports. The router makes a new one for every target, so nobody can say which one to use. A direct connection usually fails, and a relay carries the traffic.' },
  unknown: { state: 'warn', name: 'unknown', text: 'Only one server answered, so there is nothing to compare. Add a second server to find out if the router keeps one port.' },
  no_udp: { state: 'bad', name: 'no_udp', text: 'No server answered. The network may block UDP, the kind of packet used here. Connections will use a relay.' },
};

export default {
  id: 'p2p-stun-nat-mapping',
  title: 'Finding out how your router changes your address',
  summary: 'A home router gives your computer another address and port toward the internet. This check asks a few outside servers which address they see. The method is called STUN. If all servers see the same address, other computers can use it to connect directly.',
  status: 'opt-in',
  statusNote: 'Runs only when you ask: p2preach natcheck with --stun, or the check in the desktop app. Public servers are asked only with --use-public-stun, because their operators then see your address.',
  sources: [
    { path: 'P2P-AI-Nodes/Go/internal/reach/natcheck.go', symbols: ['Check', 'classify', 'PublicSTUNServers', 'maxServers', 'retransmits', 'retryEvery', 'NATSymmetric', 'NATCone'] },
    { path: 'P2P-AI-Nodes/Go/internal/reach/stun.go', symbols: ['BuildBindingRequest', 'ParseBindingResponse'] },
    { path: 'P2P-AI-Nodes/Go/cmd/p2preach/main.go', symbols: ['explain', 'natcheck'] },
    { path: 'P2P-AI-Desktop/core/src/connectivity.rs', symbols: ['natcheck_args'] },
  ],
  formula: 'requests = answered × 1 + silent × sends;  sends = 3 (at 0, 0.5 and 1.5 s), or 2 with a 1 s limit;  all answers equal → one port kept;  any different → new port per server',
  archetype: 'wave',
  nodes: ['This computer', 'Your router', 'STUN servers', 'Result'],
  controls: [
    { id: 'servers', label: 'Servers asked', min: 1, max: 8, step: 1, value: 3, unit: 'servers' },
    { id: 'silent', label: 'Of these, stay silent', min: 0, max: 8, step: 1, value: 1, unit: 'servers' },
    { id: 'timeout', label: 'Time limit', min: 1, max: 30, step: 1, value: 5, unit: 's' },
  ],
  modes: [
    { id: 'same', label: 'Router keeps one port' },
    { id: 'differs', label: 'New port for each server' },
    { id: 'own', label: 'No address change' },
  ],

  /**
   * @param {{servers:number, silent:number, timeout:number}} p Clean slider values (whole numbers).
   * @param {string} mode What the network does: 'same', 'differs' or 'own' (the computer has a public address).
   */
  model(p, mode) {
    const silent = Math.min(p.silent, p.servers); // no more servers can stay silent than were asked
    const answered = p.servers - silent;
    // Check: a round starts only while time is left, so a send happens when its start time is before the limit.
    const sends = SEND_AT_S.filter((t) => t < p.timeout).length;
    const requests = answered + silent * sends;
    // Check leaves the loop when nobody is left to ask; otherwise the last round waits until the time limit.
    const seconds = silent === 0 ? FIRST_ROUND_S : p.timeout;

    // classify, in its own order: nobody, different answers, own address, only one answer, all equal.
    let key = 'cone';
    if (answered === 0) key = 'no_udp';
    else if (mode === 'differs' && answered >= 2) key = 'symmetric';
    else if (mode === 'own') key = 'open';
    else if (answered === 1) key = 'unknown';
    const verdict = VERDICT[key];

    let routerText = 'The router swaps the computer\'s private address for its own public one and picks a port. This router keeps the same port for every target.';
    if (mode === 'differs') routerText = 'The router swaps the computer\'s private address for its own public one and picks a port. This router picks a new port for every target, so each server sees another one.';
    else if (mode === 'own') routerText = 'This computer has a public address of its own. Nothing between it and the internet changes the address or the port.';

    let waitText = 'Every server answered the first request. The check waits half a second and is done.';
    if (answered === 0) waitText = `No server answered. Each one was asked ${sends} times before the time limit.`;
    else if (silent > 0) waitText = `${answered} answered at once and ${silent} stayed silent. The silent ones were asked ${sends} times in all, and the check waited until the time limit.`;

    return {
      metric: { label: 'Requests sent', value: requests, unit: 'requests', limit: MAX_SERVERS * SENDS },
      steps: [
        {
          title: 'Ask outside servers for your address',
          text: `This computer sends one small request to each server: which address do you see? All requests leave from the same port, so the answers can be compared. A request is ${REQUEST_BYTES} bytes long.`,
          node: 0,
          state: 'ok',
          kv: [['Servers asked', `${p.servers}`], ['Most allowed', `${MAX_SERVERS}`], ['Address kind shown', 'one; the command checks IPv4 and IPv6']],
        },
        {
          title: 'The router changes the address',
          text: routerText,
          node: 1,
          state: mode === 'differs' ? 'warn' : 'ok',
          kv: [['Port toward the servers', mode === 'same' ? 'the same for all' : (mode === 'own' ? 'the computer\'s own' : 'a new one for each'), mode === 'differs' ? 'warn' : 'good']],
        },
        {
          title: 'Wait for the answers',
          text: waitText,
          node: 2,
          state: answered === 0 ? 'bad' : (silent > 0 ? 'warn' : 'ok'),
          kv: [['Requests sent', `${requests}`], ['Time taken', `${seconds} s`]],
          meter: {
            title: 'Servers asked',
            total: p.servers,
            parts: [
              { value: answered, cls: 'ok' },
              { value: silent, cls: 'dim' },
            ],
            left: `Answered ${answered}`,
            right: `Silent ${silent}`,
          },
        },
        {
          title: 'Compare the answers',
          text: verdict.text,
          node: 3,
          state: verdict.state,
          kv: [['Result', verdict.name, verdict.state === 'ok' ? 'good' : verdict.state], ['Answers compared', `${answered}`]],
        },
      ],
    };
  },

  // Worked by hand from Check and classify.
  // 1. 3 servers, 1 silent, 5 s: 2 answered after one request each, the silent one is asked 3 times. 2 + 3 = 5.
  //    Two equal answers: cone.
  // 2. 3 servers, none silent: one request each. 3.
  // 3. 8 servers, all silent, 5 s: 8 x 3 = 24, the most the check can send. No answer: no_udp.
  // 4. 3 servers, 2 silent, 1 s: the third send would start at 1.5 s, after the limit. 1 + 2 x 2 = 5. Only one
  //    answer: unknown.
  // 5. New port for each server, 2 servers, none silent: 2 requests, two different answers: symmetric.
  // 6. No address change, 1 server: the answer equals the computer's own address, so one answer is enough: open.
  checks: [
    { params: { servers: 3, silent: 1, timeout: 5 }, mode: 'same', metric: 5, states: ['ok', 'ok', 'warn', 'ok'] },
    { params: { servers: 3, silent: 0, timeout: 5 }, mode: 'same', metric: 3, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { servers: 8, silent: 8, timeout: 5 }, mode: 'same', metric: 24, states: ['ok', 'ok', 'bad', 'bad'] },
    { params: { servers: 3, silent: 2, timeout: 1 }, mode: 'same', metric: 5, states: ['ok', 'ok', 'warn', 'warn'] },
    { params: { servers: 2, silent: 0, timeout: 5 }, mode: 'differs', metric: 2, states: ['ok', 'warn', 'ok', 'warn'] },
    { params: { servers: 1, silent: 0, timeout: 5 }, mode: 'own', metric: 1, states: ['ok', 'ok', 'ok', 'ok'] },
  ],
};
