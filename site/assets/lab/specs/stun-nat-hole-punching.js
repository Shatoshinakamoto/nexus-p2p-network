/**
 * File: site/assets/lab/specs/stun-nat-hole-punching.js
 * Purpose: Visual Lab spec for the port mapping that a gateway behind a home router can ask for. It follows
 *          `startPortMap`, `run`, `grantedLife` and `release` in P2P-AI-Nodes/Go/internal/reach/portmap.go: the
 *          agent asks the router for one open port for 10 minutes, renews it at half time and deletes it on a
 *          clean stop.
 * Inputs:  slider values (time the router grants, time the agent has run) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79);
 *           at most a few loop turns, because the waits grow (CWE-400).
 * Source of every constant: `portMapLifetime` 10 minutes and `portMapMinLife` 60 seconds are in portmap.go. The
 *          waits after a failure (30 s, doubled up to 480 s) and 10 minutes for a router that does not know the
 *          request are in `run`. The granted time and the running time are examples.
 * What the lab assumes: the router keeps the port open exactly as long as it said and starts that time again at
 *          each renewal; answers take no time; the router understands PCP, the first of the two request types.
 *          Only the UDP port is shown. With --punch-tcp the agent asks for a TCP port in the same way.
 */

/** portmap.go: portMapLifetime = 10 * time.Minute, the time the agent asks for */
const ASKED_S = 600;
/** portmap.go: portMapMinLife = 60 * time.Second, a shorter grant is refused */
const MIN_LIFE_S = 60;
/** portmap.go, run: retry := 30 * time.Second, doubled while it is below 5 * time.Minute */
const RETRY_S = 30;
const RETRY_GROWS_BELOW_S = 300;
/** portmap.go, run: next = 10 * time.Minute when the router answers neither request type */
const RARE_S = 600;

/**
 * Second of the last request the agent made before `run`.
 * @param {number} run Seconds since the agent started.
 * @param {(number|null)} every Fixed gap between requests, or null for the growing waits after a failure.
 * @returns {{last:number, count:number}} Time of the last request and how many were made.
 */
function lastRequest(run, every) {
  if (every !== null) {
    const n = Math.floor(run / every);
    return { last: n * every, count: n + 1 };
  }
  let last = 0;
  let count = 1;
  let wait = RETRY_S;
  while (last + wait <= run) {
    last += wait;
    count += 1;
    if (wait < RETRY_GROWS_BELOW_S) wait *= 2;
  }
  return { last, count };
}

export default {
  id: 'stun-nat-hole-punching',
  title: 'One open door in your home router, for a short time',
  summary: 'A gateway at home sits behind a router that blocks calls from outside. Its agent can ask the router to open one port for it. The agent asks for 10 minutes, renews at half time and closes the port when it stops. After a crash the port closes by itself when the time is over.',
  status: 'opt-in',
  statusNote: 'Off by default. "p2preach serve --portmap auto" turns it on, or GATEWAY_REACH_SERVE_PORTMAP=auto with GATEWAY_REACH_SERVE=on. "auto" finds the router on Linux only; elsewhere the owner gives its address. Not for a Docker bridge.',
  sources: [
    { path: 'P2P-AI-Nodes/Go/internal/reach/portmap.go', symbols: ['portMapLifetime', 'portMapMinLife', 'startPortMap', 'grantedLife', 'run', 'release', 'external', 'ErrPortMapUnsupported'] },
    { path: 'P2P-AI-Nodes/Go/internal/reach/punch.go', symbols: ['candidates', 'startPortMap'] },
    { path: 'P2P-AI-Nodes/Go/cmd/p2preach/relaycmds.go', symbols: ['portmap'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/config.go', symbols: ['ReachServePortMap'] },
  ],
  formula: 'renew every min(granted, 600) ÷ 2;  refuse a grant under 60 s;  open after a crash = last renewal + granted − time of the crash;  open after a clean stop = 0',
  archetype: 'wave',
  nodes: ['Gateway agent', 'Home router', 'Open port', 'Other computer'],
  controls: [
    { id: 'granted', label: 'Time the router grants', min: 30, max: 1800, step: 30, value: 600, unit: 'seconds' },
    { id: 'ran', label: 'Agent has run for', min: 10, max: 3600, step: 10, value: 400, unit: 'seconds' },
  ],
  modes: [
    { id: 'crash', label: 'The agent crashes' },
    { id: 'stop', label: 'The agent is stopped' },
    { id: 'mute', label: 'Router does not know this' },
  ],

  /**
   * @param {{granted:number, ran:number}} p Clean slider values (whole seconds).
   * @param {string} mode 'crash' (the program ends at once), 'stop' (clean stop) or 'mute' (no answer).
   */
  model(p, mode) {
    const mute = mode === 'mute';
    const refused = !mute && p.granted < MIN_LIFE_S; // grantedLife: life < portMapMinLife is an error
    const held = !mute && !refused;
    const longer = held && p.granted > ASKED_S; // grantedLife: life > asked is set back to asked
    const own = Math.min(p.granted, ASKED_S);
    // run: next = life / 2 after a success, growing waits after a failure, 10 minutes when nothing answers.
    const every = held ? own / 2 : (mute ? RARE_S : null);
    const req = lastRequest(p.ran, every);
    // release: the delete request is sent only while the agent holds a port.
    const deleted = held && mode === 'stop';
    const open = mute || deleted ? 0 : Math.max(0, req.last + p.granted - p.ran);
    const scale = Math.max(ASKED_S, p.granted);

    return {
      metric: { label: 'Port stays open afterwards', value: open, unit: 'seconds' },
      steps: [
        {
          title: 'The agent asks for one port',
          text: 'The agent is a small program next to the gateway. It asks the router in its own network to pass calls for one UDP port on to it, for 10 minutes. It can only ask for its own port, never for a range or for another computer.',
          node: 0,
          state: 'ok',
          kv: [['Asked for', `${ASKED_S} seconds`], ['Ports', '1, its own']],
        },
        {
          title: mute ? 'The router does not answer' : (refused ? 'The router grants too little' : (longer ? 'The router grants more than asked' : 'The router says yes')),
          text: mute
            ? 'The router knows neither of the two request types (PCP and NAT-PMP). No port is opened. The agent asks again only every 10 minutes.'
            : (refused
              ? 'A grant under 60 seconds would mean constant renewals, so the agent does not use it. It treats the answer as a failure and asks again after 30 seconds, then after longer and longer waits.'
              : (longer
                ? 'The agent plans with the 10 minutes it asked for and renews early. The router still counts its own, longer time.'
                : 'The agent now holds an open port with a public address.')),
          node: 1,
          state: mute || refused ? 'bad' : (longer ? 'warn' : 'ok'),
          kv: mute
            ? [['Answer', 'none', 'bad']]
            : [['Router grants', `${p.granted} seconds`, refused ? 'bad' : (longer ? 'warn' : 'good')], ['Agent plans with', refused ? 'nothing' : `${own} seconds`], ['Shortest it accepts', `${MIN_LIFE_S} seconds`]],
        },
        {
          title: held ? 'The other computer can call' : 'No port to offer',
          text: held
            ? 'The agent puts the public address of this port first in the list it gives to the other computer. The port accepts calls from any sender. So a direct connection can work even if the other router uses a new outside port for every destination.'
            : 'The agent has no open port to offer. It still offers its other addresses, so a connection may work without this step.',
          node: 3,
          state: held ? 'ok' : 'bad',
          kv: [['First address in the list', held ? 'the open port' : 'not from the router', held ? 'good' : 'warn']],
        },
        {
          title: held ? 'The agent renews at half time' : 'The agent keeps asking',
          text: held
            ? `Every ${every} seconds the agent asks again, long before the time is over. Each renewal starts the time from the beginning.`
            : (mute
              ? 'The agent asks once at the start and then every 600 seconds.'
              : 'The waits are 30, 60, 120 and 240 seconds, and then 480 seconds each time.'),
          node: 0,
          state: held ? 'ok' : 'warn',
          kv: [['Requests so far', `${req.count}`], ['Last request', `at second ${req.last}`], ['End of the agent', `at second ${p.ran}`]],
        },
        {
          title: open === 0 ? 'No open port is left' : 'The port is still open for a while',
          text: mute
            ? 'The router never opened a port, so nothing is left behind.'
            : (deleted
              ? 'On a clean stop the agent asks the router to close the port at once. It waits up to 2 seconds for this.'
              : (open > 0
                ? `${mode === 'stop' ? 'The agent refused the grant, so it holds no port and sends no request to close one.' : 'After a crash nobody asks the router to close the port.'} The port closes by itself when the granted time is over. The program behind it is already gone.`
                : 'The granted time was already over, so the router had closed the port.')),
          node: 2,
          state: open > 0 ? 'warn' : 'ok',
          kv: [['Close request sent', deleted ? 'yes' : 'no', deleted ? 'good' : ''], ['Open after the end', `${open} seconds`, open > 0 ? 'warn' : 'good']],
          meter: {
            title: 'Seconds after the end',
            total: scale,
            parts: [
              { value: open, cls: 'warn' },
              { value: scale - open, cls: 'dim' },
            ],
            left: `Open ${open} s`,
            right: `Scale ${scale} s`,
          },
        },
      ],
    };
  },

  // Worked by hand from run, grantedLife and release.
  // 1. Grant 600, crash at 400: renewal every 300, last one at 300. Open until 900. 900 - 400 = 500.
  // 2. Grant 1200, crash at 400: the agent plans with 600 and renews at 300. The router holds 300 + 1200 = 1500.
  //    1500 - 400 = 1100.
  // 3. Grant 90, crash at 400: renewal every 45, last one at 8 x 45 = 360. 360 + 90 - 400 = 50.
  // 4. Grant 30, crash at 100: refused. Requests at 0, 30 and 90. 90 + 30 - 100 = 20.
  // 5. Grant 600, clean stop at 400: the port is deleted. 0.
  // 6. No answer: nothing was opened. 0.
  checks: [
    { params: { granted: 600, ran: 400 }, mode: 'crash', metric: 500, states: ['ok', 'ok', 'ok', 'ok', 'warn'] },
    { params: { granted: 1200, ran: 400 }, mode: 'crash', metric: 1100, states: ['ok', 'warn', 'ok', 'ok', 'warn'] },
    { params: { granted: 90, ran: 400 }, mode: 'crash', metric: 50, states: ['ok', 'ok', 'ok', 'ok', 'warn'] },
    { params: { granted: 30, ran: 100 }, mode: 'crash', metric: 20, states: ['ok', 'bad', 'bad', 'warn', 'warn'] },
    { params: { granted: 600, ran: 400 }, mode: 'stop', metric: 0, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { granted: 600, ran: 400 }, mode: 'mute', metric: 0, states: ['ok', 'bad', 'bad', 'warn', 'ok'] },
  ],
};
