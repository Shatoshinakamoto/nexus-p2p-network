/**
 * File: site/assets/lab/specs/p2p-relay-fallback-tunnel.js
 * Purpose: Visual Lab spec for the relay that carries a node's connections to a gateway behind a home router.
 *          It follows `DialGateway` and `maybePunch` (relay first, then one attempt at a direct path) and the
 *          limits in `allowDial`, `openPending` and the gateway's tunnel.
 * Inputs:  slider values (connections wanted, connections of other nodes, relay request limit) cleaned by
 *          ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); fixed text only (CWE-79).
 * Source of every constant: `NewRelay` in P2P-AI-Nodes/Go/internal/reach/relayserver.go sets `MaxPerGW` = 32
 *          open connections for one gateway (no flag changes it) and `DialsPerMin` = 120 for one source network
 *          (`p2preach relay --dials-per-min`, GATEWAY_REACH_RELAY_DIALS_PER_MIN). `tunnelDefaults` in tunnel.go
 *          sets `MaxConns` = 64 at the gateway, for relayed and direct connections together
 *          (GATEWAY_REACH_SERVE_MAX_CONNS). `retryAfter` in punch.go is 2 minutes, so one minute holds one
 *          attempt at a direct path. The start value of 10 connections is an example, not a code default.
 * What the lab assumes: everything happens inside one minute. Connections are opened one after another and stay
 *          open. The second one starts after the attempt at a direct path has ended. The other nodes sit in
 *          other networks, so they do not share this node's request limit.
 */

/** relayserver.go: MaxPerGW default 32. */
const MAX_PER_GATEWAY = 32;
/** tunnel.go: MaxConns default 64. */
const MAX_AT_GATEWAY = 64;

export default {
  id: 'p2p-relay-fallback-tunnel',
  title: 'When no direct path works: the relay',
  summary: 'A gateway at home usually cannot be reached from outside. The node and the gateway then both connect outward to a relay, a small server that passes their data on. The node also tries to get a direct path. If that fails, all connections stay on the relay and its limits count.',
  status: 'opt-in',
  statusNote: 'Someone must run a relay: p2preach relay, or GATEWAY_REACH_RELAY_OFFER=on at a reachable gateway. The home gateway joins it with GATEWAY_REACH_SERVE=on and GATEWAY_REACH_SERVE_RELAY. The node lists it under reach.relays.',
  sources: [
    { path: 'P2P-AI-Nodes/Go/internal/reach/relayserver.go', symbols: ['NewRelay', 'MaxPerGW', 'DialsPerMin', 'allowDial', 'openPending', 'serveDial', 'servePunch', 'splice'] },
    { path: 'P2P-AI-Nodes/Go/internal/reach/dial.go', symbols: ['DialGateway', 'tryRelays', 'dialVia'] },
    { path: 'P2P-AI-Nodes/Go/internal/reach/punch.go', symbols: ['maybePunch', 'directConn', 'retryAfter'] },
    { path: 'P2P-AI-Nodes/Go/internal/reach/tunnel.go', symbols: ['TunnelConfig', 'MaxConns', 'tunnelDefaults'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/config.go', symbols: ['ReachServe', 'ReachServeMaxConns', 'ReachRelayOffer', 'ReachRelayDialsPerMin'] },
  ],
  formula: 'relay only: min(wanted, requests per minute − 1, 32 − others);  direct path: 1 through the relay if a place is free, then up to 64 − others − that one directly',
  archetype: 'tiers',
  nodes: ['Your node', 'Relay', 'Direct path', 'Gateway'],
  controls: [
    { id: 'want', label: 'Connections wanted', min: 1, max: 100, step: 1, value: 10, unit: 'connections' },
    { id: 'others', label: 'Used by other nodes', min: 0, max: 32, step: 1, value: 0, unit: 'connections' },
    { id: 'dpm', label: 'Relay request limit', min: 10, max: 300, step: 10, value: 120, unit: '/min' },
  ],
  modes: [
    { id: 'blocked', label: 'Direct path fails' },
    { id: 'direct', label: 'Direct path works' },
  ],

  /**
   * @param {{want:number, others:number, dpm:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'blocked' (the attempt at a direct path fails) or 'direct' (it succeeds).
   */
  model(p, mode) {
    const direct = mode === 'direct';
    const free = Math.max(0, MAX_PER_GATEWAY - p.others); // openPending: refused when active >= MaxPerGW
    // allowDial counts every connection request and also the one request for a direct path (servePunch).
    // With a working direct path only the first connection and that one request reach the relay.
    const askRelay = direct ? 1 : p.want;
    const inBudget = Math.min(askRelay, p.dpm - 1);
    const overBudget = askRelay - inBudget;
    const viaRelay = Math.min(inBudget, free);
    const noPlace = inBudget - viaRelay;
    // directConn is used from the second connection on. The gateway's own limit covers both kinds together.
    const viaDirect = direct ? Math.min(p.want - 1, MAX_AT_GATEWAY - p.others - viaRelay) : 0;
    const total = viaRelay + viaDirect;
    const refused = p.want - total;
    const fullAtGateway = refused - overBudget - noPlace; // refused by the gateway's own limit (tunnel.go, MaxConns)

    let placeText = `The relay holds at most ${MAX_PER_GATEWAY} open connections for one gateway. ${p.others} are in use by other nodes, so there is room for all ${askRelay} from this node.`;
    if (askRelay === 1 && noPlace === 0) placeText = `The relay holds at most ${MAX_PER_GATEWAY} open connections for one gateway. ${p.others} are in use by other nodes, so the first connection of this node gets a place.`;
    else if (viaRelay === 0) placeText = `The relay holds at most ${MAX_PER_GATEWAY} open connections for one gateway. Other nodes use all of them. The relay answers as if the gateway were not there.`;
    else if (noPlace > 0) placeText = `The relay holds at most ${MAX_PER_GATEWAY} open connections for one gateway. Free places: ${free}. Connections of this node that find no place and are refused: ${noPlace}.`;

    let endText = 'Every connection works.';
    // maybePunch also runs when the relay refused the connection, so the direct path is open for the next one.
    if (total === 0 && direct) endText = 'The only connection was refused at the relay. The direct path is open now, so the next one will use it.';
    else if (total === 0) endText = 'No connection works. The node has to try again later, when other nodes have closed theirs.';
    else if (refused > 0 && !direct) endText = `${total} of ${p.want} connections work. Refused at the relay: ${refused}.`;
    else if (fullAtGateway > 0) endText = `${total} of ${p.want} connections work. The gateway accepts at most ${MAX_AT_GATEWAY} at once for all nodes, relayed and direct together.`;
    else if (refused > 0) endText = `${total} of ${p.want} connections work. The first found no place at the relay. The later ones went directly.`;

    return {
      metric: { label: 'Connections that work', value: total, unit: 'connections', limit: p.want },
      steps: [
        {
          title: 'The node asks the relay for a gateway',
          text: 'The gateway opened an outward connection to the relay earlier and keeps it open. The node connects to the same relay and names the gateway by its id. No port has to be opened on the home router.',
          node: 0,
          state: 'ok',
          kv: [['Connections wanted', `${p.want}`], ['Opened', 'one after another, within one minute'], ['First one goes through', 'the relay']],
        },
        {
          title: 'The relay counts requests',
          text: overBudget > 0
            ? `One source network may send ${p.dpm} requests a minute. Asking for a direct path takes one of them. Connection requests over the limit are refused until the next minute: ${overBudget}.`
            : `One source network may send ${p.dpm} requests a minute. Asking for a direct path takes one of them too. This node stays within the limit.`,
          node: 1,
          state: overBudget > 0 ? 'warn' : 'ok',
          kv: [['Connection requests', `${askRelay}`], ['Request for a direct path', '1'], ['Refused by the limit', `${overBudget}`, overBudget > 0 ? 'warn' : 'good']],
        },
        {
          title: 'Is there a free place at the relay?',
          text: placeText,
          node: 1,
          state: noPlace === 0 ? 'ok' : (viaRelay === 0 && !direct ? 'bad' : 'warn'),
          kv: [['Through the relay', `${viaRelay}`, viaRelay > 0 ? 'good' : 'bad'], ['No place', `${noPlace}`, noPlace > 0 ? 'warn' : 'good']],
          meter: {
            title: 'Places for this gateway',
            total: MAX_PER_GATEWAY,
            parts: [
              { value: p.others, cls: 'dim' },
              { value: viaRelay, cls: 'ok' },
            ],
            left: `Others ${p.others}, this node ${viaRelay}`,
            right: `Limit ${MAX_PER_GATEWAY}`,
          },
        },
        {
          title: 'One attempt at a direct path',
          text: direct
            ? 'Meanwhile both sides send small packets to each other, and their routers let the replies in. This works here, so all later connections skip the relay.'
            : 'Meanwhile both sides send small packets to each other, but a router or firewall blocks them. The connections stay on the relay. The node may try again after 2 minutes.',
          node: 2,
          state: direct ? 'ok' : 'warn',
          kv: [['Direct connections', `${viaDirect}`, direct ? 'good' : 'warn'], ['Next attempt', direct ? 'when this path is lost' : 'after 2 minutes']],
        },
        {
          title: 'What reaches the gateway',
          text: `${endText} The relay passes on data the node has already encrypted. It sees who connects, when and how many bytes, not the content.`,
          node: 3,
          state: total === 0 ? 'bad' : (refused > 0 ? 'warn' : 'ok'),
          kv: [['Work', `${total}`, total > 0 ? 'good' : 'bad'], ['Refused', `${refused}`, refused > 0 ? 'warn' : 'good']],
          meter: {
            title: 'Connections wanted',
            total: p.want,
            parts: [
              { value: viaRelay, cls: 'accent' },
              { value: viaDirect, cls: 'ok' },
              { value: refused, cls: 'over' },
            ],
            left: `Relay ${viaRelay}, direct ${viaDirect}`,
            right: `Refused ${refused}`,
          },
        },
      ],
    };
  },

  // Worked by hand from allowDial, openPending and the tunnel's limit.
  // 1. Relay only, 10 wanted, nobody else, 120 a minute: 10 + 1 requests fit, 32 places are free. 10 work.
  // 2. Relay only, 40 wanted: 41 requests fit in 120, but only 32 places exist. 32 work.
  // 3. Relay only, 20 wanted, 10 a minute: one request goes to the direct path, 9 are left. 9 work.
  // 4. Relay only, 10 wanted, 30 places taken: 32 - 30 = 2 work.
  // 5. Relay only, 10 wanted, all 32 places taken: none works.
  // 6. Direct path, 10 wanted, all 32 places taken: the first is refused, the other 9 go directly (64 - 32 = 32
  //    places at the gateway are enough). 9 work.
  // 7. Direct path, 100 wanted: 1 through the relay, then 64 - 0 - 1 = 63 directly. 64 work.
  checks: [
    { params: { want: 10, others: 0, dpm: 120 }, mode: 'blocked', metric: 10, states: ['ok', 'ok', 'ok', 'warn', 'ok'] },
    { params: { want: 40, others: 0, dpm: 120 }, mode: 'blocked', metric: 32, states: ['ok', 'ok', 'warn', 'warn', 'warn'] },
    { params: { want: 20, others: 0, dpm: 10 }, mode: 'blocked', metric: 9, states: ['ok', 'warn', 'ok', 'warn', 'warn'] },
    { params: { want: 10, others: 30, dpm: 120 }, mode: 'blocked', metric: 2, states: ['ok', 'ok', 'warn', 'warn', 'warn'] },
    { params: { want: 10, others: 32, dpm: 120 }, mode: 'blocked', metric: 0, states: ['ok', 'ok', 'bad', 'warn', 'bad'] },
    { params: { want: 10, others: 32, dpm: 120 }, mode: 'direct', metric: 9, states: ['ok', 'ok', 'warn', 'ok', 'warn'] },
    { params: { want: 100, others: 0, dpm: 120 }, mode: 'direct', metric: 64, states: ['ok', 'ok', 'ok', 'ok', 'warn'] },
  ],
};
