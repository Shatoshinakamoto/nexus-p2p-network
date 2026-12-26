/**
 * File: site/assets/lab/specs/p2p-quic-mtls-handshake.js
 * Purpose: Visual Lab spec for the checks a node makes before it opens a direct connection to a gateway. It
 *          follows `checkAnswer`, `parseCands` and `punchTargets` in P2P-AI-Nodes/Go/internal/reach/punch.go:
 *          the gateway's answer must be signed by the right key and carry 1 to 8 addresses, and home-network
 *          addresses are used only when both sides share one public address.
 * Inputs:  slider values (public and home-network addresses in the answer) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); fixed text only (CWE-79).
 *           The lab shows no real address, key or signature (CWE-200).
 * Source of every constant: P2P-AI-Nodes/Go/internal/reach/punch.go sets `maxCands` = 8 addresses,
 *          `probeRounds` = 12 small packets per address, `probeEvery` = 250 ms between rounds (3 s in all) and
 *          `punchTimeout` = 8 s for the whole attempt. `interfaceCands` adds at most 3 home-network addresses.
 *          `GatewayIDOf` in relayproto.go makes a gateway id from the first 20 bytes of the key's SHA-256.
 *          The slider start values (2 and 1) are an example. The code has no default for them.
 * What the lab assumes: `punchTargets` compares public IPv4 addresses. In the case "Node in the same home" the node
 *          has exactly one, and it is one of the public addresses in the answer. TURN servers (a separate, optional
 *          feature that adds more addresses) are off.
 */

/** punch.go: maxCands = 8. `parseCands` refuses an empty list and a longer one. */
const MAX_CANDS = 8;
/** punch.go: probeRounds = 12. */
const PROBE_ROUNDS = 12;
/** punch.go: punchTimeout = 8 s. */
const PUNCH_TIMEOUT_S = 8;

export default {
  id: 'p2p-quic-mtls-handshake',
  title: 'Checking a gateway before a direct connection',
  summary: 'Before a node connects straight to a gateway, the gateway must send a signed answer with its addresses. The node checks the key, the signature and the address list first. Only then does it try the addresses, over QUIC (an encrypted connection on top of UDP) and over TCP.',
  status: 'opt-in',
  statusNote: 'Switched on with GATEWAY_REACH_SERVE=on at the gateway and a relay for the node (reach.relays in node.json, or from the directory). The direct path is then tried by default. reach.punch and GATEWAY_REACH_SERVE_PUNCH turn it off.',
  sources: [
    { path: 'P2P-AI-Nodes/Go/internal/reach/punch.go', symbols: ['checkAnswer', 'parseCands', 'punchTargets', 'interfaceCands', 'dialFirst', 'dialDirect', 'maxCands', 'probeRounds'] },
    { path: 'P2P-AI-Nodes/Go/internal/reach/relayproto.go', symbols: ['GatewayIDOf', 'RelayName'] },
    { path: 'P2P-AI-Nodes/Go/internal/reach/keyexchange.go', symbols: ['SessionTLS'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/config.go', symbols: ['ReachServe', 'ReachServePunch'] },
  ],
  formula: 'use the answer only if id = hash(key), the signature is valid and 1 ≤ addresses ≤ 8;  tried = public + (same public address on both sides ? home-network : 0)',
  archetype: 'shield',
  nodes: ['Your node', 'Signature check', 'Address check', 'Gateway'],
  controls: [
    { id: 'pub', label: 'Public addresses', min: 0, max: 8, step: 1, value: 2, unit: 'addresses' },
    { id: 'lan', label: 'Home-network addresses', min: 0, max: 3, step: 1, value: 1, unit: 'addresses' },
  ],
  modes: [
    { id: 'away', label: 'Node in another network' },
    { id: 'home', label: 'Node in the same home' },
    { id: 'wrong', label: 'Signed by another key' },
  ],

  /**
   * @param {{pub:number, lan:number}} p Clean slider values: addresses of each kind in the gateway's answer.
   * @param {string} mode 'away', 'home' (both sides behind one router) or 'wrong' (the key does not fit the id).
   */
  model(p, mode) {
    const listed = p.pub + p.lan;
    const signed = mode !== 'wrong';
    // checkAnswer looks at the key and the signature first and at the address list (parseCands) after that.
    const listOk = listed >= 1 && listed <= MAX_CANDS;
    const usable = signed && listOk;
    // punchTargets: "the same NAT" means the node's single public IPv4 address is one of the gateway's public
    // addresses. Without any public address in the list there is nothing to compare, so it is false.
    const sameNat = mode === 'home' && p.pub >= 1;
    const tried = usable ? p.pub + (sameNat ? p.lan : 0) : 0;
    const leftOut = usable ? listed - tried : 0;
    const notReached = 'Not reached. The answer was already refused.';

    let chooseText = notReached;
    if (usable && tried === 0) {
      chooseText = 'The list holds only home-network addresses. The node cannot tell that they belong to its own network, so it uses none of them.';
    } else if (usable && sameNat && p.lan > 0) {
      chooseText = 'The node and the gateway show the same public IPv4 address, so they sit behind the same router. The home-network addresses may be used too.';
    } else if (usable && leftOut > 0) {
      chooseText = 'The two sides show different public addresses. The gateway\'s home-network addresses mean nothing here, or could point at a stranger\'s device, so they are left out.';
    } else if (usable) {
      chooseText = 'Every address in the list is a public one, so every address is tried.';
    }

    return {
      metric: { label: 'Addresses tried', value: tried, unit: 'addresses', limit: MAX_CANDS },
      steps: [
        {
          title: 'The node asks for one gateway',
          text: 'The node sends a random value and its own addresses through a relay, a server both sides can reach. A gateway id is made from the gateway\'s public key, so the node knows which key must sign the answer.',
          node: 0,
          state: 'ok',
          kv: [['Random value', 'new for every attempt'], ['Gateway id', 'first 20 bytes of SHA-256 of the key']],
        },
        {
          title: 'Is the answer from the right key?',
          text: signed
            ? 'The key gives the expected id, and the signature fits. It covers the random value, both address lists and the certificate for the connection. A changed or old answer would fail here.'
            : 'The answer carries a key that does not give the expected gateway id. The node refuses it. No address from this answer is ever contacted.',
          node: 1,
          state: signed ? 'ok' : 'bad',
          kv: [['Key gives the right id', signed ? 'yes' : 'no', signed ? 'good' : 'bad'], ['Answer', signed ? 'accepted' : 'refused', signed ? 'good' : 'bad']],
        },
        {
          title: 'Is the address list allowed?',
          text: !signed
            ? notReached
            : (listOk
              ? `The list holds ${listed} of at most ${MAX_CANDS} addresses. Each must be written in its standard form and appear only once. Special addresses, such as the computer's own loopback address, are not allowed.`
              : (listed === 0
                ? 'The list is empty. An answer without an address is refused.'
                : `The list holds ${listed} addresses, more than the limit of ${MAX_CANDS}. The whole answer is refused. The limit keeps a signed answer from sending the node to a long list of strangers.`)),
          node: 2,
          state: usable ? 'ok' : 'bad',
          kv: [['Public addresses', `${p.pub}`], ['Home-network addresses', `${p.lan}`], ['Most allowed', `${MAX_CANDS}`]],
          meter: {
            title: 'Addresses in the answer',
            total: Math.max(MAX_CANDS, listed),
            parts: [
              { value: p.pub, cls: listed > MAX_CANDS ? 'over' : 'accent' },
              { value: p.lan, cls: listed > MAX_CANDS ? 'over' : 'violet' },
            ],
            marks: [{ value: MAX_CANDS }],
            left: `In the list ${listed}`,
            right: `Limit ${MAX_CANDS}`,
          },
        },
        {
          title: 'Which addresses are worth trying?',
          text: chooseText,
          node: 2,
          state: tried === 0 ? 'bad' : (leftOut > 0 ? 'warn' : 'ok'),
          kv: [['Tried', `${tried}`, tried > 0 ? 'good' : 'bad'], ['Left out', `${leftOut}`, leftOut > 0 ? 'warn' : 'good']],
        },
        {
          title: 'The encrypted connection',
          text: tried > 0
            ? 'All addresses are tried at once, and the first finished TLS 1.3 handshake wins. The gateway must prove the same key again. This layer does not check who the node is. The node\'s own login runs inside it.'
            : 'There is no address to try, so no direct connection opens. The node goes on using the relay, if it has one.',
          node: 3,
          state: tried > 0 ? 'ok' : 'bad',
          kv: tried > 0
            ? [['Door-opening packets', `at most ${PROBE_ROUNDS * tried}`], ['Also tried', 'TLS over TCP, same addresses'], ['Time limit', `${PUNCH_TIMEOUT_S} s for the whole attempt`]]
            : [['Direct connection', 'none', 'bad']],
        },
      ],
    };
  },

  // Worked by hand from checkAnswer and punchTargets.
  // 1. Another network, 2 public + 1 home: 3 is within 8. The home address is left out. 2 are tried.
  // 2. Same home, 1 public + 1 home: one shared public address, so both are tried. 1 + 1 = 2.
  // 3. Wrong key: refused at the id check, before the list is read. 0.
  // 4. 8 public + 1 home = 9, one over the limit of 8. The whole answer is refused. 0.
  // 5. Another network, 0 public + 2 home: a valid list, but no address that may be used. 0.
  checks: [
    { params: { pub: 2, lan: 1 }, mode: 'away', metric: 2, states: ['ok', 'ok', 'ok', 'warn', 'ok'] },
    { params: { pub: 1, lan: 1 }, mode: 'home', metric: 2, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { pub: 2, lan: 1 }, mode: 'wrong', metric: 0, states: ['ok', 'bad', 'bad', 'bad', 'bad'] },
    { params: { pub: 8, lan: 1 }, mode: 'away', metric: 0, states: ['ok', 'ok', 'bad', 'bad', 'bad'] },
    { params: { pub: 0, lan: 2 }, mode: 'away', metric: 0, states: ['ok', 'ok', 'ok', 'bad', 'bad'] },
  ],
};
