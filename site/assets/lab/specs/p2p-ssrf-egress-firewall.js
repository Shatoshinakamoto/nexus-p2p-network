/**
 * File: site/assets/lab/specs/p2p-ssrf-egress-firewall.js
 * Purpose: Visual Lab spec for where the gateway may connect when a node registered itself with an address. It
 *          follows `Classify` and `Allowed` in P2P-AI-Nodes/Go/netguard/netguard.go (the shared address rule) and
 *          `nodeAddrRule` in P2P-AI-Gateways/Go/internal/gateway/node_dial.go, which applies that rule to the
 *          text of the address and again to every connection.
 * Inputs:  slider values (the first three numbers of an IPv4 address) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure comparisons of bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79);
 *           no loops over slider values (CWE-400). It opens no connection.
 * Source of every constant: the address ranges are the lists `never4`, `private4` and `special4` in netguard.go.
 *          Every range there covers whole blocks of 256 addresses, except three single addresses: 100.100.100.200,
 *          168.63.129.16 and 192.0.0.192. `DefaultConfig` in P2P-AI-Gateways/Go/internal/gateway/config.go sets
 *          `AllowPrivateNodes` to true. docker-compose.yml, deploy/compose.yml, deploy/gateway/compose.yml and
 *          deploy/volunteer/compose.yml set GATEWAY_ALLOW_PRIVATE_NODES to false; docker-compose.direct.yml, a file for
 *          compatibility tests, sets it to true.
 */

/** Addresses that share their first three numbers. */
const BLOCK = 256;

/** The single addresses of `never4` (its /32 entries): the block they are in, their last number, what they are. */
const NEVER_SINGLE = [
  { block: '100.100.100', last: 200, what: 'Alibaba Cloud metadata' },
  { block: '168.63.129', last: 16, what: 'Azure host control' },
  { block: '192.0.0', last: 192, what: 'Oracle Cloud metadata' },
];

/**
 * `classify4` for a whole block a.b.c.0 to a.b.c.255, without the three single addresses above.
 * The order is the order of the code: never first, then private, then special, and everything else is public.
 * @param {number} a First number.
 * @param {number} b Second number.
 * @param {number} c Third number.
 * @returns {{cls:string, why:string}} The class and a few words on the range.
 */
function classOf(a, b, c) {
  // never4: 0.0.0.0/8, 169.254.0.0/16, 224.0.0.0/4, 240.0.0.0/4
  if (a === 0) return { cls: 'never', why: 'this network' };
  if (a === 169 && b === 254) return { cls: 'never', why: 'link-local, cloud metadata' };
  if (a >= 240) return { cls: 'never', why: 'reserved' };
  if (a >= 224) return { cls: 'never', why: 'multicast' };
  // private4: 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
  if (a === 10) return { cls: 'private', why: 'private network' };
  if (a === 100 && b >= 64 && b <= 127) return { cls: 'private', why: 'carrier network' };
  if (a === 127) return { cls: 'private', why: 'this same machine (loopback)' };
  if (a === 172 && b >= 16 && b <= 31) return { cls: 'private', why: 'private network' };
  if (a === 192 && b === 168) return { cls: 'private', why: 'private network' };
  // special4: 192.0.0.0/24, 192.0.2.0/24, 192.88.99.0/24, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24
  if (a === 192 && b === 0 && c === 0) return { cls: 'special', why: 'protocol use' };
  if (a === 192 && b === 0 && c === 2) return { cls: 'special', why: 'documentation' };
  if (a === 192 && b === 88 && c === 99) return { cls: 'special', why: 'old tunnel relay' };
  if (a === 198 && (b === 18 || b === 19)) return { cls: 'special', why: 'benchmark networks' };
  if (a === 198 && b === 51 && c === 100) return { cls: 'special', why: 'documentation' };
  if (a === 203 && b === 0 && c === 113) return { cls: 'special', why: 'documentation' };
  return { cls: 'public', why: 'ordinary public address' };
}

/** `Allowed`: public always, private and special only with the operator's yes, never not at all. */
const allowed = (cls, allowPrivate) => cls === 'public' || (allowPrivate && cls !== 'never');

const CLASS_TEXT = {
  never: 'This class is closed for good. It holds the addresses where cloud companies hand out a machine\'s own passwords, and addresses that belong to no ordinary computer.',
  private: 'This class is for machines inside a home, an office or this same computer. The gateway may only go there when the operator allowed it.',
  special: 'This class is set aside for documents, tests and network protocols. The gateway treats it like a private address.',
  public: 'This class holds ordinary computers on the internet. The gateway may connect to them.',
};
const CLASS_STATE = { never: 'bad', private: 'warn', special: 'warn', public: 'ok' };
const ROW_CLS = { ok: 'good', warn: 'warn', bad: 'bad' };

export default {
  id: 'p2p-ssrf-egress-firewall',
  title: 'Where the gateway may connect when a node gives an address',
  summary: 'A node can register with an address, and the gateway then sends its work there. A bad node could name a machine inside your own network instead. This trick is called server-side request forgery. So the gateway sorts every address into a class, and checks it again each time it connects.',
  status: 'on',
  statusNote: 'Always on. Private addresses are open until GATEWAY_ALLOW_PRIVATE_NODES=false, as docker-compose.yml and deploy/compose.yml set it. GATEWAY_NODE_PRIVATE_HOSTS then opens single ones. No setting opens the never class.',
  sources: [
    { path: 'P2P-AI-Nodes/Go/netguard/netguard.go', symbols: ['Classify', 'Allowed', 'Control', 'never4', 'private4', 'special4', 'sixToFour', 'ErrAddress'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/node_dial.go', symbols: ['nodeAddrRule', 'check', 'dialContext', 'private', 'parseNodeHost', 'metadataNames'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/config.go', symbols: ['AllowPrivateNodes', 'NodePrivateHosts'] },
  ],
  formula: 'connect if class = public, or if private addresses are allowed and class is private or special;  class = never: refuse always',
  archetype: 'shield',
  nodes: ['Address from a node', 'Address class', 'Operator setting', 'Connection'],
  controls: [
    { id: 'a', label: 'First number', min: 0, max: 255, step: 1, value: 192 },
    { id: 'b', label: 'Second number', min: 0, max: 255, step: 1, value: 168 },
    { id: 'c', label: 'Third number', min: 0, max: 255, step: 1, value: 1 },
  ],
  modes: [
    { id: 'closed', label: 'Private addresses closed' },
    { id: 'open', label: 'Private addresses open' },
  ],

  /**
   * @param {{a:number, b:number, c:number}} p Clean slider values (whole numbers from 0 to 255).
   * @param {string} mode 'closed' (GATEWAY_ALLOW_PRIVATE_NODES=false) or 'open' (true).
   */
  model(p, mode) {
    const allowPrivate = mode === 'open';
    const block = `${p.a}.${p.b}.${p.c}`;
    const { cls, why } = classOf(p.a, p.b, p.c);
    const may = allowed(cls, allowPrivate);
    const single = NEVER_SINGLE.find((s) => s.block === block);
    const reach = may ? BLOCK - (single ? 1 : 0) : 0;
    // Classify: a 6to4 address is judged by the IPv4 address inside it, and it is private at best.
    const tunnel = cls === 'never' ? 'never' : 'private';
    const tunnelMay = allowed(tunnel, allowPrivate);
    const end = reach === 0 ? 'bad' : (reach < BLOCK ? 'warn' : 'ok');
    const yes = (ok) => (ok ? 'yes' : 'no');

    let settingText;
    if (cls === 'never') settingText = 'The setting makes no difference here. The gateway refuses this class before it looks at any setting.';
    else if (cls === 'public') settingText = 'The setting makes no difference here. A public address is always allowed.';
    else if (allowPrivate) settingText = 'The operator allowed private addresses, so every registered node may name one. This is only wise when you trust everyone who can register a node.';
    else settingText = 'The operator closed private addresses, so the node is refused. A single machine can still be allowed by its name and port.';

    return {
      metric: { label: 'Addresses it may reach', value: reach, unit: 'addresses', limit: BLOCK },
      steps: [
        {
          title: 'A node registers with an address',
          text: 'The node says where its work should be sent. The gateway takes only http or https, a host and a port. An address with a path, a question mark or a user name is refused.',
          node: 0,
          state: 'ok',
          kv: [['Address block', `${block}.0 to ${block}.255`], ['Addresses in the block', BLOCK]],
        },
        {
          title: 'The address gets a class',
          text: CLASS_TEXT[cls],
          node: 1,
          state: CLASS_STATE[cls],
          kv: [['Class', cls, ROW_CLS[CLASS_STATE[cls]]], ['Why', why]],
        },
        {
          title: 'The operator setting is applied',
          text: settingText,
          node: 2,
          state: may ? (cls === 'public' ? 'ok' : 'warn') : 'bad',
          kv: [['Private addresses', allowPrivate ? 'open' : 'closed'], ['This class may be used', yes(may), may ? 'good' : 'bad']],
        },
        {
          title: 'Other spellings do not get around it',
          text: 'The same address can be written inside a newer IPv6 address. The gateway looks at the address inside. A 6to4 address is a tunnel that can lead anywhere, so it never counts as public.',
          node: 1,
          state: cls === 'never' ? 'bad' : (tunnelMay ? 'ok' : 'warn'),
          kv: [],
          table: {
            title: 'One address, three spellings',
            head: ['Spelling', 'Class', 'Allowed'],
            rows: [
              { cells: ['plain IPv4', cls, yes(may)], cls: may ? 'good' : 'bad' },
              { cells: ['IPv4 mapped into IPv6', cls, yes(may)], cls: may ? 'good' : 'bad' },
              { cells: ['6to4 tunnel', tunnel, yes(tunnelMay)], cls: tunnelMay ? 'good' : 'bad' },
            ],
          },
        },
        {
          title: 'Checked again at every connection',
          text: may && single
            ? `The gateway may connect to this block, except to ${block}.${single.last}. That single address is always refused, because it belongs to a cloud company's control service.`
            : `A name can lead to a new address at any time, so the gateway checks the real address right before it connects. ${may ? 'This block passes.' : 'This block is refused, and the caller only sees a node that cannot be reached.'}`,
          node: 3,
          state: end,
          kv: single
            ? [['May connect to', `${reach} of ${BLOCK}`, ROW_CLS[end]], ['Never allowed', `${block}.${single.last}`, 'bad'], ['What it is', single.what]]
            : [['May connect to', `${reach} of ${BLOCK}`, ROW_CLS[end]]],
          meter: {
            title: 'Addresses in this block',
            total: BLOCK,
            parts: [
              { value: reach, cls: 'ok' },
              { value: BLOCK - reach, cls: 'over' },
            ],
            left: `Allowed ${reach}`,
            right: `Refused ${BLOCK - reach}`,
          },
        },
      ],
    };
  },

  // Worked by hand from the lists in netguard.go and from Allowed.
  // 1. 192.168.1.x is in 192.168.0.0/16, so it is private. Private addresses are closed: 0 of 256.
  // 2. The same block with private addresses open: all 256. None of the three single addresses is in it.
  // 3. 100.100.100.x is in 100.64.0.0/10 (100.64 to 100.127), so it is private. Open: 256 minus the one address
  //    100.100.100.200 = 255.
  // 4. 169.254.169.x is in 169.254.0.0/16, which is never. Open changes nothing: 0.
  // 5. 8.8.8.x is in no list, so it is public. Closed: 256. As a 6to4 address it is private, and that is refused.
  // 6. 168.63.129.x is in no range, so it is public, but 168.63.129.16 is never: 255.
  // 7. 192.0.0.x is special (192.0.0.0/24). Open: 256 minus 192.0.0.192 = 255.
  checks: [
    { params: { a: 192, b: 168, c: 1 }, mode: 'closed', metric: 0, states: ['ok', 'warn', 'bad', 'warn', 'bad'] },
    { params: { a: 192, b: 168, c: 1 }, mode: 'open', metric: 256, states: ['ok', 'warn', 'warn', 'ok', 'ok'] },
    { params: { a: 100, b: 100, c: 100 }, mode: 'open', metric: 255, states: ['ok', 'warn', 'warn', 'ok', 'warn'] },
    { params: { a: 169, b: 254, c: 169 }, mode: 'open', metric: 0, states: ['ok', 'bad', 'bad', 'bad', 'bad'] },
    { params: { a: 8, b: 8, c: 8 }, mode: 'closed', metric: 256, states: ['ok', 'ok', 'ok', 'warn', 'ok'] },
    { params: { a: 168, b: 63, c: 129 }, mode: 'closed', metric: 255, states: ['ok', 'ok', 'ok', 'warn', 'warn'] },
    { params: { a: 192, b: 0, c: 0 }, mode: 'open', metric: 255, states: ['ok', 'warn', 'warn', 'ok', 'warn'] },
  ],
};
