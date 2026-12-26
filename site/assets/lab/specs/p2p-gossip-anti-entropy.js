/**
 * File: site/assets/lab/specs/p2p-gossip-anti-entropy.js
 * Purpose: Visual Lab spec for how a gateway tells its hub which models it offers without sending the whole list
 *          every time. It follows `inventoryWire`, `inventoryExpand` and `inventoryCommit` in
 *          P2P-AI-Gateways/Go/internal/gateway/federation_inventory.go. The fingerprint of the list is the root of
 *          `DigestOf` in P2P-AI-Gateways/Go/internal/syncfabric/merkle.go.
 * Inputs:  slider values (changes of the list, models on the list, new sessions with the hub) cleaned by
 *          ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79);
 *           no loops (CWE-400).
 * Source of every constant: P2P-AI-Gateways/Go/internal/gateway/federation_member.go sets `fedHeartbeatEvery` to 5
 *          seconds and `fedMaxModels` to 256. merkle.go sets `Buckets` to 256 and uses SHA-256 (32 bytes).
 * What the lab leaves out: shard entries, which are in the same fingerprint. It assumes that every change and every
 *          new session falls on a heartbeat of its own. `loop` waits 5 seconds after a heartbeat was answered, so with the
 *          time of the call itself an hour holds a few fewer than 720.
 */

const HEARTBEAT_S = 5; // federation_member.go fedHeartbeatEvery
const MAX_MODELS = 256; // federation_member.go fedMaxModels
const GROUPS = 256; // merkle.go Buckets
/** How many heartbeats the lab counts: one hour of them. */
const BEATS = 3600 / HEARTBEAT_S;

/** A whole number with a comma for thousands, the same on every machine. */
const num = (n) => n.toLocaleString('en-US');
/** "1 full list", "2 full lists". */
const lists = (n) => `${n} full ${n === 1 ? 'list' : 'lists'}`;

export default {
  id: 'p2p-gossip-anti-entropy',
  title: 'Sending the list of models only when it changed',
  summary: 'A gateway that joined a hub reports every few seconds which models it can run. The list can be long and seldom changes. With this option the gateway sends a short fingerprint of the list, and sends the whole list only when the hub does not have that version yet.',
  status: 'opt-in',
  statusNote: 'Off by default. GATEWAY_FABRIC_INVENTORY_SYNC=on must be set on the hub and on the gateway that joined it. If one of them has it off, the whole list goes with every report.',
  sources: [
    { path: 'P2P-AI-Gateways/Go/internal/gateway/federation_inventory.go', symbols: ['inventoryWire', 'inventoryExpand', 'inventoryCommit', 'inventoryResync', 'noteInventoryHello', 'memberInventory'] },
    { path: 'P2P-AI-Gateways/Go/internal/federation/inventory.go', symbols: ['InventoryRoot', 'InventoryFeature'] },
    { path: 'P2P-AI-Gateways/Go/internal/syncfabric/merkle.go', symbols: ['Buckets', 'BucketOf', 'DigestOf', 'Diff'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/federation_member.go', symbols: ['fedHeartbeatEvery', 'fedMaxModels', 'heartbeat', 'capacity'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/nexus_fabric_config.go', symbols: ['InventorySync', 'inventorySyncOn'] },
  ],
  formula: 'full lists = 1 at the start + changes + new sessions;  entries sent = full lists × models on the list;  option off: full lists = every report',
  archetype: 'pipeline',
  nodes: ['Gateway with models', 'Fingerprint', 'Same as last time?', 'Hub'],
  controls: [
    { id: 'changes', label: 'Changes of the list', min: 0, max: 60, step: 1, value: 3, unit: 'changes' },
    { id: 'models', label: 'Models on the list', min: 1, max: MAX_MODELS, step: 1, value: 40, unit: 'models' },
    { id: 'joins', label: 'New sessions with the hub', min: 0, max: 10, step: 1, value: 1, unit: 'sessions' },
  ],
  modes: [
    { id: 'both-ends', label: 'Option on at both ends' },
    { id: 'default-off', label: 'Option off (default)' },
  ],

  /**
   * @param {{changes:number, models:number, joins:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'both-ends' (hub and gateway have the option on) or 'default-off'.
   */
  model(p, mode) {
    const on = mode !== 'default-off';
    // inventoryWire: the list is left out only when its fingerprint equals the one the hub confirmed last in this
    // session. noteInventoryHello forgets that confirmation whenever a new session starts.
    const full = on ? 1 + p.changes + p.joins : BEATS;
    const short = BEATS - full;
    const sent = full * p.models;
    const without = BEATS * p.models;

    return {
      metric: { label: 'List entries sent', value: sent, unit: 'entries', limit: without },
      steps: [
        {
          title: 'The gateway lists what it can run',
          text: `Every ${HEARTBEAT_S} seconds the gateway reports to its hub. The report has one entry for each model, with how many nodes can run it. It never names the nodes. This lab counts ${BEATS} reports, which is about one hour.`,
          node: 0,
          state: 'ok',
          kv: [['Models on the list', p.models], ['Most allowed', MAX_MODELS], ['Reports in an hour', BEATS]],
        },
        {
          title: 'The list gets a fingerprint',
          text: on
            ? `Each entry is turned into a SHA-256 value, a short code that changes when the entry changes. The codes go into ${GROUPS} groups, and one code is made from all groups. That is the fingerprint, or Merkle root.`
            : 'The option is off, so no fingerprint is made.',
          node: 1,
          state: on ? 'ok' : 'warn',
          kv: on ? [['Fingerprint size', '32 bytes'], ['Groups', GROUPS]] : [['Fingerprint', 'not used', 'warn']],
        },
        {
          title: 'Is it the version the hub has?',
          text: on
            ? 'If the hub has confirmed this fingerprint in this session, the list is left out. If one entry changed, or a new session began, the whole list goes along. A finer check by group is in the code, but this link does not use it.'
            : 'Without the option nothing is compared. The whole list goes along with every report, changed or not.',
          node: 2,
          state: on && full === 1 ? 'ok' : 'warn',
          kv: on
            ? [['Start', lists(1)], ['After changes', lists(p.changes)], ['After new sessions', lists(p.joins)], ['Together', lists(full)]]
            : [['Together', lists(full), 'warn']],
          meter: {
            title: 'Reports in an hour',
            total: BEATS,
            parts: [
              { value: full, cls: 'warn' },
              { value: short, cls: 'ok' },
            ],
            left: `Whole list ${full}`,
            right: `Fingerprint only ${short}`,
          },
        },
        {
          title: 'The hub checks for itself',
          text: on
            ? 'The hub works the fingerprint out again from the list it received and refuses a list that does not match. If it does not know a fingerprint, it asks for the whole list. It never guesses.'
            : 'The hub reads the whole list in every report and checks each entry.',
          node: 3,
          state: 'ok',
          kv: on ? [['Fingerprint does not match', 'refused (400)', 'bad'], ['Unknown fingerprint', 'send it all (409)', 'warn']] : [['Lists to check', full]],
        },
        {
          title: 'What was sent in an hour',
          text: on
            ? `The number of entries grows with the changes, not with the time. ${short} of ${BEATS} reports carried the fingerprint alone.`
            : `Every report carried every entry, although only ${p.changes === 1 ? '1 change was' : `${p.changes} changes were`} made to the list.`,
          node: 3,
          state: on ? 'ok' : 'warn',
          kv: [['With this setting', `${num(sent)} entries`, on ? 'good' : 'warn'], ['Whole list every time', `${num(without)} entries`]],
          meter: {
            title: 'List entries',
            total: without,
            parts: [{ value: sent, cls: on ? 'ok' : 'warn' }],
            left: `Sent ${num(sent)}`,
            right: `Whole list every time ${num(without)}`,
          },
        },
      ],
    };
  },

  // Worked by hand from inventoryWire. One hour of reports every 5 seconds is 3600 / 5 = 720 reports.
  // 1. On, 3 changes, 1 new session, 40 models: 1 + 3 + 1 = 5 full lists. 5 x 40 = 200 entries.
  // 2. Off, the same: 720 x 40 = 28800 entries.
  // 3. On, no change, no new session, 256 models: only the first list. 1 x 256 = 256.
  // 4. On, 60 changes, 10 new sessions, 10 models: 71 full lists. 71 x 10 = 710.
  checks: [
    { params: { changes: 3, models: 40, joins: 1 }, mode: 'both-ends', metric: 200, states: ['ok', 'ok', 'warn', 'ok', 'ok'] },
    { params: { changes: 3, models: 40, joins: 1 }, mode: 'default-off', metric: 28800, states: ['ok', 'warn', 'warn', 'ok', 'warn'] },
    { params: { changes: 0, models: 256, joins: 0 }, mode: 'both-ends', metric: 256, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { changes: 60, models: 10, joins: 10 }, mode: 'both-ends', metric: 710, states: ['ok', 'ok', 'warn', 'ok', 'ok'] },
  ],
};
