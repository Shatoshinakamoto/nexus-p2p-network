/**
 * File: site/assets/lab/specs/p2p-ed25519-trust-ring.js
 * Purpose: Visual Lab spec for the signed list of a person's own devices, and what happens when one is stolen. It
 *          follows `admit` and `State` in P2P-AI-Gateways/Go/internal/fleet/fleet.go: every entry is signed with
 *          the Ed25519 key of a device that is already on the list, a removal always wins, and whatever the
 *          removed device signed that the remover had not seen has no effect.
 * Inputs:  slider values (own devices, devices added by the thief, how many of those the owner had seen) cleaned
 *          by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79);
 *           no loops (CWE-400). It holds no key and makes no signature.
 * Source of every constant: fleet.go sets `MaxMembers` to 256 and `RemoveReserve` to 64 of the `MaxOps` 1024 places.
 * The example: a desktop computer is the first device. The stolen laptop signs its entries one after the other. The
 *          owner signs the removal on the desktop after seeing the first few of them. In the third case the thief also
 *          signs a removal of the desktop after adding its devices, on a copy of the list that had not met the owner's
 *          copy yet. `Merge` keeps both. A gateway's own copy takes the first of the two only: `fleetPost` accepts
 *          nothing new from a device that is already removed there.
 *          The devices are computers, because no program for a phone can sign entries yet
 *          (docs/features/fleet-membership-log.md, section 6).
 */

const MAX_MEMBERS = 256; // fleet.go MaxMembers
const REMOVE_RESERVE = 64; // fleet.go RemoveReserve: places kept for removals

/** "1 device", "2 devices". */
const devices = (n) => `${n} ${n === 1 ? 'device' : 'devices'}`;

export default {
  id: 'p2p-ed25519-trust-ring',
  title: 'Cutting off a stolen device with one signed removal',
  summary: 'A person\'s computers share one list of the devices that belong together. Each entry is signed with a secret key that only the signing device has. When a device is stolen, one signed removal takes it off the list for good, and undoes what it signed behind the owner\'s back.',
  status: 'opt-in',
  statusNote: 'Off by default. GATEWAY_FLEET_LOG=on lets a gateway carry the list; bound also ties it to an account. A computer signs entries with p2pnode --fleet-op; phones cannot yet. Devices do not find each other to pass the list on.',
  sources: [
    { path: 'P2P-AI-Gateways/Go/internal/fleet/fleet.go', symbols: ['admit', 'State', 'Merge', 'isAncestor', 'CheckForm', 'KindRemove', 'MaxMembers', 'RemoveReserve'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/fleet_log.go', symbols: ['handleFleet', 'fleetPost', 'fleetMode'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/nexus_fabric_config.go', symbols: ['FleetLog'] },
    { path: 'P2P-AI-Nodes/Go/cmd/p2pnode/fleet.go', symbols: ['fleetRun', 'fleetFlags'] },
  ],
  formula: 'devices left = own devices − removed devices + added devices the remover had already seen;  added devices ≤ 256 − own devices',
  archetype: 'journal',
  nodes: ['Your devices', 'Stolen laptop', 'Signed removal', 'What is undone', 'List that counts'],
  controls: [
    { id: 'own', label: 'Your devices', min: 2, max: 20, step: 1, value: 3, unit: 'devices' },
    { id: 'added', label: 'Devices the thief adds', min: 0, max: 300, step: 1, value: 4, unit: 'devices' },
    { id: 'seen', label: 'Seen before you remove it', min: 0, max: 20, step: 1, value: 1, unit: 'devices' },
  ],
  modes: [
    { id: 'removed', label: 'You remove the laptop' },
    { id: 'waiting', label: 'Not removed yet' },
    { id: 'both', label: 'Both remove each other' },
  ],

  /**
   * @param {{own:number, added:number, seen:number}} p Clean slider values (whole numbers). own counts the laptop.
   * @param {string} mode 'removed', 'waiting' or 'both'.
   */
  model(p, mode) {
    const waiting = mode === 'waiting';
    const both = mode === 'both';
    // admit: an add is refused once the list has MaxMembers devices.
    const added = Math.min(p.added, MAX_MEMBERS - p.own);
    const refused = p.added - added;
    // The owner can only have seen entries that exist.
    const seen = Math.min(p.seen, added);
    // State: entries of the removed laptop that the removal does not stand on have no effect.
    const kept = waiting ? added : seen;
    const undone = added - kept;
    // Every removal counts, also one signed by a device that is removed itself.
    const gone = waiting ? 0 : (both ? 2 : 1);
    const mine = p.own - gone;
    const total = mine + kept;
    const locked = total === 0;

    let result;
    if (locked) result = 'Nobody is left on the list, so it is locked. The owner has to start a new list from a device they trust.';
    // Only a device on the list can sign, so an owner without one cannot remove the thief's devices any more.
    else if (mine === 0) result = `None of your devices is left on the list, only ${devices(kept)} that the thief added. You cannot sign a removal any more, so you have to start a new list.`;
    else if (waiting) result = 'Until a removal is signed, the laptop counts as yours, and so does everything it added.';
    else if (kept > 0) result = `The laptop is out${both ? ', and so is your desktop computer' : ''}. ${devices(kept)} that it added before you looked ${kept === 1 ? 'is' : 'are'} still on the list and ${kept === 1 ? 'needs' : 'need'} a removal too${both ? ', signed by another device of yours' : ''}.`;
    else if (both) result = 'The laptop is out, but so is your desktop computer. Any device on the list can remove any other. The desktop can come back only with a new key.';
    else result = 'The laptop is out for good. Its key can never join again. If you get it back, add it with a new key.';

    let state = 'ok';
    if (mine === 0 || waiting) state = 'bad';
    else if (kept > 0 || both) state = 'warn';

    return {
      metric: { label: 'Devices on the list', value: total, unit: 'devices' },
      steps: [
        {
          title: 'Your devices share one signed list',
          text: 'Each entry names the entry before it and is signed with an Ed25519 key, a kind of secret stamp. Only a device that is already on the list can sign. Whoever carries the list can hold it back, but cannot change it.',
          node: 0,
          state: 'ok',
          kv: [['Your devices', p.own], ['Most allowed', `${MAX_MEMBERS} devices`]],
        },
        {
          title: 'The stolen laptop signs entries',
          text: added === 0 && !both
            ? 'The thief has not signed anything. The laptop still has its key, so it could.'
            : `The laptop has a valid key, so its entries are accepted at first.${both ? ' It also signed an entry that removes your desktop computer.' : ''}${refused > 0 ? ` The list is full at ${MAX_MEMBERS} devices, so the rest are refused.` : ''}`,
          node: 1,
          state: added === 0 && !both ? 'ok' : 'warn',
          kv: [['Devices it added', added, added === 0 ? 'good' : 'warn'], ['Refused, list full', refused]],
        },
        {
          title: waiting ? 'No removal has been signed' : 'You sign a removal on your desktop',
          text: waiting
            ? 'The list cannot know that the laptop was stolen. One of your other devices has to say so.'
            : (both
              ? 'You signed it before your desktop saw the removal that the thief had signed. When two devices put their copies of the list together, both removals count. A gateway keeps only the removal that reached it first.'
              : `The removal counts as soon as it is on the list, also when the laptop signed more entries in the meantime. The last ${REMOVE_RESERVE} places of the list are kept free for removals, so added devices cannot fill it up.`),
          node: 2,
          state: waiting ? 'bad' : 'ok',
          kv: [['Removal of the laptop', waiting ? 'missing' : 'signed', waiting ? 'bad' : 'good'], ['Added devices you had seen', seen]],
        },
        {
          title: waiting ? 'Nothing is undone yet' : 'What the laptop did in secret is undone',
          text: waiting
            ? 'Nothing is undone without a removal.'
            : 'Entries that the laptop signed and you had not seen have no effect. Entries that were already there when you signed the removal keep their effect, because you could have seen them.',
          node: 3,
          state: waiting ? 'bad' : (kept > 0 ? 'warn' : 'ok'),
          kv: [['Undone', devices(undone), undone > 0 ? 'good' : ''], ['Not undone', devices(kept), kept > 0 ? 'warn' : 'good']],
        },
        {
          title: 'Every device works out the same list',
          text: result,
          node: 4,
          state,
          kv: [['Yours', devices(mine)], ['Added by the thief', devices(kept), kept > 0 ? 'bad' : 'good']],
          meter: {
            title: 'All devices ever added',
            total: p.own + added,
            parts: [
              { value: mine, cls: 'ok' },
              { value: kept, cls: 'over' },
              { value: gone + undone, cls: 'dim' },
            ],
            left: `On the list ${total}`,
            right: `Off the list ${gone + undone}`,
          },
        },
      ],
    };
  },

  // Worked by hand from the rules in fleet.go.
  // 1. 3 own devices, the thief adds 4, the owner had seen 1 of them: 3 - 1 laptop + 1 = 3. The other 3 are undone.
  // 2. The same, but the owner had seen none: 3 - 1 = 2.
  // 3. No removal: 3 + 4 = 7 devices count.
  // 4. No removal, the thief tries 300: the list stops at 256.
  // 5. 2 own devices, each removes the other: 2 - 2 = 0. The list is locked.
  // 6. 5 own devices, 10 added, 4 seen, and the thief removed the desktop: 5 - 2 + 4 = 7.
  // 7. 2 own devices, 3 added, 2 seen, each removes the other: 2 - 2 + 2 = 2, and both are the thief's.
  checks: [
    { params: { own: 3, added: 4, seen: 1 }, mode: 'removed', metric: 3, states: ['ok', 'warn', 'ok', 'warn', 'warn'] },
    { params: { own: 3, added: 4, seen: 0 }, mode: 'removed', metric: 2, states: ['ok', 'warn', 'ok', 'ok', 'ok'] },
    { params: { own: 3, added: 4, seen: 1 }, mode: 'waiting', metric: 7, states: ['ok', 'warn', 'bad', 'bad', 'bad'] },
    { params: { own: 3, added: 300, seen: 0 }, mode: 'waiting', metric: 256, states: ['ok', 'warn', 'bad', 'bad', 'bad'] },
    { params: { own: 2, added: 0, seen: 0 }, mode: 'both', metric: 0, states: ['ok', 'warn', 'ok', 'ok', 'bad'] },
    { params: { own: 5, added: 10, seen: 4 }, mode: 'both', metric: 7, states: ['ok', 'warn', 'ok', 'warn', 'warn'] },
    { params: { own: 2, added: 3, seen: 2 }, mode: 'both', metric: 2, states: ['ok', 'warn', 'ok', 'warn', 'bad'] },
  ],
};
