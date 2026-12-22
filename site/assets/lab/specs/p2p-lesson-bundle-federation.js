/**
 * File: site/assets/lab/specs/p2p-lesson-bundle-federation.js
 * Purpose: Visual Lab spec for sharing "experience records" (called lessons here) between gateways through a hub.
 *          It follows P2P-AI-Gateways/Go/internal/gateway/experience_share.go: the sender's batches
 *          (`shareBatch`, `shareExperience`), the trust level that can only go down (`lowerTrust`), the
 *          receiver's own limit (`expAcceptLevel`, `acceptExperience`) and the room for one origin
 *          (`foreignCaps`, `pruneForeignLocked`).
 * Inputs:  slider values (hours, lessons the sender has, room at the receiver) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79);
 *           no loops (CWE-400).
 * Source of every constant: experience_share.go sets expShareMaxRecords 32, fedExperienceEvery 10 minutes and, in
 *          `foreignCaps`, a quarter of the room but at least 100 for one origin. `DefaultConfig` in config.go sets
 *          ExperienceMaxRecords 5000 and ExperienceAcceptTrust none. The other two sliders have no default in the
 *          code; their start values are only an example.
 */

const BATCH = 32; // experience_share.go expShareMaxRecords: lessons in one batch
const EVERY_MIN = 10; // experience_share.go fedExperienceEvery = 10 * time.Minute
const ORIGIN_MIN = 100; // experience_share.go foreignCaps: never less than 100 for one origin

/** Same number format everywhere: 12345 becomes "12,345". */
const group = (n) => String(n).replace(/\B(?=(\d{3})+$)/g, ',');

export default {
  id: 'p2p-lesson-bundle-federation',
  title: 'Sharing lessons between gateways through a hub',
  summary: 'A gateway can keep short records of which tools and models worked for a kind of task. Gateways that opt in can share these lessons through a hub. The receiver decides which trust level it accepts and keeps foreign lessons apart from its own.',
  status: 'experimental',
  statusNote: 'Off by default. Sender: GATEWAY_EXPERIENCE and GATEWAY_EXPERIENCE_SHARE. Hub: GATEWAY_FEDERATION_HUB and GATEWAY_FEDERATION_HUB_EXPERIENCE. Receiver: GATEWAY_EXPERIENCE and GATEWAY_EXPERIENCE_ACCEPT_TRUST.',
  sources: [
    { path: 'P2P-AI-Gateways/Go/internal/gateway/experience_share.go', symbols: ['expShareMaxRecords', 'fedExperienceEvery', 'shareBatch', 'lowerTrust', 'expAcceptLevel', 'acceptExperience', 'foreignCaps', 'pruneForeignLocked'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/experience.go', symbols: ['trustRank', 'originTrustOf', 'expMaxLifetimeS'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/config.go', symbols: ['ExperienceShare', 'ExperienceAcceptTrust', 'ExperienceMaxRecords', 'FederationHubExperience'] },
  ],
  formula: 'trust = lowest of (lesson, sender);  drop if trust < level the receiver accepts;  kept from one sender = min(lessons sent, max(100, room ÷ 4));  32 lessons every 10 minutes',
  archetype: 'shield',
  nodes: ['Sender', 'Hub', 'Receiver\'s trust rule', 'Receiver\'s store'],
  controls: [
    { id: 'hours', label: 'Time connected', min: 1, max: 48, step: 1, value: 4, unit: 'h' },
    { id: 'have', label: 'Lessons the sender has', min: 50, max: 5000, step: 50, value: 1000 },
    { id: 'room', label: 'Room for foreign lessons', min: 100, max: 20000, step: 100, value: 5000 },
  ],
  modes: [
    { id: 'trusted', label: 'The hub trusts the sender' },
    { id: 'public', label: 'The sender is only public' },
    { id: 'off', label: 'Receiver did not opt in' },
  ],

  /**
   * @param {{hours:number, have:number, room:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'trusted' and 'public' are the sender's level at the hub, with a receiver that accepts
   *        "trusted" or better. 'off' is a receiver with the default setting (none).
   */
  model(p, mode) {
    const batches = p.hours * (60 / EVERY_MIN); // shareExperience: one batch every 10 minutes
    // shareBatch walks all lessons in order before it repeats one, so different lessons sent = 32 per batch.
    const sent = Math.min(p.have, batches * BATCH);
    const originCap = Math.max(ORIGIN_MIN, Math.floor(p.room / 4)); // foreignCaps
    const asked = mode !== 'off';
    const passes = mode === 'trusted'; // trustRank: trusted (1) >= trusted (1), but public (0) < trusted (1)
    const stored = passes ? Math.min(sent, originCap) : 0;
    const overCap = passes && sent > originCap;

    const ruleText = {
      trusted: 'This gateway accepts lessons that are trusted or better. The lessons come from trusted computers and a trusted sender, so they pass. Their form is checked here once more.',
      public: 'This gateway accepts lessons that are trusted or better. The sender is public, so every lesson it sends counts as public, whatever the lesson says about itself. All are dropped.',
      off: 'This gateway kept the default, "none". It accepts no lessons from others, so nothing gets past this point.',
    }[mode];

    return {
      metric: { label: 'Lessons kept from the sender', value: stored, unit: 'lessons', limit: originCap },
      steps: [
        {
          title: 'The sender offers its own lessons',
          text: `A lesson is a short record: the kind of task, the system, the model, the tools and how often it passed or failed. Up to ${BATCH} go out every ${EVERY_MIN} minutes. Prompts and free text are never sent, and neither are lessons from others.`,
          node: 0,
          state: sent < p.have ? 'warn' : 'ok',
          kv: [['Batches so far', `${batches}`], ['Different lessons sent', `${group(sent)} of ${group(p.have)}`, sent < p.have ? 'warn' : 'good']],
        },
        {
          title: 'The hub checks and stamps them',
          text: asked
            ? 'The hub refuses a lesson with an unknown field or value. It writes down who sent the lesson. If the lesson claims a higher trust level than the sender has at the hub, the hub lowers it.'
            : 'The hub checks the lessons, but it passes them only to gateways that said they accept some. This receiver said no, so the hub sends it nothing.',
          node: 1,
          state: passes ? 'ok' : 'warn',
          kv: [['Sender\'s level at the hub', mode === 'public' ? 'public' : 'trusted'], ['Passed on to the receiver', asked ? 'yes' : 'no', asked ? 'good' : 'warn']],
        },
        {
          title: 'The receiver applies its own rule',
          text: ruleText,
          node: 2,
          state: passes ? 'ok' : 'bad',
          kv: [['Receiver accepts', asked ? 'trusted or better' : 'none (the default)'], ['Lessons that pass', group(passes ? sent : 0), passes ? 'good' : 'bad']],
        },
        {
          title: 'The receiver keeps them apart',
          text: overCap
            ? `One sender may fill a quarter of the room, but at least ${ORIGIN_MIN}. Here that is ${group(originCap)}. Of the ${group(sent)} lessons sent, only the most recent ones stay.`
            : (passes
              ? `Foreign lessons go into a separate store and never change the gateway's own. One sender may fill a quarter of the room, but at least ${ORIGIN_MIN}, here ${group(originCap)}. These lessons fit. So far they can only be listed or deleted: no prompt uses them.`
              : 'Nothing is stored. The gateway\'s own lessons are not touched.'),
          node: 3,
          state: !passes ? 'bad' : (overCap ? 'warn' : 'ok'),
          kv: [['Room in total', `${group(p.room)}`], ['Most from one sender', `${group(originCap)}`], ['Kept from this sender', group(stored), stored > 0 ? 'good' : 'bad']],
          meter: {
            title: 'Room for foreign lessons',
            total: p.room,
            parts: [
              { value: stored, cls: overCap ? 'warn' : 'ok' },
              { value: p.room - stored, cls: 'dim' },
            ],
            marks: [{ value: originCap }],
            left: `Kept ${group(stored)}`,
            right: `One sender's limit ${group(originCap)}`,
          },
        },
      ],
    };
  },

  // Worked by hand from shareBatch, lowerTrust, acceptExperience and foreignCaps. One hour holds 6 batches.
  // 1. 4 hours: 24 batches x 32 = 768 of 1,000 lessons. The limit for one sender is 5,000 / 4 = 1,250. All fit.
  // 2. 8 hours: 48 x 32 = 1,536, so all 1,000 lessons were sent. 1,000 is under 1,250.
  // 3. 10 hours, 3,000 lessons: 60 x 32 = 1,920 sent. Only 1,250 are kept.
  // 4. Room 100: a quarter is 25, but one sender always gets at least 100. 768 sent, 100 kept.
  // 5. A public sender: every lesson becomes public, below the accepted level, so 0.
  // 6. The receiver accepts none: 0.
  checks: [
    { params: { hours: 4, have: 1000, room: 5000 }, mode: 'trusted', metric: 768, states: ['warn', 'ok', 'ok', 'ok'] },
    { params: { hours: 8, have: 1000, room: 5000 }, mode: 'trusted', metric: 1000, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { hours: 10, have: 3000, room: 5000 }, mode: 'trusted', metric: 1250, states: ['warn', 'ok', 'ok', 'warn'] },
    { params: { hours: 4, have: 1000, room: 100 }, mode: 'trusted', metric: 100, states: ['warn', 'ok', 'ok', 'warn'] },
    { params: { hours: 4, have: 1000, room: 5000 }, mode: 'public', metric: 0, states: ['warn', 'warn', 'bad', 'bad'] },
    { params: { hours: 8, have: 1000, room: 5000 }, mode: 'off', metric: 0, states: ['ok', 'warn', 'bad', 'bad'] },
  ],
};
