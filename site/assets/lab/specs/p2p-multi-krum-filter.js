/**
 * File: site/assets/lab/specs/p2p-multi-krum-filter.js
 * Purpose: Visual Lab spec for the checks on an update to a shared model before it is kept. It follows
 *          `VerifyOrchestratorDelta` and `AggregateValidDeltas` in
 *          P2P-AI-Gateways/Go/internal/gateway/subthread_nxu.go. Every update is judged on its own: its fields,
 *          its fingerprint, its sender and its signature. The code does not compare updates with each other, so
 *          this lab has no Krum score, and it shows which bad update gets through because of that.
 * Inputs:  slider values (updates sent, how many come from an attacker, the gain the attacker claims) cleaned by
 *          ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79); no loops
 *           (CWE-400). It holds no key and makes no signature.
 * Source of every constant: `VerifyOrchestratorDelta` refuses a `SampleCount` or a `RoutingGain` of 0 or less.
 *          There is no other limit on these two numbers. The honest updates of the example have good fields.
 */

/** "1 update", "2 updates". */
const updates = (n) => `${n} ${n === 1 ? 'update' : 'updates'}`;

export default {
  id: 'p2p-multi-krum-filter',
  title: 'Checking an update before it goes into a shared model',
  summary: 'Several computers could improve one shared model by sending small updates. A bad update could harm it, which is called poisoning. This code checks the fields, the fingerprint, the sender and the signature of each update. It does not compare the updates with each other.',
  status: 'experimental',
  statusNote: 'Library code with tests only. No route, setting or command uses AggregateValidDeltas yet, so a running gateway takes no such updates. Comparing updates with each other (Multi-Krum) is not in this code.',
  sources: [
    { path: 'P2P-AI-Gateways/Go/internal/gateway/subthread_nxu.go', symbols: ['OrchestratorDelta', 'VerifyOrchestratorDelta', 'AggregateValidDeltas', 'OrchestratorBaseModel', 'SampleCount', 'RoutingGain', 'DigestSHA256', 'SignatureHex'] },
  ],
  formula: 'keep if samples > 0, claimed gain > 0, fingerprint of the file matches, sender is trusted and signature is valid;  kept = sent − refused',
  archetype: 'shield',
  nodes: ['Updates from others', 'Fields, fingerprint', 'Sender and signature', 'Updates that are kept'],
  controls: [
    { id: 'sent', label: 'Updates sent', min: 1, max: 20, step: 1, value: 8, unit: 'updates' },
    { id: 'attacker', label: 'From an attacker', min: 0, max: 20, step: 1, value: 2, unit: 'updates' },
    { id: 'gain', label: 'Gain the attacker claims', min: -1, max: 1, step: 0.1, value: 0.5 },
  ],
  modes: [
    { id: 'stranger', label: 'Sender is not on the list' },
    { id: 'tampered', label: 'File was changed on the way' },
    { id: 'insider', label: 'Sender is on the list' },
  ],

  /**
   * @param {{sent:number, attacker:number, gain:number}} p Clean slider values.
   * @param {string} mode Who the attacker is: 'stranger', 'tampered' or 'insider'.
   */
  model(p, mode) {
    // The sliders are separate, so the attacker cannot send more updates than there are.
    const bad = Math.min(p.attacker, p.sent);
    const any = bad > 0;
    // VerifyOrchestratorDelta stops at the first check that fails, in this order.
    let stop = 'none';
    if (p.gain <= 0) stop = 'fields';
    else if (mode === 'tampered') stop = 'fingerprint';
    else if (mode === 'stranger') stop = 'sender';
    const refused = stop === 'none' ? 0 : bad;
    const kept = p.sent - refused;
    const through = bad - refused;
    const here = (name) => any && stop === name;
    const reached = (before) => p.sent - (before.includes(stop) ? bad : 0);
    const gain = p.gain.toFixed(1);

    return {
      metric: { label: 'Updates kept', value: kept, unit: 'updates', limit: p.sent },
      steps: [
        {
          title: 'Updates arrive from other computers',
          text: 'Each update names its sender, says how many samples it learned from and how much it claims to help, and carries a file, a fingerprint of the file and a signature.',
          node: 0,
          state: 'ok',
          kv: [['Sent', updates(p.sent)], ['From the attacker', updates(bad), any ? 'warn' : 'good'], ['Gain the attacker claims', gain]],
        },
        {
          title: 'Are the claimed numbers more than 0?',
          text: here('fields')
            ? `The attacker claims a gain of ${gain}. The number of samples and the gain must both be more than 0, so the update is refused as poisoned or empty.`
            : 'The number of samples and the claimed gain must both be more than 0. These numbers are what the sender says. Nobody measures here whether they are true.',
          node: 1,
          state: here('fields') ? 'warn' : 'ok',
          kv: [['Looked at', updates(p.sent)], ['Refused here', updates(here('fields') ? bad : 0), here('fields') ? 'warn' : 'good']],
        },
        {
          title: 'Is the file the one that was announced?',
          text: here('fingerprint')
            ? 'The file was changed after it was sent. Its SHA-256 fingerprint is now different from the one in the update, so it is refused.'
            : 'The code works out the SHA-256 fingerprint of the file and compares it with the one in the update.',
          node: 1,
          state: here('fingerprint') ? 'warn' : 'ok',
          kv: [['Looked at', updates(reached(['fields']))], ['Refused here', updates(here('fingerprint') ? bad : 0), here('fingerprint') ? 'warn' : 'good']],
        },
        {
          title: 'Is the sender trusted?',
          text: here('sender')
            ? 'The attacker is not on the list of trusted keys, so the update is refused, whatever it holds.'
            : 'The sender must be on the list of trusted keys, and its Ed25519 signature must fit the file. A signature shows who sent the file. It does not show that the file is good.',
          node: 2,
          state: here('sender') ? 'warn' : 'ok',
          kv: [['Looked at', updates(reached(['fields', 'fingerprint']))], ['Refused here', updates(here('sender') ? bad : 0), here('sender') ? 'warn' : 'good']],
        },
        {
          title: 'What is kept',
          text: through > 0
            ? 'A trusted sender that claims numbers above 0 gets through, even with a harmful file. Finding that would need a comparison between the updates, and this code has none.'
            : (any ? 'Every update of the attacker was refused, and the code lists the refused ones. The honest ones are kept.' : 'There was no attacker. All updates are kept.'),
          node: 3,
          state: through > 0 ? 'bad' : 'ok',
          kv: [['Kept', updates(kept)], ['Refused', updates(refused)], ['Bad ones that got through', updates(through), through > 0 ? 'bad' : 'good']],
          meter: {
            title: 'Updates',
            total: p.sent,
            parts: [
              { value: kept - through, cls: 'ok' },
              { value: through, cls: 'red' },
              { value: refused, cls: 'dim' },
            ],
            left: `Kept ${kept}`,
            right: `Refused ${refused}`,
          },
        },
      ],
    };
  },

  // Worked by hand from the order of the checks in VerifyOrchestratorDelta.
  // 1. 8 sent, 2 from a stranger with a gain of 0.5: fields and fingerprint are fine, the sender is unknown. 8 - 2 = 6.
  // 2. 8 sent, 2 changed on the way: the fingerprint does not match. 6.
  // 3. 8 sent, 2 from a trusted sender with a gain of 0.5: every check passes. All 8 are kept.
  // 4. The same sender claims a gain of 0: 0 is not more than 0. Refused at the first check. 6.
  // 5. 5 sent, the slider says 20 from a stranger: that is all 5. 0 kept.
  checks: [
    { params: { sent: 8, attacker: 2, gain: 0.5 }, mode: 'stranger', metric: 6, states: ['ok', 'ok', 'ok', 'warn', 'ok'] },
    { params: { sent: 8, attacker: 2, gain: 0.5 }, mode: 'tampered', metric: 6, states: ['ok', 'ok', 'warn', 'ok', 'ok'] },
    { params: { sent: 8, attacker: 2, gain: 0.5 }, mode: 'insider', metric: 8, states: ['ok', 'ok', 'ok', 'ok', 'bad'] },
    { params: { sent: 8, attacker: 2, gain: 0 }, mode: 'insider', metric: 6, states: ['ok', 'warn', 'ok', 'ok', 'ok'] },
    { params: { sent: 5, attacker: 20, gain: 0.5 }, mode: 'stranger', metric: 0, states: ['ok', 'ok', 'ok', 'warn', 'ok'] },
  ],
};
