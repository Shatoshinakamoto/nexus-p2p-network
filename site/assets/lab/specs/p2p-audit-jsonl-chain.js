/**
 * File: site/assets/lab/specs/p2p-audit-jsonl-chain.js
 * Purpose: Visual Lab spec for the audit trail of an agent run. It follows the guardrail package of the Go
 *          gateway: `Check` adds one entry for each tool call, `chain` ties the entry to the one before it, and
 *          `VerifyAudit` walks the trail and stops at the first entry that does not fit.
 * Inputs:  slider values (which entry was touched, how many entries there are) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79);
 *           at most 100 loop turns for each pass (CWE-400). The lab computes no real hash: the gateway uses the
 *           standard SHA-256, and here every different input simply gets its own number (see `makeHasher`).
 * Source of every constant: `chain` in P2P-AI-Gateways/Go/internal/guardrail/guardrail.go hashes
 *          "previous hash | number | hash of the action | verdict"; the first entry has an empty previous hash.
 *          The time of an entry (`AtMs`) is not hashed. The hashed action of a tool call is the tool name, its
 *          level and a size estimate of the arguments (`canonical`), not the arguments themselves.
 *          `DefaultBudget` allows 100 turns for one run. The "entries" slider stops there. A real trail can be
 *          longer: later calls are refused with turn_budget and those refusals are written down too.
 *          The run record keeps `Entries` and `HeadChain` (`agentGuardSummary` in agent_guardrail.go).
 */

/** guardrail.go `DefaultBudget`: turns of one run. Later calls are refused (and still written down). */
const MAX_TURNS = 100;

/**
 * A stand-in for SHA-256: the same text always gets the same number and a different text gets another number.
 * That is the only property `VerifyAudit` relies on. It is not a hash function and protects nothing.
 * @returns {(text: string) => string} Function that turns a text into a short label such as "h7".
 */
function makeHasher() {
  const seen = new Map();
  return (text) => {
    if (!seen.has(text)) seen.set(text, `h${seen.size + 1}`);
    return seen.get(text);
  };
}

/**
 * Follows `VerifyAudit`: go through the entries in order and stop at the first that does not fit.
 * @param {{seq:number, action:string, verdict:string, chain:string}[]} trail The entries.
 * @param {(text: string) => string} hash The stand-in hash.
 * @returns {number} How many entries passed before the first failure (all of them when the trail is fine).
 */
function verify(trail, hash) {
  let prev = '';
  for (let i = 0; i < trail.length; i++) {
    const e = trail[i];
    if (e.seq !== i || hash(`${prev}|${e.seq}|${e.action}|${e.verdict}`) !== e.chain) return i;
    prev = e.chain;
  }
  return trail.length;
}

export default {
  id: 'p2p-audit-jsonl-chain',
  title: 'An audit trail that shows later changes',
  summary: 'An agent is an AI that uses tools. Before each tool call a guard decides if the call is allowed and writes the decision down. Each entry also has a hash, a short fingerprint made from the entry and the hash before it. If someone changes an old entry later, the hashes no longer fit.',
  status: 'opt-in',
  statusNote: 'Off until GATEWAY_AGENT_RUNS=true and GATEWAY_AGENT_GUARDRAIL=on. Each decision is then saved as a tool.guard event. The gateway writes the trail but never checks it. Today only tests call the check, VerifyAudit.',
  sources: [
    { path: 'P2P-AI-Gateways/Go/internal/guardrail/guardrail.go', symbols: ['VerifyAudit', 'chain', 'canonical', 'AuditEntry', 'ActionSHA256', 'ChainSHA256', 'DefaultBudget'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/agent_guardrail.go', symbols: ['guardCheck', 'agentGuardSummary', 'HeadChain', 'Entries', 'agentGuardOn'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/nexus_fabric_config.go', symbols: ['AgentGuardrail'] },
  ],
  formula: 'hash of entry = SHA-256(hash before | number | hash of the action | decision);  the check stops at the first entry whose number or hash does not fit',
  archetype: 'journal',
  nodes: ['Tool decision', 'Chained entry', 'Later change', 'Check the chain', 'Run record'],
  controls: [
    { id: 'pos', label: 'Entry that is touched', min: 1, max: MAX_TURNS, step: 1, value: 8, unit: '' },
    { id: 'count', label: 'Entries in the trail', min: 2, max: MAX_TURNS, step: 1, value: 20, unit: 'entries' },
  ],
  modes: [
    { id: 'edited', label: 'One entry is changed' },
    { id: 'rehashed', label: 'Changed and hashed again' },
    { id: 'cut', label: 'The end is cut off' },
  ],

  /**
   * @param {{pos:number, count:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'edited' (the decision of one entry is changed), 'rehashed' (changed, then all hashes
   *                      from there on are made again) or 'cut' (this entry and all later ones are removed).
   */
  model(p, mode) {
    const hash = makeHasher();
    const at = Math.min(p.pos, p.count); // the trail has no entry after the last one

    // Every decision is a refusal here, so the later change to "allow" matters. Both words are verdict codes of
    // guardrail.go. Run.Check: seq counts from 0 and every entry carries the hash of the entry before it.
    const trail = [];
    let prev = '';
    for (let i = 0; i < p.count; i++) {
      const e = { seq: i, action: `action ${i}`, verdict: 'out_of_scope', chain: '' };
      e.chain = hash(`${prev}|${e.seq}|${e.action}|${e.verdict}`);
      prev = e.chain;
      trail.push(e);
    }
    const headInRecord = prev; // agentGuardSummary.HeadChain
    const entriesInRecord = p.count; // agentGuardSummary.Entries

    // Someone touches the stored trail.
    let stored = trail.map((e) => ({ ...e }));
    if (mode === 'cut') {
      stored = stored.slice(0, at - 1);
    } else {
      stored[at - 1].verdict = 'allow';
      if (mode === 'rehashed') {
        prev = at > 1 ? stored[at - 2].chain : '';
        for (let i = at - 1; i < stored.length; i++) {
          const e = stored[i];
          e.chain = hash(`${prev}|${e.seq}|${e.action}|${e.verdict}`);
          prev = e.chain;
        }
      }
    }

    const good = verify(stored, hash);
    const chainOk = good === stored.length; // VerifyAudit returns true
    const head = stored.length > 0 ? stored[stored.length - 1].chain : '';
    const sameCount = stored.length === entriesInRecord;
    const sameHead = head === headInRecord;
    const recordSame = sameCount && sameHead;

    const changeText = {
      edited: `Someone changes the decision in entry ${at} from "out_of_scope" (refused) to "allow". The hashes stay as they were.`,
      rehashed: `Someone changes the decision in entry ${at} and then makes the hash of this entry and of every later one again.`,
      cut: `Someone removes entry ${at} and everything after it. ${stored.length} of ${p.count} entries are left.`,
    }[mode] ?? '';

    return {
      metric: { label: 'Entries that pass the check', value: good, unit: 'entries', limit: p.count },
      steps: [
        {
          title: 'The guard decides on a tool call',
          text: 'The agent wants to use a tool. The guard compares the call with the rules of the operator and decides. The decision is written down before the tool may run.',
          node: 0,
          state: 'ok',
          kv: [['Written down', 'number, action hash, decision'], ['Kept out of this trail', 'the arguments of the call', 'good']],
        },
        {
          title: 'The entry is tied to the one before',
          text: `The hash of each entry is made from the hash before it, its own number, the action and the decision. Here the action is the tool name, its risk level and a size estimate. The time and the full arguments are not covered.`,
          node: 1,
          state: 'ok',
          kv: [['Entries', `${p.count}`], ['Kind of hash', 'SHA-256']],
        },
        {
          title: mode === 'cut' ? 'Later the end is removed' : 'Later an entry is changed',
          text: changeText,
          node: 2,
          state: 'warn',
          kv: [['Touched entry', `${at} of ${p.count}`, 'warn'], ['Entries now', `${stored.length}`]],
        },
        {
          title: chainOk ? 'The hashes still fit' : 'The check finds the change',
          text: chainOk
            ? (mode === 'cut'
              ? 'The check goes through what is left and every hash fits. A missing end cannot be seen from the chain alone.'
              : 'All hashes were made again, so they fit each other. SHA-256 has no secret key, so anyone who can write the trail can do this.')
            : `The check goes from the first entry to the last. ${good} fit. Entry ${good + 1} does not match its hash, so the check stops there. It answers only yes or no and does not name the entry.`,
          node: 3,
          state: chainOk ? 'warn' : 'bad',
          kv: [['Entries that fit', `${good} of ${stored.length}`], ['Result of the check', chainOk ? 'passed' : 'failed', chainOk ? 'warn' : 'bad']],
          meter: {
            title: 'Entries of the run',
            total: p.count,
            parts: [{ value: good, cls: 'ok' }, { value: stored.length - good, cls: 'over' }, { value: p.count - stored.length, cls: 'dim' }],
            left: `Fit ${good}`,
            right: `Do not fit ${stored.length - good}`,
          },
        },
        {
          title: recordSame ? 'The run record looks the same' : 'The run record does not agree',
          text: recordSame
            ? 'The record of the run keeps the number of entries and the last hash. Both are still the same, so the record alone shows nothing. The check of the whole chain found the change.'
            : 'The record of the run keeps the number of entries and the last hash. They are different now. This shows the change as long as nobody changed the record too. No code compares them today, so a person has to look.',
          node: 4,
          state: recordSame ? 'warn' : 'bad',
          kv: [
            ['Number of entries', sameCount ? 'the same' : `${stored.length}, the record says ${entriesInRecord}`, sameCount ? 'good' : 'bad'],
            ['Last hash', sameHead ? 'the same' : 'different', sameHead ? 'good' : 'bad'],
          ],
        },
      ],
    };
  },

  // Worked by hand from VerifyAudit (stop at the first entry that does not fit) and the numbers in the run record.
  // 1. Entry 8 of 20 is changed: entries 1 to 7 fit, entry 8 does not. 7. The last hash was not touched.
  // 2. The same, but all hashes from entry 8 on are made again: all 20 fit. The last hash is new, so the record differs.
  // 3. Entry 8 and all later ones are cut off: 7 are left and all 7 fit. The record says 20 entries.
  // 4. Slider at 30 with only 20 entries: the last entry, number 20, is changed. 19 fit.
  // 5. The first entry is changed: nothing before it, so 0 fit.
  checks: [
    { params: { pos: 8, count: 20 }, mode: 'edited', metric: 7, states: ['ok', 'ok', 'warn', 'bad', 'warn'] },
    { params: { pos: 8, count: 20 }, mode: 'rehashed', metric: 20, states: ['ok', 'ok', 'warn', 'warn', 'bad'] },
    { params: { pos: 8, count: 20 }, mode: 'cut', metric: 7, states: ['ok', 'ok', 'warn', 'warn', 'bad'] },
    { params: { pos: 30, count: 20 }, mode: 'edited', metric: 19, states: ['ok', 'ok', 'warn', 'bad', 'warn'] },
    { params: { pos: 1, count: 20 }, mode: 'edited', metric: 0, states: ['ok', 'ok', 'warn', 'bad', 'warn'] },
  ],
};
